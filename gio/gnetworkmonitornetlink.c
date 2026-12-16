/* GIO - GLib Input, Output and Streaming Library
 *
 * Copyright 2011 Red Hat, Inc.
 *
 * SPDX-License-Identifier: LGPL-2.1-or-later
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General
 * Public License along with this library; if not, see <http://www.gnu.org/licenses/>.
 */

#include "config.h"

#include <errno.h>
#include <string.h>
#include <unistd.h>
#if defined(HAVE_SYS_SYSCTL_H) && defined(HAVE_SYSCTLBYNAME)
#include <sys/sysctl.h>
#endif

#include "gnetworkmonitornetlink.h"
#include "gcredentials.h"
#include "ginetaddress.h"
#include "ginetaddressmask.h"
#include "ginetsocketaddress.h"
#include "ginitable.h"
#include "giomodule-priv.h"
#include "gioerror.h"
#include "glibintl.h"
#include "glib/gstdio.h"
#include "gnetworkingprivate.h"
#include "gnetworkmonitor.h"
#include "gsocket.h"
#include "gsocketaddressenumerator.h"
#include "gsocketconnectable.h"
#include "gtask.h"
#include "gunixcredentialsmessage.h"

/* must come at the end to pick system includes from
 * gnetworkingprivate.h */
#ifdef HAVE_LINUX_NETLINK_H
#include <linux/fib_rules.h>
#include <linux/filter.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#ifdef HAVE_LINUX_NEXTHOP_H
#include <linux/nexthop.h>
#endif
/* <linux/netlink.h> defines NETLINK_GET_STRICT_CHK but not its setsockopt
 * level SOL_NETLINK. */
#ifndef SOL_NETLINK
#define SOL_NETLINK 270
#endif
#endif
#if defined(HAVE_NETLINK_NETLINK_H) && defined(HAVE_NETLINK_NETLINK_ROUTE_H)
#include <netlink/netlink.h>
#include <netlink/netlink_route.h>
#endif

/* GNetworkMonitorNetlink is the default GNetworkMonitor on Linux when neither
 * NetworkManager nor systemd-networkd is in charge.
 *
 * The kernel routing table (FIB) can be enormous on routers and network-facing
 * servers (millions of routes), so this backend must never mirror or re-dump the
 * whole table. It deliberately ignores all but the gateway routes, whose prefix
 * is at most GATEWAY_ROUTE_MAX_PREFIX_LEN bits long:
 *
 *  - network-available is derived only from default routes. A single streaming
 *    dump at construction records just the gateway routes (every route with a
 *    longer prefix is skipped), and the sets are then maintained incrementally
 *    from RTM_NEWROUTE/RTM_DELROUTE deltas, and from the deletions of the
 *    nexthop objects that routes can go through, which remove those routes
 *    without RTM_DELROUTE. The table is re-dumped only to resync after an
 *    ENOBUFS overflow, or to retry a dump that failed.
 *
 *  - A second socket watches address and routing-rule changes for every
 *    netlink-based backend. network-changed is also emitted, without changing
 *    availability, for those changes, when a default route is added or removed
 *    while another remains, and when any other gateway route, such as those a
 *    VPN splits the default route into, is added or removed. Replacing a
 *    gateway route with one through another gateway, or that prefers another
 *    source address, emits it too. Consumers can then re-evaluate which route
 *    and source address they use. Subclasses get availability elsewhere and
 *    do not follow the routing table, so for them this socket also watches
 *    the gateway routes, default routes included, from their events alone: a
 *    socket filter makes the kernel drop the events about longer prefixes.
 *
 *  - can_reach() uses an on-demand per-destination RTM_GETROUTE lookup (the
 *    "ip route get" primitive), which is O(prefix length) and independent of the
 *    table size.
 *
 * If you change this code, keep it that way: never enumerate or cache the full
 * FIB. */

/* Gateway routes send a large part of the address space to a nexthop. Besides
 * the default routes, they are the routes that VPNs split the default route
 * into, to take precedence over it without replacing it: 0.0.0.0/1 and
 * 128.0.0.0/1 for "redirect-gateway def1" of OpenVPN, and ::/3, 2000::/4,
 * 3000::/4 and fc00::/7 for its "redirect-gateway ipv6". Routes to local
 * networks and IPv6 multicast (ff00::/8) have longer prefixes. */
#define GATEWAY_ROUTE_MAX_PREFIX_LEN 7

/* How a gateway route reaches its destination, which "ip route replace" can
 * change without changing its gateway_route_key(): through the nexthop object
 * @nexthop_id, or 0, and the netlink attributes that name its gateways, output
 * interfaces and preferred source address. */
typedef struct {
  guint32 nexthop_id;
  GBytes *attributes;  /* (owned) */
} GatewayRoute;

static void
gateway_route_free (gpointer data)
{
  GatewayRoute *route = data;

  g_bytes_unref (route->attributes);
  g_free (route);
}

static gboolean
gateway_route_equal (const GatewayRoute *a,
                     const GatewayRoute *b)
{
  return (a->nexthop_id == b->nexthop_id &&
          g_bytes_equal (a->attributes, b->attributes));
}

static GInitableIface *initable_parent_iface;
static void g_network_monitor_netlink_iface_init (GNetworkMonitorInterface *iface);
static void g_network_monitor_netlink_initable_iface_init (GInitableIface *iface);

struct _GNetworkMonitorNetlinkPrivate
{
  GSocket *query_sock;  /* (mutex query_lock) */
  guint    query_seq;  /* (mutex query_lock) */
  GMutex   query_lock;

  GMainContext *context;

  /* Emission of network-changed for a configuration change that need not
   * change availability; see queue_config_changed(). Used by every type. */
  GSource *config_changed_source;  /* (nullable) */
  gboolean initialized;
  /* The base monitor is to signal a change of availability, which stands for
   * the configuration changes too; see update_default_route_available(). */
  gboolean availability_change_queued;

  /* Watches addresses and routing rules for all netlink-based backends, and
   * for subclasses the gateway routes too (see setup_config_monitor()).
   * Only the set of addresses is kept, never the routing rules. It holds one
   * key per address that matters, see address_key_prefix(); it is NULL until
   * a first dump fills it, and dumped again to resync after an overflow. The
   * dump is answered on the same socket; its messages carry this socket's port
   * ID and the request's sequence number, which tells them from the multicast
   * events (those carry the port ID and sequence number of whoever made the
   * change). */
  GSocket *config_sock;  /* (nullable) */
  GSource *config_source;  /* (nullable) */
  gboolean config_monitoring_enabled;
  guint32 config_seq;
  guint32 config_portid;
  GHashTable *addresses;  /* (element-type utf8) (owned) (nullable) */
  GHashTable *dump_addresses;  /* (element-type utf8) (owned) (nullable) */
  GSource *address_dump_source;  /* (nullable) */
  gboolean address_dumping;
  gboolean address_dump_interrupted;  /* addresses changed during the dump */
  gboolean address_dump_pending;  /* events were lost during the dump */
  /* An address event arrived while the set was NULL, which may have changed
   * what the monitor started with. */
  gboolean address_changed_before_dump;
  guint32 address_dump_seq;
  int address_dump_errno;  /* why the dump that setup_config_monitor() waits for failed, or 0 */
  /* For subclasses only: the gateway routes that events announced, keyed by
   * gateway_route_key(), with how they reach their destinations. */
  GHashTable *gateway_routes;  /* (element-type utf8 GatewayRoute) (owned) (nullable) */

  /* Availability tracking from the kernel routing table. These members are set
   * up only by setup_monitor(), which runs solely for the plain
   * GNetworkMonitorNetlink type. Subclasses (NetworkManager, systemd) source
   * availability elsewhere (e.g. D-Bus), but also inherit the configuration
   * watcher above. These route-state members stay NULL/empty for subclasses:
   * any code touching them must handle that. */
  GSocket *monitor_sock;  /* (nullable) */
  GSource *source;  /* (nullable) */
  GSource *dump_source;  /* (nullable) */
  gboolean dumping;
  gboolean dump_pending;  /* events were lost during the dump */
  gboolean dump_interrupted;  /* the kernel flagged the dump as inconsistent */
  /* The sets of gateway routes map their gateway_route_key() to how they
   * reach their destinations. */
  GHashTable *ipv4_defaults;  /* (element-type utf8 GatewayRoute) (owned) (nullable) */
  GHashTable *ipv6_defaults;  /* (element-type utf8 GatewayRoute) (owned) (nullable) */
  GHashTable *dump_ipv4_defaults;  /* (element-type utf8 GatewayRoute) (owned) (nullable) */
  GHashTable *dump_ipv6_defaults;  /* (element-type utf8 GatewayRoute) (owned) (nullable) */
  /* The gateway routes other than default routes, of both families. */
  GHashTable *split_routes;  /* (element-type utf8 GatewayRoute) (owned) (nullable) */
  GHashTable *dump_split_routes;  /* (element-type utf8 GatewayRoute) (owned) (nullable) */
  GInetAddressMask *ipv4_default_mask;  /* (nullable) */
  GInetAddressMask *ipv6_default_mask;  /* (nullable) */
};

static gboolean read_netlink_messages (GNetworkMonitorNetlink  *nl,
                                       GError                 **error);
static gboolean read_netlink_messages_callback (GSocket             *socket,
                                                GIOCondition         condition,
                                                gpointer             user_data);
static gboolean read_config_messages_callback (GSocket             *socket,
                                               GIOCondition         condition,
                                               gpointer             user_data);
static gboolean read_config_messages (GNetworkMonitorNetlink  *nl,
                                      GError                 **error);
static gboolean request_dump (GNetworkMonitorNetlink  *nl,
                              GError                 **error);
static void queue_config_changed (GNetworkMonitorNetlink *nl);
static void queue_address_dump (GNetworkMonitorNetlink *nl);

#define g_network_monitor_netlink_get_type _g_network_monitor_netlink_get_type
G_DEFINE_TYPE_WITH_CODE (GNetworkMonitorNetlink, g_network_monitor_netlink, G_TYPE_NETWORK_MONITOR_BASE,
                         G_ADD_PRIVATE (GNetworkMonitorNetlink)
                         G_IMPLEMENT_INTERFACE (G_TYPE_NETWORK_MONITOR,
                                                g_network_monitor_netlink_iface_init)
                         G_IMPLEMENT_INTERFACE (G_TYPE_INITABLE,
                                                g_network_monitor_netlink_initable_iface_init)
                         _g_io_modules_ensure_extension_points_registered ();
                         g_io_extension_point_implement (G_NETWORK_MONITOR_EXTENSION_POINT_NAME,
                                                         g_define_type_id,
                                                         "netlink",
                                                         20))

static void
g_network_monitor_netlink_init (GNetworkMonitorNetlink *nl)
{
  nl->priv = g_network_monitor_netlink_get_instance_private (nl);
  nl->priv->config_monitoring_enabled = TRUE;
}

/* Create a NETLINK_ROUTE socket bound to the given multicast groups (0 for a
 * request/response socket that is not interested in unsolicited events). */
static GSocket *
create_netlink_socket (guint32   groups,
                       GError  **error)
{
  gint sockfd;
  struct sockaddr_nl snl;
  GSocket *sock;
  const int rcvbuf = 1024 * 1024;

  /* We create the socket the old-school way because sockaddr_netlink
   * can't be represented as a GSocketAddress
   */
  sockfd = g_socket (PF_NETLINK, SOCK_RAW, NETLINK_ROUTE, NULL);
  if (sockfd == -1)
    {
      int errsv = errno;
      g_set_error (error, G_IO_ERROR, g_io_error_from_errno (errsv),
                   _("Could not create network monitor: %s"),
                   g_strerror (errsv));
      return NULL;
    }

  /* A host running dynamic routing protocols such as BGP can generate many
   * route events in a short time; a larger buffer reduces ENOBUFS overflows
   * that force running the full route enumeration again. */
  if (setsockopt (sockfd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof (rcvbuf)) != 0)
    g_debug ("Could not enlarge netlink receive buffer: %s", g_strerror (errno));

  snl.nl_family = AF_NETLINK;
  snl.nl_pid = snl.nl_pad = 0;
  snl.nl_groups = groups;
  if (bind (sockfd, (struct sockaddr *)&snl, sizeof (snl)) != 0)
    {
      int errsv = errno;
      g_set_error (error, G_IO_ERROR, g_io_error_from_errno (errsv),
                   _("Could not create network monitor: %s"),
                   g_strerror (errsv));
      (void) g_close (sockfd, NULL);
      return NULL;
    }

  sock = g_socket_new_from_fd (sockfd, error);
  if (!sock)
    {
      g_prefix_error (error, "%s", _("Could not create network monitor: "));
      (void) g_close (sockfd, NULL);
      return NULL;
    }

  return sock;
}

/* Subscribes @sock, which watches the gateway routes, to the changes of
 * nexthop objects (Linux 5.3), which routes can go through instead of naming
 * their nexthops. The kernel removes the routes through an object that is
 * deleted without announcing it. Best effort, as older kernels have no such
 * objects. */
static void
watch_nexthops (GSocket *sock)
{
#ifdef HAVE_LINUX_NEXTHOP_H
  const int group = RTNLGRP_NEXTHOP;

  if (setsockopt (g_socket_get_fd (sock), SOL_NETLINK, NETLINK_ADD_MEMBERSHIP,
                  &group, sizeof (group)) != 0)
    g_debug ("Could not subscribe to nexthop changes: %s", g_strerror (errno));
#endif
}

static gboolean
setup_monitor (GNetworkMonitorNetlink  *nl,
               GError                 **error)
{
  nl->priv->monitor_sock = create_netlink_socket (RTMGRP_IPV4_ROUTE | RTMGRP_IPV6_ROUTE,
                                                  error);
  if (!nl->priv->monitor_sock)
    return FALSE;

#ifdef SO_PASSCRED
  if (!g_socket_set_option (nl->priv->monitor_sock, SOL_SOCKET, SO_PASSCRED,
                            TRUE, NULL))
    {
      int errsv = errno;
      g_set_error (error, G_IO_ERROR, g_io_error_from_errno (errsv),
                   _("Could not create network monitor: %s"),
                   g_strerror (errsv));
      return FALSE;
    }
#endif

  watch_nexthops (nl->priv->monitor_sock);

  nl->priv->ipv4_defaults = g_hash_table_new_full (g_str_hash, g_str_equal, g_free, gateway_route_free);
  nl->priv->ipv6_defaults = g_hash_table_new_full (g_str_hash, g_str_equal, g_free, gateway_route_free);
  nl->priv->split_routes = g_hash_table_new_full (g_str_hash, g_str_equal, g_free, gateway_route_free);

  /* Request the current state to find existing gateway routes */
  if (!request_dump (nl, error))
    return FALSE;

  /* And read responses; since we haven't yet marked the socket
   * non-blocking, each call will block until a message is received.
   */
  while (nl->priv->dumping)
    {
      GError *local_error = NULL;
      if (!read_netlink_messages (nl, &local_error))
        {
          g_warning ("%s", local_error->message);
          g_clear_error (&local_error);
          break;
        }
    }

  g_socket_set_blocking (nl->priv->monitor_sock, FALSE);
  nl->priv->source = g_socket_create_source (nl->priv->monitor_sock, G_IO_IN, NULL);
  g_source_set_callback (nl->priv->source,
                         (GSourceFunc) read_netlink_messages_callback, nl, NULL);
  g_source_attach (nl->priv->source, nl->priv->context);

  return TRUE;
}

/* Tears down everything the configuration watcher owns. */
static void
teardown_config_monitor (GNetworkMonitorNetlink *nl)
{
  if (nl->priv->config_source != NULL)
    {
      g_source_destroy (nl->priv->config_source);
      g_source_unref (nl->priv->config_source);
      nl->priv->config_source = NULL;
    }
  if (nl->priv->address_dump_source != NULL)
    {
      g_source_destroy (nl->priv->address_dump_source);
      g_source_unref (nl->priv->address_dump_source);
      nl->priv->address_dump_source = NULL;
    }
  g_clear_object (&nl->priv->config_sock);
  g_clear_pointer (&nl->priv->addresses, g_hash_table_unref);
  g_clear_pointer (&nl->priv->dump_addresses, g_hash_table_unref);
  g_clear_pointer (&nl->priv->gateway_routes, g_hash_table_unref);
  nl->priv->address_dumping = FALSE;
  nl->priv->address_dump_pending = FALSE;
  nl->priv->address_changed_before_dump = FALSE;
  nl->priv->address_dump_errno = 0;
}

/* Address states stored as the last character of a set key. */
#define ADDRESS_STATE_UNUSABLE   'T'  /* tentative, or duplicate address detection failed */
#define ADDRESS_STATE_DEPRECATED 'D'  /* deprecated: should not be used for new connections */
#define ADDRESS_STATE_PREFERRED  '-'  /* neither of the above */

/* Describes the address in the RTM_NEWADDR or RTM_DELADDR @msg for the set of
 * addresses: @prefix is "<ifindex>/<family>/<address as hex>/<prefixlen>/" and
 * @state is one of the ADDRESS_STATE_* values. A set key is @prefix
 * followed by @state. The lifetimes are not part of the key, so that routine
 * refreshes of them change nothing. Returns FALSE for what is not tracked:
 * other families, and addresses with host or link scope, which includes IPv6
 * link-local addresses. */
static gboolean
address_key_prefix (struct nlmsghdr  *msg,
                    gchar           **prefix,
                    gchar            *state)
{
  struct ifaddrmsg *ifa = NLMSG_DATA (msg);
  struct rtattr *rta;
  gint attr_len = NLMSG_PAYLOAD (msg, sizeof (*ifa));
  const guint8 *local = NULL, *address = NULL, *bytes;
  gsize local_len = 0, address_len = 0, size;
  guint32 flags = ifa->ifa_flags;
  GString *hex;
  gsize i;

  if (ifa->ifa_family == AF_INET)
    size = 4;
  else if (ifa->ifa_family == AF_INET6)
    size = 16;
  else
    return FALSE;

  if (ifa->ifa_scope == RT_SCOPE_HOST || ifa->ifa_scope == RT_SCOPE_LINK)
    return FALSE;

  for (rta = IFA_RTA (ifa); RTA_OK (rta, attr_len); rta = RTA_NEXT (rta, attr_len))
    {
      switch (rta->rta_type)
        {
        case IFA_LOCAL:
          local = RTA_DATA (rta);
          local_len = RTA_PAYLOAD (rta);
          break;
        case IFA_ADDRESS:
          address = RTA_DATA (rta);
          address_len = RTA_PAYLOAD (rta);
          break;
#ifdef IFA_FLAGS
        case IFA_FLAGS:
          if (RTA_PAYLOAD (rta) >= sizeof (flags))
            memcpy (&flags, RTA_DATA (rta), sizeof (flags));
          break;
#endif
        default:
          break;
        }
    }

  /* On a point-to-point link, IFA_ADDRESS is the peer and IFA_LOCAL is the
   * address of the interface. */
  if (local != NULL)
    {
      bytes = local;
      if (local_len != size)
        return FALSE;
    }
  else
    {
      bytes = address;
      if (address == NULL || address_len != size)
        return FALSE;
    }

  hex = g_string_new (NULL);
  for (i = 0; i < size; i++)
    g_string_append_printf (hex, "%02x", bytes[i]);
  *prefix = g_strdup_printf ("%u/%d/%s/%u/", ifa->ifa_index, ifa->ifa_family,
                             hex->str, ifa->ifa_prefixlen);
  g_string_free (hex, TRUE);

  if (flags & (IFA_F_TENTATIVE | IFA_F_DADFAILED))
    *state = ADDRESS_STATE_UNUSABLE;
  else if (flags & IFA_F_DEPRECATED)
    *state = ADDRESS_STATE_DEPRECATED;
  else
    *state = ADDRESS_STATE_PREFERRED;

  return TRUE;
}

/* Whether the set of addresses tracks the address in the RTM_NEWADDR or
 * RTM_DELADDR @msg; see address_key_prefix(). */
static gboolean
address_is_tracked (struct nlmsghdr *msg)
{
  gchar *prefix;
  gchar state;

  if (!address_key_prefix (msg, &prefix, &state))
    return FALSE;

  g_free (prefix);

  return TRUE;
}

/* Applies an address event to @set. Returns whether the set changed. */
static gboolean
update_address_set (GHashTable      *set,
                    struct nlmsghdr *msg)
{
  static const gchar states[] = {
    ADDRESS_STATE_UNUSABLE,
    ADDRESS_STATE_DEPRECATED,
    ADDRESS_STATE_PREFERRED,
  };
  gchar *prefix;
  gchar state;
  gchar *key;
  gboolean add = (msg->nlmsg_type == RTM_NEWADDR);
  gboolean changed = FALSE;
  gsize state_pos;
  gsize i;

  if (!address_key_prefix (msg, &prefix, &state))
    return FALSE;

  state_pos = strlen (prefix);
  key = g_strdup_printf ("%s%c", prefix, state);
  g_free (prefix);

  /* The address is gone, or has a new state: drop what the set holds for it.
   * A key for it can only end in one of the ADDRESS_STATE_* values, so look
   * each of them up rather than scanning every address in the set. */
  for (i = 0; i < G_N_ELEMENTS (states); i++)
    {
      if (add && states[i] == state)
        continue;

      key[state_pos] = states[i];
      if (g_hash_table_remove (set, key))
        changed = TRUE;
    }

  key[state_pos] = state;
  if (add && !g_hash_table_contains (set, key))
    {
      g_hash_table_add (set, g_steal_pointer (&key));
      changed = TRUE;
    }

  g_free (key);

  return changed;
}

static gboolean
address_sets_equal (GHashTable *a,
                    GHashTable *b)
{
  GHashTableIter iter;
  gpointer key;

  if (g_hash_table_size (a) != g_hash_table_size (b))
    return FALSE;

  g_hash_table_iter_init (&iter, a);
  while (g_hash_table_iter_next (&iter, &key, NULL))
    {
      if (!g_hash_table_contains (b, key))
        return FALSE;
    }

  return TRUE;
}

static gboolean
request_address_dump (GNetworkMonitorNetlink  *nl,
                      GError                 **error)
{
  struct
  {
    struct nlmsghdr n;
    struct ifaddrmsg ifa;
  } req;

  if (++nl->priv->config_seq == 0)
    nl->priv->config_seq = 1;

  memset (&req, 0, sizeof (req));
  req.n.nlmsg_len = NLMSG_LENGTH (sizeof (req.ifa));
  req.n.nlmsg_type = RTM_GETADDR;
  req.n.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
  req.n.nlmsg_seq = nl->priv->config_seq;
  req.ifa.ifa_family = AF_UNSPEC;

  if (g_socket_send (nl->priv->config_sock, (const gchar *) &req, sizeof (req),
                     NULL, error) < 0)
    return FALSE;

  nl->priv->address_dumping = TRUE;
  nl->priv->address_dump_interrupted = FALSE;
  nl->priv->address_dump_seq = nl->priv->config_seq;
  g_clear_pointer (&nl->priv->dump_addresses, g_hash_table_unref);
  nl->priv->dump_addresses = g_hash_table_new_full (g_str_hash, g_str_equal, g_free, NULL);

  return TRUE;
}

/* The dump ended. It becomes the set of addresses; if events were lost, a
 * difference from the set means the addresses changed. The first dump has
 * nothing to compare with: the addresses changed if events about them came
 * before it ended. If events were lost during the dump, it may lack them too,
 * so another dump follows. */
static void
finish_address_dump (GNetworkMonitorNetlink *nl)
{
  GHashTable *dumped = g_steal_pointer (&nl->priv->dump_addresses);
  gboolean changed;

  nl->priv->address_dumping = FALSE;
  if (nl->priv->address_dump_pending)
    queue_address_dump (nl);
  if (dumped == NULL)
    return;

  if (nl->priv->addresses != NULL)
    changed = !address_sets_equal (nl->priv->addresses, dumped);
  else
    changed = nl->priv->address_changed_before_dump;
  nl->priv->address_changed_before_dump = FALSE;

  g_clear_pointer (&nl->priv->addresses, g_hash_table_unref);
  nl->priv->addresses = dumped;

  if (changed)
    queue_config_changed (nl);
}

/* Requests a dump of the addresses for the socket source to read, or tries
 * again later. Whatever made the dump necessary, such as an overflow, already
 * signalled. */
static void
start_address_dump (GNetworkMonitorNetlink *nl)
{
  GError *error = NULL;

  if (!request_address_dump (nl, &error))
    {
      g_debug ("Could not dump addresses: %s", error->message);
      if (!g_error_matches (error, G_IO_ERROR, G_IO_ERROR_CLOSED))
        queue_address_dump (nl);
      g_clear_error (&error);
    }
}

static gboolean
timeout_request_address_dump (gpointer user_data)
{
  GNetworkMonitorNetlink *nl = user_data;

  g_source_destroy (nl->priv->address_dump_source);
  g_source_unref (nl->priv->address_dump_source);
  nl->priv->address_dump_source = NULL;

  if (nl->priv->config_sock != NULL && !nl->priv->address_dumping)
    start_address_dump (nl);

  return FALSE;
}

/* Schedule a dump of the addresses, as after the configuration socket
 * overflows (ENOBUFS) and events were lost. If a dump is running, which may
 * lack those events too, the dump is scheduled when it ends. */
static void
queue_address_dump (GNetworkMonitorNetlink *nl)
{
  if (nl->priv->address_dumping)
    {
      nl->priv->address_dump_pending = TRUE;
      return;
    }

  nl->priv->address_dump_pending = FALSE;
  if (nl->priv->address_dump_source)
    {
      g_source_destroy (nl->priv->address_dump_source);
      g_source_unref (nl->priv->address_dump_source);
    }

  nl->priv->address_dump_source = g_timeout_source_new_seconds (1);
  g_source_set_callback (nl->priv->address_dump_source,
                         (GSourceFunc) timeout_request_address_dump, nl, NULL);
  g_source_attach (nl->priv->address_dump_source, nl->priv->context);
}

/* The dump failed with @errsv, and the set of addresses stays as it was. While
 * the monitor initializes, setup_config_monitor() waits for the dump, and
 * tries it again or fails; any other dump is tried again later. */
static void
fail_address_dump (GNetworkMonitorNetlink *nl,
                   int                     errsv)
{
  g_debug ("Netlink address dump failed: %s", g_strerror (errsv));
  g_clear_pointer (&nl->priv->dump_addresses, g_hash_table_unref);
  nl->priv->address_dumping = FALSE;

  if (!nl->priv->initialized)
    nl->priv->address_dump_errno = errsv;
  else
    queue_address_dump (nl);
}

/* Whether the monitor follows the routing table, for availability, as only the
 * plain netlink type does; see GNetworkMonitorNetlinkPrivate. */
static gboolean
follows_routing_table (GNetworkMonitorNetlink *nl)
{
  return G_OBJECT_TYPE (nl) == G_TYPE_NETWORK_MONITOR_NETLINK;
}

/* Makes the kernel drop, rather than queue on @sock, the events about routes
 * other than gateway routes, which can be many on a router. The filter sees
 * each datagram from the start of its first netlink header; route events come
 * one per datagram, and nothing else is dropped. Best effort: those events are
 * left out when read anyway. */
static void
filter_gateway_route_events (GSocket *sock)
{
#if defined(HAVE_LINUX_NETLINK_H) && defined(SO_ATTACH_FILTER)
  /* Absolute loads of halfwords are in network byte order. */
  struct sock_filter code[] = {
    BPF_STMT (BPF_LD | BPF_H | BPF_ABS, offsetof (struct nlmsghdr, nlmsg_type)),
    BPF_JUMP (BPF_JMP | BPF_JEQ | BPF_K, htons (RTM_NEWROUTE), 1, 0),
    BPF_JUMP (BPF_JMP | BPF_JEQ | BPF_K, htons (RTM_DELROUTE), 0, 3),
    BPF_STMT (BPF_LD | BPF_B | BPF_ABS, NLMSG_HDRLEN + offsetof (struct rtmsg, rtm_dst_len)),
    BPF_JUMP (BPF_JMP | BPF_JGT | BPF_K, GATEWAY_ROUTE_MAX_PREFIX_LEN, 0, 1),
    BPF_STMT (BPF_RET | BPF_K, 0),
    BPF_STMT (BPF_RET | BPF_K, G_MAXUINT32),
  };
  struct sock_fprog prog = { G_N_ELEMENTS (code), code };

  if (setsockopt (g_socket_get_fd (sock), SOL_SOCKET, SO_ATTACH_FILTER,
                  &prog, sizeof (prog)) != 0)
    g_debug ("Could not filter netlink route events: %s", g_strerror (errno));
#endif
}

/* How many times setup_config_monitor() dumps the addresses before it gives
 * up on dumps that addresses keep changing during. */
#define ADDRESS_DUMP_ATTEMPTS 3

/* Reads the configuration socket from the main context. */
static void
attach_config_source (GNetworkMonitorNetlink *nl)
{
  g_socket_set_blocking (nl->priv->config_sock, FALSE);
  nl->priv->config_source = g_socket_create_source (nl->priv->config_sock, G_IO_IN, NULL);
  g_source_set_callback (nl->priv->config_source,
                         (GSourceFunc) read_config_messages_callback, nl, NULL);
  g_source_attach (nl->priv->config_source, nl->priv->context);
}

static gboolean
setup_config_monitor (GNetworkMonitorNetlink  *nl,
                      GError                 **error)
{
  guint32 groups = RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR | RTMGRP_IPV4_RULE;
  guint attempt;

  if (!nl->priv->config_monitoring_enabled || nl->priv->config_sock != NULL)
    return TRUE;

  /* Subclasses do not follow the routing table, so this socket watches the
   * gateway routes for them. Without a dump, which could not leave out the
   * other routes, they are known from their events alone. */
  if (!follows_routing_table (nl))
    groups |= RTMGRP_IPV4_ROUTE | RTMGRP_IPV6_ROUTE;

  nl->priv->config_sock = create_netlink_socket (groups, error);
  if (nl->priv->config_sock == NULL)
    return FALSE;

  if (!follows_routing_table (nl))
    {
      filter_gateway_route_events (nl->priv->config_sock);
      watch_nexthops (nl->priv->config_sock);
      nl->priv->gateway_routes = g_hash_table_new_full (g_str_hash, g_str_equal, g_free, gateway_route_free);
    }

#ifdef RTNLGRP_IPV6_RULE
  {
    const int group = RTNLGRP_IPV6_RULE;

    if (setsockopt (g_socket_get_fd (nl->priv->config_sock), SOL_NETLINK,
                    NETLINK_ADD_MEMBERSHIP, &group, sizeof (group)) != 0)
      g_debug ("Could not subscribe to IPv6 routing-rule changes: %s", g_strerror (errno));
  }
#endif

  {
    struct sockaddr_nl snl;
    socklen_t snl_len = sizeof (snl);

    if (getsockname (g_socket_get_fd (nl->priv->config_sock),
                     (struct sockaddr *) &snl, &snl_len) != 0)
      {
        int errsv = errno;
        g_set_error (error, G_IO_ERROR, g_io_error_from_errno (errsv),
                     _("Could not create network monitor: %s"),
                     g_strerror (errsv));
        teardown_config_monitor (nl);
        return FALSE;
      }
    nl->priv->config_portid = snl.nl_pid;
  }

  /* Once the monitor is initialized, as when GNetworkMonitorSystemd starts
   * the watcher from the main loop, the source reads the current addresses
   * like the events, so as not to block. */
  if (nl->priv->initialized)
    {
      attach_config_source (nl);
      start_address_dump (nl);
      return TRUE;
    }

  /* While initializing, read them before returning, so that the changes that
   * follow are signalled; the socket is still blocking, with a timeout so that
   * an unanswered request cannot hang the caller. Events that arrive meanwhile
   * apply to the dump. A dump that addresses changed during is tried again, a
   * few times. */
  g_socket_set_timeout (nl->priv->config_sock, 5);
  for (attempt = 1; ; attempt++)
    {
      nl->priv->address_dump_errno = 0;
      if (!request_address_dump (nl, error))
        {
          teardown_config_monitor (nl);
          return FALSE;
        }

      while (nl->priv->address_dumping)
        {
          if (!read_config_messages (nl, error))
            {
              teardown_config_monitor (nl);
              return FALSE;
            }
        }

      if (nl->priv->address_dump_errno != EAGAIN ||
          attempt == ADDRESS_DUMP_ATTEMPTS)
        break;
    }
  g_socket_set_timeout (nl->priv->config_sock, 0);

  /* Without the current addresses, a refreshed address would look new and the
   * removal of one that already existed would go unnoticed. */
  if (nl->priv->address_dump_errno != 0)
    {
      int errsv = nl->priv->address_dump_errno;

      g_set_error (error, G_IO_ERROR, g_io_error_from_errno (errsv),
                   _("Could not create network monitor: %s"),
                   g_strerror (errsv));
      teardown_config_monitor (nl);
      return FALSE;
    }

  attach_config_source (nl);

  return TRUE;
}

/* Starts or stops the configuration watcher, as a subclass does once it knows
 * whether it is to signal the configuration changes itself. Starting it once
 * the monitor is initialized does not block. */
gboolean
_g_network_monitor_netlink_set_config_monitoring (GNetworkMonitorNetlink  *nl,
                                                  gboolean                 enabled,
                                                  GError                 **error)
{
  g_return_val_if_fail (G_IS_NETWORK_MONITOR_NETLINK (nl), FALSE);
  g_return_val_if_fail (error == NULL || *error == NULL, FALSE);

  nl->priv->config_monitoring_enabled = enabled;

  if (enabled)
    return setup_config_monitor (nl, error);

  teardown_config_monitor (nl);

  return TRUE;
}

static gboolean
g_network_monitor_netlink_initable_init (GInitable     *initable,
                                         GCancellable  *cancellable,
                                         GError       **error)
{
  GNetworkMonitorNetlink *nl = G_NETWORK_MONITOR_NETLINK (initable);
  GError *config_error = NULL;

  g_mutex_init (&nl->priv->query_lock);
  nl->priv->context = g_main_context_ref_thread_default ();

  /* A socket for on-demand per-destination route lookups, used by can_reach()
   * for this backend and every subclass. */
  nl->priv->query_sock = create_netlink_socket (0, error);
  if (!nl->priv->query_sock)
    return FALSE;

  /* Watching addresses and rules is best effort: where the kernel or the
   * platform does not allow it, the monitor works as it did without it. */
  if (!setup_config_monitor (nl, &config_error))
    {
      g_debug ("Could not monitor network configuration changes: %s",
               config_error->message);
      g_clear_error (&config_error);
    }

  /* Availability tracking is set up only for the plain netlink type; see the
   * GNetworkMonitorNetlinkPrivate definition. Subclasses inherit can_reach(). */
  if (follows_routing_table (nl) && !setup_monitor (nl, error))
    return FALSE;

  if (!initable_parent_iface->init (initable, cancellable, error))
    return FALSE;

  /* From now on, configuration changes are signalled; the state found while
   * initializing is not a change. */
  nl->priv->initialized = TRUE;

  return TRUE;
}

static gboolean
request_dump (GNetworkMonitorNetlink  *nl,
              GError                 **error)
{
  struct nlmsghdr *n;
  struct rtmsg *rtm;
  gchar buf[NLMSG_SPACE (sizeof (*rtm))];

#ifdef NETLINK_GET_STRICT_CHK
  /* Strict checking with rtm_flags == 0 lets the kernel dump faster by
   * skipping unnecessary data, e.g. the route-cache exceptions. */
  {
    const int strict = 1;
    if (setsockopt (g_socket_get_fd (nl->priv->monitor_sock), SOL_NETLINK,
                    NETLINK_GET_STRICT_CHK, &strict, sizeof (strict)) != 0)
      g_debug ("Could not set NETLINK_GET_STRICT_CHK: %s", g_strerror (errno));
  }
#endif

  memset (buf, 0, sizeof (buf));
  n = (struct nlmsghdr*) buf;
  n->nlmsg_len = NLMSG_LENGTH (sizeof (*rtm));
  n->nlmsg_type = RTM_GETROUTE;
  n->nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
  n->nlmsg_pid = 0;
  rtm = NLMSG_DATA (n);
  rtm->rtm_family = AF_UNSPEC;
  /* Keep this request minimal: a strict dump requires the selector fields to
   * stay zero, and extra attributes can also hurt dump performance. */

  if (g_socket_send (nl->priv->monitor_sock, buf, sizeof (buf),
                     NULL, error) < 0)
    {
      g_prefix_error (error, "%s", _("Could not get network status: "));
      return FALSE;
    }

  nl->priv->dumping = TRUE;
  nl->priv->dump_interrupted = FALSE;
  nl->priv->dump_ipv4_defaults = g_hash_table_new_full (g_str_hash, g_str_equal, g_free, gateway_route_free);
  nl->priv->dump_ipv6_defaults = g_hash_table_new_full (g_str_hash, g_str_equal, g_free, gateway_route_free);
  nl->priv->dump_split_routes = g_hash_table_new_full (g_str_hash, g_str_equal, g_free, gateway_route_free);
  return TRUE;
}

static gboolean
timeout_request_dump (gpointer user_data)
{
  GNetworkMonitorNetlink *nl = user_data;

  g_source_destroy (nl->priv->dump_source);
  g_source_unref (nl->priv->dump_source);
  nl->priv->dump_source = NULL;

  request_dump (nl, NULL);

  return FALSE;
}

/* Schedule a full re-dump to rebuild gateway-route state after the monitor
 * socket overflows (ENOBUFS). Normal gateway-route changes are tracked
 * incrementally and do not trigger a dump. If a dump is running, which may
 * lack the lost changes too, the re-dump is scheduled when it ends. */
static void
queue_request_dump (GNetworkMonitorNetlink *nl)
{
  if (nl->priv->dumping)
    {
      nl->priv->dump_pending = TRUE;
      return;
    }

  nl->priv->dump_pending = FALSE;
  if (nl->priv->dump_source)
    {
      g_source_destroy (nl->priv->dump_source);
      g_source_unref (nl->priv->dump_source);
    }

  nl->priv->dump_source = g_timeout_source_new_seconds (1);
  g_source_set_callback (nl->priv->dump_source,
                         (GSourceFunc) timeout_request_dump, nl, NULL);
  g_source_attach (nl->priv->dump_source, nl->priv->context);
}

static gboolean
emit_config_changed (gpointer user_data)
{
  GNetworkMonitorNetlink *nl = user_data;

  if (g_source_is_destroyed (g_main_current_source ()))
    return G_SOURCE_REMOVE;

  g_clear_pointer (&nl->priv->config_changed_source, g_source_unref);

  if (nl->priv->availability_change_queued)
    {
      nl->priv->availability_change_queued = FALSE;
      return G_SOURCE_REMOVE;
    }

  /* The public getter gives the right availability for subclasses too, which
   * override the property. */
  g_object_ref (nl);
  g_signal_emit_by_name (nl, "network-changed",
                         g_network_monitor_get_network_available (G_NETWORK_MONITOR (nl)));
  g_object_unref (nl);

  return G_SOURCE_REMOVE;
}

/* Queue one network-changed emission for a configuration change that does
 * not necessarily change availability (new address, extra default route,
 * routing rule). Coalesced: many kernel events in one main-loop iteration
 * give one signal. */
static void
queue_config_changed (GNetworkMonitorNetlink *nl)
{
  /* The state found while initializing is not a change. */
  if (!nl->priv->initialized || nl->priv->config_changed_source != NULL)
    return;

  nl->priv->config_changed_source = g_idle_source_new ();
  /* As in the base monitor: below the priority of the socket sources, so that
   * all events read in a row give one signal. */
  g_source_set_priority (nl->priv->config_changed_source, G_PRIORITY_HIGH_IDLE);
  g_source_set_callback (nl->priv->config_changed_source,
                         emit_config_changed, nl, NULL);
  g_source_set_static_name (nl->priv->config_changed_source,
                            "[gio] emit_config_changed");
  g_source_attach (nl->priv->config_changed_source, nl->priv->context);
}

void
_g_network_monitor_netlink_queue_config_changed (GNetworkMonitorNetlink *nl)
{
  g_return_if_fail (G_IS_NETWORK_MONITOR_NETLINK (nl));

  queue_config_changed (nl);
}

/* Whether two sets of gateway routes hold the same routes, which reach their
 * destinations the same way. */
static gboolean
route_sets_equal (GHashTable *a,
                  GHashTable *b)
{
  GHashTableIter iter;
  gpointer key, value;

  if (g_hash_table_size (a) != g_hash_table_size (b))
    return FALSE;

  g_hash_table_iter_init (&iter, a);
  while (g_hash_table_iter_next (&iter, &key, &value))
    {
      GatewayRoute *other = g_hash_table_lookup (b, key);

      if (other == NULL || !gateway_route_equal (value, other))
        return FALSE;
    }

  return TRUE;
}

typedef enum {
  ROUTE_UNCHANGED,
  ROUTE_ADDED,
  ROUTE_CHANGED,
} RouteUpdate;

/* Records in @set the gateway route @stolen_key, which reaches its
 * destination as @stolen_route says, and returns whether that adds the route,
 * changes how it reaches its destination, as "ip route replace" can, or
 * changes nothing. */
static RouteUpdate
record_route (GHashTable   *set,
              gchar        *stolen_key /* (transfer full) */,
              GatewayRoute *stolen_route /* (transfer full) */)
{
  GatewayRoute *old_route = g_hash_table_lookup (set, stolen_key);
  RouteUpdate update = ROUTE_ADDED;

  if (old_route != NULL)
    {
      if (gateway_route_equal (old_route, stolen_route))
        {
          g_free (stolen_key);
          gateway_route_free (stolen_route);
          return ROUTE_UNCHANGED;
        }
      update = ROUTE_CHANGED;
    }

  /* This frees @old_route. */
  g_hash_table_insert (set, g_steal_pointer (&stolen_key), g_steal_pointer (&stolen_route));
  return update;
}

static GInetAddressMask *
default_route_mask (GNetworkMonitorNetlink *nl,
                    int                     family)
{
  GInetAddressMask **maskp;
  GSocketFamily socket_family;

  if (family == AF_INET)
    {
      maskp = &nl->priv->ipv4_default_mask;
      socket_family = G_SOCKET_FAMILY_IPV4;
    }
  else if (family == AF_INET6)
    {
      maskp = &nl->priv->ipv6_default_mask;
      socket_family = G_SOCKET_FAMILY_IPV6;
    }
  else
    {
      g_assert_not_reached ();
    }

  if (*maskp == NULL)
    {
      GInetAddress *any = g_inet_address_new_any (socket_family);
      *maskp = g_inet_address_mask_new (any, 0, NULL);
      g_object_unref (any);
    }

  return *maskp;
}

/* Reflect presence of a default route for @family into the base monitor's
 * network set, which drives the network-available property. */
static void
update_default_route_available (GNetworkMonitorNetlink *nl,
                                int                     family,
                                gboolean                available)
{
  GInetAddressMask *mask = default_route_mask (nl, family);

  if (mask == NULL)
    return;

  if (available)
    g_network_monitor_base_add_network (G_NETWORK_MONITOR_BASE (nl), mask);
  else
    g_network_monitor_base_remove_network (G_NETWORK_MONITOR_BASE (nl), mask);

  /* The base monitor signals the change from an idle source at the same
   * priority as emit_config_changed(), with the new availability. That one
   * signal stands for the configuration changes queued before the idle
   * sources run, which would otherwise be signalled separately: possibly
   * first, with the old availability. emit_config_changed() then signals
   * nothing; it is queued here so that it runs, and clears the flag, even if
   * no configuration change was queued. */
  if (nl->priv->initialized)
    {
      nl->priv->availability_change_queued = TRUE;
      queue_config_changed (nl);
    }
}

static void
add_default_route (GNetworkMonitorNetlink *nl,
                   int                     family,
                   gchar                  *stolen_key /* (transfer full) */,
                   GatewayRoute           *stolen_route /* (transfer full) */)
{
  GHashTable *set;
  RouteUpdate update;

  /* While dumping, collect the routes for finish_dump() to reconcile. */
  if (nl->priv->dumping)
    {
      set = (family == AF_INET) ? nl->priv->dump_ipv4_defaults : nl->priv->dump_ipv6_defaults;
      record_route (set, g_steal_pointer (&stolen_key), g_steal_pointer (&stolen_route));
      return;
    }

  set = (family == AF_INET) ? nl->priv->ipv4_defaults : nl->priv->ipv6_defaults;
  update = record_route (set, g_steal_pointer (&stolen_key), g_steal_pointer (&stolen_route));

  /* The first default route makes the family available, which the base
   * monitor signals. Any further one, such as a VPN's in its own table or a
   * second interface's, is a configuration change, as is a known one that now
   * goes another way, such as through another gateway, or prefers another
   * source address. */
  if (update == ROUTE_UNCHANGED)
    return;
  else if (update == ROUTE_ADDED && g_hash_table_size (set) == 1)
    update_default_route_available (nl, family, TRUE);
  else
    queue_config_changed (nl);
}

static void
remove_default_route (GNetworkMonitorNetlink *nl,
                      int                     family,
                      const gchar            *key)
{
  GHashTable *set;

  /* An RTM_DELROUTE is always a multicast event and can interleave with a
   * (re-)dump, so this may run while dumping. The route may already have been
   * dumped, so drop it from the dumped set too; finish_dump() then reconciles
   * the live set against the dumped one. */
  if (nl->priv->dumping)
    {
      set = (family == AF_INET) ? nl->priv->dump_ipv4_defaults : nl->priv->dump_ipv6_defaults;
      g_hash_table_remove (set, key);
    }

  set = (family == AF_INET) ? nl->priv->ipv4_defaults : nl->priv->ipv6_defaults;
  if (!g_hash_table_remove (set, key))
    return;

  /* Losing the last default route makes the family unavailable, which the
   * base monitor signals. Losing one of several, such as a VPN's or one of two
   * interfaces', is a configuration change. Signal it now even while dumping:
   * finish_dump() compares against the live set, which no longer has it. */
  if (g_hash_table_size (set) == 0)
    update_default_route_available (nl, family, FALSE);
  else
    queue_config_changed (nl);
}

/* Like add_default_route(), for the other gateway routes, which do not affect
 * availability: any change to them is a configuration change. */
static void
add_split_route (GNetworkMonitorNetlink *nl,
                 gchar                  *stolen_key /* (transfer full) */,
                 GatewayRoute           *stolen_route /* (transfer full) */)
{
  if (nl->priv->dumping)
    record_route (nl->priv->dump_split_routes, g_steal_pointer (&stolen_key), g_steal_pointer (&stolen_route));
  else if (record_route (nl->priv->split_routes, g_steal_pointer (&stolen_key), g_steal_pointer (&stolen_route)) != ROUTE_UNCHANGED)
    queue_config_changed (nl);
}

/* Like remove_default_route(), for the other gateway routes. */
static void
remove_split_route (GNetworkMonitorNetlink *nl,
                    const gchar            *key)
{
  if (nl->priv->dumping)
    g_hash_table_remove (nl->priv->dump_split_routes, key);

  if (g_hash_table_remove (nl->priv->split_routes, key))
    queue_config_changed (nl);
}

#ifdef HAVE_LINUX_NEXTHOP_H
/* Returns the ID of the nexthop object that the RTM_NEWNEXTHOP or
 * RTM_DELNEXTHOP @msg announces or removes, or 0 if it has none. */
static guint32
nexthop_message_id (struct nlmsghdr *msg)
{
  struct rtattr *attr;
  gint attr_len;
  guint32 id;

  if (msg->nlmsg_len < NLMSG_LENGTH (sizeof (struct nhmsg)))
    return 0;

  attr_len = NLMSG_PAYLOAD (msg, sizeof (struct nhmsg));
  attr = (struct rtattr *) ((gchar *) NLMSG_DATA (msg) + NLMSG_ALIGN (sizeof (struct nhmsg)));
  for (; RTA_OK (attr, attr_len); attr = RTA_NEXT (attr, attr_len))
    {
      if (attr->rta_type == NHA_ID && RTA_PAYLOAD (attr) >= sizeof (id))
        {
          memcpy (&id, RTA_DATA (attr), sizeof (id));
          return id;
        }
    }

  return 0;
}

/* Returns whether a gateway route in @set goes through the nexthop object
 * @id, and if @drop, removes those that do. */
static gboolean
find_routes_through (GHashTable *set,
                     guint32     id,
                     gboolean    drop)
{
  GHashTableIter iter;
  gpointer value;
  gboolean found = FALSE;

  g_hash_table_iter_init (&iter, set);
  while (g_hash_table_iter_next (&iter, NULL, &value))
    {
      GatewayRoute *route = value;

      if (route->nexthop_id != id)
        continue;

      found = TRUE;
      if (!drop)
        break;
      g_hash_table_iter_remove (&iter);
    }

  return found;
}

/* Applies the RTM_NEWNEXTHOP or RTM_DELNEXTHOP @msg to the gateway routes.
 * Deleting a nexthop object removes the routes through it, which the kernel
 * does not announce, and changing one changes them, which it may not
 * announce. */
static void
update_nexthop_routes (GNetworkMonitorNetlink *nl,
                       struct nlmsghdr        *msg)
{
  int families[2] = { AF_INET, AF_INET6 };
  guint32 id = nexthop_message_id (msg);
  gboolean deleted = (msg->nlmsg_type == RTM_DELNEXTHOP);
  gboolean config_changed = FALSE;
  size_t i;

  if (id == 0)
    return;

  /* As for remove_default_route(), the routes may already have been dumped. */
  if (deleted && nl->priv->dumping)
    {
      find_routes_through (nl->priv->dump_ipv4_defaults, id, TRUE);
      find_routes_through (nl->priv->dump_ipv6_defaults, id, TRUE);
      find_routes_through (nl->priv->dump_split_routes, id, TRUE);
    }

  for (i = 0; i < G_N_ELEMENTS (families); i++)
    {
      int family = families[i];
      GHashTable *set = (family == AF_INET) ? nl->priv->ipv4_defaults : nl->priv->ipv6_defaults;

      if (!find_routes_through (set, id, deleted))
        continue;

      if (g_hash_table_size (set) == 0)
        update_default_route_available (nl, family, FALSE);
      else
        config_changed = TRUE;
    }

  if (find_routes_through (nl->priv->split_routes, id, deleted))
    config_changed = TRUE;

  if (config_changed)
    queue_config_changed (nl);
}
#endif

/* Abandon a dump that the kernel refused or could not complete, keeping the
 * current gateway-route state. */
static void
abort_dump (GNetworkMonitorNetlink *nl)
{
  g_clear_pointer (&nl->priv->dump_ipv4_defaults, g_hash_table_unref);
  g_clear_pointer (&nl->priv->dump_ipv6_defaults, g_hash_table_unref);
  g_clear_pointer (&nl->priv->dump_split_routes, g_hash_table_unref);
  nl->priv->dumping = FALSE;
  if (nl->priv->initialized || nl->priv->dump_pending)
    queue_request_dump (nl);
}

static void
finish_dump (GNetworkMonitorNetlink *nl)
{
  int families[2] = { AF_INET, AF_INET6 };
  gboolean config_changed = FALSE;
  size_t i;

  /* Reconcile the freshly-dumped default routes with the live state. The base
   * monitor signals when the per-family presence flips; any other difference,
   * from events lost to an overflow, is a configuration change. */
  for (i = 0; i < G_N_ELEMENTS (families); i++)
    {
      int family = families[i];
      GHashTable **livep = (family == AF_INET) ? &nl->priv->ipv4_defaults : &nl->priv->ipv6_defaults;
      GHashTable **dumpp = (family == AF_INET) ? &nl->priv->dump_ipv4_defaults : &nl->priv->dump_ipv6_defaults;
      gboolean was_available = g_hash_table_size (*livep) > 0;
      gboolean now_available = g_hash_table_size (*dumpp) > 0;

      if (was_available == now_available && !route_sets_equal (*livep, *dumpp))
        config_changed = TRUE;

      g_hash_table_unref (*livep);
      *livep = g_steal_pointer (dumpp);

      if (was_available != now_available)
        update_default_route_available (nl, family, now_available);
    }

  if (!route_sets_equal (nl->priv->split_routes, nl->priv->dump_split_routes))
    config_changed = TRUE;
  g_hash_table_unref (nl->priv->split_routes);
  nl->priv->split_routes = g_steal_pointer (&nl->priv->dump_split_routes);

  nl->priv->dumping = FALSE;
  if (nl->priv->dump_pending)
    queue_request_dump (nl);

  if (config_changed)
    queue_config_changed (nl);

  /* FreeBSD features "jailing" functionality, which can be approximated to
   * Linux namespaces. A jail may or may not share the host's network stack,
   * which includes routing tables.
   * When jail runs in non-vnet mode and has a shared stack with the host,
   * the kernel prevents jailed processes from getting full view on a routing
   * table. This makes GNetworkManager believe that we're offline and return
   * FALSE for the "available" property.
   * To workaround this problem, do the same thing as GNetworkMonitorBase -
   * add a fake network of 0 length.
   */
#ifdef __FreeBSD__
  gboolean is_jailed = FALSE;
  gsize len = sizeof (is_jailed);

  if (sysctlbyname ("security.jail.jailed", &is_jailed, &len, NULL, 0) != 0)
    return;

  if (!is_jailed)
    return;

  if (is_jailed && !g_network_monitor_get_network_available (G_NETWORK_MONITOR (nl)))
    {
      GInetAddressMask *network;
      network = g_inet_address_mask_new_from_string ("0.0.0.0/0", NULL);
      g_network_monitor_base_add_network (G_NETWORK_MONITOR_BASE (nl), network);
      g_object_unref (network);
    }
#endif
}

/* Ends a dump that may lack some routes: the kernel could not complete it or
 * flagged it as inconsistent, or one of its messages was bad. Keep the routes
 * known rather than those dumped until a dump succeeds; when initializing,
 * though, there are none to keep, so take those dumped meanwhile. */
static void
fail_dump (GNetworkMonitorNetlink *nl)
{
  if (nl->priv->initialized)
    {
      /* This dumps again. */
      abort_dump (nl);
      return;
    }

  finish_dump (nl);
  queue_request_dump (nl);
}

/* A route whose type does not actually deliver packets to the destination
 * (unreachable, blackhole, prohibit, throw) does not count as reachable. */
static gboolean
route_type_is_reachable (unsigned char rtm_type)
{
  return (rtm_type != RTN_UNREACHABLE &&
          rtm_type != RTN_BLACKHOLE &&
          rtm_type != RTN_PROHIBIT &&
          rtm_type != RTN_THROW);
}

/* Returns how the gateway route that the RTM_NEWROUTE @msg announces, through
 * the nexthop object @nexthop_id or 0, reaches its destination. */
static GatewayRoute *
gateway_route_new (struct nlmsghdr *msg,
                   guint32          nexthop_id)
{
  struct rtmsg *rtmsg = NLMSG_DATA (msg);
  GByteArray *attributes = g_byte_array_new ();
  GatewayRoute *route;
  struct rtattr *attr;
  int attrlen;

  attrlen = NLMSG_PAYLOAD (msg, sizeof (struct rtmsg));
  for (attr = RTM_RTA (rtmsg); RTA_OK (attr, attrlen); attr = RTA_NEXT (attr, attrlen))
    {
      struct rtnexthop *rtnh;
      guint start = attributes->len;
      int len;

      switch (attr->rta_type)
        {
        case RTA_GATEWAY:
        case RTA_OIF:
        case RTA_PREFSRC:
#ifdef HAVE_LINUX_NEXTHOP_H
        /* RTA_VIA predates <linux/nexthop.h>, and is not a macro either. */
        case RTA_VIA:
#endif
          g_byte_array_append (attributes, (guint8 *) attr, attr->rta_len);
          break;

        case RTA_MULTIPATH:
          /* The flags of the nexthops report their state, such as whether
           * their link is down, which the kernel can change without
           * announcing the route: leave them out, as those of the route
           * itself are. */
          g_byte_array_append (attributes, (guint8 *) attr, attr->rta_len);
          rtnh = RTA_DATA (attr);
          len = RTA_PAYLOAD (attr);
          while (len >= (int) sizeof (*rtnh) && RTNH_OK (rtnh, len))
            {
              attributes->data[start + ((guint8 *) &rtnh->rtnh_flags - (guint8 *) attr)] = 0;
              len -= RTNH_ALIGN (rtnh->rtnh_len);
              rtnh = RTNH_NEXT (rtnh);
            }
          break;

        default:
          break;
        }
    }

  route = g_new (GatewayRoute, 1);
  route->nexthop_id = nexthop_id;
  route->attributes = g_byte_array_free_to_bytes (attributes);

  return route;
}

/* Returns a key for the route that @msg, which holds at least a struct rtmsg,
 * announces or removes, or %NULL if it is not a gateway route: a reachable
 * route through a nexthop (a gateway, an output interface, a set of multipath
 * nexthops, or a nexthop object) to a prefix of at most
 * GATEWAY_ROUTE_MAX_PREFIX_LEN bits. The key is made of attributes that
 * survive "ip route replace" (which emits RTM_NEWROUTE with no matching
 * RTM_DELROUTE), so that the sets of routes track distinct routes without
 * drifting. If @route is not %NULL, sets it to how the route reaches its
 * destination, which "ip route replace" can change. */
static gchar *
gateway_route_key (struct nlmsghdr  *msg,
                   GatewayRoute    **route)
{
  struct rtmsg *rtmsg = NLMSG_DATA (msg);
  struct rtattr *attr;
  gsize attrlen;
  guint32 table, metric = 0, oif = 0, nhid = 0;
  guint8 prefix = 0;
  gboolean have_nexthop = FALSE;

  if (rtmsg->rtm_family != AF_INET && rtmsg->rtm_family != AF_INET6)
    return NULL;
  if (rtmsg->rtm_dst_len > GATEWAY_ROUTE_MAX_PREFIX_LEN)
    return NULL;
  if (!route_type_is_reachable (rtmsg->rtm_type))
    return NULL;

  table = rtmsg->rtm_table;
  attrlen = NLMSG_PAYLOAD (msg, sizeof (struct rtmsg));
  attr = RTM_RTA (rtmsg);
  while (RTA_OK (attr, attrlen))
    {
      if (attr->rta_type == RTA_DST && RTA_PAYLOAD (attr) > 0)
        prefix = *(guint8 *) RTA_DATA (attr);
      else if (attr->rta_type == RTA_GATEWAY)
        have_nexthop = TRUE;
      else if (attr->rta_type == RTA_OIF)
        {
          oif = *(guint32 *) RTA_DATA (attr);
          have_nexthop = TRUE;
        }
      else if (attr->rta_type == RTA_PRIORITY)
        metric = *(guint32 *) RTA_DATA (attr);
      else if (attr->rta_type == RTA_TABLE)
        table = *(guint32 *) RTA_DATA (attr);
      else if (attr->rta_type == RTA_MULTIPATH)
        have_nexthop = TRUE;
#ifdef HAVE_LINUX_NEXTHOP_H
      /* RTA_NH_ID came with <linux/nexthop.h>, and is not a macro. */
      else if (attr->rta_type == RTA_NH_ID && RTA_PAYLOAD (attr) >= sizeof (nhid))
        {
          nhid = *(guint32 *) RTA_DATA (attr);
          have_nexthop = TRUE;
        }
#endif
      attr = RTA_NEXT (attr, attrlen);
    }

  if (!have_nexthop)
    return NULL;

  /* A nexthop object can move to another interface without its routes
   * changing; by default, the kernel then announces them again with the new
   * one. Leave the interface out of their keys, so that they stay stable. */
  if (nhid != 0)
    oif = 0;
  if (route != NULL)
    *route = gateway_route_new (msg, nhid);

  /* The prefix fits in the first byte of the destination. */
  prefix &= (guint8) (0xff << (8 - rtmsg->rtm_dst_len));

  return g_strdup_printf ("%u/%u/%u:%u:%u:%u", rtmsg->rtm_family, prefix,
                          rtmsg->rtm_dst_len, table, metric, oif);
}

/* Sane upper bound on a single netlink datagram before g_malloc(): a route-get
 * reply is one message (<= NLMSG_GOODSIZE, < 8 KiB), while a dump datagram packs
 * many messages and is hard-capped by the kernel at SKB_WITH_OVERHEAD(32768)
 * (~32 KiB, see netlink_recvmsg()). 64 KiB leaves headroom over both. */
#define NETLINK_MESSAGE_MAX_SIZE (64 * 1024)

static gboolean
read_netlink_messages (GNetworkMonitorNetlink  *nl,
                       GError                 **error)
{
  GInputVector iv;
  gssize len;
  gint flags;
  GError *local_error = NULL;
  GSocketAddress *addr = NULL;
  struct nlmsghdr *msg;
  struct rtmsg *rtmsg;
  struct sockaddr_nl source_sockaddr;
  gchar *key;
  GatewayRoute *route = NULL;

  /* The kernel is aware of the read buffer size, so a larger buffer lets it
   * deliver more data per datagram. */
  iv.buffer = g_malloc (NETLINK_MESSAGE_MAX_SIZE);
  iv.size = NETLINK_MESSAGE_MAX_SIZE;
  flags = 0;
  len = g_socket_receive_message (nl->priv->monitor_sock, &addr, &iv, 1,
                                  NULL, NULL, &flags, NULL, &local_error);
  if (len < 0)
    {
      if (g_error_matches (local_error, G_IO_ERROR, G_IO_ERROR_WOULD_BLOCK))
        {
          /* Spurious wakeup: nothing to read. */
          g_clear_error (&local_error);
        }
      else if (!g_error_matches (local_error, G_IO_ERROR, G_IO_ERROR_CLOSED))
        {
          /* The only error an open netlink socket reports is ENOBUFS (which GIO
           * maps to G_IO_ERROR_FAILED) after its receive buffer overflowed.
           * Events were lost, so resync rather than stop monitoring. */
          g_debug ("Netlink route socket error, resynchronizing: %s",
                   local_error->message);
          g_clear_error (&local_error);
          queue_request_dump (nl);
        }
      goto done;
    }
  if (len == 0 || (flags & MSG_TRUNC))
    {
      g_set_error_literal (&local_error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                           "netlink message length is invalid");
      goto done;
    }

  if (!g_socket_address_to_native (addr, &source_sockaddr, sizeof (source_sockaddr), &local_error))
    goto done;

  /* If the sender port id is 0 (not fakeable) then the message is from the kernel */
  if (source_sockaddr.nl_pid != 0)
    goto done;

  msg = (struct nlmsghdr *) iv.buffer;
  for (; len > 0; msg = NLMSG_NEXT (msg, len))
    {
      if (!NLMSG_OK (msg, (size_t) len))
        {
          g_set_error_literal (&local_error,
                               G_IO_ERROR,
                               G_IO_ERROR_PARTIAL_INPUT,
                               "netlink message was truncated; shouldn't happen...");
          goto done;
        }

      /* The kernel flags a message of a dump that may lack some of what
       * changed during it, as it does for addresses. Remember it: the
       * NLMSG_DONE need not be flagged. Events are never flagged. */
      if (nl->priv->dumping && (msg->nlmsg_flags & NLM_F_DUMP_INTR))
        nl->priv->dump_interrupted = TRUE;

      switch (msg->nlmsg_type)
        {
        case RTM_NEWROUTE:
        case RTM_DELROUTE:
          if (msg->nlmsg_len < NLMSG_LENGTH (sizeof (struct rtmsg)))
            {
              g_set_error_literal (&local_error,
                                   G_IO_ERROR,
                                   G_IO_ERROR_INVALID_DATA,
                                   "netlink route message is too short");
              goto done;
            }

          rtmsg = NLMSG_DATA (msg);
          key = gateway_route_key (msg, (msg->nlmsg_type == RTM_NEWROUTE) ? &route : NULL);
          if (key == NULL)
            continue;

          /* Only default routes (0-length prefix) affect network-available. */
          if (rtmsg->rtm_dst_len != 0)
            {
              if (msg->nlmsg_type == RTM_NEWROUTE)
                add_split_route (nl, g_steal_pointer (&key), g_steal_pointer (&route));
              else
                remove_split_route (nl, key);
            }
          else if (msg->nlmsg_type == RTM_NEWROUTE)
            add_default_route (nl, rtmsg->rtm_family, g_steal_pointer (&key), g_steal_pointer (&route));
          else
            remove_default_route (nl, rtmsg->rtm_family, key);
          g_free (key);
          break;

#ifdef HAVE_LINUX_NEXTHOP_H
        case RTM_NEWNEXTHOP:
        case RTM_DELNEXTHOP:
          update_nexthop_routes (nl, msg);
          break;
#endif

        case NLMSG_DONE:
          /* A dump ended early by an error may still deliver its NLMSG_DONE
           * later; only finish a dump that is in progress. */
          if (nl->priv->dumping)
            {
              int status = 0;

              /* A dump that the kernel could not complete, as when a route
               * is too large for its buffer, ends with an error here. */
              if (msg->nlmsg_len >= NLMSG_LENGTH (sizeof (status)))
                memcpy (&status, NLMSG_DATA (msg), sizeof (status));

              if (status != 0 || nl->priv->dump_interrupted)
                {
                  g_debug ("Netlink route dump failed: %s",
                           (status != 0) ? g_strerror (-status) : "interrupted");
                  fail_dump (nl);
                }
              else
                {
                  finish_dump (nl);
                }
            }
          goto done;

        case NLMSG_ERROR:
          {
            struct nlmsgerr *e = NLMSG_DATA (msg);

            if (msg->nlmsg_len < NLMSG_LENGTH (sizeof (*e)))
              {
                g_set_error_literal (&local_error,
                                     G_IO_ERROR,
                                     G_IO_ERROR_INVALID_DATA,
                                     "netlink error message is too short");
                goto done;
              }

            /* We never request acknowledgements, so ignore any; an actual
             * error can only answer our dump request, which is then over. */
            if (e->error == 0)
              continue;

            if (nl->priv->dumping)
              abort_dump (nl);

            /* ENOBUFS means the kernel could not run the dump, or that we may
             * have missed gateway-route changes; resync by re-dumping. */
            if (e->error == -ENOBUFS)
              {
                queue_request_dump (nl);
                goto done;
              }

            g_set_error (&local_error,
                         G_IO_ERROR,
                         g_io_error_from_errno (-e->error),
                         "netlink error: %s",
                         g_strerror (-e->error));
          }
          goto done;

        default:
          /* Never let a message type we do not handle (for example one added
           * by a newer kernel) stop the monitor. */
          g_debug ("Ignoring unexpected netlink message type %d",
                   msg->nlmsg_type);
          continue;
        }
    }

 done:
  g_free (iv.buffer);
  g_clear_object (&addr);

  /* The dump lacks what followed the bad message. */
  if (local_error != NULL && nl->priv->dumping)
    fail_dump (nl);

  if (local_error != NULL)
    {
      g_propagate_prefixed_error (error, local_error, "Error on netlink socket: ");
      return FALSE;
    }
  else
    {
      return TRUE;
    }
}

static gboolean
read_netlink_messages_callback (GSocket      *socket,
                                GIOCondition  condition,
                                gpointer      user_data)
{
  GError *error = NULL;
  GNetworkMonitorNetlink *nl = G_NETWORK_MONITOR_NETLINK (user_data);
  gboolean socket_failed = (condition & (G_IO_HUP | G_IO_NVAL)) != 0;

  /* A bad message is logged and skipped; only a socket that can no longer be
   * read ends monitoring. */
  if (!socket_failed && !read_netlink_messages (nl, &error))
    {
      socket_failed = g_error_matches (error, G_IO_ERROR, G_IO_ERROR_CLOSED);
      g_warning ("Error reading netlink message: %s", error->message);
      g_clear_error (&error);
    }

  if (socket_failed)
    {
      g_warning ("Netlink route socket failed; no longer monitoring routes");
      return G_SOURCE_REMOVE;
    }

  return G_SOURCE_CONTINUE;
}

/* Applies a route event from the configuration socket of a subclass to the
 * gateway routes, and returns whether they changed. Default routes count too:
 * subclasses get availability elsewhere, such as from systemd-networkd, which
 * still finds the network routable when a second default route comes or goes.
 * Without a dump, a route that predates the monitor is learnt from its first
 * event: at worst, announcing it again then signals once. Removing a route
 * always signals, but deleting the nexthop object of one only if it was
 * learnt. */
static gboolean
update_gateway_routes (GNetworkMonitorNetlink *nl,
                       struct nlmsghdr        *msg)
{
  GatewayRoute *route = NULL;
  gchar *key = gateway_route_key (msg, (msg->nlmsg_type == RTM_NEWROUTE) ? &route : NULL);

  if (key == NULL)
    return FALSE;

  if (msg->nlmsg_type == RTM_NEWROUTE)
    return record_route (nl->priv->gateway_routes, key, route) != ROUTE_UNCHANGED;

  g_hash_table_remove (nl->priv->gateway_routes, key);
  g_free (key);
  return TRUE;
}

/* Reads one datagram from the configuration socket and applies what it holds.
 * Fails only when the socket does: an unusable message is skipped. */
static gboolean
read_config_messages (GNetworkMonitorNetlink  *nl,
                      GError                 **error)
{
  GInputVector iv;
  GSocketAddress *addr = NULL;
  struct sockaddr_nl source_sockaddr;
  struct nlmsghdr *msg;
  GError *local_error = NULL;
  gssize len;
  gint flags = 0;
  gboolean changed = FALSE;

  iv.buffer = g_malloc (NETLINK_MESSAGE_MAX_SIZE);
  iv.size = NETLINK_MESSAGE_MAX_SIZE;
  len = g_socket_receive_message (nl->priv->config_sock, &addr, &iv, 1, NULL, NULL,
                                  &flags, NULL, error);
  if (len < 0)
    {
      g_free (iv.buffer);
      return FALSE;
    }

  if (len == 0 || (flags & MSG_TRUNC) ||
      !g_socket_address_to_native (addr, &source_sockaddr, sizeof (source_sockaddr), &local_error))
    {
      if (local_error != NULL)
        g_warning ("Error reading netlink configuration message: %s", local_error->message);
      else
        g_warning ("Invalid netlink configuration message");
      g_clear_error (&local_error);
      g_clear_object (&addr);
      g_free (iv.buffer);
      return TRUE;
    }

  if (source_sockaddr.nl_pid != 0)
    goto done;

  msg = (struct nlmsghdr *) iv.buffer;
  for (; len > 0; msg = NLMSG_NEXT (msg, len))
    {
      gboolean from_dump;

      if (!NLMSG_OK (msg, (size_t) len))
        {
          g_warning ("Invalid netlink configuration message");
          break;
        }

      from_dump = nl->priv->address_dumping &&
                  msg->nlmsg_seq == nl->priv->address_dump_seq &&
                  msg->nlmsg_pid == nl->priv->config_portid;

      /* The kernel flags the next message of a dump when addresses changed
       * during it, as the dump may then lack some. Remember it: the
       * NLMSG_DONE need not be flagged. */
      if (from_dump && (msg->nlmsg_flags & NLM_F_DUMP_INTR))
        nl->priv->address_dump_interrupted = TRUE;

      switch (msg->nlmsg_type)
        {
        case RTM_NEWADDR:
        case RTM_DELADDR:
          if (msg->nlmsg_len < NLMSG_LENGTH (sizeof (struct ifaddrmsg)))
            {
              g_warning ("Netlink address message is too short");
            }
          else if (from_dump)
            {
              update_address_set (nl->priv->dump_addresses, msg);
            }
          else
            {
              /* An event that arrives during a dump may be older or newer
               * than what the dump reports, so it also applies to the dumped
               * set; otherwise the dump could bring back a deleted address.
               * Before the first dump ended, an event cannot tell whether it
               * changed the addresses; the end of that dump then signals. */
              if (nl->priv->addresses != NULL)
                {
                  if (update_address_set (nl->priv->addresses, msg))
                    changed = TRUE;
                }
              else if (address_is_tracked (msg))
                {
                  nl->priv->address_changed_before_dump = TRUE;
                }
              if (nl->priv->address_dumping)
                update_address_set (nl->priv->dump_addresses, msg);
            }
          break;

#ifdef HAVE_LINUX_NETLINK_H
        case RTM_NEWRULE:
        case RTM_DELRULE:
          if (msg->nlmsg_len < NLMSG_LENGTH (sizeof (struct fib_rule_hdr)))
            g_warning ("Netlink rule message is too short");
          else
            changed = TRUE;
          break;
#endif

        case RTM_NEWROUTE:
        case RTM_DELROUTE:
          if (msg->nlmsg_len < NLMSG_LENGTH (sizeof (struct rtmsg)))
            g_warning ("Netlink route message is too short");
          else if (nl->priv->gateway_routes != NULL &&
                   update_gateway_routes (nl, msg))
            changed = TRUE;
          break;

#ifdef HAVE_LINUX_NEXTHOP_H
        case RTM_NEWNEXTHOP:
        case RTM_DELNEXTHOP:
          /* As in update_nexthop_routes(), for the routes that events
           * announced. */
          if (nl->priv->gateway_routes != NULL)
            {
              guint32 id = nexthop_message_id (msg);

              if (id != 0 &&
                  find_routes_through (nl->priv->gateway_routes, id,
                                       msg->nlmsg_type == RTM_DELNEXTHOP))
                changed = TRUE;
            }
          break;
#endif

        case NLMSG_DONE:
          if (from_dump)
            {
              int done_errno = 0;

              /* A dump that ended with an error says so here. */
              if (msg->nlmsg_len >= NLMSG_LENGTH (sizeof (done_errno)))
                memcpy (&done_errno, NLMSG_DATA (msg), sizeof (done_errno));

              if (done_errno != 0)
                fail_address_dump (nl, -done_errno);
              else if (nl->priv->address_dump_interrupted)
                fail_address_dump (nl, EAGAIN);
              else
                finish_address_dump (nl);
            }
          break;

        case NLMSG_ERROR:
          if (from_dump)
            {
              const struct nlmsgerr *e = NLMSG_DATA (msg);

              /* We never request acknowledgements, so ignore any; an actual
               * error answers the dump request, which is then over. */
              if (msg->nlmsg_len < NLMSG_LENGTH (sizeof (*e)))
                fail_address_dump (nl, EBADMSG);
              else if (e->error != 0)
                fail_address_dump (nl, -e->error);
            }
          break;

        default:
          break;
        }
    }

done:
  if (changed)
    queue_config_changed (nl);
  g_clear_object (&addr);
  g_free (iv.buffer);

  return TRUE;
}

static gboolean
read_config_messages_callback (GSocket      *socket,
                               GIOCondition  condition,
                               gpointer      user_data)
{
  GNetworkMonitorNetlink *nl = G_NETWORK_MONITOR_NETLINK (user_data);
  GError *error = NULL;
  gboolean socket_failed = (condition & (G_IO_HUP | G_IO_NVAL)) != 0;

  if (!socket_failed && !read_config_messages (nl, &error))
    {
      if (g_error_matches (error, G_IO_ERROR, G_IO_ERROR_WOULD_BLOCK))
        {
          g_clear_error (&error);
          return G_SOURCE_CONTINUE;
        }

      /* The kernel drops events when the socket overflows, which is reported
       * as an error. Rule and route changes may have been lost, so signal,
       * and find out about the addresses by dumping them again. The gateway
       * routes, which are not dumped, are forgotten instead: adding one again
       * whose removal was lost then signals. */
      queue_config_changed (nl);
      queue_address_dump (nl);
      if (nl->priv->gateway_routes != NULL)
        g_hash_table_remove_all (nl->priv->gateway_routes);
      socket_failed = g_error_matches (error, G_IO_ERROR, G_IO_ERROR_CLOSED);
      g_debug ("Netlink configuration socket error, resynchronizing: %s",
               error->message);
      g_clear_error (&error);
      if (!socket_failed)
        return G_SOURCE_CONTINUE;
    }

  if (socket_failed)
    {
      g_warning ("Netlink configuration socket failed; no longer monitoring addresses and rules");
      return G_SOURCE_REMOVE;
    }

  return G_SOURCE_CONTINUE;
}

/* Map a GSocketFamily to its AF_* address family constant. */
static int
socket_family_to_af_family (GSocketFamily socket_family)
{
  switch (socket_family)
    {
    case G_SOCKET_FAMILY_IPV4:
      return AF_INET;
    case G_SOCKET_FAMILY_IPV6:
      return AF_INET6;
    default:
      g_assert_not_reached ();
    }
}

/* Map a kernel route-lookup errno to the GIOError reported by can_reach(). */
static GIOErrorEnum
route_get_error_from_errno (int err)
{
  switch (err)
    {
    case ENETUNREACH:
    case ENETDOWN:
      return G_IO_ERROR_NETWORK_UNREACHABLE;
    case EHOSTUNREACH:
    case EHOSTDOWN:
    case EACCES:
      return G_IO_ERROR_HOST_UNREACHABLE;
    default:
      return g_io_error_from_errno (err);
    }
}

/* Perform a single per-destination route lookup ("ip route get"). Returns TRUE
 * if @addr is reachable, otherwise FALSE with @error set. The error is usually
 * G_IO_ERROR_HOST_UNREACHABLE or G_IO_ERROR_NETWORK_UNREACHABLE, but any other
 * GIOError that route_get_error_from_errno() maps from the kernel's errno is
 * possible. Blocking, and safe to call from a worker thread. */
static gboolean
route_get (GNetworkMonitorNetlink  *nl,
           GInetAddress            *addr,
           GCancellable            *cancellable,
           GError                 **error)
{
  GSocketFamily socket_family = g_inet_address_get_family (addr);
  int family = socket_family_to_af_family (socket_family);
  gsize addrlen = g_inet_address_get_native_size (addr);
  const guint8 *addrbytes = g_inet_address_to_bytes (addr);
  struct {
    struct nlmsghdr n;
    struct rtmsg    r;
    gchar           buf[64];
  } req;
  struct nlmsghdr *msg;
  struct rtmsg *rtmsg;
  struct rtattr *rta;
  GInputVector iv = { NULL, 0 };
  struct sockaddr_nl source_sockaddr;
  GSocketAddress *src_addr = NULL;
  GError *local_error = NULL;
  gssize len;
  gint flags;
  guint seq;
  gboolean reachable = FALSE;
  gboolean got_reply = FALSE;

  memset (&req, 0, sizeof (req));
  req.n.nlmsg_len = NLMSG_LENGTH (sizeof (struct rtmsg));
  req.n.nlmsg_type = RTM_GETROUTE;
  req.n.nlmsg_flags = NLM_F_REQUEST;
  req.r.rtm_family = family;
  req.r.rtm_dst_len = addrlen * 8;  /* this field is a CIDR length in bits */

  /* We want the kernel to resolve the route to @addr. RTM_F_FIB_MATCH
   * (Linux 4.11+) makes it return the matching FIB entry; without the flag the
   * kernel returns a per-destination cloned route instead, which still works
   * as we are currently interested in a route existence. */
#ifdef RTM_F_FIB_MATCH
  req.r.rtm_flags = RTM_F_FIB_MATCH;
#endif

  rta = (struct rtattr *) (((char *) &req) + NLMSG_ALIGN (req.n.nlmsg_len));
  rta->rta_type = RTA_DST;
  rta->rta_len = RTA_LENGTH (addrlen);
  g_assert ((char *) rta + rta->rta_len <= (char *) &req + sizeof (req));
  memcpy (RTA_DATA (rta), addrbytes, addrlen);
  req.n.nlmsg_len = NLMSG_ALIGN (req.n.nlmsg_len) + rta->rta_len;

  g_mutex_lock (&nl->priv->query_lock);

  seq = ++nl->priv->query_seq;
  req.n.nlmsg_seq = seq;

  if (g_socket_send (nl->priv->query_sock, (const gchar *) &req, req.n.nlmsg_len,
                     cancellable, &local_error) < 0)
    goto done;

  flags = MSG_PEEK | MSG_TRUNC;
  len = g_socket_receive_message (nl->priv->query_sock, NULL, &iv, 1,
                                  NULL, NULL, &flags, cancellable, &local_error);
  if (len < 0)
    goto done;
  if (len == 0 || len > NETLINK_MESSAGE_MAX_SIZE)
    {
      g_set_error_literal (&local_error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                           "netlink route reply length is invalid");
      goto done;
    }

  iv.buffer = g_malloc (len);
  iv.size = len;
  len = g_socket_receive_message (nl->priv->query_sock, &src_addr, &iv, 1,
                                  NULL, NULL, NULL, cancellable, &local_error);
  if (len < 0)
    goto done;

  /* Only trust messages from the kernel (sender port id 0). */
  if (!g_socket_address_to_native (src_addr, &source_sockaddr, sizeof (source_sockaddr), &local_error))
    goto done;
  if (source_sockaddr.nl_pid != 0)
    goto done;

  msg = (struct nlmsghdr *) iv.buffer;
  for (; len > 0; msg = NLMSG_NEXT (msg, len))
    {
      if (!NLMSG_OK (msg, (size_t) len))
        break;
      if (msg->nlmsg_seq != seq)
        continue;

      if (msg->nlmsg_type == NLMSG_ERROR)
        {
          struct nlmsgerr *e = NLMSG_DATA (msg);

          got_reply = TRUE;
          /* error == 0 is a success acknowledgement, which the kernel never sends for our request. */
          if (e->error != 0)
            g_set_error_literal (&local_error, G_IO_ERROR,
                                 route_get_error_from_errno (-e->error),
                                 g_strerror (-e->error));
          break;
        }
      else if (msg->nlmsg_type == RTM_NEWROUTE)
        {
          rtmsg = NLMSG_DATA (msg);
          got_reply = TRUE;
          reachable = route_type_is_reachable (rtmsg->rtm_type);
          if (!reachable)
            g_set_error_literal (&local_error, G_IO_ERROR,
                                 G_IO_ERROR_HOST_UNREACHABLE,
                                 _("Host unreachable"));
          break;
        }
    }

 done:
  g_mutex_unlock (&nl->priv->query_lock);

  g_free (iv.buffer);
  g_clear_object (&src_addr);

  if (reachable)
    {
      g_assert (local_error == NULL);
      return TRUE;
    }

  if (local_error != NULL)
    g_propagate_error (error, g_steal_pointer (&local_error));
  else if (!got_reply)
    g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_HOST_UNREACHABLE,
                         _("Host unreachable"));
  return FALSE;
}

static gboolean
g_network_monitor_netlink_can_reach (GNetworkMonitor     *monitor,
                                     GSocketConnectable  *connectable,
                                     GCancellable        *cancellable,
                                     GError             **error)
{
  GNetworkMonitorNetlink *nl = G_NETWORK_MONITOR_NETLINK (monitor);
  GSocketAddressEnumerator *enumerator;
  GSocketAddress *addr;
  GError *local_error = NULL;

  enumerator = g_socket_connectable_proxy_enumerate (connectable);

  /* Try each resolved address; the host is reachable if any of them is. A
   * failed route_get() is cleared so the next g_socket_address_enumerator_next()
   * sees a clean @local_error, except on cancellation, which we propagate. */
  while ((addr = g_socket_address_enumerator_next (enumerator, cancellable, &local_error)))
    {
      if (G_IS_INET_SOCKET_ADDRESS (addr))
        {
          GInetAddress *iaddr;

          iaddr = g_inet_socket_address_get_address (G_INET_SOCKET_ADDRESS (addr));
          if (route_get (nl, iaddr, cancellable, &local_error))
            {
              g_object_unref (addr);
              g_object_unref (enumerator);
              return TRUE;
            }

          if (g_cancellable_is_cancelled (cancellable))
            {
              g_object_unref (addr);
              break;
            }
          g_clear_error (&local_error);
        }

      g_object_unref (addr);
    }
  g_object_unref (enumerator);

  /* An enumeration failure (DNS) or cancellation is reported as-is. */
  if (local_error != NULL)
    {
      g_propagate_error (error, g_steal_pointer (&local_error));
      return FALSE;
    }

  /* Reached when no address was routable (each route_get() error was cleared to
   * try the next one) or none were `GInetSocketAddress`es; either way report a
   * generic error, matching the base monitor. */
  g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_HOST_UNREACHABLE,
                       _("Host unreachable"));
  return FALSE;
}

static void
can_reach_thread (GTask        *task,
                  gpointer      source_object,
                  gpointer      task_data,
                  GCancellable *cancellable)
{
  GNetworkMonitor *monitor = G_NETWORK_MONITOR (source_object);
  GSocketConnectable *connectable = G_SOCKET_CONNECTABLE (task_data);
  GError *error = NULL;

  if (g_network_monitor_netlink_can_reach (monitor, connectable, cancellable, &error))
    g_task_return_boolean (task, TRUE);
  else
    g_task_return_error (task, g_steal_pointer (&error));
}

static void
g_network_monitor_netlink_can_reach_async (GNetworkMonitor     *monitor,
                                           GSocketConnectable  *connectable,
                                           GCancellable        *cancellable,
                                           GAsyncReadyCallback  callback,
                                           gpointer             user_data)
{
  GTask *task;

  task = g_task_new (monitor, cancellable, callback, user_data);
  g_task_set_source_tag (task, g_network_monitor_netlink_can_reach_async);
  g_task_set_static_name (task, "[gio] network monitor can_reach");
  g_task_set_task_data (task, g_object_ref (connectable), g_object_unref);

  /* A route lookup is a quick kernel round-trip, so the shared GTask thread
   * pool is fine here. */
  g_task_run_in_thread (task, can_reach_thread);
  g_object_unref (task);
}

static gboolean
g_network_monitor_netlink_can_reach_finish (GNetworkMonitor  *monitor,
                                            GAsyncResult     *result,
                                            GError          **error)
{
  g_return_val_if_fail (g_task_is_valid (result, monitor), FALSE);

  return g_task_propagate_boolean (G_TASK (result), error);
}

static void
g_network_monitor_netlink_finalize (GObject *object)
{
  GNetworkMonitorNetlink *nl = G_NETWORK_MONITOR_NETLINK (object);

  if (nl->priv->source)
    {
      g_source_destroy (nl->priv->source);
      g_source_unref (nl->priv->source);
    }

  if (nl->priv->dump_source)
    {
      g_source_destroy (nl->priv->dump_source);
      g_source_unref (nl->priv->dump_source);
    }

  if (nl->priv->config_changed_source)
    {
      g_source_destroy (nl->priv->config_changed_source);
      g_source_unref (nl->priv->config_changed_source);
    }

  teardown_config_monitor (nl);

  if (nl->priv->query_sock)
    {
      g_socket_close (nl->priv->query_sock, NULL);
      g_object_unref (nl->priv->query_sock);
    }

  if (nl->priv->monitor_sock)
    {
      g_socket_close (nl->priv->monitor_sock, NULL);
      g_object_unref (nl->priv->monitor_sock);
    }

  g_mutex_clear (&nl->priv->query_lock);

  g_clear_pointer (&nl->priv->context, g_main_context_unref);
  g_clear_pointer (&nl->priv->ipv4_defaults, g_hash_table_unref);
  g_clear_pointer (&nl->priv->ipv6_defaults, g_hash_table_unref);
  g_clear_pointer (&nl->priv->dump_ipv4_defaults, g_hash_table_unref);
  g_clear_pointer (&nl->priv->dump_ipv6_defaults, g_hash_table_unref);
  g_clear_pointer (&nl->priv->split_routes, g_hash_table_unref);
  g_clear_pointer (&nl->priv->dump_split_routes, g_hash_table_unref);
  g_clear_object (&nl->priv->ipv4_default_mask);
  g_clear_object (&nl->priv->ipv6_default_mask);

  G_OBJECT_CLASS (g_network_monitor_netlink_parent_class)->finalize (object);
}

static void
g_network_monitor_netlink_class_init (GNetworkMonitorNetlinkClass *nl_class)
{
  GObjectClass *gobject_class = G_OBJECT_CLASS (nl_class);

  gobject_class->finalize = g_network_monitor_netlink_finalize;
}

static void
g_network_monitor_netlink_iface_init (GNetworkMonitorInterface *monitor_iface)
{
  monitor_iface->can_reach = g_network_monitor_netlink_can_reach;
  monitor_iface->can_reach_async = g_network_monitor_netlink_can_reach_async;
  monitor_iface->can_reach_finish = g_network_monitor_netlink_can_reach_finish;
}

static void
g_network_monitor_netlink_initable_iface_init (GInitableIface *iface)
{
  initable_parent_iface = g_type_interface_peek_parent (iface);

  iface->init = g_network_monitor_netlink_initable_init;
}
