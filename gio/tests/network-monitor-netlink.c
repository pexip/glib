/* GIO - GLib Input, Output and Streaming Library
 *
 * Copyright 2026 Pexip AS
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

/* Tests of the Linux netlink network monitor against real kernel events.
 *
 * Each test runs in a subprocess that moves into new user and network
 * namespaces, so it never touches the host network. It changes the network
 * with its own netlink requests and creates the monitor afterwards. Tests are
 * skipped where unprivileged user namespaces are not available. */

#include "config.h"

#include <gio/gio.h>

#if defined(HAVE_LINUX_NETLINK_H) && defined(HAVE_UNSHARE)
#define CAN_USE_NETNS 1
#endif

#ifdef CAN_USE_NETNS

#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <linux/fib_rules.h>
#include <linux/filter.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#ifdef HAVE_LINUX_NEXTHOP_H
#include <linux/nexthop.h>
#endif

/* How long to wait for an expected signal, and how long to keep watching for
 * unexpected ones afterwards. The kernel queues every notification for a
 * change before it acknowledges the request, so the monitor sees them all at
 * once and a short wait is enough. */
#define SIGNAL_TIMEOUT_MS 5000
#define SETTLE_MS 250
#define QUIET_MS 500

/* The receive buffer the monitor requests for its netlink sockets. */
#define MONITOR_RCVBUF (1024 * 1024)

typedef struct
{
  int rtnl;  /* NETLINK_ROUTE socket for configuration requests */
  guint32 seq;
  unsigned int lo;  /* index of the loopback interface */

  GNetworkMonitor *monitor;  /* (owned) (nullable) */
  guint n_changed;
  gboolean last_available;

  /* For GNetworkMonitorSystemd, see start_networkd(). */
  GTestDBus *bus;  /* (owned) (nullable) */
  GDBusConnection *system_bus;  /* (owned) (nullable) */
  GDBusConnection *networkd;  /* (owned) (nullable) */
} Fixture;

typedef struct
{
  struct nlmsghdr n;
  char buf[512];
} NlRequest;

static gpointer
nl_request_init (NlRequest *req,
                 guint16    type,
                 guint16    flags,
                 gsize      header_len)
{
  memset (req, 0, sizeof (*req));
  req->n.nlmsg_len = NLMSG_LENGTH (header_len);
  req->n.nlmsg_type = type;
  req->n.nlmsg_flags = flags;

  return NLMSG_DATA (&req->n);
}

static void
nl_request_add_attr (NlRequest     *req,
                     unsigned short type,
                     gconstpointer  data,
                     gsize          len)
{
  gsize offset = NLMSG_ALIGN (req->n.nlmsg_len);
  struct rtattr *rta = (struct rtattr *) ((char *) req + offset);

  g_assert_cmpuint (offset + RTA_SPACE (len), <=, sizeof (*req));
  rta->rta_type = type;
  rta->rta_len = RTA_LENGTH (len);
  memcpy (RTA_DATA (rta), data, len);
  req->n.nlmsg_len = offset + RTA_SPACE (len);
}

static void
nl_request_add_u32 (NlRequest     *req,
                    unsigned short type,
                    guint32        value)
{
  nl_request_add_attr (req, type, &value, sizeof (value));
}

/* Sends @req and waits for the kernel's answer. Returns 0 or a negative errno. */
static int
rtnl_request (Fixture   *f,
              NlRequest *req)
{
  char buf[4096];

  req->n.nlmsg_flags |= NLM_F_REQUEST | NLM_F_ACK;
  req->n.nlmsg_seq = ++f->seq;

  if (send (f->rtnl, &req->n, req->n.nlmsg_len, 0) < 0)
    return -errno;

  for (;;)
    {
      ssize_t len = recv (f->rtnl, buf, sizeof (buf), 0);
      struct nlmsghdr *h;

      if (len < 0)
        {
          if (errno == EINTR)
            continue;
          return -errno;
        }

      for (h = (struct nlmsghdr *) buf; NLMSG_OK (h, (size_t) len); h = NLMSG_NEXT (h, len))
        {
          if (h->nlmsg_seq == req->n.nlmsg_seq && h->nlmsg_type == NLMSG_ERROR)
            return ((struct nlmsgerr *) NLMSG_DATA (h))->error;
        }
    }
}

/* Like "ip link set @ifindex up". */
static int
set_link_up (Fixture      *f,
             unsigned int  ifindex)
{
  NlRequest req;
  struct ifinfomsg *ifi = nl_request_init (&req, RTM_NEWLINK, 0, sizeof (*ifi));

  ifi->ifi_family = AF_UNSPEC;
  ifi->ifi_index = ifindex;
  ifi->ifi_flags = IFF_UP;
  ifi->ifi_change = IFF_UP;

  return rtnl_request (f, &req);
}

/* Like "ip address {add|change|del} @address/@prefix_len dev lo", with the
 * IFA_F_* @ifa_flags (for example IFA_F_NODAD) and, if @lifetime is not 0,
 * "valid_lft @lifetime preferred_lft @lifetime". */
static int
change_address (Fixture    *f,
                guint16     type,
                guint16     flags,
                const char *address,
                guint8      prefix_len,
                guint32     ifa_flags,
                guint32     lifetime)
{
  NlRequest req;
  struct ifaddrmsg *ifa = nl_request_init (&req, type, flags, sizeof (*ifa));
  GInetAddress *addr = g_inet_address_new_from_string (address);
  gsize size;

  g_assert_nonnull (addr);
  size = g_inet_address_get_native_size (addr);

  ifa->ifa_family = (g_inet_address_get_family (addr) == G_SOCKET_FAMILY_IPV4) ? AF_INET : AF_INET6;
  ifa->ifa_prefixlen = prefix_len;
  ifa->ifa_flags = ifa_flags & 0xff;
  ifa->ifa_scope = RT_SCOPE_UNIVERSE;
  ifa->ifa_index = f->lo;
  nl_request_add_attr (&req, IFA_LOCAL, g_inet_address_to_bytes (addr), size);
  nl_request_add_attr (&req, IFA_ADDRESS, g_inet_address_to_bytes (addr), size);
  if (ifa_flags != 0)
    nl_request_add_u32 (&req, IFA_FLAGS, ifa_flags);
  if (lifetime != 0)
    {
      struct ifa_cacheinfo cacheinfo = { 0, };

      cacheinfo.ifa_prefered = lifetime;
      cacheinfo.ifa_valid = lifetime;
      nl_request_add_attr (&req, IFA_CACHEINFO, &cacheinfo, sizeof (cacheinfo));
    }

  g_object_unref (addr);

  return rtnl_request (f, &req);
}

static int
add_address (Fixture    *f,
             const char *address,
             guint8      prefix_len)
{
  return change_address (f, RTM_NEWADDR, NLM_F_CREATE | NLM_F_EXCL,
                         address, prefix_len, 0, 0);
}

/* Starts in @req a request like "ip route {add|replace|del} @prefix table
 * @table metric @metric proto @protocol", which lacks the nexthop. Only IPv4:
 * the kernel turns IPv6 routes through the loopback interface into
 * unreachable routes, which do not count as gateway routes. */
static void
route_request_init (NlRequest  *req,
                    guint16     type,
                    guint16     flags,
                    const char *prefix,
                    guint32     table,
                    guint32     metric,
                    guint8      protocol)
{
  struct rtmsg *rtm = nl_request_init (req, type, flags, sizeof (*rtm));
  GInetAddressMask *mask = g_inet_address_mask_new_from_string (prefix, NULL);
  GInetAddress *dst;

  g_assert_nonnull (mask);
  dst = g_inet_address_mask_get_address (mask);
  g_assert_cmpint (g_inet_address_get_family (dst), ==, G_SOCKET_FAMILY_IPV4);

  rtm->rtm_family = AF_INET;
  rtm->rtm_dst_len = g_inet_address_mask_get_length (mask);
  rtm->rtm_table = (table < 256) ? table : RT_TABLE_UNSPEC;
  if (type == RTM_NEWROUTE)
    {
      rtm->rtm_protocol = protocol;
      rtm->rtm_scope = RT_SCOPE_LINK;
      rtm->rtm_type = RTN_UNICAST;
    }
  else
    {
      rtm->rtm_scope = RT_SCOPE_NOWHERE;
    }
  if (rtm->rtm_dst_len > 0)
    nl_request_add_attr (req, RTA_DST, g_inet_address_to_bytes (dst),
                         g_inet_address_get_native_size (dst));
  nl_request_add_u32 (req, RTA_TABLE, table);
  nl_request_add_u32 (req, RTA_PRIORITY, metric);

  g_object_unref (mask);
}

/* Like "ip route {add|replace|del} @prefix dev lo table @table metric @metric
 * proto @protocol", for IPv4 only. */
static int
change_route (Fixture    *f,
              guint16     type,
              guint16     flags,
              const char *prefix,
              guint32     table,
              guint32     metric,
              guint8      protocol)
{
  NlRequest req;

  route_request_init (&req, type, flags, prefix, table, metric, protocol);
  nl_request_add_u32 (&req, RTA_OIF, f->lo);

  return rtnl_request (f, &req);
}

static int
add_route (Fixture    *f,
           const char *prefix)
{
  return change_route (f, RTM_NEWROUTE, NLM_F_CREATE | NLM_F_EXCL, prefix,
                       RT_TABLE_MAIN, 0, RTPROT_BOOT);
}

static int
del_route (Fixture    *f,
           const char *prefix)
{
  return change_route (f, RTM_DELROUTE, 0, prefix, RT_TABLE_MAIN, 0, 0);
}

/* Like "ip route {add|replace|del} default dev lo table @table metric @metric
 * proto @protocol". */
static int
change_default_route (Fixture *f,
                      guint16  type,
                      guint16  flags,
                      guint32  table,
                      guint32  metric,
                      guint8   protocol)
{
  return change_route (f, type, flags, "0.0.0.0/0", table, metric, protocol);
}

static int
add_default_route (Fixture *f,
                   guint32  table,
                   guint32  metric)
{
  return change_default_route (f, RTM_NEWROUTE, NLM_F_CREATE | NLM_F_EXCL,
                               table, metric, RTPROT_BOOT);
}

static int
del_default_route (Fixture *f,
                   guint32  table,
                   guint32  metric)
{
  return change_default_route (f, RTM_DELROUTE, 0, table, metric, 0);
}

/* Adds to @req the attribute @type, holding the IP address @address. */
static void
nl_request_add_address (NlRequest  *req,
                        guint16     type,
                        const char *address)
{
  GInetAddress *addr = g_inet_address_new_from_string (address);

  g_assert_nonnull (addr);
  nl_request_add_attr (req, type, g_inet_address_to_bytes (addr),
                       g_inet_address_get_native_size (addr));
  g_object_unref (addr);
}

/* Like "ip route {add|replace} default [via @gateway] dev lo [src @source]
 * proto @protocol". */
static int
change_default_route_path (Fixture    *f,
                           guint16     flags,
                           const char *gateway,
                           const char *source,
                           guint8      protocol)
{
  NlRequest req;

  route_request_init (&req, RTM_NEWROUTE, flags, "0.0.0.0/0", RT_TABLE_MAIN, 0, protocol);
  nl_request_add_u32 (&req, RTA_OIF, f->lo);
  if (gateway != NULL)
    nl_request_add_address (&req, RTA_GATEWAY, gateway);
  if (source != NULL)
    nl_request_add_address (&req, RTA_PREFSRC, source);

  return rtnl_request (f, &req);
}

/* A nexthop of a multipath route, through an IPv4 gateway on lo. */
typedef struct {
  struct rtnexthop rtnh;
  struct rtattr rta;
  guint8 gateway[4];
} MultipathNexthop;

G_STATIC_ASSERT (sizeof (MultipathNexthop) == RTNH_LENGTH (RTA_LENGTH (4)));

static void
multipath_nexthop_init (MultipathNexthop *nexthop,
                        Fixture          *f,
                        const char       *gateway,
                        guint8            weight)
{
  GInetAddress *addr = g_inet_address_new_from_string (gateway);

  g_assert_nonnull (addr);
  memset (nexthop, 0, sizeof (*nexthop));
  nexthop->rtnh.rtnh_len = sizeof (*nexthop);
  nexthop->rtnh.rtnh_hops = weight - 1;
  nexthop->rtnh.rtnh_ifindex = f->lo;
  nexthop->rta.rta_len = RTA_LENGTH (sizeof (nexthop->gateway));
  nexthop->rta.rta_type = RTA_GATEWAY;
  memcpy (nexthop->gateway, g_inet_address_to_bytes (addr), sizeof (nexthop->gateway));
  g_object_unref (addr);
}

/* Like "ip route {add|replace} default metric 100 proto @protocol nexthop via
 * 127.0.0.2 dev lo nexthop via 127.0.0.3 dev lo weight @weight". */
static int
change_multipath_default_route (Fixture *f,
                                guint16  flags,
                                guint8   weight,
                                guint8   protocol)
{
  MultipathNexthop nexthops[2];
  NlRequest req;

  multipath_nexthop_init (&nexthops[0], f, "127.0.0.2", 1);
  multipath_nexthop_init (&nexthops[1], f, "127.0.0.3", weight);

  route_request_init (&req, RTM_NEWROUTE, flags, "0.0.0.0/0", RT_TABLE_MAIN, 100, protocol);
  nl_request_add_attr (&req, RTA_MULTIPATH, nexthops, sizeof (nexthops));

  return rtnl_request (f, &req);
}

/* How many nexthops add_wide_default_route() gives its route: 16 bytes each
 * make it larger than the 32 KiB that a message of a dump holds at most, but
 * not than the 64 KiB that the monitor reads its events with. */
#define WIDE_ROUTE_NEXTHOPS 3000

G_STATIC_ASSERT (RTA_LENGTH (WIDE_ROUTE_NEXTHOPS * sizeof (MultipathNexthop)) <= G_MAXUINT16);

/* Like "ip route add default metric @metric nexthop via 127.1.0.0 dev lo
 * nexthop via 127.1.0.1 dev lo ...", with WIDE_ROUTE_NEXTHOPS nexthops: a
 * route that the kernel announces, but cannot dump. */
static int
add_wide_default_route (Fixture *f,
                        guint32  metric)
{
  gsize len = WIDE_ROUTE_NEXTHOPS * sizeof (MultipathNexthop);
  NlRequest *req = g_malloc0 (sizeof (NlRequest) + RTA_SPACE (len));
  MultipathNexthop *nexthops;
  struct rtattr *rta;
  guint i;
  int ret;

  route_request_init (req, RTM_NEWROUTE, NLM_F_CREATE | NLM_F_EXCL, "0.0.0.0/0",
                      RT_TABLE_MAIN, metric, RTPROT_BOOT);

  /* Too long for nl_request_add_attr(). */
  rta = (struct rtattr *) ((char *) req + NLMSG_ALIGN (req->n.nlmsg_len));
  rta->rta_type = RTA_MULTIPATH;
  rta->rta_len = RTA_LENGTH (len);
  nexthops = RTA_DATA (rta);
  for (i = 0; i < WIDE_ROUTE_NEXTHOPS; i++)
    {
      char *gateway = g_strdup_printf ("127.1.%u.%u", i / 256, i % 256);

      multipath_nexthop_init (&nexthops[i], f, gateway, 1);
      g_free (gateway);
    }
  req->n.nlmsg_len = NLMSG_ALIGN (req->n.nlmsg_len) + RTA_SPACE (len);

#ifdef NETLINK_CAP_ACK
  {
    const int on = 1;

    /* Otherwise, the kernel answers an error with a copy of the request,
     * which is too long for rtnl_request() to read. */
    (void) setsockopt (f->rtnl, SOL_NETLINK, NETLINK_CAP_ACK, &on, sizeof (on));
  }
#endif
  ret = rtnl_request (f, req);
  g_free (req);

  return ret;
}

/* Whether the kernel supports multipath routes (CONFIG_IP_ROUTE_MULTIPATH):
 * it has the fib_multipath_* sysctls then. */
static gboolean
kernel_supports_multipath (void)
{
  return g_file_test ("/proc/sys/net/ipv4/fib_multipath_hash_policy", G_FILE_TEST_EXISTS);
}

/* Whether a netlink socket takes a socket filter, as the monitor attaches one
 * where it can to drop the route events that a subclass ignores. */
static gboolean
kernel_filters_netlink_sockets (void)
{
#ifdef SO_ATTACH_FILTER
  struct sock_filter code[] = { BPF_STMT (BPF_RET | BPF_K, G_MAXUINT32) };
  struct sock_fprog prog = { G_N_ELEMENTS (code), code };
  int fd = socket (AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
  gboolean filters;

  g_assert_no_errno (fd);
  filters = setsockopt (fd, SOL_SOCKET, SO_ATTACH_FILTER, &prog, sizeof (prog)) == 0;
  close (fd);

  return filters;
#else
  return FALSE;
#endif
}

/* Like "ip rule {add|del} lookup @table priority @priority" for @family. */
static int
change_rule (Fixture *f,
             guint16  type,
             guint16  flags,
             int      family,
             guint32  table,
             guint32  priority)
{
  NlRequest req;
  struct fib_rule_hdr *frh = nl_request_init (&req, type, flags, sizeof (*frh));

  frh->family = family;
  frh->action = FR_ACT_TO_TBL;
  frh->table = (table < 256) ? table : RT_TABLE_UNSPEC;
  nl_request_add_u32 (&req, FRA_TABLE, table);
  nl_request_add_u32 (&req, FRA_PRIORITY, priority);

  return rtnl_request (f, &req);
}

/* Skips the test, returning FALSE, unless the kernel supports policy routing
 * (CONFIG_IP_MULTIPLE_TABLES), which routing rules and tables other than the
 * main one need. */
static gboolean
require_policy_routing (Fixture *f)
{
  int ret = change_rule (f, RTM_NEWRULE, NLM_F_CREATE | NLM_F_EXCL, AF_INET, 100, 100);

  if (ret == -EOPNOTSUPP || ret == -EAFNOSUPPORT)
    {
      g_printerr ("The kernel does not support policy routing\n");
      g_test_skip ("The kernel does not support policy routing");
      return FALSE;
    }

  g_assert_cmpint (ret, ==, 0);
  g_assert_cmpint (change_rule (f, RTM_DELRULE, 0, AF_INET, 100, 100), ==, 0);

  return TRUE;
}

/* Skips the test, returning FALSE, unless the kernel supports multipath
 * routes. */
static gboolean
require_multipath (void)
{
  if (!kernel_supports_multipath ())
    {
      g_printerr ("The kernel does not support multipath routes\n");
      g_test_skip ("The kernel does not support multipath routes");
      return FALSE;
    }

  return TRUE;
}

/* Opens a socket subscribed to the multicast @groups with the receive buffer
 * the monitor requests, so that it overflows when the monitor's socket for
 * the same events does, as long as neither is read. */
static int
open_listener (guint32 groups)
{
  struct sockaddr_nl snl = { 0, };
  const int rcvbuf = MONITOR_RCVBUF;
  int fd;

  fd = socket (AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
  g_assert_no_errno (fd);
  g_assert_no_errno (setsockopt (fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof (rcvbuf)));
  snl.nl_family = AF_NETLINK;
  snl.nl_groups = groups;
  g_assert_no_errno (bind (fd, (struct sockaddr *) &snl, sizeof (snl)));

  return fd;
}

/* Whether the kernel has dropped events for @fd since the last call. */
static gboolean
listener_overflowed (int fd)
{
  int err = 0;
  socklen_t len = sizeof (err);

  g_assert_no_errno (getsockopt (fd, SOL_SOCKET, SO_ERROR, &err, &len));

  return err == ENOBUFS;
}

/* Adds /32 addresses after any that @addresses holds from earlier calls, and
 * appends them to it, until a socket subscribed to @groups like the monitor's
 * has overflowed, and a little more. As long as the monitor reads nothing
 * meanwhile, its socket for the same events has overflowed too. Each address
 * also adds a local route. */
static void
overflow_with_addresses (Fixture   *f,
                         guint32    groups,
                         GPtrArray *addresses)
{
  int listener = open_listener (groups);
  guint margin = 0;
  guint i;

  for (i = addresses->len; i < 65536 && margin < 64; i++)
    {
      char *address = g_strdup_printf ("198.18.%u.%u", i / 256, i % 256);

      g_assert_cmpint (add_address (f, address, 32), ==, 0);
      g_ptr_array_add (addresses, address);
      if (margin > 0 || listener_overflowed (listener))
        margin++;
    }
  close (listener);
  g_assert_cmpuint (margin, ==, 64);
}

/* Like overflow_with_addresses(), with routes that the monitor ignores, which
 * leaves it nothing to signal but what it finds when it resynchronizes. Adds
 * the routes from the @n_routes-th one on, and counts them in @n_routes. */
static void
overflow_with_routes (Fixture *f,
                      guint   *n_routes)
{
  int listener = open_listener (RTMGRP_IPV4_ROUTE);
  guint margin = 0;

  for (; *n_routes < 65536 && margin < 64; (*n_routes)++)
    {
      char *prefix = g_strdup_printf ("198.18.%u.%u/32", *n_routes / 256, *n_routes % 256);

      g_assert_cmpint (add_route (f, prefix), ==, 0);
      g_free (prefix);
      if (margin > 0 || listener_overflowed (listener))
        margin++;
    }
  close (listener);
  g_assert_cmpuint (margin, ==, 64);
}

/* Reads what @fd has received and returns how many messages were of @type. */
static guint
listener_count (int     fd,
                guint16 type)
{
  char buf[16384];
  ssize_t len;
  guint n = 0;

  while ((len = recv (fd, buf, sizeof (buf), MSG_DONTWAIT)) > 0)
    {
      struct nlmsghdr *h;

      for (h = (struct nlmsghdr *) buf; NLMSG_OK (h, (size_t) len); h = NLMSG_NEXT (h, len))
        {
          if (h->nlmsg_type == type)
            n++;
        }
    }
  g_assert_true (errno == EAGAIN || errno == EWOULDBLOCK);

  return n;
}

static gboolean
write_file (const char *path,
            const char *contents)
{
  gssize len = strlen (contents);
  gboolean ok;
  int fd;

  fd = open (path, O_WRONLY | O_CLOEXEC);
  if (fd < 0)
    return FALSE;
  ok = (write (fd, contents, len) == len);
  close (fd);

  return ok;
}

/* Moves this process into new user and network namespaces, as root of the
 * user namespace so that it may configure the network namespace. That starts
 * with nothing but a loopback interface, which is down. */
static gboolean
enter_netns (void)
{
  char *uid_map = g_strdup_printf ("0 %u 1", (unsigned int) geteuid ());
  char *gid_map = g_strdup_printf ("0 %u 1", (unsigned int) getegid ());
  gboolean ok;

  /* setgroups must be denied before an unprivileged process may write its
   * gid_map. unshare() fails if user namespaces are disabled or filtered, as
   * in many containers. */
  ok = (unshare (CLONE_NEWUSER | CLONE_NEWNET) == 0 &&
        write_file ("/proc/self/setgroups", "deny") &&
        write_file ("/proc/self/uid_map", uid_map) &&
        write_file ("/proc/self/gid_map", gid_map));
  if (!ok)
    g_printerr ("Could not enter new user and network namespaces: %s\n",
                g_strerror (errno));

  g_free (uid_map);
  g_free (gid_map);

  return ok;
}

static gboolean
fixture_setup (Fixture *f)
{
  if (!enter_netns ())
    return FALSE;

  f->rtnl = socket (AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
  g_assert_no_errno (f->rtnl);
  f->lo = if_nametoindex ("lo");
  g_assert_cmpuint (f->lo, !=, 0);
  g_assert_cmpint (set_link_up (f, f->lo), ==, 0);

  return TRUE;
}

static void
fixture_teardown (Fixture *f)
{
  g_clear_object (&f->monitor);
  g_clear_object (&f->system_bus);
  g_clear_object (&f->networkd);
  if (f->bus != NULL)
    g_test_dbus_down (f->bus);
  g_clear_object (&f->bus);
  if (f->rtnl >= 0)
    close (f->rtnl);
}

static void
network_changed_cb (GNetworkMonitor *monitor,
                    gboolean         network_available,
                    gpointer         user_data)
{
  Fixture *f = user_data;

  f->n_changed++;
  f->last_available = network_available;
}

/* A subclass of GNetworkMonitorNetlink that adds nothing, standing in for
 * GNetworkMonitorNM and GNetworkMonitorSystemd: like them, it does not follow
 * the routing table, so it stays unavailable here. */
#define NETLINK_SUBCLASS "TestNetworkMonitorNetlinkSubclass"

/* Creates a monitor of the given GNetworkMonitor implementation in the
 * current network namespace. */
static void
create_monitor (Fixture    *f,
                const char *type_name)
{
  GError *error = NULL;
  GType type;

  /* Register GIO's built-in monitor types through the base monitor, which
   * opens no sockets, so that only the monitor under test is running. */
  g_setenv ("GIO_USE_NETWORK_MONITOR", "base", TRUE);
  g_assert_cmpstr (G_OBJECT_TYPE_NAME (g_network_monitor_get_default ()), ==,
                   "GNetworkMonitorBase");

  if (g_str_equal (type_name, NETLINK_SUBCLASS) &&
      g_type_from_name (NETLINK_SUBCLASS) == G_TYPE_INVALID)
    {
      GTypeQuery query;

      g_type_query (g_type_from_name ("GNetworkMonitorNetlink"), &query);
      g_assert_cmpuint (query.type, !=, G_TYPE_INVALID);
      g_type_register_static_simple (query.type, NETLINK_SUBCLASS,
                                     query.class_size, NULL,
                                     query.instance_size, NULL,
                                     G_TYPE_FLAG_NONE);
    }

  type = g_type_from_name (type_name);
  g_assert_cmpuint (type, !=, G_TYPE_INVALID);

  f->monitor = g_initable_new (type, NULL, &error, NULL);
  g_assert_no_error (error);
  g_signal_connect (f->monitor, "network-changed",
                    G_CALLBACK (network_changed_cb), f);
}

static gboolean
timeout_cb (gpointer user_data)
{
  gboolean *timed_out = user_data;

  *timed_out = TRUE;

  return G_SOURCE_REMOVE;
}

/* Iterates the default main context for @ms milliseconds. */
static void
run_for (guint ms)
{
  gboolean timed_out = FALSE;

  g_timeout_add (ms, timeout_cb, &timed_out);
  while (!timed_out)
    g_main_context_iteration (NULL, TRUE);
}

/* Iterates until @n network-changed signals arrived, then a little longer to
 * catch extra ones, and checks the count and the availability. */
static void
expect_signals (Fixture  *f,
                guint     n,
                gboolean  available)
{
  if (n > 0)
    {
      gboolean timed_out = FALSE;
      guint id = g_timeout_add (SIGNAL_TIMEOUT_MS, timeout_cb, &timed_out);

      while (f->n_changed < n && !timed_out)
        g_main_context_iteration (NULL, TRUE);
      if (!timed_out)
        g_source_remove (id);
    }

  run_for (n > 0 ? SETTLE_MS : QUIET_MS);
  g_assert_cmpuint (f->n_changed, ==, n);
  if (n > 0)
    g_assert_cmpint (f->last_available, ==, available);
  g_assert_cmpint (g_network_monitor_get_network_available (f->monitor), ==, available);

  f->n_changed = 0;
}

/* Iterates until no network-changed signal arrived for 2.5 s, longer than the
 * monitor waits before it resynchronizes after an overflow: a one-second
 * timeout, which GLib may fire up to 1.75 s later as it aligns all seconds
 * timeouts. Returns how many signals arrived. */
static guint
wait_until_quiet (Fixture *f)
{
  guint before;
  guint rounds = 0;
  guint n;

  do
    {
      before = f->n_changed;
      run_for (2500);
      g_assert_cmpuint (++rounds, <, 10);
    }
  while (f->n_changed != before);

  n = f->n_changed;
  f->n_changed = 0;

  return n;
}

/* Deletes each of the /32 @addresses, checking that each deletion signals. */
static void
delete_addresses (Fixture   *f,
                  GPtrArray *addresses)
{
  guint i;

  for (i = 0; i < addresses->len; i++)
    {
      gboolean timed_out = FALSE;
      guint id;

      g_assert_cmpint (change_address (f, RTM_DELADDR, 0,
                                       addresses->pdata[i], 32, 0, 0),
                       ==, 0);

      id = g_timeout_add (SIGNAL_TIMEOUT_MS, timeout_cb, &timed_out);
      while (f->n_changed == 0 && !timed_out)
        g_main_context_iteration (NULL, TRUE);
      if (timed_out)
        g_error ("No signal for deleting %s", (const char *) addresses->pdata[i]);
      g_source_remove (id);
      f->n_changed = 0;
    }
}

/* Regression guard: the first default route makes the network available,
 * with one signal. */
static void
test_first_default_route (Fixture *f)
{
  create_monitor (f, "GNetworkMonitorNetlink");
  expect_signals (f, 0, FALSE);

  g_assert_cmpint (add_default_route (f, RT_TABLE_MAIN, 0), ==, 0);
  expect_signals (f, 1, TRUE);
}

static void
test_address_changes (Fixture *f)
{
  int ret;
  gboolean ipv6_supported;

  create_monitor (f, "GNetworkMonitorNetlink");
  expect_signals (f, 0, FALSE);

  g_assert_cmpint (add_address (f, "192.0.2.1", 24), ==, 0);
  expect_signals (f, 1, FALSE);

  ret = change_address (f, RTM_NEWADDR, NLM_F_CREATE | NLM_F_EXCL,
                        "2001:db8::1", 64, IFA_F_NODAD, 0);
  ipv6_supported = (ret == 0);
  if (ipv6_supported)
    expect_signals (f, 1, FALSE);
  else
    g_assert_true (ret == -EAFNOSUPPORT || ret == -EOPNOTSUPP);

  g_assert_cmpint (change_address (f, RTM_DELADDR, 0,
                                   "192.0.2.1", 24, 0, 0),
                   ==, 0);
  expect_signals (f, 1, FALSE);

  if (ipv6_supported)
    {
      g_assert_cmpint (change_address (f, RTM_DELADDR, 0,
                                       "2001:db8::1", 64, 0, 0),
                       ==, 0);
      expect_signals (f, 1, FALSE);
    }
}

/* Iterates until @min network-changed signals arrived, then a little longer,
 * and checks that there were no more than @max. */
static void
expect_signals_between (Fixture *f,
                        guint    min,
                        guint    max)
{
  gboolean timed_out = FALSE;
  guint id = g_timeout_add (SIGNAL_TIMEOUT_MS, timeout_cb, &timed_out);

  while (f->n_changed < min && !timed_out)
    g_main_context_iteration (NULL, TRUE);
  if (!timed_out)
    g_source_remove (id);

  run_for (SETTLE_MS);
  g_assert_cmpuint (f->n_changed, >=, min);
  g_assert_cmpuint (f->n_changed, <=, max);

  f->n_changed = 0;
}

/* An IPv6 link-local address, as Docker's interfaces get, is not a change
 * that matters. */
static void
test_link_local_address (Fixture *f)
{
  int ret;

  create_monitor (f, "GNetworkMonitorNetlink");
  expect_signals (f, 0, FALSE);

  ret = change_address (f, RTM_NEWADDR, NLM_F_CREATE | NLM_F_EXCL,
                        "fe80::1234", 64, IFA_F_NODAD, 0);
  if (ret == -EAFNOSUPPORT || ret == -EOPNOTSUPP)
    {
      g_test_skip ("The kernel does not support IPv6");
      return;
    }
  g_assert_cmpint (ret, ==, 0);
  expect_signals (f, 0, FALSE);

  g_assert_cmpint (change_address (f, RTM_DELADDR, 0,
                                   "fe80::1234", 64, 0, 0),
                   ==, 0);
  expect_signals (f, 0, FALSE);
}

/* The kernel announces an address again when only its lifetimes change, as
 * at each IPv6 router advertisement and each DHCP renewal. That is not a
 * change. */
static void
test_address_lifetime_refresh (Fixture *f)
{
  create_monitor (f, "GNetworkMonitorNetlink");
  expect_signals (f, 0, FALSE);

  g_assert_cmpint (change_address (f, RTM_NEWADDR, NLM_F_CREATE | NLM_F_EXCL,
                                   "192.0.2.1", 24, 0, 100),
                   ==, 0);
  expect_signals (f, 1, FALSE);

  g_assert_cmpint (change_address (f, RTM_NEWADDR, NLM_F_REPLACE,
                                   "192.0.2.1", 24, 0, 200),
                   ==, 0);
  expect_signals (f, 0, FALSE);

  g_assert_cmpint (change_address (f, RTM_DELADDR, 0,
                                   "192.0.2.1", 24, 0, 0),
                   ==, 0);
  expect_signals (f, 1, FALSE);
}

/* An address that exists before the monitor starts is part of the set. */
static void
test_existing_address (Fixture *f)
{
  g_assert_cmpint (add_address (f, "192.0.2.1", 24), ==, 0);
  create_monitor (f, "GNetworkMonitorNetlink");
  expect_signals (f, 0, FALSE);

  g_assert_cmpint (change_address (f, RTM_NEWADDR, NLM_F_REPLACE,
                                   "192.0.2.1", 24, 0, 200),
                   ==, 0);
  expect_signals (f, 0, FALSE);

  g_assert_cmpint (change_address (f, RTM_DELADDR, 0,
                                   "192.0.2.1", 24, 0, 0),
                   ==, 0);
  expect_signals (f, 1, FALSE);
}

/* An IPv6 address is tentative until duplicate address detection ends, and
 * the end of it is a change. The kernel does not run that on the loopback
 * interface, which is the only one in a new network namespace, and creating
 * another needs modules the test cannot rely on. */
static void
test_tentative_address (Fixture *f)
{
  g_printerr ("The loopback interface does not do duplicate address detection\n");
  g_test_skip ("The loopback interface does not do duplicate address detection");
}

/* Adding many addresses at once gives one signal, or a few. */
static void
test_address_burst (Fixture *f)
{
  guint i;

  create_monitor (f, "GNetworkMonitorNetlink");
  expect_signals (f, 0, FALSE);

  for (i = 1; i <= 10; i++)
    {
      char *address = g_strdup_printf ("192.0.2.%u", i);

      g_assert_cmpint (add_address (f, address, 24), ==, 0);
      g_free (address);
    }
  expect_signals_between (f, 1, 2);
}

static void
test_routing_rule_changes (Fixture *f)
{
  int ret;
  gboolean ipv6_supported;

  if (!require_policy_routing (f))
    return;

  ret = change_rule (f, RTM_NEWRULE, NLM_F_CREATE | NLM_F_EXCL,
                     AF_INET6, 100, 102);
  ipv6_supported = (ret == 0);
  if (ipv6_supported)
    g_assert_cmpint (change_rule (f, RTM_DELRULE, 0, AF_INET6, 100, 102), ==, 0);
  else
    g_assert_true (ret == -EOPNOTSUPP || ret == -EAFNOSUPPORT);

  create_monitor (f, "GNetworkMonitorNetlink");
  expect_signals (f, 0, FALSE);

  g_assert_cmpint (change_rule (f, RTM_NEWRULE, NLM_F_CREATE | NLM_F_EXCL,
                                AF_INET, 100, 101),
                   ==, 0);
  expect_signals (f, 1, FALSE);

  g_assert_cmpint (change_rule (f, RTM_DELRULE, 0, AF_INET, 100, 101), ==, 0);
  expect_signals (f, 1, FALSE);

  if (ipv6_supported)
    {
      g_assert_cmpint (change_rule (f, RTM_NEWRULE, NLM_F_CREATE | NLM_F_EXCL,
                                    AF_INET6, 100, 102),
                       ==, 0);
      expect_signals (f, 1, FALSE);

      g_assert_cmpint (change_rule (f, RTM_DELRULE, 0, AF_INET6, 100, 102), ==, 0);
      expect_signals (f, 1, FALSE);
    }
}

/* A second default route, as when cable and Wi-Fi are both connected. Adding
 * or removing it changes the configuration, not availability. */
static void
test_second_default_route (Fixture *f)
{
  g_assert_cmpint (add_default_route (f, RT_TABLE_MAIN, 0), ==, 0);
  create_monitor (f, "GNetworkMonitorNetlink");
  expect_signals (f, 0, TRUE);

  g_assert_cmpint (add_default_route (f, RT_TABLE_MAIN, 100), ==, 0);
  expect_signals (f, 1, TRUE);

  g_assert_cmpint (del_default_route (f, RT_TABLE_MAIN, 100), ==, 0);
  expect_signals (f, 1, TRUE);
}

/* Default routes that come or go together, as when the only interface goes
 * down, change availability with one signal. The monitor sees the first
 * removal as a change of configuration, and the last one as a change of
 * availability, which must stand for both: signalling the first separately
 * would report the network available as it goes away. */
static void
test_batched_default_routes (Fixture *f)
{
  create_monitor (f, "GNetworkMonitorNetlink");
  expect_signals (f, 0, FALSE);

  g_assert_cmpint (add_default_route (f, RT_TABLE_MAIN, 0), ==, 0);
  g_assert_cmpint (add_default_route (f, RT_TABLE_MAIN, 100), ==, 0);
  expect_signals (f, 1, TRUE);

  g_assert_cmpint (del_default_route (f, RT_TABLE_MAIN, 100), ==, 0);
  g_assert_cmpint (del_default_route (f, RT_TABLE_MAIN, 0), ==, 0);
  expect_signals (f, 1, FALSE);
}

/* A default route in another routing table while the main table has one, as
 * "wg-quick up" adds for a WireGuard VPN with AllowedIPs = 0.0.0.0/0. */
static void
test_default_route_other_table (Fixture *f)
{
  if (!require_policy_routing (f))
    return;

  g_assert_cmpint (add_default_route (f, RT_TABLE_MAIN, 0), ==, 0);
  create_monitor (f, "GNetworkMonitorNetlink");
  expect_signals (f, 0, TRUE);

  g_assert_cmpint (add_default_route (f, 100, 0), ==, 0);
  expect_signals (f, 1, TRUE);

  g_assert_cmpint (del_default_route (f, 100, 0), ==, 0);
  expect_signals (f, 1, TRUE);
}

/* "ip route replace" announces the replaced default route again, without
 * removing it first. When it only changes attributes that do not affect where
 * traffic goes, such as the protocol here, that is not a change. */
static void
test_replace_default_route (Fixture *f)
{
  int listener;

  g_assert_cmpint (add_default_route (f, RT_TABLE_MAIN, 0), ==, 0);
  create_monitor (f, "GNetworkMonitorNetlink");
  expect_signals (f, 0, TRUE);

  listener = open_listener (RTMGRP_IPV4_ROUTE);
  g_assert_cmpint (change_default_route (f, RTM_NEWROUTE, NLM_F_CREATE | NLM_F_REPLACE,
                                         RT_TABLE_MAIN, 0, RTPROT_STATIC), ==, 0);
  g_assert_cmpuint (listener_count (listener, RTM_NEWROUTE), ==, 1);
  close (listener);

  expect_signals (f, 0, TRUE);
}

/* When it changes the gateway or the preferred source address of a default
 * route, though, new connections go another way, or from another address,
 * without any address or rule changing: that is a change. So is a change to
 * the gateways of a multipath route, where the kernel supports them. */
static void
check_replace_default_route_path (Fixture    *f,
                                  const char *type,
                                  gboolean    available)
{
  int listener;

  create_monitor (f, type);
  expect_signals (f, 0, FALSE);

  g_assert_cmpint (change_default_route_path (f, NLM_F_CREATE | NLM_F_EXCL,
                                              NULL, "127.0.0.1", RTPROT_BOOT), ==, 0);
  expect_signals (f, 1, available);

  g_assert_cmpint (change_default_route_path (f, NLM_F_CREATE | NLM_F_REPLACE,
                                              NULL, "127.0.0.2", RTPROT_BOOT), ==, 0);
  expect_signals (f, 1, available);

  g_assert_cmpint (change_default_route_path (f, NLM_F_CREATE | NLM_F_REPLACE,
                                              "127.0.0.2", "127.0.0.2", RTPROT_BOOT), ==, 0);
  expect_signals (f, 1, available);

  g_assert_cmpint (change_default_route_path (f, NLM_F_CREATE | NLM_F_REPLACE,
                                              "127.0.0.3", "127.0.0.2", RTPROT_BOOT), ==, 0);
  expect_signals (f, 1, available);

  /* As in test_replace_default_route(). */
  listener = open_listener (RTMGRP_IPV4_ROUTE);
  g_assert_cmpint (change_default_route_path (f, NLM_F_CREATE | NLM_F_REPLACE,
                                              "127.0.0.3", "127.0.0.2", RTPROT_STATIC), ==, 0);
  g_assert_cmpuint (listener_count (listener, RTM_NEWROUTE), ==, 1);
  close (listener);
  expect_signals (f, 0, available);

  /* Multipath routes need CONFIG_IP_ROUTE_MULTIPATH. */
  if (!kernel_supports_multipath ())
    {
      g_test_message ("Skipping multipath routes: the kernel lacks CONFIG_IP_ROUTE_MULTIPATH");
      return;
    }

  /* A second default route, through two gateways, the second of which then
   * takes twice the traffic. */
  g_assert_cmpint (change_multipath_default_route (f, NLM_F_CREATE | NLM_F_EXCL,
                                                   1, RTPROT_BOOT), ==, 0);
  expect_signals (f, 1, available);

  g_assert_cmpint (change_multipath_default_route (f, NLM_F_CREATE | NLM_F_REPLACE,
                                                   2, RTPROT_BOOT), ==, 0);
  expect_signals (f, 1, available);

  listener = open_listener (RTMGRP_IPV4_ROUTE);
  g_assert_cmpint (change_multipath_default_route (f, NLM_F_CREATE | NLM_F_REPLACE,
                                                   2, RTPROT_STATIC), ==, 0);
  g_assert_cmpuint (listener_count (listener, RTM_NEWROUTE), ==, 1);
  close (listener);
  expect_signals (f, 0, available);
}

static void
test_replace_default_route_path (Fixture *f)
{
  check_replace_default_route_path (f, "GNetworkMonitorNetlink", TRUE);
}

/* The same for a subclass. */
static void
test_subclass_replace_default_route_path (Fixture *f)
{
  check_replace_default_route_path (f, NETLINK_SUBCLASS, FALSE);
}

/* A burst of kernel events overflows the monitor's netlink socket, so the
 * kernel drops events and reports ENOBUFS. The monitor must resynchronize,
 * learning what it missed, and keep following the network. */
static void
test_overflow (Fixture *f)
{
  GPtrArray *addresses = g_ptr_array_new_with_free_func (g_free);

  g_assert_cmpint (add_default_route (f, RT_TABLE_MAIN, 0), ==, 0);
  create_monitor (f, "GNetworkMonitorNetlink");
  expect_signals (f, 0, TRUE);

  overflow_with_addresses (f, RTMGRP_IPV4_ROUTE, addresses);

  /* The kernel drops this event for the overflowed socket. */
  g_assert_cmpint (add_default_route (f, RT_TABLE_MAIN, 100), ==, 0);

  g_assert_cmpuint (wait_until_quiet (f), >=, 1);

  /* Removing the route signals only if the resync found it. */
  g_assert_cmpint (del_default_route (f, RT_TABLE_MAIN, 100), ==, 0);
  expect_signals (f, 1, TRUE);

  g_assert_cmpint (del_default_route (f, RT_TABLE_MAIN, 0), ==, 0);
  expect_signals (f, 1, FALSE);

  g_ptr_array_unref (addresses);
}

/* The resync after an overflow finds a default route that was replaced
 * through another gateway meanwhile. It compares the routes as dumped with
 * them as announced: those that are the same do not signal. */
static void
test_overflow_replace_default_route (Fixture *f)
{
  guint n_routes = 0;

  create_monitor (f, "GNetworkMonitorNetlink");
  expect_signals (f, 0, FALSE);

  g_assert_cmpint (change_default_route_path (f, NLM_F_CREATE | NLM_F_EXCL,
                                              "127.0.0.2", "127.0.0.1", RTPROT_BOOT), ==, 0);
  expect_signals (f, 1, TRUE);

  overflow_with_routes (f, &n_routes);
  g_assert_cmpuint (wait_until_quiet (f), ==, 0);

  overflow_with_routes (f, &n_routes);

  /* The kernel drops this event for the overflowed socket. */
  g_assert_cmpint (change_default_route_path (f, NLM_F_CREATE | NLM_F_REPLACE,
                                              "127.0.0.3", "127.0.0.1", RTPROT_BOOT), ==, 0);
  g_assert_cmpuint (wait_until_quiet (f), ==, 1);
  g_assert_true (g_network_monitor_get_network_available (f->monitor));
}

/* A burst of address events overflows the socket the monitor watches
 * addresses with. The monitor must resynchronize, learning of the addresses
 * it missed: refreshing the lifetimes of one it never saw announced gives no
 * signal only if the resync found it. */
static void
test_address_overflow (Fixture *f)
{
  GPtrArray *addresses = g_ptr_array_new_with_free_func (g_free);
  const char *last;

  create_monitor (f, "GNetworkMonitorNetlink");
  expect_signals (f, 0, FALSE);

  overflow_with_addresses (f, RTMGRP_IPV4_IFADDR, addresses);
  last = addresses->pdata[addresses->len - 1];

  g_assert_cmpuint (wait_until_quiet (f), >=, 1);

  g_assert_cmpint (change_address (f, RTM_NEWADDR, NLM_F_REPLACE,
                                   last, 32, 0, 200),
                   ==, 0);
  expect_signals (f, 0, FALSE);

  g_assert_cmpint (change_address (f, RTM_DELADDR, 0, last, 32, 0, 0), ==, 0);
  expect_signals (f, 1, FALSE);

  g_ptr_array_unref (addresses);
}

/* Finds the only NETLINK_ROUTE socket in the network namespace that is
 * subscribed to @group, and returns whether the kernel is running a dump for
 * it. If @queued is not NULL, it is set to whether there is anything to read
 * on the socket. Of the monitor's sockets, only the one that watches addresses
 * is subscribed to RTMGRP_IPV4_RULE, and only the one that watches routes to
 * RTMGRP_IPV4_ROUTE. */
static gboolean
netlink_socket_dumping (guint32   group,
                        gboolean *queued)
{
  FILE *file = fopen ("/proc/net/netlink", "re");
  char line[256];
  gboolean found = FALSE;
  gboolean dumping = FALSE;

  g_assert_nonnull (file);
  while (fgets (line, sizeof (line), file) != NULL)
    {
      int protocol, rmem, wmem, dump;
      unsigned int pid, groups;

      /* sk Eth Pid Groups Rmem Wmem Dump ...; the header does not parse. */
      if (sscanf (line, "%*s %d %u %x %d %d %d",
                  &protocol, &pid, &groups, &rmem, &wmem, &dump) != 6 ||
          protocol != NETLINK_ROUTE || !(groups & group))
        continue;

      g_assert_false (found);
      found = TRUE;
      dumping = (dump != 0);
      if (queued != NULL)
        *queued = (rmem != 0);
    }
  fclose (file);
  g_assert_true (found);

  return dumping;
}

/* Iterates until the kernel runs a dump for the socket subscribed to @group,
 * as the monitor's resynchronization makes it do, and then until the kernel
 * has queued all of the dump but the monitor has yet to read its end. */
static void
run_until_dump_queued (guint32 group)
{
  gboolean timed_out = FALSE;
  gboolean queued = FALSE;
  guint id = g_timeout_add (SIGNAL_TIMEOUT_MS, timeout_cb, &timed_out);

  while (!netlink_socket_dumping (group, NULL) && !timed_out)
    g_main_context_iteration (NULL, TRUE);
  /* The monitor reads one datagram each iteration, and the kernel then queues
   * the next part of the dump. The dump ends when it queues the last part. */
  while (netlink_socket_dumping (group, &queued) && !timed_out)
    g_main_context_iteration (NULL, TRUE);
  g_assert_false (timed_out);
  g_source_remove (id);
  g_assert_true (queued);
}

/* The kernel flags a dump that addresses change during, as it may then lack
 * some: deleting an address the dump already went past makes it skip the next
 * one. The monitor must dump again to resynchronize, so that deleting each
 * address signals, including the one the flagged dump lacked. */
static void
test_address_dump_interrupted (Fixture *f)
{
  GPtrArray *addresses = g_ptr_array_new_with_free_func (g_free);
  gboolean timed_out = FALSE;
  guint id;

  create_monitor (f, "GNetworkMonitorNetlink");
  expect_signals (f, 0, FALSE);

  /* Overflow the socket, as test_address_overflow() does, to make the monitor
   * dump the addresses; there are then enough for the dump to take several
   * messages, which the kernel only fills as the monitor reads them. */
  overflow_with_addresses (f, RTMGRP_IPV4_IFADDR, addresses);

  /* The request is sent from a timeout, so the monitor cannot have read the
   * first message of the dump yet when it is seen running. */
  id = g_timeout_add (SIGNAL_TIMEOUT_MS, timeout_cb, &timed_out);
  while (!netlink_socket_dumping (RTMGRP_IPV4_RULE, NULL) && !timed_out)
    g_main_context_iteration (NULL, TRUE);
  g_assert_false (timed_out);
  g_source_remove (id);

  g_assert_cmpint (change_address (f, RTM_DELADDR, 0,
                                   addresses->pdata[1], 32, 0, 0),
                   ==, 0);
  g_ptr_array_remove_index (addresses, 1);

  g_assert_cmpuint (wait_until_quiet (f), >=, 1);

  delete_addresses (f, addresses);
  expect_signals (f, 0, FALSE);

  g_ptr_array_unref (addresses);
}

/* An overflow while the monitor resynchronizes loses events that its dump may
 * lack too: here, an address is deleted once the kernel has queued all of the
 * dump. The monitor must dump again afterwards, so that the address does not
 * stay in the set. */
static void
test_address_overflow_during_dump (Fixture *f)
{
  GPtrArray *addresses = g_ptr_array_new_with_free_func (g_free);

  create_monitor (f, "GNetworkMonitorNetlink");
  expect_signals (f, 0, FALSE);

  g_assert_cmpint (add_address (f, "192.0.2.1", 24), ==, 0);
  expect_signals (f, 1, FALSE);

  overflow_with_addresses (f, RTMGRP_IPV4_IFADDR, addresses);
  run_until_dump_queued (RTMGRP_IPV4_RULE);

  /* The kernel drops the deletion for the overflowed socket. */
  overflow_with_addresses (f, RTMGRP_IPV4_IFADDR, addresses);
  g_assert_cmpint (change_address (f, RTM_DELADDR, 0,
                                   "192.0.2.1", 24, 0, 0),
                   ==, 0);

  g_assert_cmpuint (wait_until_quiet (f), >=, 1);

  /* Adding the address again signals only if a dump found it gone. */
  g_assert_cmpint (add_address (f, "192.0.2.1", 24), ==, 0);
  expect_signals (f, 1, FALSE);

  g_ptr_array_unref (addresses);
}

/* The same as test_address_overflow_during_dump(), for the default routes:
 * here, one is added once the kernel has queued all of the dump. */
static void
test_overflow_during_dump (Fixture *f)
{
  GPtrArray *addresses = g_ptr_array_new_with_free_func (g_free);

  g_assert_cmpint (add_default_route (f, RT_TABLE_MAIN, 0), ==, 0);
  create_monitor (f, "GNetworkMonitorNetlink");
  expect_signals (f, 0, TRUE);

  overflow_with_addresses (f, RTMGRP_IPV4_ROUTE, addresses);
  run_until_dump_queued (RTMGRP_IPV4_ROUTE);

  /* The kernel drops the new route for the overflowed socket. */
  overflow_with_addresses (f, RTMGRP_IPV4_ROUTE, addresses);
  g_assert_cmpint (add_default_route (f, RT_TABLE_MAIN, 100), ==, 0);

  g_assert_cmpuint (wait_until_quiet (f), >=, 1);

  /* Removing the route signals only if a dump found it. */
  g_assert_cmpint (del_default_route (f, RT_TABLE_MAIN, 100), ==, 0);
  expect_signals (f, 1, TRUE);

  g_ptr_array_unref (addresses);
}

/* The kernel ends a dump of the routes with an error at one too large for a
 * message of the dump, without those after it. A resync that fails so must
 * keep the routes known, rather than lose that one and those after it, and
 * dump again until a dump succeeds. */
static void
test_route_dump_failed (Fixture *f)
{
  guint n_routes = 0;

  if (!require_multipath ())
    return;

  g_assert_cmpint (add_default_route (f, RT_TABLE_MAIN, 0), ==, 0);
  create_monitor (f, "GNetworkMonitorNetlink");
  expect_signals (f, 0, TRUE);

  g_assert_cmpint (add_wide_default_route (f, 100), ==, 0);
  expect_signals (f, 1, TRUE);

  /* The kernel drops the last route for the overflowed socket. As it dumps
   * the default routes by metric, the resync lacks that one too. */
  overflow_with_routes (f, &n_routes);
  g_assert_cmpint (add_default_route (f, RT_TABLE_MAIN, 200), ==, 0);
  g_assert_cmpuint (wait_until_quiet (f), ==, 0);

  /* A dump succeeds without the wide route. */
  g_assert_cmpint (del_default_route (f, RT_TABLE_MAIN, 100), ==, 0);
  g_assert_cmpuint (wait_until_quiet (f), >=, 1);

  /* Removing the last route signals only if a dump found it. */
  g_assert_cmpint (del_default_route (f, RT_TABLE_MAIN, 200), ==, 0);
  expect_signals (f, 1, TRUE);
}

/* The same for the dump when the monitor is created, which has no routes to
 * keep yet: those dumped before the error make the network available. */
static void
test_initial_route_dump_failed (Fixture *f)
{
  if (!require_multipath ())
    return;

  g_assert_cmpint (add_default_route (f, RT_TABLE_MAIN, 0), ==, 0);
  g_assert_cmpint (add_wide_default_route (f, 100), ==, 0);
  g_assert_cmpint (add_default_route (f, RT_TABLE_MAIN, 200), ==, 0);
  create_monitor (f, "GNetworkMonitorNetlink");
  expect_signals (f, 0, TRUE);

  /* The monitor learns of the last route from the first dump to succeed. */
  g_assert_cmpint (del_default_route (f, RT_TABLE_MAIN, 100), ==, 0);
  g_assert_cmpuint (wait_until_quiet (f), ==, 1);

  g_assert_cmpint (del_default_route (f, RT_TABLE_MAIN, 200), ==, 0);
  expect_signals (f, 1, TRUE);
}

/* Checks the signals for the routes that OpenVPN's "redirect-gateway def1"
 * adds through the VPN, which take precedence over the default route without
 * replacing it, and do not change availability: @available. The VPN must be
 * connected already. */
static void
check_split_default_route (Fixture  *f,
                           gboolean  available)
{
  int listener;

  /* The VPN disconnects. */
  g_assert_cmpint (del_route (f, "0.0.0.0/1"), ==, 0);
  g_assert_cmpint (del_route (f, "128.0.0.0/1"), ==, 0);
  expect_signals (f, 1, available);

  /* It connects again. */
  g_assert_cmpint (add_route (f, "0.0.0.0/1"), ==, 0);
  g_assert_cmpint (add_route (f, "128.0.0.0/1"), ==, 0);
  expect_signals (f, 1, available);

  /* As in test_replace_default_route(). */
  listener = open_listener (RTMGRP_IPV4_ROUTE);
  g_assert_cmpint (change_route (f, RTM_NEWROUTE, NLM_F_CREATE | NLM_F_REPLACE,
                                 "0.0.0.0/1", RT_TABLE_MAIN, 0, RTPROT_STATIC),
                   ==, 0);
  g_assert_cmpuint (listener_count (listener, RTM_NEWROUTE), ==, 1);
  close (listener);
  expect_signals (f, 0, available);
}

/* Adds a default route and splits it, as a VPN that is connected when the
 * monitor is created does. */
static void
add_split_default_route (Fixture *f)
{
  g_assert_cmpint (add_default_route (f, RT_TABLE_MAIN, 0), ==, 0);
  g_assert_cmpint (add_route (f, "0.0.0.0/1"), ==, 0);
  g_assert_cmpint (add_route (f, "128.0.0.0/1"), ==, 0);
}

/* A VPN that splits the default route changes the configuration, while a
 * route to a smaller network, here the longest prefix that does not count,
 * does not. */
static void
test_split_default_route (Fixture *f)
{
  add_split_default_route (f);
  create_monitor (f, "GNetworkMonitorNetlink");
  expect_signals (f, 0, TRUE);

  check_split_default_route (f, TRUE);

  g_assert_cmpint (add_route (f, "10.0.0.0/8"), ==, 0);
  expect_signals (f, 0, TRUE);
}

/* The same for a subclass, which watches these routes from their events
 * alone. Where netlink sockets take a filter, the kernel drops the events
 * about the other routes; elsewhere, the monitor reads and ignores them. */
static void
test_subclass_split_default_route (Fixture *f)
{
  gboolean queued = TRUE;

  add_split_default_route (f);
  create_monitor (f, NETLINK_SUBCLASS);
  expect_signals (f, 0, FALSE);

  check_split_default_route (f, FALSE);

  g_assert_cmpint (add_route (f, "10.0.0.0/8"), ==, 0);
  netlink_socket_dumping (RTMGRP_IPV4_RULE, &queued);
  if (kernel_filters_netlink_sockets ())
    g_assert_false (queued);
  expect_signals (f, 0, FALSE);
}

/* An overflow of the socket of a subclass may lose the removal of a gateway
 * route, which no dump finds again: adding the route back must still
 * signal. */
static void
test_subclass_overflow (Fixture *f)
{
  GPtrArray *addresses = g_ptr_array_new_with_free_func (g_free);

  create_monitor (f, NETLINK_SUBCLASS);
  expect_signals (f, 0, FALSE);

  g_assert_cmpint (add_route (f, "0.0.0.0/1"), ==, 0);
  expect_signals (f, 1, FALSE);

  overflow_with_addresses (f, RTMGRP_IPV4_IFADDR, addresses);

  /* The kernel drops this event for the overflowed socket. */
  g_assert_cmpint (del_route (f, "0.0.0.0/1"), ==, 0);

  g_assert_cmpuint (wait_until_quiet (f), >=, 1);

  g_assert_cmpint (add_route (f, "0.0.0.0/1"), ==, 0);
  expect_signals (f, 1, FALSE);

  g_ptr_array_unref (addresses);
}

/* A subclass also signals when a default route comes or goes, although its
 * availability does not change: systemd-networkd, which GNetworkMonitorSystemd
 * gets it from, still finds the network routable with a second default route,
 * for example. */
static void
test_subclass_default_routes (Fixture *f)
{
  int listener;

  g_assert_cmpint (add_default_route (f, RT_TABLE_MAIN, 0), ==, 0);
  create_monitor (f, NETLINK_SUBCLASS);
  expect_signals (f, 0, FALSE);

  g_assert_cmpint (add_default_route (f, RT_TABLE_MAIN, 100), ==, 0);
  expect_signals (f, 1, FALSE);

  /* As in test_replace_default_route(). */
  listener = open_listener (RTMGRP_IPV4_ROUTE);
  g_assert_cmpint (change_default_route (f, RTM_NEWROUTE, NLM_F_CREATE | NLM_F_REPLACE,
                                         RT_TABLE_MAIN, 100, RTPROT_STATIC),
                   ==, 0);
  g_assert_cmpuint (listener_count (listener, RTM_NEWROUTE), ==, 1);
  close (listener);
  expect_signals (f, 0, FALSE);

  g_assert_cmpint (del_default_route (f, RT_TABLE_MAIN, 100), ==, 0);
  expect_signals (f, 1, FALSE);

  /* Removing a route that predates the monitor signals too, and so does
   * removing the last one. */
  g_assert_cmpint (del_default_route (f, RT_TABLE_MAIN, 0), ==, 0);
  expect_signals (f, 1, FALSE);

  g_assert_cmpint (add_default_route (f, RT_TABLE_MAIN, 0), ==, 0);
  expect_signals (f, 1, FALSE);
}

#ifdef HAVE_LINUX_NEXTHOP_H
/* Like "ip nexthop {add|replace} id @id dev lo", or if @group is not %NULL,
 * like "ip nexthop {add|replace} id @id group <@group>" with the 0-terminated
 * list of nexthop objects @group. Like "ip nexthop del id @id" for
 * RTM_DELNEXTHOP. */
static int
change_nexthop (Fixture       *f,
                guint16        type,
                guint16        flags,
                guint32        id,
                const guint32 *group)
{
  NlRequest req;
  struct nhmsg *nhm = nl_request_init (&req, type, flags, sizeof (*nhm));

  nl_request_add_u32 (&req, NHA_ID, id);
  if (type == RTM_NEWNEXTHOP && group != NULL)
    {
      struct nexthop_grp entries[4];
      gsize n;

      memset (entries, 0, sizeof (entries));
      for (n = 0; group[n] != 0; n++)
        {
          g_assert_cmpuint (n, <, G_N_ELEMENTS (entries));
          entries[n].id = group[n];
        }
      nl_request_add_attr (&req, NHA_GROUP, entries, n * sizeof (entries[0]));
    }
  else if (type == RTM_NEWNEXTHOP)
    {
      nhm->nh_family = AF_INET;
      nl_request_add_u32 (&req, NHA_OIF, f->lo);
    }

  return rtnl_request (f, &req);
}

static int
add_nexthop (Fixture *f,
             guint32  id)
{
  return change_nexthop (f, RTM_NEWNEXTHOP, NLM_F_CREATE | NLM_F_EXCL, id, NULL);
}

static int
replace_nexthop (Fixture       *f,
                 guint32        id,
                 const guint32 *group)
{
  return change_nexthop (f, RTM_NEWNEXTHOP, NLM_F_CREATE | NLM_F_REPLACE, id, group);
}

static int
del_nexthop (Fixture *f,
             guint32  id)
{
  return change_nexthop (f, RTM_DELNEXTHOP, 0, id, NULL);
}

/* Like "ip route {add|replace|del} @prefix nhid @nexthop_id". */
static int
change_nexthop_route (Fixture    *f,
                      guint16     type,
                      guint16     flags,
                      const char *prefix,
                      guint32     nexthop_id)
{
  NlRequest req;

  route_request_init (&req, type, flags, prefix, RT_TABLE_MAIN, 0, RTPROT_BOOT);
  nl_request_add_u32 (&req, RTA_NH_ID, nexthop_id);

  return rtnl_request (f, &req);
}

static int
add_nexthop_route (Fixture    *f,
                   const char *prefix,
                   guint32     nexthop_id)
{
  return change_nexthop_route (f, RTM_NEWROUTE, NLM_F_CREATE | NLM_F_EXCL,
                               prefix, nexthop_id);
}

static int
replace_nexthop_route (Fixture    *f,
                       const char *prefix,
                       guint32     nexthop_id)
{
  return change_nexthop_route (f, RTM_NEWROUTE, NLM_F_CREATE | NLM_F_REPLACE,
                               prefix, nexthop_id);
}

/* Skips the test, returning FALSE, unless the kernel supports nexthop objects
 * (Linux 5.3), which routes can go through rather than name their nexthops;
 * adds the objects 1 and 2 otherwise. With @compat, the kernel describes the
 * nexthops of those routes too, and announces the routes again when their
 * object changes, as it does by default. Without, it does neither, as
 * systems that use only objects may set; older kernels always do. */
static gboolean
require_nexthops (Fixture  *f,
                  gboolean  compat)
{
  int ret = add_nexthop (f, 1);

  if (ret == -EOPNOTSUPP)
    {
      g_printerr ("The kernel does not support nexthop objects\n");
      g_test_skip ("The kernel does not support nexthop objects");
      return FALSE;
    }

  g_assert_cmpint (ret, ==, 0);
  g_assert_cmpint (add_nexthop (f, 2), ==, 0);
  if (!write_file ("/proc/sys/net/ipv4/nexthop_compat_mode", compat ? "1" : "0") &&
      !compat)
    g_test_message ("The kernel always describes the nexthops of routes");

  return TRUE;
}

/* Routes through nexthop objects, as FRRouting installs, are gateway routes
 * too, although the kernel may describe them by their object alone. Changing
 * an object changes them, and deleting it removes them, with no event about
 * the routes themselves. */
static void
test_nexthop_routes (Fixture *f)
{
  if (!require_nexthops (f, FALSE))
    return;

  g_assert_cmpint (add_nexthop_route (f, "128.0.0.0/1", 2), ==, 0);
  create_monitor (f, "GNetworkMonitorNetlink");
  expect_signals (f, 0, FALSE);

  g_assert_cmpint (add_nexthop_route (f, "0.0.0.0/0", 1), ==, 0);
  expect_signals (f, 1, TRUE);

  /* The monitor found the route through 2 when it started. */
  g_assert_cmpint (replace_nexthop (f, 2, NULL), ==, 0);
  expect_signals (f, 1, TRUE);

  g_assert_cmpint (del_nexthop (f, 2), ==, 0);
  expect_signals (f, 1, TRUE);

  g_assert_cmpint (add_nexthop_route (f, "0.0.0.0/1", 1), ==, 0);
  expect_signals (f, 1, TRUE);

  /* An object that no gateway route goes through changes nothing. */
  g_assert_cmpint (add_nexthop (f, 3), ==, 0);
  expect_signals (f, 0, TRUE);

  /* A route that goes through another object changes. */
  g_assert_cmpint (replace_nexthop_route (f, "0.0.0.0/1", 3), ==, 0);
  expect_signals (f, 1, TRUE);

  g_assert_cmpint (del_nexthop (f, 1), ==, 0);
  expect_signals (f, 1, FALSE);

  g_assert_cmpint (del_nexthop (f, 3), ==, 0);
  expect_signals (f, 1, FALSE);
}

/* By default, the kernel also describes the nexthops of a route through an
 * object, and announces the route again when the object changes. The output
 * interface it then gives can come and go, as here when a group of two
 * nexthops becomes one of a single nexthop: the route must still count
 * once, so that removing it makes the network unavailable. */
static void
test_nexthop_routes_compat (Fixture *f)
{
  const guint32 both[] = { 1, 2, 0 };
  const guint32 first[] = { 1, 0 };

  if (!require_nexthops (f, TRUE))
    return;

  g_assert_cmpint (change_nexthop (f, RTM_NEWNEXTHOP, NLM_F_CREATE | NLM_F_EXCL,
                                   10, both),
                   ==, 0);
  create_monitor (f, "GNetworkMonitorNetlink");
  expect_signals (f, 0, FALSE);

  g_assert_cmpint (add_nexthop_route (f, "0.0.0.0/0", 10), ==, 0);
  expect_signals (f, 1, TRUE);

  g_assert_cmpint (replace_nexthop (f, 10, first), ==, 0);
  expect_signals (f, 1, TRUE);

  g_assert_cmpint (change_nexthop_route (f, RTM_DELROUTE, 0, "0.0.0.0/0", 10), ==, 0);
  expect_signals (f, 1, FALSE);
}

/* The same for a subclass, which learns of the routes through objects from
 * their events alone. */
static void
test_subclass_nexthop_routes (Fixture *f)
{
  if (!require_nexthops (f, FALSE))
    return;

  create_monitor (f, NETLINK_SUBCLASS);
  expect_signals (f, 0, FALSE);

  g_assert_cmpint (add_nexthop_route (f, "0.0.0.0/1", 1), ==, 0);
  expect_signals (f, 1, FALSE);

  g_assert_cmpint (replace_nexthop (f, 1, NULL), ==, 0);
  expect_signals (f, 1, FALSE);

  g_assert_cmpint (replace_nexthop_route (f, "0.0.0.0/1", 2), ==, 0);
  expect_signals (f, 1, FALSE);

  g_assert_cmpint (del_nexthop (f, 2), ==, 0);
  expect_signals (f, 1, FALSE);

  g_assert_cmpint (add_nexthop_route (f, "0.0.0.0/1", 1), ==, 0);
  expect_signals (f, 1, FALSE);
}
#endif

static const char networkd_xml[] =
  "<node>"
  "  <interface name='org.freedesktop.network1.Manager'>"
  "    <property name='OperationalState' type='s' access='read'/>"
  "    <property name='OnlineState' type='s' access='read'/>"
  "  </interface>"
  "</node>";

static GVariant *
networkd_get_property (GDBusConnection  *connection,
                       const char       *sender,
                       const char       *object_path,
                       const char       *interface_name,
                       const char       *property_name,
                       GError          **error,
                       gpointer          user_data)
{
  if (g_str_equal (property_name, "OperationalState"))
    return g_variant_new_string ("routable");

  return g_variant_new_string ("online");
}

/* Starts a stand-in for systemd-networkd, which manages the network and finds
 * it routable, on a private bus that GIO takes for the system bus. Skips the
 * test where dbus-daemon is not available. */
static gboolean
start_networkd (Fixture *f)
{
  static const GDBusInterfaceVTable vtable = { NULL, networkd_get_property, NULL, { 0, } };
  const char *daemon = g_getenv ("G_TEST_DBUS_DAEMON");
  char *daemon_path = g_find_program_in_path (daemon != NULL ? daemon : "dbus-daemon");
  const char *address;
  GDBusNodeInfo *info;
  GVariant *reply;
  guint32 result;
  GError *error = NULL;

  if (daemon_path == NULL)
    {
      g_printerr ("dbus-daemon is not available\n");
      g_test_skip ("dbus-daemon is not available");
      return FALSE;
    }
  g_free (daemon_path);

  f->bus = g_test_dbus_new (G_TEST_DBUS_NONE);
  g_test_dbus_up (f->bus);
  address = g_test_dbus_get_bus_address (f->bus);
  g_setenv ("DBUS_SYSTEM_BUS_ADDRESS", address, TRUE);

  /* The monitor shares this connection, which must not end the test when the
   * bus stops. */
  f->system_bus = g_bus_get_sync (G_BUS_TYPE_SYSTEM, NULL, &error);
  g_assert_no_error (error);
  g_dbus_connection_set_exit_on_close (f->system_bus, FALSE);

  f->networkd = g_dbus_connection_new_for_address_sync (address,
                                                        G_DBUS_CONNECTION_FLAGS_AUTHENTICATION_CLIENT |
                                                        G_DBUS_CONNECTION_FLAGS_MESSAGE_BUS_CONNECTION,
                                                        NULL, NULL, &error);
  g_assert_no_error (error);

  info = g_dbus_node_info_new_for_xml (networkd_xml, &error);
  g_assert_no_error (error);
  g_dbus_connection_register_object (f->networkd, "/org/freedesktop/network1",
                                     info->interfaces[0], &vtable,
                                     NULL, NULL, &error);
  g_assert_no_error (error);
  g_dbus_node_info_unref (info);

  reply = g_dbus_connection_call_sync (f->networkd, "org.freedesktop.DBus",
                                       "/org/freedesktop/DBus",
                                       "org.freedesktop.DBus", "RequestName",
                                       g_variant_new ("(su)", "org.freedesktop.network1", 0),
                                       G_VARIANT_TYPE ("(u)"),
                                       G_DBUS_CALL_FLAGS_NONE, -1, NULL, &error);
  g_assert_no_error (error);
  g_variant_get (reply, "(u)", &result);
  g_assert_cmpuint (result, ==, 1);  /* DBUS_REQUEST_NAME_REPLY_PRIMARY_OWNER */
  g_variant_unref (reply);

  return TRUE;
}

/* GNetworkMonitorSystemd starts the watcher from the main loop once
 * systemd-networkd answered, and the watcher reads the addresses there too
 * rather than wait for them. Those it finds are not a change. */
static void
test_systemd_address_changes (Fixture *f)
{
  g_assert_cmpint (add_address (f, "192.0.2.1", 24), ==, 0);
  if (!start_networkd (f))
    return;

  /* networkd makes the network available. */
  create_monitor (f, "GNetworkMonitorSystemd");
  expect_signals (f, 1, TRUE);

  g_assert_cmpint (change_address (f, RTM_NEWADDR, NLM_F_REPLACE,
                                   "192.0.2.1", 24, 0, 200),
                   ==, 0);
  expect_signals (f, 0, TRUE);

  g_assert_cmpint (change_address (f, RTM_DELADDR, 0,
                                   "192.0.2.1", 24, 0, 0),
                   ==, 0);
  expect_signals (f, 1, TRUE);

  g_assert_cmpint (add_address (f, "192.0.2.2", 24), ==, 0);
  expect_signals (f, 1, TRUE);
}

static void
remove_address_cb (GNetworkMonitor *monitor,
                   gboolean         network_available,
                   gpointer         user_data)
{
  Fixture *f = user_data;

  g_signal_handlers_disconnect_by_func (monitor, remove_address_cb, f);
  g_assert_cmpint (change_address (f, RTM_DELADDR, 0,
                                   "192.0.2.1", 24, 0, 0),
                   ==, 0);
}

/* The monitor signals that the network is available as soon as it started the
 * watcher, before that read the addresses. A change then cannot be told from
 * what the watcher reads, and signals once it read them. */
static void
test_systemd_address_change_during_dump (Fixture *f)
{
  g_assert_cmpint (add_address (f, "192.0.2.1", 24), ==, 0);
  if (!start_networkd (f))
    return;

  create_monitor (f, "GNetworkMonitorSystemd");
  g_signal_connect (f->monitor, "network-changed",
                    G_CALLBACK (remove_address_cb), f);
  expect_signals (f, 2, TRUE);

  g_assert_cmpint (add_address (f, "192.0.2.2", 24), ==, 0);
  expect_signals (f, 1, TRUE);
}

/* As in test_address_dump_interrupted(), the kernel flags the dump that the
 * watcher reads once started, as an address changes during it. The watcher
 * must dump again, then signal the change and know each address. */
static void
test_systemd_address_dump_interrupted (Fixture *f)
{
  GPtrArray *addresses = g_ptr_array_new_with_free_func (g_free);
  guint i;

  /* Enough addresses for the dump to take several messages: the kernel fills
   * the first as the monitor requests the dump, and the others as it reads
   * them, after remove_address_cb() deleted the first address. */
  g_assert_cmpint (add_address (f, "192.0.2.1", 24), ==, 0);
  for (i = 0; i < 256; i++)
    {
      char *address = g_strdup_printf ("198.18.0.%u", i);

      g_assert_cmpint (add_address (f, address, 32), ==, 0);
      g_ptr_array_add (addresses, address);
    }
  if (!start_networkd (f))
    {
      g_ptr_array_unref (addresses);
      return;
    }

  create_monitor (f, "GNetworkMonitorSystemd");
  g_signal_connect (f->monitor, "network-changed",
                    G_CALLBACK (remove_address_cb), f);
  expect_signals (f, 2, TRUE);

  delete_addresses (f, addresses);
  expect_signals (f, 0, TRUE);

  g_ptr_array_unref (addresses);
}

/* GNetworkMonitorNM shares the watcher through its parent class, but fails to
 * initialize without a running NetworkManager: NETLINK_SUBCLASS stands in for
 * it, and for GNetworkMonitorSystemd where these tests need no D-Bus. */

typedef struct
{
  const char *path;
  void (*func) (Fixture *f);
} NetnsTest;

static const NetnsTest netns_tests[] = {
  { "/network-monitor/netlink/first-default-route", test_first_default_route },
  { "/network-monitor/netlink/address-changes", test_address_changes },
  { "/network-monitor/netlink/link-local-address", test_link_local_address },
  { "/network-monitor/netlink/address-lifetime-refresh", test_address_lifetime_refresh },
  { "/network-monitor/netlink/existing-address", test_existing_address },
  { "/network-monitor/netlink/tentative-address", test_tentative_address },
  { "/network-monitor/netlink/address-burst", test_address_burst },
  { "/network-monitor/netlink/address-overflow", test_address_overflow },
  { "/network-monitor/netlink/address-dump-interrupted", test_address_dump_interrupted },
  { "/network-monitor/netlink/address-overflow-during-dump", test_address_overflow_during_dump },
  { "/network-monitor/netlink/routing-rule-changes", test_routing_rule_changes },
  { "/network-monitor/netlink/second-default-route", test_second_default_route },
  { "/network-monitor/netlink/batched-default-routes", test_batched_default_routes },
  { "/network-monitor/netlink/default-route-other-table", test_default_route_other_table },
  { "/network-monitor/netlink/replace-default-route", test_replace_default_route },
  { "/network-monitor/netlink/replace-default-route-path", test_replace_default_route_path },
  { "/network-monitor/netlink/split-default-route", test_split_default_route },
  { "/network-monitor/netlink/subclass-split-default-route", test_subclass_split_default_route },
  { "/network-monitor/netlink/subclass-default-routes", test_subclass_default_routes },
  { "/network-monitor/netlink/subclass-replace-default-route-path", test_subclass_replace_default_route_path },
#ifdef HAVE_LINUX_NEXTHOP_H
  { "/network-monitor/netlink/nexthop-routes", test_nexthop_routes },
  { "/network-monitor/netlink/nexthop-routes-compat", test_nexthop_routes_compat },
  { "/network-monitor/netlink/subclass-nexthop-routes", test_subclass_nexthop_routes },
#endif
  { "/network-monitor/netlink/systemd-address-changes", test_systemd_address_changes },
  { "/network-monitor/netlink/systemd-address-change-during-dump", test_systemd_address_change_during_dump },
  { "/network-monitor/netlink/systemd-address-dump-interrupted", test_systemd_address_dump_interrupted },
  { "/network-monitor/netlink/overflow", test_overflow },
  { "/network-monitor/netlink/overflow-replace-default-route", test_overflow_replace_default_route },
  { "/network-monitor/netlink/overflow-during-dump", test_overflow_during_dump },
  { "/network-monitor/netlink/route-dump-failed", test_route_dump_failed },
  { "/network-monitor/netlink/initial-route-dump-failed", test_initial_route_dump_failed },
  { "/network-monitor/netlink/subclass-overflow", test_subclass_overflow },
};

static void
run_netns_test (gconstpointer user_data)
{
  const NetnsTest *test = user_data;

  if (g_test_subprocess ())
    {
      Fixture f = { 0, };

      f.rtnl = -1;
      /* unshare (CLONE_NEWUSER) requires a single-threaded process, so the
       * namespaces are entered before GIO starts any thread. */
      if (fixture_setup (&f))
        test->func (&f);
      else
        g_test_skip ("Could not enter new user and network namespaces");
      fixture_teardown (&f);
      return;
    }

  g_test_trap_subprocess (NULL, 60 * G_USEC_PER_SEC,
                          G_TEST_SUBPROCESS_INHERIT_STDERR);
  if (g_test_trap_has_skipped ())
    g_test_skip ("Skipped in the subprocess; see its output");
  else
    g_test_trap_assert_passed ();
}

#endif /* CAN_USE_NETNS */

int
main (int   argc,
      char *argv[])
{
  g_test_init (&argc, &argv, NULL);

#ifdef CAN_USE_NETNS
  for (gsize i = 0; i < G_N_ELEMENTS (netns_tests); i++)
    g_test_add_data_func (netns_tests[i].path, &netns_tests[i], run_netns_test);
#endif

  return g_test_run ();
}
