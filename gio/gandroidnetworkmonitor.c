/* GIO - GLib Input, Output and Streaming Library
 *
 * Copyright 2026 Pexip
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
 * Public License along with this library; if not, see
 * <http://www.gnu.org/licenses/>.
 */

/* The network monitor for Android.
 *
 * Android decides which network each application uses by default, and
 * applications can neither watch the routing tables through netlink nor see
 * that decision there: they learn it from ConnectivityManager, which only
 * Java code can use. So this monitor has a Java half, PexipNetworkMonitor.java,
 * which the application ships, and which it finds through
 * g_android_network_monitor_set_application_context(); see README-android.md.
 *
 * The Java half follows the default network of the application and reports
 * each change of it as a snapshot: the network, its capabilities and
 * transports, its interface, addresses and routes. The thread of the Java
 * callbacks parses the snapshot and hands it to the main context of the
 * monitor; if several arrive before that runs, the latest one wins.
 *
 * Applying a snapshot updates the networks of the base monitor from the routes
 * (with the default routes that the platform provides without listing them,
 * see network_state_new()), and the properties. As the netlink monitor does,
 * a change of the network, its transports, interface or addresses, or of a
 * property, emits network-changed even if the availability stays the same,
 * and the changes applied in one main context iteration give one signal.
 */

#include "config.h"

#include <jni.h>
#include <linux/if_addr.h>
#include <linux/rtnetlink.h>
#include <stdarg.h>
#include <string.h>

#include "gandroidnetworkmonitor.h"
#include "ginetaddress.h"
#include "ginetaddressmask.h"
#include "ginitable.h"
#include "gioenumtypes.h"
#include "gioerror.h"
#include "giomodule-priv.h"
#include "glibintl.h"
#include "gnetworkmonitor.h"
#include "gnetworkmonitorbase.h"

#define HELPER_CLASS "com/pexip/glib/PexipNetworkMonitor"
#define HELPER_CLASS_NAME "com.pexip.glib.PexipNetworkMonitor"

/* What the helper reports about the network; keep in sync with
 * PexipNetworkMonitor.java. */
enum
{
  FLAG_INTERNET = 1 << 0,
  FLAG_VALIDATED = 1 << 1,
  FLAG_CAPTIVE_PORTAL = 1 << 2,
  FLAG_NOT_METERED = 1 << 3,
  /* Blocked for the application (by data saver, background restrictions…),
   * which then has no default network. */
  FLAG_BLOCKED = 1 << 4,
  FLAG_NAT64 = 1 << 5,
  FLAG_IPV4_DNS = 1 << 6,
  FLAG_IPV6_DNS = 1 << 7,
  /* The routes of all types are reported, not only the unicast ones. */
  FLAG_ALL_ROUTES = 1 << 8,
};

static const gchar * const flag_names[] = {
  "internet", "validated", "captive-portal", "not-metered", "blocked",
  "nat64", "ipv4-dns", "ipv6-dns", "all-routes",
};

/* android.net.NetworkCapabilities.TRANSPORT_* */
#define TRANSPORT_VPN 4

static const gchar * const transport_names[] = {
  "cellular", "wifi", "bluetooth", "ethernet", "vpn", "wifi-aware", "lowpan",
  "test", "usb", "thread", "satellite",
};

/* The default routes that a network state adds to those reported. */
enum
{
  ADDED_IPV4_VPN = 1 << 0,
  ADDED_IPV6_VPN = 1 << 1,
  ADDED_IPV4_CLAT = 1 << 2,
};

typedef struct
{
  gint64 handle;  /* Network.getNetworkHandle(), or 0 without a network */
  guint flags;  /* FLAG_* */
  guint transports;  /* the bit 1 << TRANSPORT_* of each transport */
  gchar *interface_name;  /* (owned) (not nullable) */
  /* As reported, for debugging. */
  GStrv addresses_reported;  /* (owned) */
  GStrv routes_reported;  /* (owned) */

  /* The networks for the base monitor. */
  GHashTable *networks;  /* (element-type utf8 GInetAddressMask) (owned) */
  /* The addresses that matter, see address_key(). */
  GHashTable *addresses;  /* (element-type utf8) (owned) */
  gboolean has_ipv4_default;
  gboolean has_ipv6_default;
  guint added_defaults;  /* ADDED_* */
} NetworkState;

#define G_TYPE_ANDROID_NETWORK_MONITOR (_g_android_network_monitor_get_type ())
#define G_ANDROID_NETWORK_MONITOR(o) (G_TYPE_CHECK_INSTANCE_CAST ((o), G_TYPE_ANDROID_NETWORK_MONITOR, GAndroidNetworkMonitor))

typedef struct
{
  GNetworkMonitorBase parent_instance;

  GMainContext *context;  /* (owned) */

  /* The Java helper, and its stop() method: the class of the helper is the
   * one known when it was created. */
  jobject helper;  /* (owned) (nullable): global reference */
  jmethodID helper_stop;

  gboolean init_done;
  GError *init_error;  /* (owned) (nullable) */
  /* The initial state is applied: what changes from now on is signalled. */
  gboolean initialized;

  /* From the thread of the Java callbacks to the main context. */
  GMutex lock;
  NetworkState *pending;  /* (owned) (nullable) (mutex lock) */
  GSource *update_source;  /* (owned) (nullable) (mutex lock) */
  /* Whether the main context applies what the helper reports: once the
   * initialization, which applies the initial state itself, is over. */
  gboolean apply_updates;  /* (mutex lock) */

  /* Only used from the main context. */
  NetworkState *state;  /* (owned) (nullable) */
  gboolean network_available;
  gboolean network_metered;
  GNetworkConnectivity connectivity;
  /* As in the netlink monitor, see queue_config_changed(). */
  GSource *config_changed_source;  /* (owned) (nullable) */
  gboolean availability_change_queued;
} GAndroidNetworkMonitor;

typedef struct
{
  GNetworkMonitorBaseClass parent_class;
} GAndroidNetworkMonitorClass;

enum
{
  PROP_0,

  PROP_NETWORK_AVAILABLE,
  PROP_NETWORK_METERED,
  PROP_CONNECTIVITY
};

/* What g_android_network_monitor_set_application_context() found. */
static GMutex jni_lock;
static JavaVM *java_vm;  /* (mutex jni_lock) */
static jobject application_context;  /* (mutex jni_lock) (nullable): global reference */
static jclass helper_class;  /* (mutex jni_lock) (nullable): global reference */
static jmethodID helper_new;  /* (mutex jni_lock) */
static jmethodID helper_start;  /* (mutex jni_lock) */
static jmethodID helper_stop;  /* (mutex jni_lock) */

static GInitableIface *initable_parent_iface;

GType _g_android_network_monitor_get_type (void);
static void g_android_network_monitor_initable_iface_init (GInitableIface *iface);

#define g_android_network_monitor_get_type _g_android_network_monitor_get_type
G_DEFINE_TYPE_WITH_CODE (GAndroidNetworkMonitor, g_android_network_monitor, G_TYPE_NETWORK_MONITOR_BASE,
                         G_IMPLEMENT_INTERFACE (G_TYPE_INITABLE,
                                                g_android_network_monitor_initable_iface_init)
                         _g_io_modules_ensure_extension_points_registered ();
                         /* Above the monitors that Android may build but
                          * that do not work there (NetworkManager, systemd,
                          * netlink), below the portal one. */
                         g_io_extension_point_implement (G_NETWORK_MONITOR_EXTENSION_POINT_NAME,
                                                         g_define_type_id,
                                                         "android",
                                                         35))

/* JNI helpers */

/* Returns the JNI environment of the thread, which is attached to the virtual
 * machine first if needed, in which case @attached is set to TRUE and the
 * caller detaches it with DetachCurrentThread() when done. */
static JNIEnv *
jni_get_env (JavaVM   *vm,
             gboolean *attached)
{
  JNIEnv *env = NULL;
  jint res;

  *attached = FALSE;

  res = (*vm)->GetEnv (vm, (void **) &env, JNI_VERSION_1_6);
  if (res == JNI_OK)
    return env;
  if (res != JNI_EDETACHED)
    return NULL;

  /* The type of the second argument is JNIEnv ** in the JNI header of Android,
   * void ** in others. */
  if ((*vm)->AttachCurrentThread (vm, (void *) &env, NULL) != JNI_OK)
    return NULL;

  *attached = TRUE;
  return env;
}

/* Returns a copy of @string, or NULL if it is NULL or on failure (with an
 * exception pending). */
static gchar *
jni_string_dup (JNIEnv  *env,
                jstring  string)
{
  const char *utf;
  gchar *ret;

  if (string == NULL)
    return NULL;

  utf = (*env)->GetStringUTFChars (env, string, NULL);
  if (utf == NULL)
    return NULL;

  ret = g_strdup (utf);
  (*env)->ReleaseStringUTFChars (env, string, utf);

  return ret;
}

/* Returns a copy of @array, or NULL on failure (with an exception pending). */
static GStrv
jni_string_array_dup (JNIEnv       *env,
                      jobjectArray  array)
{
  GStrvBuilder *builder = g_strv_builder_new ();
  jsize i, length;
  GStrv ret = NULL;

  length = (array != NULL) ? (*env)->GetArrayLength (env, array) : 0;
  for (i = 0; i < length; i++)
    {
      jstring element = (*env)->GetObjectArrayElement (env, array, i);
      gchar *string;

      if ((*env)->ExceptionCheck (env))
        goto out;

      string = jni_string_dup (env, element);
      if (element != NULL)
        (*env)->DeleteLocalRef (env, element);
      if ((*env)->ExceptionCheck (env))
        goto out;

      if (string != NULL)
        g_strv_builder_take (builder, string);
    }

  ret = g_strv_builder_end (builder);

out:
  g_strv_builder_unref (builder);

  return ret;
}

/* Calls the method @name of @object that returns an object, or returns NULL
 * if it fails, with no exception pending. */
static jobject
jni_call_object_method (JNIEnv      *env,
                        jobject      object,
                        const gchar *name,
                        const gchar *signature,
                        ...)
{
  jclass klass;
  jmethodID method;
  jobject ret;
  va_list args;

  klass = (*env)->GetObjectClass (env, object);
  method = (*env)->GetMethodID (env, klass, name, signature);
  (*env)->DeleteLocalRef (env, klass);
  if (method == NULL)
    {
      (*env)->ExceptionClear (env);
      return NULL;
    }

  va_start (args, signature);
  ret = (*env)->CallObjectMethodV (env, object, method, args);
  va_end (args);

  if ((*env)->ExceptionCheck (env))
    {
      (*env)->ExceptionClear (env);
      return NULL;
    }

  return ret;
}

static gboolean
jni_is_instance_of (JNIEnv      *env,
                    jobject      object,
                    const gchar *class_name)
{
  jclass klass = (*env)->FindClass (env, class_name);
  gboolean ret;

  if (klass == NULL)
    {
      (*env)->ExceptionClear (env);
      return FALSE;
    }

  ret = (*env)->IsInstanceOf (env, object, klass);
  (*env)->DeleteLocalRef (env, klass);

  return ret;
}

/* If an exception is pending, clears it and sets @error from it, prefixed
 * with @what, and returns TRUE. */
static gboolean
jni_check_exception (JNIEnv       *env,
                     const gchar  *what,
                     GError      **error)
{
  jthrowable exception;
  jstring description;
  gchar *message = NULL;
  GIOErrorEnum code = G_IO_ERROR_FAILED;

  if (!(*env)->ExceptionCheck (env))
    return FALSE;

  exception = (*env)->ExceptionOccurred (env);
  (*env)->ExceptionClear (env);

  if (jni_is_instance_of (env, exception, "java/lang/SecurityException"))
    code = G_IO_ERROR_PERMISSION_DENIED;
  else if (jni_is_instance_of (env, exception, "java/lang/UnsupportedOperationException"))
    code = G_IO_ERROR_NOT_SUPPORTED;

  description = jni_call_object_method (env, exception, "toString", "()Ljava/lang/String;");
  if (description != NULL)
    {
      message = jni_string_dup (env, description);
      (*env)->ExceptionClear (env);
      (*env)->DeleteLocalRef (env, description);
    }

  g_set_error (error, G_IO_ERROR, code, "%s: %s", what,
               message != NULL ? message : "unknown Java exception");

  g_free (message);
  (*env)->DeleteLocalRef (env, exception);

  return TRUE;
}

/* Network state */

static void
network_state_free (NetworkState *state)
{
  g_free (state->interface_name);
  g_strfreev (state->addresses_reported);
  g_strfreev (state->routes_reported);
  g_hash_table_unref (state->networks);
  g_hash_table_unref (state->addresses);
  g_free (state);
}

static gboolean
parse_uint (const gchar *string,
            guint64      max,
            guint       *out)
{
  guint64 value;

  if (!g_ascii_string_to_unsigned (string, 10, 0, max, &value, NULL))
    return FALSE;

  *out = (guint) value;
  return TRUE;
}

/* Parses "address/prefix length/..." from the helper. */
static gboolean
parse_prefix (gchar         **fields,
              GInetAddress  **address,
              guint          *length)
{
  *address = g_inet_address_new_from_string (fields[0]);
  if (*address == NULL)
    return FALSE;

  if (!parse_uint (fields[1], g_inet_address_get_native_size (*address) * 8, length))
    {
      g_clear_object (address);
      return FALSE;
    }

  return TRUE;
}

static void
network_state_add_network (NetworkState *state,
                           GInetAddress *address,
                           guint         length)
{
  GSocketFamily family = g_inet_address_get_family (address);
  gsize size = g_inet_address_get_native_size (address);
  guint8 bytes[16];
  GInetAddress *network_address;
  GInetAddressMask *mask;
  gsize i;

  g_assert (size <= sizeof (bytes) && length <= size * 8);

  /* g_inet_address_mask_new() refuses bits beyond the prefix. */
  memcpy (bytes, g_inet_address_to_bytes (address), size);
  for (i = 0; i < size; i++)
    {
      if (length <= i * 8)
        bytes[i] = 0;
      else if (length < (i + 1) * 8)
        bytes[i] &= (guint8) (0xff << ((i + 1) * 8 - length));
    }

  network_address = g_inet_address_new_from_bytes (bytes, family);
  mask = g_inet_address_mask_new (network_address, length, NULL);
  g_object_unref (network_address);

  g_hash_table_replace (state->networks, g_inet_address_mask_to_string (mask), mask);

  if (length == 0)
    {
      if (family == G_SOCKET_FAMILY_IPV4)
        state->has_ipv4_default = TRUE;
      else
        state->has_ipv6_default = TRUE;
    }
}

static void
network_state_add_default (NetworkState  *state,
                           GSocketFamily  family)
{
  GInetAddress *any = g_inet_address_new_any (family);

  network_state_add_network (state, any, 0);
  g_object_unref (any);
}

/* Returns the key of an address in the set of addresses, which, as in the
 * netlink monitor, holds the addresses that hosts elsewhere can reach (not
 * those of host or link scope) with their usability, but not their
 * lifetimes, which are refreshed routinely; or NULL for an address that does
 * not matter. */
static gchar *
address_key (GInetAddress *address,
             guint         length,
             guint         flags,
             guint         scope)
{
  gchar *string, *key;
  gchar state;

  if (scope == RT_SCOPE_HOST || scope == RT_SCOPE_LINK ||
      g_inet_address_get_is_link_local (address) ||
      g_inet_address_get_is_loopback (address))
    return NULL;

  if (flags & (IFA_F_TENTATIVE | IFA_F_DADFAILED))
    state = 'T';
  else if (flags & IFA_F_DEPRECATED)
    state = 'D';
  else
    state = '-';

  string = g_inet_address_to_string (address);
  key = g_strdup_printf ("%s/%u/%c", string, length, state);
  g_free (string);

  return key;
}

/* Builds the state of the default network from what the helper reports; takes
 * @interface_name, @addresses and @routes. */
static NetworkState *
network_state_new (gint64  handle,
                   guint   flags,
                   guint   transports,
                   gchar  *interface_name,
                   GStrv   addresses,
                   GStrv   routes)
{
  NetworkState *state = g_new0 (NetworkState, 1);
  /* For each family: IPv4, then IPv6. */
  gboolean has_address[2] = { FALSE, FALSE };
  gboolean has_route[2] = { FALSE, FALSE };
  gboolean unreachable[2] = { FALSE, FALSE };
  gboolean has_dns[2];
  gsize i, family;

  state->handle = handle;
  state->flags = flags;
  state->transports = transports;
  state->interface_name = (interface_name != NULL) ? interface_name : g_strdup ("");
  state->addresses_reported = (addresses != NULL) ? addresses : g_new0 (gchar *, 1);
  state->routes_reported = (routes != NULL) ? routes : g_new0 (gchar *, 1);
  state->networks = g_hash_table_new_full (g_str_hash, g_str_equal, g_free, g_object_unref);
  state->addresses = g_hash_table_new_full (g_str_hash, g_str_equal, g_free, NULL);

  /* "address/prefix length/flags/scope" */
  for (i = 0; state->addresses_reported[i] != NULL; i++)
    {
      gchar **fields = g_strsplit (state->addresses_reported[i], "/", 4);
      GInetAddress *address = NULL;
      guint length, address_flags, scope;

      if (g_strv_length (fields) == 4 &&
          parse_prefix (fields, &address, &length) &&
          parse_uint (fields[2], G_MAXUINT32, &address_flags) &&
          parse_uint (fields[3], G_MAXUINT8, &scope))
        {
          gchar *key = address_key (address, length, address_flags, scope);

          has_address[g_inet_address_get_family (address) == G_SOCKET_FAMILY_IPV6] = TRUE;
          if (key != NULL)
            g_hash_table_add (state->addresses, key);
        }
      else
        {
          g_warning ("Invalid address “%s” from the Android network monitor",
                     state->addresses_reported[i]);
        }

      g_clear_object (&address);
      g_strfreev (fields);
    }

  /* "destination/prefix length/type/gateway/interface"; the gateway does not
   * matter: the default route of a VPN has none. */
  for (i = 0; state->routes_reported[i] != NULL; i++)
    {
      gchar **fields = g_strsplit (state->routes_reported[i], "/", 5);
      GInetAddress *address = NULL;
      guint length, type;

      if (g_strv_length (fields) == 5 &&
          parse_prefix (fields, &address, &length) &&
          parse_uint (fields[2], G_MAXUINT8, &type))
        {
          gboolean ipv6 = g_inet_address_get_family (address) == G_SOCKET_FAMILY_IPV6;

          /* Throw routes (routes excluded from a VPN) lead to another
           * network, and the other types lead nowhere; but an unreachable
           * default route is how a VPN blocks a family. */
          if (type == RTN_UNICAST)
            {
              network_state_add_network (state, address, length);
              has_route[ipv6] = TRUE;
            }
          else if (type == RTN_UNREACHABLE && length == 0)
            {
              unreachable[ipv6] = TRUE;
            }
        }
      else
        {
          g_warning ("Invalid route “%s” from the Android network monitor",
                     state->routes_reported[i]);
        }

      g_clear_object (&address);
      g_strfreev (fields);
    }

  /* The default routes below are for Internet traffic (and the default
   * network has Internet access anyway). */
  if (!(flags & FLAG_INTERNET))
    return state;

  has_dns[0] = (flags & FLAG_IPV4_DNS) != 0;
  has_dns[1] = (flags & FLAG_IPV6_DNS) != 0;

  if (transports & (1u << TRANSPORT_VPN))
    {
      gboolean has_default[2] = { state->has_ipv4_default, state->has_ipv6_default };

      /* The traffic of a family that a VPN does not route falls through to
       * the network under it, unless the VPN blocks the family with an
       * unreachable default route. It does so unless it has an address, a
       * route or a DNS server of the family, or allows it explicitly (see
       * Vpn.makeLinkProperties()); but on API level 33 and later, that route
       * is only reported to the applications that target it, and then the
       * family is taken as blocked unless the VPN has any of those. */
      for (family = 0; family < 2; family++)
        {
          if (has_default[family] || unreachable[family])
            continue;

          if ((flags & FLAG_ALL_ROUTES) ||
              has_address[family] || has_route[family] || has_dns[family])
            {
              network_state_add_default (state, family == 0 ? G_SOCKET_FAMILY_IPV4
                                                            : G_SOCKET_FAMILY_IPV6);
              state->added_defaults |= family == 0 ? ADDED_IPV4_VPN : ADDED_IPV6_VPN;
            }
        }
    }
  else if ((flags & FLAG_NAT64) && state->has_ipv6_default &&
           !state->has_ipv4_default && !has_address[0])
    {
      /* An IPv6-only network with a NAT64 prefix runs 464XLAT (CLAT), whose
       * IPv4 default route is on a stacked interface that LinkProperties
       * does not list. */
      network_state_add_default (state, G_SOCKET_FAMILY_IPV4);
      state->added_defaults |= ADDED_IPV4_CLAT;
    }

  return state;
}

static gboolean
string_sets_equal (GHashTable *a,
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

static const gchar *
connectivity_to_string (GNetworkConnectivity connectivity)
{
  switch (connectivity)
    {
    case G_NETWORK_CONNECTIVITY_LOCAL:
      return "local";
    case G_NETWORK_CONNECTIVITY_LIMITED:
      return "limited";
    case G_NETWORK_CONNECTIVITY_PORTAL:
      return "portal";
    case G_NETWORK_CONNECTIVITY_FULL:
      return "full";
    default:
      return "unknown";
    }
}

static void
append_bits (GString            *string,
             guint               bits,
             const gchar * const names[],
             gsize               n_names)
{
  gboolean first = TRUE;
  guint bit;

  for (bit = 0; bit < 32; bit++)
    {
      if (!(bits & (1u << bit)))
        continue;

      if (!first)
        g_string_append_c (string, ',');
      first = FALSE;

      if (bit < n_names)
        g_string_append (string, names[bit]);
      else
        g_string_append_printf (string, "%u", bit);
    }

  if (first)
    g_string_append (string, "none");
}

static void
append_strv (GString            *string,
             const gchar * const *strv)
{
  if (strv[0] == NULL)
    {
      g_string_append (string, " none");
      return;
    }

  for (; *strv != NULL; strv++)
    g_string_append_printf (string, " %s", *strv);
}

static void
log_state (GAndroidNetworkMonitor *self,
           const NetworkState     *state)
{
  GString *string = g_string_new (NULL);

  if (state->handle == 0)
    {
      g_string_append (string, (state->flags & FLAG_BLOCKED)
                                 ? "The default network is blocked for the application"
                                 : "No default network");
    }
  else
    {
      g_string_append_printf (string, "Default network %" G_GINT64_FORMAT " on “%s”; transports: ",
                              state->handle, state->interface_name);
      append_bits (string, state->transports, transport_names, G_N_ELEMENTS (transport_names));
      g_string_append (string, "; flags: ");
      append_bits (string, state->flags, flag_names, G_N_ELEMENTS (flag_names));
      g_string_append (string, "; addresses:");
      append_strv (string, (const gchar * const *) state->addresses_reported);
      g_string_append (string, "; routes:");
      append_strv (string, (const gchar * const *) state->routes_reported);
      if (state->added_defaults & (ADDED_IPV4_VPN | ADDED_IPV6_VPN))
        g_string_append_printf (string, "; through the network under the VPN:%s%s",
                                (state->added_defaults & ADDED_IPV4_VPN) ? " 0.0.0.0/0" : "",
                                (state->added_defaults & ADDED_IPV6_VPN) ? " ::/0" : "");
      if (state->added_defaults & ADDED_IPV4_CLAT)
        g_string_append (string, "; through 464XLAT: 0.0.0.0/0");
    }

  g_string_append_printf (string, "; available: %s, metered: %s, connectivity: %s",
                          self->network_available ? "yes" : "no",
                          self->network_metered ? "yes" : "no",
                          connectivity_to_string (self->connectivity));

  g_debug ("%s", string->str);
  g_string_free (string, TRUE);
}

/* Applying the state */

static gboolean
emit_config_changed (gpointer user_data)
{
  GAndroidNetworkMonitor *self = user_data;

  if (g_source_is_destroyed (g_main_current_source ()))
    return G_SOURCE_REMOVE;

  g_clear_pointer (&self->config_changed_source, g_source_unref);

  /* The base monitor signalled, or is about to, see apply_state(). */
  if (self->availability_change_queued)
    {
      self->availability_change_queued = FALSE;
      return G_SOURCE_REMOVE;
    }

  g_object_ref (self);
  g_signal_emit_by_name (self, "network-changed", self->network_available);
  g_object_unref (self);

  return G_SOURCE_REMOVE;
}

/* Queues one network-changed emission for a change that the base monitor
 * does not signal; coalesced, as in the netlink monitor. */
static void
queue_config_changed (GAndroidNetworkMonitor *self)
{
  if (!self->initialized || self->config_changed_source != NULL)
    return;

  self->config_changed_source = g_idle_source_new ();
  /* The priority of the emission of the base monitor: see apply_state(). */
  g_source_set_priority (self->config_changed_source, G_PRIORITY_HIGH_IDLE);
  g_source_set_callback (self->config_changed_source,
                         emit_config_changed, self, NULL);
  g_source_set_static_name (self->config_changed_source,
                            "[gio] emit_config_changed");
  g_source_attach (self->config_changed_source, self->context);
}

/* Takes @state. */
static void
apply_state (GAndroidNetworkMonitor *self,
             NetworkState           *state)
{
  GNetworkMonitorBase *base = G_NETWORK_MONITOR_BASE (self);
  NetworkState *old = self->state;
  gboolean networks_signalled = FALSE;
  gboolean config_changed;
  gboolean available, metered;
  GNetworkConnectivity connectivity;
  GHashTableIter iter;
  gpointer key, value;

  if (old != NULL)
    {
      g_hash_table_iter_init (&iter, old->networks);
      while (g_hash_table_iter_next (&iter, &key, &value))
        {
          if (!g_hash_table_contains (state->networks, key))
            {
              g_network_monitor_base_remove_network (base, value);
              networks_signalled = TRUE;
            }
        }
    }

  g_hash_table_iter_init (&iter, state->networks);
  while (g_hash_table_iter_next (&iter, &key, &value))
    {
      if (old == NULL || !g_hash_table_contains (old->networks, key))
        {
          g_network_monitor_base_add_network (base, value);
          /* The base monitor does not signal those. */
          if (!g_inet_address_get_is_mc_link_local (g_inet_address_mask_get_address (value)))
            networks_signalled = TRUE;
        }
    }

  config_changed = (old == NULL ||
                    old->handle != state->handle ||
                    old->transports != state->transports ||
                    strcmp (old->interface_name, state->interface_name) != 0 ||
                    !string_sets_equal (old->addresses, state->addresses));

  /* As the base monitor has it. */
  available = state->has_ipv4_default || state->has_ipv6_default;
  metered = available && !(state->flags & FLAG_NOT_METERED);
  if (!available)
    connectivity = G_NETWORK_CONNECTIVITY_LOCAL;
  else if (!(state->flags & FLAG_INTERNET))
    connectivity = G_NETWORK_CONNECTIVITY_LIMITED;
  else if (state->flags & FLAG_CAPTIVE_PORTAL)
    connectivity = G_NETWORK_CONNECTIVITY_PORTAL;
  else if (!(state->flags & FLAG_VALIDATED))
    connectivity = G_NETWORK_CONNECTIVITY_LIMITED;
  else
    connectivity = G_NETWORK_CONNECTIVITY_FULL;

  self->state = state;
  g_clear_pointer (&old, network_state_free);

  if (!self->initialized)
    {
      self->network_available = available;
      self->network_metered = metered;
      self->connectivity = connectivity;
      log_state (self, state);
      return;
    }

  g_object_freeze_notify (G_OBJECT (self));
  /* The base monitor notifies network-available when it signals the change,
   * which it does as the networks changed. */
  if (self->network_available != available)
    {
      self->network_available = available;
      config_changed = TRUE;
    }
  if (self->network_metered != metered)
    {
      self->network_metered = metered;
      g_object_notify (G_OBJECT (self), "network-metered");
      config_changed = TRUE;
    }
  if (self->connectivity != connectivity)
    {
      self->connectivity = connectivity;
      g_object_notify (G_OBJECT (self), "connectivity");
      config_changed = TRUE;
    }
  g_object_thaw_notify (G_OBJECT (self));

  log_state (self, state);

  /* The base monitor signals a change of the networks from an idle source of
   * the priority of emit_config_changed(), with the new availability: as in
   * the netlink monitor, that one signal stands for all the changes queued
   * until the idle sources run, and emit_config_changed(), queued anyway,
   * signals nothing. */
  if (networks_signalled)
    {
      self->availability_change_queued = TRUE;
      queue_config_changed (self);
    }
  else if (config_changed)
    {
      queue_config_changed (self);
    }
}

static gboolean
apply_pending_cb (gpointer user_data)
{
  GAndroidNetworkMonitor *self = user_data;
  NetworkState *state;

  g_mutex_lock (&self->lock);
  if (g_source_is_destroyed (g_main_current_source ()))
    {
      g_mutex_unlock (&self->lock);
      return G_SOURCE_REMOVE;
    }
  state = g_steal_pointer (&self->pending);
  g_clear_pointer (&self->update_source, g_source_unref);
  g_mutex_unlock (&self->lock);

  if (state != NULL)
    {
      g_object_ref (self);
      apply_state (self, state);
      g_object_unref (self);
    }

  return G_SOURCE_REMOVE;
}

static void
attach_update_source_locked (GAndroidNetworkMonitor *self)
{
  if (self->update_source != NULL)
    return;

  self->update_source = g_idle_source_new ();
  g_source_set_priority (self->update_source, G_PRIORITY_DEFAULT);
  g_source_set_callback (self->update_source, apply_pending_cb, self, NULL);
  g_source_set_static_name (self->update_source, "[gio] apply_pending_cb");
  g_source_attach (self->update_source, self->context);
}

/* Called from any thread; takes @state. */
static void
queue_update (GAndroidNetworkMonitor *self,
              NetworkState           *state)
{
  g_mutex_lock (&self->lock);

  g_clear_pointer (&self->pending, network_state_free);
  self->pending = state;

  /* Until then, the initialization applies it: the thread that creates the
   * monitor need not be the one that runs its main context. */
  if (self->apply_updates)
    attach_update_source_locked (self);

  g_mutex_unlock (&self->lock);
}

/* The native method of the helper, called on the thread of its callbacks,
 * and only until its stop() returns. */
static void JNICALL
helper_on_network_changed (JNIEnv       *env,
                           jclass        klass,
                           jlong         native_handle,
                           jlong         network_handle,
                           jint          flags,
                           jint          transports,
                           jstring       interface_name,
                           jobjectArray  addresses,
                           jobjectArray  routes)
{
  GAndroidNetworkMonitor *self = (GAndroidNetworkMonitor *) (gintptr) native_handle;
  gchar *interface_name_dup;
  GStrv addresses_dup = NULL, routes_dup = NULL;

  if (self == NULL)
    return;

  interface_name_dup = jni_string_dup (env, interface_name);
  if (!(*env)->ExceptionCheck (env))
    addresses_dup = jni_string_array_dup (env, addresses);
  if (!(*env)->ExceptionCheck (env))
    routes_dup = jni_string_array_dup (env, routes);

  /* No exception must reach the callback of ConnectivityManager. */
  if ((*env)->ExceptionCheck (env))
    {
      (*env)->ExceptionClear (env);
      g_warning ("Could not read the state of the default network from Java");
      g_free (interface_name_dup);
      g_strfreev (addresses_dup);
      g_strfreev (routes_dup);
      return;
    }

  queue_update (self, network_state_new (network_handle, (guint) flags,
                                         (guint) transports, interface_name_dup,
                                         addresses_dup, routes_dup));
}

static const JNINativeMethod helper_methods[] = {
  {
    (char *) "nativeOnNetworkChanged",
    (char *) "(JJIILjava/lang/String;[Ljava/lang/String;[Ljava/lang/String;)V",
    (void *) helper_on_network_changed,
  },
};

/* Finds the helper class: FindClass() only finds the classes of the
 * application from a thread that Java code called into, otherwise it uses the
 * system class loader; the class loader of @context finds them from any
 * thread. */
static jclass
find_helper_class (JNIEnv  *env,
                   jobject  context)
{
  jclass klass;
  jobject loader;
  jstring name;

  klass = (*env)->FindClass (env, HELPER_CLASS);
  if (klass != NULL)
    return klass;
  (*env)->ExceptionClear (env);

  loader = jni_call_object_method (env, context, "getClassLoader",
                                   "()Ljava/lang/ClassLoader;");
  if (loader == NULL)
    return NULL;

  name = (*env)->NewStringUTF (env, HELPER_CLASS_NAME);
  if (name == NULL)
    {
      (*env)->ExceptionClear (env);
      klass = NULL;
    }
  else
    {
      klass = jni_call_object_method (env, loader, "loadClass",
                                      "(Ljava/lang/String;)Ljava/lang/Class;",
                                      name);
      (*env)->DeleteLocalRef (env, name);
    }

  (*env)->DeleteLocalRef (env, loader);

  return klass;
}

void
g_android_network_monitor_set_application_context (JNIEnv  *env,
                                                   jobject  context)
{
  JavaVM *vm = NULL;
  jobject app_context;
  jclass klass;
  jmethodID new_method = NULL, start_method = NULL, stop_method = NULL;

  g_return_if_fail (env != NULL);
  g_return_if_fail (context != NULL);

  if ((*env)->GetJavaVM (env, &vm) != JNI_OK ||
      (*env)->PushLocalFrame (env, 16) != JNI_OK)
    {
      (*env)->ExceptionClear (env);
      g_warning ("Could not set the Android application context");
      return;
    }

  /* The context of an activity would be leaked. */
  app_context = jni_call_object_method (env, context, "getApplicationContext",
                                        "()Landroid/content/Context;");
  if (app_context == NULL)
    app_context = context;

  klass = find_helper_class (env, context);
  if (klass == NULL)
    {
      g_warning ("The Java class %s is missing: the Android network monitor "
                 "cannot work; see README-android.md in GIO", HELPER_CLASS_NAME);
    }
  else
    {
      if ((*env)->RegisterNatives (env, klass, helper_methods,
                                   G_N_ELEMENTS (helper_methods)) == JNI_OK)
        {
          new_method = (*env)->GetMethodID (env, klass, "<init>",
                                            "(Landroid/content/Context;J)V");
          if (new_method != NULL)
            start_method = (*env)->GetMethodID (env, klass, "start", "()V");
          if (start_method != NULL)
            stop_method = (*env)->GetMethodID (env, klass, "stop", "()V");
        }

      if (stop_method == NULL)
        {
          (*env)->ExceptionClear (env);
          g_warning ("The Java class %s does not match this version of GIO",
                     HELPER_CLASS_NAME);
          klass = NULL;
        }
    }

  g_mutex_lock (&jni_lock);

  java_vm = vm;

  if (application_context != NULL)
    (*env)->DeleteGlobalRef (env, application_context);
  application_context = (*env)->NewGlobalRef (env, app_context);

  /* Keep any class found before. */
  if (klass != NULL)
    {
      if (helper_class != NULL)
        (*env)->DeleteGlobalRef (env, helper_class);
      helper_class = (*env)->NewGlobalRef (env, klass);
      helper_new = new_method;
      helper_start = start_method;
      helper_stop = stop_method;
    }

  g_mutex_unlock (&jni_lock);

  (*env)->PopLocalFrame (env, NULL);
}

/* The helper */

static void
stop_helper_with_env (GAndroidNetworkMonitor *self,
                      JNIEnv                 *env)
{
  if (self->helper == NULL)
    return;

  /* Waits for any ongoing call of helper_on_network_changed(). */
  (*env)->CallVoidMethod (env, self->helper, self->helper_stop);
  if ((*env)->ExceptionCheck (env))
    {
      (*env)->ExceptionClear (env);
      g_warning ("Could not stop the Java half of the Android network monitor");
    }

  (*env)->DeleteGlobalRef (env, self->helper);
  self->helper = NULL;
}

static void
stop_helper (GAndroidNetworkMonitor *self)
{
  JavaVM *vm;
  JNIEnv *env;
  gboolean attached;

  if (self->helper == NULL)
    return;

  g_mutex_lock (&jni_lock);
  vm = java_vm;
  g_mutex_unlock (&jni_lock);

  env = jni_get_env (vm, &attached);
  if (env == NULL)
    {
      g_critical ("Could not attach to the Java VM to stop the Android network monitor");
      return;
    }

  stop_helper_with_env (self, env);

  if (attached)
    (*vm)->DetachCurrentThread (vm);
}

static gboolean
start_helper (GAndroidNetworkMonitor  *self,
              GError                 **error)
{
  JavaVM *vm;
  JNIEnv *env;
  gboolean attached;
  jobject context = NULL, helper;
  jclass klass = NULL;
  jmethodID new_method, start_method, stop_method;
  gboolean ret = FALSE;

  g_mutex_lock (&jni_lock);
  vm = java_vm;
  g_mutex_unlock (&jni_lock);

  if (vm == NULL)
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_NOT_INITIALIZED,
                           _("The Android application context is not set: "
                             "g_android_network_monitor_set_application_context() was not called"));
      return FALSE;
    }

  env = jni_get_env (vm, &attached);
  if (env == NULL)
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                           _("Could not attach the thread to the Java VM"));
      return FALSE;
    }

  if ((*env)->PushLocalFrame (env, 16) != JNI_OK)
    {
      jni_check_exception (env, _("Could not start the Android network monitor"), error);
      goto detach;
    }

  g_mutex_lock (&jni_lock);
  context = (*env)->NewLocalRef (env, application_context);
  if (helper_class != NULL)
    klass = (*env)->NewLocalRef (env, helper_class);
  new_method = helper_new;
  start_method = helper_start;
  stop_method = helper_stop;
  g_mutex_unlock (&jni_lock);

  if (klass == NULL)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_NOT_FOUND,
                   _("The Java class %s is missing"), HELPER_CLASS_NAME);
      goto out;
    }

  helper = (*env)->NewObject (env, klass, new_method, context, (jlong) (gintptr) self);
  if (jni_check_exception (env, _("Could not start the Android network monitor"), error))
    goto out;

  self->helper = (*env)->NewGlobalRef (env, helper);
  if (self->helper == NULL)
    {
      /* Without it, nothing could stop the helper. */
      (*env)->ExceptionClear (env);
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                           _("Could not start the Android network monitor"));
      goto out;
    }
  self->helper_stop = stop_method;

  /* Reports the current state, through helper_on_network_changed(), before
   * returning. */
  (*env)->CallVoidMethod (env, helper, start_method);
  if (jni_check_exception (env, _("Could not start the Android network monitor"), error))
    {
      stop_helper_with_env (self, env);
      goto out;
    }

  ret = TRUE;

out:
  (*env)->PopLocalFrame (env, NULL);

detach:
  if (attached)
    (*vm)->DetachCurrentThread (vm);

  return ret;
}

/* GObject */

static void
g_android_network_monitor_init (GAndroidNetworkMonitor *self)
{
  self->context = g_main_context_ref_thread_default ();
  g_mutex_init (&self->lock);
  self->connectivity = G_NETWORK_CONNECTIVITY_LOCAL;
}

static gboolean
g_android_network_monitor_initable_init (GInitable     *initable,
                                         GCancellable  *cancellable,
                                         GError       **error)
{
  GAndroidNetworkMonitor *self = G_ANDROID_NETWORK_MONITOR (initable);

  if (!self->init_done)
    {
      NetworkState *state;

      self->init_done = TRUE;

      if (start_helper (self, &self->init_error))
        {
          /* The latest state that the helper reported, which start()
           * reported at the latest. */
          g_mutex_lock (&self->lock);
          state = g_steal_pointer (&self->pending);
          g_mutex_unlock (&self->lock);

          if (state == NULL)
            state = network_state_new (0, 0, 0, NULL, NULL, NULL);
          apply_state (self, state);

          if (initable_parent_iface->init (initable, cancellable, &self->init_error))
            {
              self->initialized = TRUE;

              /* From now on, the main context applies what the helper
               * reports, starting with what it reported since. */
              g_mutex_lock (&self->lock);
              self->apply_updates = TRUE;
              if (self->pending != NULL)
                attach_update_source_locked (self);
              g_mutex_unlock (&self->lock);
            }
        }
    }

  if (self->init_error != NULL)
    {
      g_propagate_error (error, g_error_copy (self->init_error));
      return FALSE;
    }

  return TRUE;
}

static void
g_android_network_monitor_get_property (GObject    *object,
                                        guint       prop_id,
                                        GValue     *value,
                                        GParamSpec *pspec)
{
  GAndroidNetworkMonitor *self = G_ANDROID_NETWORK_MONITOR (object);

  switch (prop_id)
    {
    case PROP_NETWORK_AVAILABLE:
      g_value_set_boolean (value, self->network_available);
      break;

    case PROP_NETWORK_METERED:
      g_value_set_boolean (value, self->network_metered);
      break;

    case PROP_CONNECTIVITY:
      g_value_set_enum (value, self->connectivity);
      break;

    default:
      G_OBJECT_WARN_INVALID_PROPERTY_ID (object, prop_id, pspec);
      break;
    }
}

static void
g_android_network_monitor_finalize (GObject *object)
{
  GAndroidNetworkMonitor *self = G_ANDROID_NETWORK_MONITOR (object);

  /* Once it returns, the helper no longer calls back. */
  stop_helper (self);

  g_mutex_lock (&self->lock);
  if (self->update_source != NULL)
    {
      g_source_destroy (self->update_source);
      g_clear_pointer (&self->update_source, g_source_unref);
    }
  g_clear_pointer (&self->pending, network_state_free);
  g_mutex_unlock (&self->lock);

  if (self->config_changed_source != NULL)
    {
      g_source_destroy (self->config_changed_source);
      g_clear_pointer (&self->config_changed_source, g_source_unref);
    }

  g_clear_pointer (&self->state, network_state_free);
  g_clear_error (&self->init_error);
  g_main_context_unref (self->context);
  g_mutex_clear (&self->lock);

  G_OBJECT_CLASS (g_android_network_monitor_parent_class)->finalize (object);
}

static void
g_android_network_monitor_class_init (GAndroidNetworkMonitorClass *klass)
{
  GObjectClass *gobject_class = G_OBJECT_CLASS (klass);

  gobject_class->get_property = g_android_network_monitor_get_property;
  gobject_class->finalize = g_android_network_monitor_finalize;

  g_object_class_override_property (gobject_class, PROP_NETWORK_AVAILABLE, "network-available");
  g_object_class_override_property (gobject_class, PROP_NETWORK_METERED, "network-metered");
  g_object_class_override_property (gobject_class, PROP_CONNECTIVITY, "connectivity");
}

static void
g_android_network_monitor_initable_iface_init (GInitableIface *iface)
{
  initable_parent_iface = g_type_interface_peek_parent (iface);

  iface->init = g_android_network_monitor_initable_init;
}
