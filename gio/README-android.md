# The GIO network monitor on Android

On Android, applications cannot follow the routing tables with netlink, and
the routes there would not tell which network an application uses anyway:
Android chooses the default network of each application (a VPN, a work
profile network, and so on). Applications learn it from `ConnectivityManager`,
a Java API. So the Android implementation of `GNetworkMonitor` has two halves:

* the native half, `gio/gandroidnetworkmonitor.c`, which is part of
  `libgio-2.0.so` when building for Android;
* the Java half, the class `com.pexip.glib.PexipNetworkMonitor` in
  `gio/PexipNetworkMonitor.java`, which the application builds into its APK.

The monitor is the `android` implementation of the
`gio-network-monitor` extension point, with priority 35: above the
NetworkManager, systemd and netlink ones, below the portal one.
`g_network_monitor_get_default()` uses it once the application has set it up
as described below; otherwise it fails to initialise, logging why, and GIO
falls back to another implementation. `GIO_USE_NETWORK_MONITOR=android`
selects it explicitly.

## Requirements

* Android 10 (API level 29) or later, which GIO requires anyway: build with
  `minSdk` 29 or higher.
* `compileSdk` 33 or higher, to build `PexipNetworkMonitor.java`.
* The `ACCESS_NETWORK_STATE` permission, in `AndroidManifest.xml`:

  ```xml
  <uses-permission android:name="android.permission.ACCESS_NETWORK_STATE" />
  ```

## Setting it up

### Build the Java half into the application

`PexipNetworkMonitor.java` is installed in
`$prefix/share/glib-2.0/java/com/pexip/glib/`. Add that tree to the Java
sources of the application module, for example with Gradle:

```kotlin
android {
    sourceSets["main"].java.srcDir("$glibPrefix/share/glib-2.0/java")
}
```

or copy the file to `src/main/java/com/pexip/glib/`. The native half finds
the class and its members by name, so keep them when shrinking the
application, in `proguard-rules.pro`:

```
-keep class com.pexip.glib.PexipNetworkMonitor { *; }
```

### Give GIO the application context

The native half needs a `Context` to reach `ConnectivityManager`. Call
`g_android_network_monitor_set_application_context()`, declared in
`<gio/gandroidnetworkmonitor.h>` (in `gio-unix-2.0`, see
`pkg-config --cflags gio-unix-2.0`), once at startup, before anything creates
a `GNetworkMonitor`. Calling it from a native method that Java code calls is
the simplest, for example:

```java
public final class MyNative {
    static {
        System.loadLibrary("myapp");
    }

    static native void init(Context context);
}
```

```c
#include <gio/gandroidnetworkmonitor.h>

JNIEXPORT void JNICALL
Java_com_example_myapp_MyNative_init (JNIEnv  *env,
                                      jclass   klass,
                                      jobject  context)
{
  g_android_network_monitor_set_application_context (env, context);
}
```

Any `Context` of the application will do: the function keeps the application
context. It finds the Java half with the class loader of the calling Java
code, or with the one of the context, so it may also be called from a native
thread attached to the Java VM.

The native half registers its native method itself, so the application does
not define any `Java_com_pexip_glib_*` function, and `libgio-2.0.so` does not
define `JNI_OnLoad()`: the application keeps it, if it needs one.

## What the monitor reports

The monitor follows the default network of the application, the one
`ConnectivityManager.registerDefaultNetworkCallback()` reports.

| `GNetworkMonitor` | From the default network |
| --- | --- |
| networks, for `g_network_monitor_can_reach()` | its unicast routes, and the default routes it has without listing them (see below) |
| `network-available` | whether it has a default route, for IPv4 or IPv6 |
| `network-metered` | whether it lacks `NET_CAPABILITY_NOT_METERED` (and, from API level 30, `NET_CAPABILITY_TEMPORARILY_NOT_METERED`), when available |
| `connectivity` | `LOCAL` when not available; `LIMITED` without Internet access or when not validated; `PORTAL` behind a captive portal; `FULL` when validated |

As for `ConnectivityManager.getActiveNetwork()`, a default network that is
blocked for the application (for example by data saver or background
restrictions) counts as none: nothing is available until it is unblocked.

As on Linux, `network-changed` is emitted when the networks change, and also
when the network, its transports (Wi-Fi, cellular, VPN…), its interface or
its addresses change (an address coming or going, or becoming usable or
deprecated, but not a refreshed lifetime), or when a property changes; so
moving from Wi-Fi to cellular emits it even though the network stays
available. The changes made in one main context iteration are coalesced into
one emission, and the properties are notified when they change.

Some default routes are not in the routes Android reports:

* A VPN that routes only some destinations of a family (a split tunnel)
  leaves the traffic for the other ones to the network under it, so the
  monitor adds a default route for that family, unless the VPN blocks the
  family. From API level 33, applications that do not target it do not see
  the routes that block a family; for them, a family is taken as blocked
  unless the VPN has an address, a route or a DNS server of it, as Android
  does, which misses the families that the VPN allows with
  `VpnService.Builder.allowFamily()`.
* An IPv6-only network with a NAT64 prefix provides IPv4 through 464XLAT
  (CLAT), so the monitor adds an IPv4 default route there. Android reports the
  NAT64 prefix from API level 30 only.

`G_MESSAGES_DEBUG=GLib-GIO` logs each state of the default network the
monitor gets, and what it makes of it.

## Limitations

* Only the default network of the application counts: other networks, and
  networks set with `ConnectivityManager.bindProcessToNetwork()`, do not.
* In lockdown mode (an always-on VPN that blocks the connections without
  VPN), the traffic that a split tunnel does not route is blocked, but the
  monitor cannot tell, and reports it as routed.
* The monitor assumes that the network under a VPN carries the families that
  the VPN lets through.

## Threads

The Java half gets the callbacks of `ConnectivityManager` on a thread of its
own, named `PexipNetworkMonitor`, and reports each change once its callbacks
are done; the monitor applies what it reports in the thread-default main
context of the thread that created it, as the other monitors do, so that its
properties and signals change there. The monitor stops the Java half, and its
thread, when finalized.
