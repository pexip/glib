// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright 2026 Pexip
//
// Java half of the GIO network monitor for Android; the native half is
// gio/gandroidnetworkmonitor.c. See gio/README-android.md for how to
// integrate it into an application.

package com.pexip.glib;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.net.ConnectivityManager;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.RouteInfo;
import android.os.Build;
import android.os.Handler;
import android.os.HandlerThread;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;

/**
 * Reports the default network of the application to the native
 * {@code GAndroidNetworkMonitor}.
 *
 * <p>Only the native side creates and calls instances, through JNI. The
 * network callbacks run on a thread of the instance. Android reports each
 * change with one or more callbacks in a row (a new default network comes
 * with its capabilities, link properties and blocked status), which update
 * the latest information about the default network; once they are done, if
 * that changes what is reported, the native side gets one snapshot of it,
 * which it applies on the main context of the monitor.
 *
 * <p>Requires API level 29, as GIO does on Android.
 */
public final class PexipNetworkMonitor {
    // Keep these in sync with gandroidnetworkmonitor.c.
    static final int FLAG_INTERNET = 1 << 0;
    static final int FLAG_VALIDATED = 1 << 1;
    static final int FLAG_CAPTIVE_PORTAL = 1 << 2;
    static final int FLAG_NOT_METERED = 1 << 3;
    static final int FLAG_BLOCKED = 1 << 4;
    static final int FLAG_NAT64 = 1 << 5;
    static final int FLAG_IPV4_DNS = 1 << 6;
    static final int FLAG_IPV6_DNS = 1 << 7;
    static final int FLAG_ALL_ROUTES = 1 << 8;

    // android.net.RouteInfo.RTN_*, which are public from API level 33 only.
    private static final int RTN_UNICAST = 1;
    private static final int RTN_UNREACHABLE = 7;

    private static final String[] NO_STRINGS = new String[0];

    private final Object lock = new Object();
    private final ConnectivityManager connectivityManager;
    // Whether LinkProperties.getRoutes() returns the routes of all types: from
    // API level 33, only to the applications that target it.
    private final boolean allRoutes;
    private final ConnectivityManager.NetworkCallback callback = new Callback();

    private final Runnable publishTask = this::publish;

    // All guarded by lock. Once stop() zeroes nativeHandle, the native side is
    // never called again.
    private long nativeHandle;
    private HandlerThread thread;
    private Handler handler;
    private boolean registered;
    private boolean publishScheduled;
    private Network network;
    private NetworkCapabilities capabilities;
    private LinkProperties linkProperties;
    private boolean blocked;
    private Snapshot lastSent;

    PexipNetworkMonitor(Context context, long nativeHandle) {
        connectivityManager =
                (ConnectivityManager) context.getSystemService(Context.CONNECTIVITY_SERVICE);
        if (connectivityManager == null) {
            throw new IllegalStateException("No ConnectivityManager");
        }
        ApplicationInfo info = context.getApplicationInfo();
        allRoutes = Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU
                || (info != null && info.targetSdkVersion >= Build.VERSION_CODES.TIRAMISU);
        this.nativeHandle = nativeHandle;
    }

    /**
     * Reports the current default network, then follows its changes.
     *
     * <p>Throws if the platform is too old, if the ACCESS_NETWORK_STATE
     * permission is missing, or if the callback cannot be registered.
     */
    void start() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
            throw new UnsupportedOperationException(
                    "PexipNetworkMonitor requires Android 10 (API level 29) or newer");
        }

        Handler h;
        synchronized (lock) {
            if (nativeHandle == 0 || thread != null) {
                return;
            }

            thread = new HandlerThread("PexipNetworkMonitor");
            thread.start();
            handler = new Handler(thread.getLooper());
            h = handler;

            // The callback reports the same network again once registered,
            // which then changes nothing.
            Network active = connectivityManager.getActiveNetwork();
            if (active != null) {
                NetworkCapabilities nc = connectivityManager.getNetworkCapabilities(active);
                LinkProperties lp = connectivityManager.getLinkProperties(active);
                if (nc != null && lp != null) {
                    network = active;
                    capabilities = nc;
                    linkProperties = lp;
                }
            }
            publishLocked();
        }

        connectivityManager.registerDefaultNetworkCallback(callback, h);

        boolean stopped;
        synchronized (lock) {
            stopped = nativeHandle == 0;
            registered = !stopped;
        }
        if (stopped) {
            unregister();
        }
    }

    /** Stops reporting. Returns once no call to the native side is ongoing. */
    void stop() {
        boolean wasRegistered;
        HandlerThread t;
        synchronized (lock) {
            nativeHandle = 0;
            wasRegistered = registered;
            registered = false;
            t = thread;
        }
        if (wasRegistered) {
            unregister();
        }
        if (t != null) {
            t.quitSafely();
        }
    }

    private void unregister() {
        try {
            connectivityManager.unregisterNetworkCallback(callback);
        } catch (IllegalArgumentException e) {
            // Not registered.
        }
    }

    private final class Callback extends ConnectivityManager.NetworkCallback {
        @Override
        public void onAvailable(Network n) {
            synchronized (lock) {
                // A new default network comes without onLost() for the old
                // one; its capabilities, link properties and blocked status
                // follow at once.
                if (!n.equals(network)) {
                    network = n;
                    capabilities = null;
                    linkProperties = null;
                    blocked = false;
                }
                schedulePublishLocked();
            }
        }

        @Override
        public void onCapabilitiesChanged(Network n, NetworkCapabilities nc) {
            synchronized (lock) {
                if (n.equals(network)) {
                    capabilities = nc;
                    schedulePublishLocked();
                }
            }
        }

        @Override
        public void onLinkPropertiesChanged(Network n, LinkProperties lp) {
            synchronized (lock) {
                if (n.equals(network)) {
                    linkProperties = lp;
                    schedulePublishLocked();
                }
            }
        }

        @Override
        public void onBlockedStatusChanged(Network n, boolean b) {
            synchronized (lock) {
                if (n.equals(network)) {
                    blocked = b;
                    schedulePublishLocked();
                }
            }
        }

        @Override
        public void onLost(Network n) {
            synchronized (lock) {
                if (n.equals(network)) {
                    network = null;
                    capabilities = null;
                    linkProperties = null;
                    blocked = false;
                    schedulePublishLocked();
                }
            }
        }
    }

    // The callbacks run on the thread of handler, so this runs once the ones
    // of the current change are done.
    private void schedulePublishLocked() {
        if (!publishScheduled) {
            publishScheduled = handler.post(publishTask);
        }
    }

    private void publish() {
        synchronized (lock) {
            publishScheduled = false;
            publishLocked();
        }
    }

    private void publishLocked() {
        if (nativeHandle == 0) {
            return;
        }

        Snapshot snapshot;
        if (network == null) {
            snapshot = Snapshot.NONE;
        } else if (capabilities == null || linkProperties == null) {
            return;
        } else if (blocked) {
            // As getActiveNetwork() has it: the application cannot use it.
            snapshot = Snapshot.BLOCKED;
        } else {
            snapshot = new Snapshot(network, capabilities, linkProperties, allRoutes);
        }

        if (snapshot.equals(lastSent)) {
            return;
        }
        lastSent = snapshot;

        nativeOnNetworkChanged(nativeHandle, snapshot.handle, snapshot.flags,
                snapshot.transports, snapshot.interfaceName, snapshot.addresses,
                snapshot.routes);
    }

    /** What is reported about the default network. */
    private static final class Snapshot {
        static final Snapshot NONE = new Snapshot(0);
        static final Snapshot BLOCKED = new Snapshot(FLAG_BLOCKED);

        final long handle;
        final int flags;
        final int transports;
        final String interfaceName;
        // Sorted, so that the order of the platform does not matter.
        final String[] addresses;
        final String[] routes;

        /** Without a network that the application can use. */
        private Snapshot(int flags) {
            handle = 0;
            this.flags = flags;
            transports = 0;
            interfaceName = "";
            addresses = NO_STRINGS;
            routes = NO_STRINGS;
        }

        Snapshot(Network network, NetworkCapabilities nc, LinkProperties lp, boolean allRoutes) {
            handle = network.getNetworkHandle();
            flags = flags(nc, lp) | (allRoutes ? FLAG_ALL_ROUTES : 0);
            transports = transports(nc);
            interfaceName = nonNull(lp.getInterfaceName());
            addresses = addresses(lp.getLinkAddresses());
            routes = routes(lp.getRoutes());
        }

        @Override
        public boolean equals(Object o) {
            if (this == o) {
                return true;
            }
            if (!(o instanceof Snapshot)) {
                return false;
            }
            Snapshot s = (Snapshot) o;
            return handle == s.handle && flags == s.flags && transports == s.transports
                    && interfaceName.equals(s.interfaceName)
                    && Arrays.equals(addresses, s.addresses)
                    && Arrays.equals(routes, s.routes);
        }

        @Override
        public int hashCode() {
            return Objects.hash(handle, flags, transports, interfaceName,
                    Arrays.hashCode(addresses), Arrays.hashCode(routes));
        }
    }

    private static int flags(NetworkCapabilities nc, LinkProperties lp) {
        int flags = 0;
        if (nc.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) {
            flags |= FLAG_INTERNET;
        }
        if (nc.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) {
            flags |= FLAG_VALIDATED;
        }
        if (nc.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL)) {
            flags |= FLAG_CAPTIVE_PORTAL;
        }
        if (nc.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
                || (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && nc.hasCapability(
                        NetworkCapabilities.NET_CAPABILITY_TEMPORARILY_NOT_METERED))) {
            flags |= FLAG_NOT_METERED;
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && lp.getNat64Prefix() != null) {
            flags |= FLAG_NAT64;
        }
        for (InetAddress dns : lp.getDnsServers()) {
            flags |= (dns instanceof Inet4Address) ? FLAG_IPV4_DNS : FLAG_IPV6_DNS;
        }
        return flags;
    }

    /** Returns the set of NetworkCapabilities.TRANSPORT_* values, as bits. */
    private static int transports(NetworkCapabilities nc) {
        int transports = 0;
        // hasTransport() is false for the values the platform does not know.
        for (int transport = 0; transport < Integer.SIZE; transport++) {
            if (nc.hasTransport(transport)) {
                transports |= 1 << transport;
            }
        }
        return transports;
    }

    /** Returns "address/prefix length/flags/scope" for each address. */
    private static String[] addresses(List<LinkAddress> linkAddresses) {
        String[] out = new String[linkAddresses.size()];
        int i = 0;
        for (LinkAddress la : linkAddresses) {
            out[i++] = hostAddress(la.getAddress()) + "/" + la.getPrefixLength() + "/"
                    + Integer.toUnsignedString(la.getFlags()) + "/" + la.getScope();
        }
        Arrays.sort(out);
        return out;
    }

    /**
     * Returns "destination/prefix length/type/gateway/interface" for each
     * route; the gateway and the interface may be empty.
     */
    private static String[] routes(List<RouteInfo> routeInfos) {
        String[] out = new String[routeInfos.size()];
        int i = 0;
        for (RouteInfo route : routeInfos) {
            int prefixLength = route.getDestination().getPrefixLength();
            InetAddress gateway = route.getGateway();
            int type;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                type = route.getType();
            } else {
                // isDefaultRoute() is only true for unicast routes. VPNs add
                // unreachable default routes for the families they block, and
                // other routes are unicast before API level 33.
                type = (prefixLength == 0 && !route.isDefaultRoute())
                        ? RTN_UNREACHABLE : RTN_UNICAST;
            }
            out[i++] = hostAddress(route.getDestination().getAddress()) + "/" + prefixLength
                    + "/" + type + "/"
                    + ((gateway == null || gateway.isAnyLocalAddress())
                            ? "" : hostAddress(gateway))
                    + "/" + nonNull(route.getInterface());
        }
        Arrays.sort(out);
        return out;
    }

    /** Returns the textual address, without any IPv6 zone. */
    private static String hostAddress(InetAddress address) {
        String s = address.getHostAddress();
        int zone = s.indexOf('%');
        return zone >= 0 ? s.substring(0, zone) : s;
    }

    private static String nonNull(String s) {
        return s != null ? s : "";
    }

    // Registered by gandroidnetworkmonitor.c with RegisterNatives().
    private static native void nativeOnNetworkChanged(long nativeHandle, long networkHandle,
            int flags, int transports, String interfaceName, String[] addresses,
            String[] routes);
}
