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

#ifndef __G_ANDROID_NETWORK_MONITOR_H__
#define __G_ANDROID_NETWORK_MONITOR_H__

#include <gio/gio.h>
#include <jni.h>

G_BEGIN_DECLS

/**
 * g_android_network_monitor_set_application_context:
 * @env: the JNI environment of the calling thread
 * @context: (transfer none): an `android.content.Context`
 *
 * Gives the Android network monitor the `Context` it needs to reach
 * `ConnectivityManager`, and resolves the Java helper class
 * `com.pexip.glib.PexipNetworkMonitor` with the class loader of the
 * application.
 *
 * Call this once at startup, before the first #GNetworkMonitor is created,
 * preferably from a native method that Java code of the application calls
 * with a `Context` (an initialisation method, for example), so that the
 * helper class is found. The application context of @context is kept, so any
 * `Context` of the application can be passed; the caller keeps ownership of
 * @context. Calling it again replaces the context for monitors created
 * afterwards.
 *
 * Without it, the Android network monitor fails to initialise and
 * g_network_monitor_get_default() falls back to another implementation.
 */
GIO_AVAILABLE_IN_ALL
void g_android_network_monitor_set_application_context (JNIEnv  *env,
                                                        jobject  context);

G_END_DECLS

#endif /* __G_ANDROID_NETWORK_MONITOR_H__ */
