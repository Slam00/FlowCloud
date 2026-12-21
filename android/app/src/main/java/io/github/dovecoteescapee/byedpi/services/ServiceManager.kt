package io.github.dovecoteescapee.byedpi.services

import android.content.Context
import android.content.Intent
import android.util.Log
import androidx.core.content.ContextCompat
import io.github.dovecoteescapee.byedpi.data.Mode
import io.github.dovecoteescapee.byedpi.data.AppStatus
import io.github.dovecoteescapee.byedpi.data.START_ACTION
import io.github.dovecoteescapee.byedpi.data.STOP_ACTION
import io.github.dovecoteescapee.byedpi.data.TransportMode
import io.github.dovecoteescapee.byedpi.utility.getPreferences
import io.github.dovecoteescapee.byedpi.utility.transportMode

object ServiceManager {
    private val TAG: String = ServiceManager::class.java.simpleName

    fun start(
        context: Context,
        mode: Mode,
        // Starts without an explicit mode (quick settings tile, autostart) use the
        // mode last chosen on the main screen.
        transport: TransportMode = context.getPreferences().transportMode(),
    ) {
        setStatus(AppStatus.Connecting, mode)
        try {
        when (mode) {
            Mode.VPN -> {
                activeTransport = transport
                Log.i(TAG, "Starting VPN transport: $transport")
                val intent = Intent(context, ByeDpiVpnService::class.java)
                intent.action = START_ACTION
                intent.putExtra(ByeDpiVpnService.EXTRA_TRANSPORT, transport.name)
                ContextCompat.startForegroundService(context, intent)
            }

            Mode.Proxy -> {
                Log.i(TAG, "Starting proxy")
                val intent = Intent(context, ByeDpiProxyService::class.java)
                intent.action = START_ACTION
                ContextCompat.startForegroundService(context, intent)
            }
        }
        } catch (error: Exception) {
            setStatus(AppStatus.Halted, mode)
            throw error
        }
    }

    fun stop(context: Context) {
        val (_, mode) = appStatus
        setStatus(AppStatus.Disconnecting, mode)
        try {
            // Never call startForegroundService() for STOP_ACTION: on Android 8–14 if the
            // service is already dead or not foreground, that triggers
            // ForegroundServiceDidNotStartInTimeException / ForegroundServiceStartNotAllowedException.
            val serviceClass = when (mode) {
                Mode.VPN -> {
                    Log.i(TAG, "Stopping VPN")
                    ByeDpiVpnService::class.java
                }
                Mode.Proxy -> {
                    Log.i(TAG, "Stopping proxy")
                    ByeDpiProxyService::class.java
                }
            }
            val intent = Intent(context, serviceClass).apply { action = STOP_ACTION }
            runCatching { context.startService(intent) }
                .onFailure { error ->
                    Log.w(TAG, "Failed to deliver STOP_ACTION; stopping service directly", error)
                    runCatching { context.stopService(Intent(context, serviceClass)) }
                    setStatus(AppStatus.Halted, mode)
                }
        } catch (error: Exception) {
            setStatus(AppStatus.Halted, mode)
            throw error
        }
    }
}
