package io.github.dovecoteescapee.byedpi.services

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.VpnService
import android.os.Build
import android.os.SystemClock
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import android.util.Log
import android.widget.Toast
import androidx.annotation.RequiresApi
import androidx.core.content.ContextCompat
import androidx.core.service.quicksettings.PendingIntentActivityWrapper
import androidx.core.service.quicksettings.TileServiceCompat
import io.github.dovecoteescapee.byedpi.R
import io.github.dovecoteescapee.byedpi.activities.MainActivity
import io.github.dovecoteescapee.byedpi.data.*
import io.github.dovecoteescapee.byedpi.utility.getPreferences
import io.github.dovecoteescapee.byedpi.utility.mode

@RequiresApi(Build.VERSION_CODES.N)
class QuickTileService : TileService() {

    companion object {
        private val TAG: String = QuickTileService::class.java.simpleName
        private const val CLICK_DEBOUNCE_MS = 1_000L
    }

    private var receiverRegistered = false
    private var lastClickElapsedMs = 0L

    private val receiver: BroadcastReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            val senderOrd = intent.getIntExtra(SENDER, -1)
            val sender = Sender.entries.getOrNull(senderOrd)
            if (sender == null) {
                Log.w(TAG, "Received intent with unknown sender: $senderOrd")
                return
            }

            when (val action = intent.action) {
                STARTED_BROADCAST,
                STOPPED_BROADCAST -> updateStatus()

                FAILED_BROADCAST -> {
                    Toast.makeText(
                        context,
                        getString(R.string.failed_to_start, sender.name),
                        Toast.LENGTH_SHORT,
                    ).show()
                    updateStatus()
                }

                else -> Log.w(TAG, "Unknown action: $action")
            }
        }
    }

    override fun onStartListening() {
        updateStatus()
        if (!receiverRegistered) {
            ContextCompat.registerReceiver(
                this,
                receiver,
                IntentFilter().apply {
                    addAction(STARTED_BROADCAST)
                    addAction(STOPPED_BROADCAST)
                    addAction(FAILED_BROADCAST)
                },
                ContextCompat.RECEIVER_NOT_EXPORTED,
            )
            receiverRegistered = true
        }
    }

    override fun onStopListening() {
        if (receiverRegistered) {
            runCatching { unregisterReceiver(receiver) }
            receiverRegistered = false
        }
    }

    private fun launchActivity() {
        TileServiceCompat.startActivityAndCollapse(
            this,
            PendingIntentActivityWrapper(
                this,
                0,
                Intent(this, MainActivity::class.java),
                PendingIntent.FLAG_UPDATE_CURRENT,
                false,
            ),
        )
    }

    override fun onClick() {
        val now = SystemClock.elapsedRealtime()
        if (now - lastClickElapsedMs < CLICK_DEBOUNCE_MS) return
        lastClickElapsedMs = now
        unlockAndRun(this::handleClick)
    }

    private fun updateStatus() {
        val (status) = appStatus
        // Never use Tile.STATE_UNAVAILABLE for transient states: SystemUI can cache it
        // across process restarts and lock the tile until reboot (usque-app pattern).
        val (tileState, subtitleRes) = when (status) {
            AppStatus.Halted -> Tile.STATE_INACTIVE to R.string.vpn_disconnected
            AppStatus.Connecting -> Tile.STATE_ACTIVE to R.string.vpn_connecting
            AppStatus.Running -> Tile.STATE_ACTIVE to R.string.vpn_connected
            AppStatus.Reconnecting -> Tile.STATE_ACTIVE to R.string.vpn_reconnecting
            AppStatus.Disconnecting -> Tile.STATE_INACTIVE to R.string.vpn_disconnecting
        }
        qsTile?.apply {
            state = tileState
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                subtitle = getString(subtitleRes)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                stateDescription = getString(subtitleRes)
            }
            updateTile()
        }
    }

    private fun handleClick() {
        val (status) = appStatus
        when (status) {
            AppStatus.Halted -> {
                val mode = getPreferences().mode()
                if (mode == Mode.VPN && VpnService.prepare(this) != null) {
                    updateStatus()
                    launchActivity()
                    return
                }
                runCatching { ServiceManager.start(this, mode) }
                    .onFailure { Log.e(TAG, "Failed to start service from tile", it) }
                updateStatus()
            }

            AppStatus.Running,
            AppStatus.Reconnecting,
            AppStatus.Connecting -> {
                runCatching { ServiceManager.stop(this) }
                    .onFailure { Log.e(TAG, "Failed to stop service from tile", it) }
                updateStatus()
            }

            AppStatus.Disconnecting -> updateStatus()
        }
    }
}
