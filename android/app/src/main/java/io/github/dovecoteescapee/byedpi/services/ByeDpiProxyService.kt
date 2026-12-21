package io.github.dovecoteescapee.byedpi.services

import android.app.Notification
import android.content.Intent
import android.content.pm.ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
import android.os.Build
import android.util.Log
import androidx.lifecycle.LifecycleService
import androidx.lifecycle.lifecycleScope
import io.github.dovecoteescapee.byedpi.R
import io.github.dovecoteescapee.byedpi.core.ByeDpiProxy
import io.github.dovecoteescapee.byedpi.core.ByeDpiProxyPreferences
import io.github.dovecoteescapee.byedpi.data.*
import io.github.dovecoteescapee.byedpi.utility.*
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.util.concurrent.atomic.AtomicLong

class ByeDpiProxyService : LifecycleService() {
    private var proxy = ByeDpiProxy()
    @Volatile
    private var proxyJob: Job? = null
    @Volatile
    private var status: ServiceStatus = ServiceStatus.Disconnected
    private val sessionGeneration = AtomicLong(0L)
    private val mutex = Mutex()

    companion object {
        private val TAG: String = ByeDpiProxyService::class.java.simpleName
        private const val FOREGROUND_SERVICE_ID: Int = 2
        private const val NOTIFICATION_CHANNEL_ID: String = "ByeDPI Proxy"
    }

    override fun onCreate() {
        super.onCreate()
        registerNotificationChannel(
            this,
            NOTIFICATION_CHANNEL_ID,
            R.string.proxy_channel_name,
        )
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        super.onStartCommand(intent, flags, startId)
        return when (val action = intent?.action) {
            START_ACTION -> {
                // Must enter foreground synchronously before any async startProxy work
                // so a startup error cannot trigger ForegroundServiceDidNotStartInTimeException.
                startForeground()
                val gen = sessionGeneration.incrementAndGet()
                lifecycleScope.launch { start(gen) }
                START_NOT_STICKY
            }

            STOP_ACTION -> {
                val gen = sessionGeneration.incrementAndGet()
                lifecycleScope.launch { stop(gen) }
                START_NOT_STICKY
            }

            else -> {
                Log.w(TAG, "Unknown or null action: $action")
                if (status == ServiceStatus.Disconnected) stopSelf()
                START_NOT_STICKY
            }
        }
    }

    override fun onDestroy() {
        sessionGeneration.incrementAndGet()
        if (proxyJob != null) {
            runCatching { proxy.stopProxy() }
            proxyJob = null
        }
        if (status != ServiceStatus.Disconnected) {
            updateStatus(ServiceStatus.Disconnected)
        }
        super.onDestroy()
    }

    private suspend fun start(gen: Long) {
        Log.i(TAG, "Starting")

        if (status == ServiceStatus.Connected) {
            Log.w(TAG, "Proxy already connected")
            return
        }

        try {
            mutex.withLock {
                if (sessionGeneration.get() != gen) return@withLock
                startProxy(gen)
            }
            if (sessionGeneration.get() != gen) return
            updateStatus(ServiceStatus.Connected)
        } catch (e: Exception) {
            Log.e(TAG, "Failed to start proxy", e)
            if (sessionGeneration.get() == gen) {
                updateStatus(ServiceStatus.Failed)
                stop(gen)
            }
        }
    }

    private fun startForeground() {
        val notification: Notification = createNotification()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                FOREGROUND_SERVICE_ID,
                notification,
                FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
            )
        } else {
            startForeground(FOREGROUND_SERVICE_ID, notification)
        }
    }

    private suspend fun stop(gen: Long) {
        Log.i(TAG, "Stopping proxy")

        mutex.withLock {
            stopProxy()
        }
        if (sessionGeneration.get() == gen) {
            updateStatus(ServiceStatus.Disconnected)
            stopSelf()
        }
    }

    private suspend fun startProxy(gen: Long) {
        Log.i(TAG, "Starting proxy")

        if (proxyJob != null) {
            stopProxy()
        }

        proxy = ByeDpiProxy()
        val preferences = getByeDpiPreferences()

        proxyJob = lifecycleScope.launch(Dispatchers.IO) {
            val code = proxy.startProxy(preferences)

            withContext(Dispatchers.Main) {
                if (sessionGeneration.get() != gen) return@withContext
                if (code != 0) {
                    Log.e(TAG, "Proxy stopped with code $code")
                    updateStatus(ServiceStatus.Failed)
                    stopSelf()
                } else {
                    updateStatus(ServiceStatus.Disconnected)
                    stopSelf()
                }
            }
        }

        Log.i(TAG, "Proxy started")
    }

    private suspend fun stopProxy() {
        Log.i(TAG, "Stopping proxy")

        val job = proxyJob ?: run {
            Log.w(TAG, "Proxy already disconnected")
            return
        }

        runCatching { proxy.stopProxy() }
        job.join()
        proxyJob = null

        Log.i(TAG, "Proxy stopped")
    }

    private fun getByeDpiPreferences(): ByeDpiProxyPreferences =
        ByeDpiProxyPreferences.fromSharedPreferences(getPreferences())

    private fun updateStatus(newStatus: ServiceStatus) {
        Log.d(TAG, "Proxy status changed from $status to $newStatus")

        status = newStatus

        setStatus(
            when (newStatus) {
                ServiceStatus.Connected -> AppStatus.Running
                ServiceStatus.Disconnected,
                ServiceStatus.Failed -> AppStatus.Halted
            },
            Mode.Proxy
        )

        val intent = Intent(
            when (newStatus) {
                ServiceStatus.Connected -> STARTED_BROADCAST
                ServiceStatus.Disconnected -> STOPPED_BROADCAST
                ServiceStatus.Failed -> FAILED_BROADCAST
            }
        ).setPackage(packageName)
        intent.putExtra(SENDER, Sender.Proxy.ordinal)
        sendBroadcast(intent)
    }

    private fun createNotification(): Notification =
        createConnectionNotification(
            this,
            NOTIFICATION_CHANNEL_ID,
            R.string.notification_title,
            R.string.proxy_notification_content,
            ByeDpiProxyService::class.java,
        )
}
