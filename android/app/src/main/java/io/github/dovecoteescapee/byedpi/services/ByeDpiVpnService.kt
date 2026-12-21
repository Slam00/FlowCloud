package io.github.dovecoteescapee.byedpi.services

import android.app.Notification
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.IpPrefix
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.os.SystemClock
import android.util.Log
import androidx.lifecycle.lifecycleScope
import io.github.dovecoteescapee.byedpi.R
import io.github.dovecoteescapee.byedpi.activities.MainActivity
import io.github.dovecoteescapee.byedpi.core.AppBypassRepository
import io.github.dovecoteescapee.byedpi.core.AppRoutingMode
import io.github.dovecoteescapee.byedpi.core.AutoRouteProxy
import io.github.dovecoteescapee.byedpi.core.BlocklistRepository
import io.github.dovecoteescapee.byedpi.core.ByeDpiAutoStrategies
import io.github.dovecoteescapee.byedpi.core.ByeDpiProxy
import io.github.dovecoteescapee.byedpi.core.ByeDpiProxyCmdPreferences
import io.github.dovecoteescapee.byedpi.core.ByeDpiProxyPreferences
import io.github.dovecoteescapee.byedpi.core.ByeDpiProxyUIPreferences
import io.github.dovecoteescapee.byedpi.core.DiagnosticsRepository
import io.github.dovecoteescapee.byedpi.core.DnsOverHttpsProxy
import io.github.dovecoteescapee.byedpi.core.SplitTunnelRepository
import io.github.dovecoteescapee.byedpi.core.TProxyService
import io.github.dovecoteescapee.byedpi.core.TransportHealthProbe
import io.github.dovecoteescapee.byedpi.core.VpnRoutePlanner
import io.github.dovecoteescapee.byedpi.core.WarpNetworkKey
import io.github.dovecoteescapee.byedpi.core.WarpRegistrationRepository
import io.github.dovecoteescapee.byedpi.data.*
import io.github.dovecoteescapee.byedpi.utility.*
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.File
import java.net.Inet4Address
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong

class ByeDpiVpnService : LifecycleVpnService() {
    private val byeDpiProxy = ByeDpiProxy()
    private val autoRouteProxy = AutoRouteProxy()
    private val dnsOverHttpsProxy by lazy { DnsOverHttpsProxy(applicationContext) }
    @Volatile private var proxyJob: Job? = null
    @Volatile private var proxyReady = false
    @Volatile private var autoRouterStarted = false
    @Volatile private var tunFd: ParcelFileDescriptor? = null
    private var startJob: Job? = null
    private var trafficMonitorJob: Job? = null
    private var diagnosticsJob: Job? = null
    @Volatile private var underlyingNetwork: Network? = null
    private var wakeLock: PowerManager.WakeLock? = null
    @Volatile private var desiredRunning = false
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    private var networkRecoveryJob: Job? = null
    @Volatile private var underlyingFingerprint = ""
    @Volatile private var needsNetworkRecovery = false
    private val mutex = Mutex()
    @Volatile private var stopping: Boolean = false
    @Volatile private var selectedTransport = TransportMode.Auto
    private var healthWatchdogJob: Job? = null
    @Volatile private var dnsRelayAddress = ""
    @Volatile private var transportSocksPort = 0
    private var lastWatchdogRestart = 0L
    @Volatile private var status: ServiceStatus = ServiceStatus.Disconnected
    private val sessionGeneration = AtomicLong(0L)
    private val trackedNetworks = ConcurrentHashMap.newKeySet<Network>()
    private val blockedNetworks = ConcurrentHashMap.newKeySet<Network>()

    companion object {
        private val TAG: String = ByeDpiVpnService::class.java.simpleName
        private const val FOREGROUND_SERVICE_ID: Int = 1
        private const val NOTIFICATION_CHANNEL_ID: String = "ByeDPIVpn"
        private const val TUN2SOCKS_CONFIG_FILE = "tun2socks.yml"
        private const val MOBILE_IPV6_FIX_KEY = "mobile_ipv6_fix_applied_v027"
        private const val MOBILE_SPLIT_FIX_KEY = "mobile_split_fix_applied_v0210"
        private const val MOBILE_TLS_DESYNC_FIX_KEY = "mobile_tls_desync_fix_applied_v0214"
        private const val NETWORK_SWITCH_SETTLE_MS = 5_000L
        private const val TRANSITION_WAKELOCK_MS = 30_000L
        private const val HEALTH_CHECK_INTERVAL_MS = 30_000L
        private const val HEALTH_FAILURES_BEFORE_RESTART = 2
        private const val HEALTH_MIN_RESTART_INTERVAL_MS = 120_000L
        const val EXTRA_TRANSPORT = "transport"
    }

    override fun onCreate() {
        super.onCreate()
        registerNotificationChannel(
            this,
            NOTIFICATION_CHANNEL_ID,
            R.string.vpn_channel_name,
        )
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        super.onStartCommand(intent, flags, startId)
        val action = intent?.action
        // Support Android Always-On VPN (SERVICE_INTERFACE) and START_STICKY process
        // restart (intent == null) when VPN permission is already granted.
        if (action == null || action == VpnService.SERVICE_INTERFACE) {
            if (VpnService.prepare(this) != null) {
                Log.w(TAG, "System/Always-On restart without VPN permission; stopping")
                stopSelf()
                return START_NOT_STICKY
            }
            val transport = getPreferences().transportMode()
            return beginStart(transport)
        }

        return when (action) {
            START_ACTION -> {
                val transport = intent.getStringExtra(EXTRA_TRANSPORT)
                    ?.let { runCatching { TransportMode.valueOf(it) }.getOrNull() }
                    ?: getPreferences().transportMode()
                beginStart(transport)
            }

            STOP_ACTION -> {
                beginStop()
                START_NOT_STICKY
            }

            else -> {
                Log.w(TAG, "Unknown action: $action")
                if (!desiredRunning) stopSelf()
                START_NOT_STICKY
            }
        }
    }

    private fun beginStart(transport: TransportMode): Int {
        if (desiredRunning && status == ServiceStatus.Connected && selectedTransport == transport) {
            return START_STICKY
        }
        val gen = sessionGeneration.incrementAndGet()
        desiredRunning = true
        selectedTransport = transport
        activeTransport = selectedTransport
        setStatus(AppStatus.Connecting, Mode.VPN)
        DiagnosticsRepository.beginSession(applicationContext, selectedTransport.name)
        DiagnosticsRepository.append(applicationContext, TAG, "VPN service starting (gen=$gen, mode=$selectedTransport)")
        startDiagnosticsCollector()
        startForeground()
        registerNetworkMonitor()
        startJob?.cancel()
        startJob = lifecycleScope.launch { start(gen) }
        return START_STICKY
    }

    private fun beginStop() {
        val gen = sessionGeneration.incrementAndGet()
        desiredRunning = false
        setStatus(AppStatus.Disconnecting, Mode.VPN)
        unregisterNetworkMonitor()
        startJob?.cancel()
        startJob = null
        networkRecoveryJob?.cancel()
        networkRecoveryJob = null
        lifecycleScope.launch { stop(gen) }
    }

    override fun onRevoke() {
        Log.i(TAG, "VPN revoked")
        beginStop()
    }

    override fun onDestroy() {
        sessionGeneration.incrementAndGet()
        desiredRunning = false
        unregisterNetworkMonitor()
        stopTrafficMonitor()
        stopHealthWatchdog()
        stopDiagnosticsCollector()
        networkRecoveryJob?.cancel()
        startJob?.cancel()
        // Synchronous idempotent native cleanup BEFORE super.onDestroy() cancels lifecycleScope.
        runCatching { stopAutoRouter() }
        runCatching { stopTun2Socks(closeInterface = true) }
        runCatching { stopDnsRelay() }
        if (proxyReady || proxyJob != null) {
            runCatching { byeDpiProxy.stopProxy() }
            proxyJob = null
            proxyReady = false
        }
        unbindUnderlyingNetwork()
        releaseWakeLock()
        if (status != ServiceStatus.Disconnected) {
            updateStatus(ServiceStatus.Disconnected)
            activeTransport = null
        }
        super.onDestroy()
    }

    private suspend fun start(gen: Long) {
        Log.i(TAG, "Starting (gen=$gen)")
        DiagnosticsRepository.append(applicationContext, TAG, "Starting VPN")
        acquireTransitionWakeLock()

        try {
            // Wait for a usable physical network OUTSIDE mutex so STOP_ACTION is never blocked.
            while (desiredRunning && sessionGeneration.get() == gen && chooseUnderlyingNetwork() == null) {
                delay(750)
            }
            if (!desiredRunning || sessionGeneration.get() != gen) return

            mutex.withLock {
                if (!desiredRunning || sessionGeneration.get() != gen) return@withLock
                val preferences = getPreferences()
                applyMobileNetworkCompatibility(preferences)
                val ipv6 = preferences.getBoolean("ipv6_enable", false)
                while (desiredRunning && sessionGeneration.get() == gen && !bindToUnderlyingNetwork()) {
                    delay(750)
                }
                if (!desiredRunning || sessionGeneration.get() != gen) return@withLock
                startTransport(ipv6)
            }
            if (!desiredRunning || sessionGeneration.get() != gen) return
            updateStatus(ServiceStatus.Connected)
            DiagnosticsRepository.append(applicationContext, TAG, "VPN connected")
            startTrafficMonitor()
            startHealthWatchdog()
            scheduleNetworkRecovery()
        } catch (_: CancellationException) {
            Log.i(TAG, "VPN startup cancelled (gen=$gen)")
        } catch (e: Exception) {
            Log.e(TAG, "Failed to start VPN", e)
            withContext(Dispatchers.IO) { drainRouterDiagnostics() }
            DiagnosticsRepository.append(applicationContext, TAG, e)
            if (sessionGeneration.get() == gen) {
                updateStatus(ServiceStatus.Failed)
                stop(gen)
            }
        } finally {
            releaseWakeLock()
        }
    }

    private fun startForeground() {
        val notification: Notification = createNotification()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                FOREGROUND_SERVICE_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
            )
        } else {
            startForeground(FOREGROUND_SERVICE_ID, notification)
        }
    }

    private suspend fun stop(gen: Long) {
        Log.i(TAG, "Stopping (gen=$gen)")
        DiagnosticsRepository.append(applicationContext, TAG, "Stopping VPN")

        mutex.withLock {
            // If a newer START_ACTION already bumped the generation, do not tear down
            // the newer session or call stopSelf().
            if (sessionGeneration.get() != gen) return@withLock
            stopping = true
            try {
                stopTrafficMonitor()
                stopHealthWatchdog()
                stopDiagnosticsCollector()
                networkRecoveryJob?.cancel()
                networkRecoveryJob = null
                withContext(Dispatchers.IO) {
                    // Close the SOCKS destination first so active tun2socks sessions
                    // leave their reads before the native worker is joined.
                    runCatching { stopAutoRouter() }
                        .onFailure { Log.e(TAG, "Failed to stop router", it) }
                    runCatching { stopTun2Socks() }
                        .onFailure { Log.e(TAG, "Failed to stop tun2socks", it) }
                    runCatching { stopDnsRelay() }
                        .onFailure { Log.e(TAG, "Failed to stop DNS relay", it) }
                }
                runCatching { stopProxy() }
                    .onFailure { Log.e(TAG, "Failed to stop ByeDPI", it) }
                unbindUnderlyingNetwork()
            } finally {
                stopping = false
                releaseWakeLock()
            }
        }

        withContext(Dispatchers.IO) { drainRouterDiagnostics() }
        DiagnosticsRepository.append(applicationContext, TAG, "VPN stopped")
        if (sessionGeneration.get() == gen) {
            updateStatus(ServiceStatus.Disconnected)
            activeTransport = null
            stopSelf()
        }
    }

    private suspend fun startProxy(): ByeDpiProxyPreferences {
        Log.i(TAG, "Starting proxy")

        if (proxyJob != null) {
            stopProxy()
        }

        val basePrefs = getByeDpiPreferences()
        val preferences = basePrefs.let { base ->
            if (selectedTransport == TransportMode.Auto || selectedTransport == TransportMode.ByeDpi) {
                ByeDpiAutoStrategies.forAutoMode(base, autoCacheDir()).also {
                    DiagnosticsRepository.append(
                        applicationContext,
                        TAG,
                        "ByeDPI auto strategies: ${ByeDpiAutoStrategies.strategies.joinToString { it.name }}",
                    )
                }
            } else {
                base
            }
        }

        val ready = CompletableDeferred<Unit>()
        proxyJob = lifecycleScope.launch(Dispatchers.IO) {
            val code = try {
                byeDpiProxy.startProxy(preferences) {
                    proxyReady = true
                    ready.complete(Unit)
                }
            } catch (error: Throwable) {
                if (!ready.isCompleted) ready.completeExceptionally(error)
                throw error
            }
            if (!ready.isCompleted) {
                ready.completeExceptionally(IllegalStateException("ByeDPI failed with code $code"))
            }

            withContext(Dispatchers.Main) {
                when {
                    stopping -> Log.i(TAG, "Proxy exited with code $code during a controlled stop")

                    code != 0 && desiredRunning && tunFd != null -> {
                        Log.e(TAG, "Proxy stopped with code $code; restarting transport")
                        DiagnosticsRepository.append(
                            applicationContext,
                            TAG,
                            "ByeDPI exited with code $code; restarting transport",
                        )
                        needsNetworkRecovery = true
                        scheduleNetworkRecovery()
                    }

                    code != 0 -> {
                        Log.e(TAG, "Proxy stopped with code $code")
                        updateStatus(ServiceStatus.Failed)
                    }

                    else -> beginStop()
                }
            }
        }

        ready.await()
        Log.i(TAG, "Proxy started")
        return preferences
    }

    private suspend fun stopProxy() {
        Log.i(TAG, "Stopping proxy")

        val job = proxyJob ?: run {
            Log.w(TAG, "Proxy already disconnected")
            return
        }

        try {
            if (proxyReady) {
                byeDpiProxy.stopProxy()
            }
            job.join()
        } finally {
            proxyJob = null
            proxyReady = false
        }

        Log.i(TAG, "Proxy stopped")
    }

    private fun resolveByeDpiPort(preferences: ByeDpiProxyPreferences): Int {
        return when (preferences) {
            is ByeDpiProxyUIPreferences -> preferences.port
            is ByeDpiProxyCmdPreferences -> {
                val args = preferences.args
                var found: Int? = null
                var i = 0
                while (i < args.size) {
                    val arg = args[i]
                    when {
                        (arg == "-p" || arg == "--port") && i + 1 < args.size -> {
                            found = args[i + 1].toIntOrNull()
                            i++
                        }
                        arg.startsWith("-p") && arg.length > 2 -> {
                            found = arg.substring(2).toIntOrNull()
                        }
                        arg.startsWith("--port=") -> {
                            found = arg.substringAfter('=').toIntOrNull()
                        }
                    }
                    i++
                }
                found ?: getPreferences().getString("byedpi_proxy_port", null)?.toIntOrNull() ?: 1080
            }
        }
    }

    private fun startDnsRelay(ipv6: Boolean): String = runCatching {
        dnsOverHttpsProxy.start(
            ipv6Enabled = ipv6,
            allowPlaintextFallback = selectedTransport != TransportMode.Warp,
            preferredNetwork = underlyingNetwork,
        )
    }.onFailure {
        Log.w(TAG, "Encrypted DNS relay is unavailable; using transport fallback", it)
    }.getOrDefault("")

    private fun stopDnsRelay() {
        dnsOverHttpsProxy.stop()
    }

    private suspend fun startAutoRouter(byeDpiPort: Int, dnsRelayAddress: String): Int {
        val routerPort = if (byeDpiPort == 1081) 1082 else 1081
        val (warpConfigJson, warpState) = withContext(Dispatchers.IO) {
            val blocklists = BlocklistRepository(applicationContext)
            val warpJson = if (selectedTransport == TransportMode.ByeDpi) {
                ""
            } else {
                val registration = runCatching {
                    val repository = WarpRegistrationRepository(applicationContext)
                    val main = repository.getOrRegister(byeDpiPort)
                    main.toRouterJson(probe = repository.getOrRegisterProbe(byeDpiPort))
                }
                registration.onFailure {
                    Log.w(TAG, "WARP registration is unavailable; using ByeDPI fallback", it)
                }
                if (selectedTransport == TransportMode.Warp) {
                    registration.getOrThrow()
                } else {
                    registration.getOrDefault("")
                }
            }
            val warpRules = when (selectedTransport) {
                TransportMode.ByeDpi -> ""
                TransportMode.Warp -> "*"
                TransportMode.Auto -> listOf(
                    blocklists.warpRoutingRules(),
                    SplitTunnelRepository(applicationContext).load().asRouterRules(),
                ).joinToString("\n")
            }
            val byeDpiRules = when (selectedTransport) {
                TransportMode.ByeDpi,
                TransportMode.Warp -> ""
                TransportMode.Auto -> blocklists.byeDpiRoutingRules()
            }
            val optionsJson = routerOptionsJson()
            DiagnosticsRepository.append(
                applicationContext,
                TAG,
                "Starting route engine: mode=$selectedTransport, DNS relay=${dnsRelayAddress.ifBlank { "unavailable" }}",
            )
            autoRouteProxy.setPhysicalNetwork(underlyingNetwork?.networkHandle ?: 0L)
            autoRouteProxy.start(
                listenAddress = "127.0.0.1:$routerPort",
                byeDpiAddress = "127.0.0.1:$byeDpiPort",
                dnsRelayAddress = dnsRelayAddress,
                warpRules = warpRules,
                byeDpiRules = byeDpiRules,
                warpConfig = warpJson,
                routerOptions = optionsJson,
            )
            autoRouterStarted = true
            drainRouterDiagnostics()
            val state = if (selectedTransport != TransportMode.ByeDpi && warpJson.isNotBlank()) {
                autoRouteProxy.warpState()
            } else {
                ""
            }
            warpJson to state
        }
        if (selectedTransport != TransportMode.ByeDpi && warpConfigJson.isNotBlank()) {
            // Profile upkeep needs the network and must not delay the tunnel: the
            // results apply on the next start.
            lifecycleScope.launch(Dispatchers.IO) {
                val repository = WarpRegistrationRepository(applicationContext)
                runCatching { repository.reportWarpState(warpState, byeDpiPort) }
                    .onSuccess { rotated ->
                        if (rotated) {
                            DiagnosticsRepository.append(
                                applicationContext,
                                TAG,
                                "WARP key rotated after repeated failed starts",
                            )
                        }
                    }
                runCatching { repository.ensureMasque(byeDpiPort) }
                    .onSuccess { added ->
                        if (added) {
                            DiagnosticsRepository.append(
                                applicationContext,
                                TAG,
                                "MASQUE fallback device registered",
                            )
                        }
                    }
                if (warpState == "failed") {
                    runCatching { repository.refreshMasquePeerKey(byeDpiPort) }
                        .onSuccess { refreshed ->
                            if (refreshed) {
                                DiagnosticsRepository.append(
                                    applicationContext,
                                    TAG,
                                    "MASQUE server public key refreshed",
                                )
                            }
                        }
                }
            }
        }
        return routerPort
    }

    private fun autoCacheDir(): File = File(noBackupFilesDir, "auto-route").apply { mkdirs() }

    private fun routerOptionsJson(): String {
        val prefs = getPreferences()
        return JSONObject()
            .put("auto_fallback", selectedTransport == TransportMode.Auto)
            .put("state_file", File(autoCacheDir(), "routes.json").absolutePath)
            .put("learn_ttl_seconds", ByeDpiAutoStrategies.DEFAULT_CACHE_TTL_SECONDS)
            .put("endpoint_cache_file", File(autoCacheDir(), "warp-endpoints.json").absolutePath)
            .put("network_key", WarpNetworkKey.of(applicationContext, underlyingNetwork))
            .put("auto_byedpi", prefs.getBoolean("auto_byedpi", true))
            .put("masque_sni", prefs.getString("warp_masque_sni", "speed.cloudflare.com").orEmpty().trim())
            .put("masque_l4", prefs.getBoolean("warp_masque_l4", false))
            .put(
                "avoid_colos",
                org.json.JSONArray(
                    prefs.getStringSet("warp_avoid_colos", setOf("DME", "LED")).orEmpty().sorted(),
                ),
            )
            .toString()
    }

    private fun stopAutoRouter() {
        if (autoRouterStarted) {
            autoRouteProxy.stop()
            autoRouterStarted = false
        }
    }

    private fun startTun2Socks(port: Int, ipv6: Boolean) {
        Log.i(TAG, "Starting tun2socks")

        val sharedPreferences = getPreferences()
        val dns = sharedPreferences.getStringNotNull("dns_ip", "1.1.1.1")
        val tunnelMtu = if (selectedTransport != TransportMode.ByeDpi) 1280 else 1500

        // Put mtu under tunnel: (not socks5:) so hev-socks5-tunnel honors the actual TUN MTU.
        val tun2socksConfig = """
        | tunnel:
        |   mtu: $tunnelMtu
        | misc:
        |   task-stack-size: 86016
        |   log-file: stderr
        |   log-level: info
        | socks5:
        |   address: 127.0.0.1
        |   port: $port
        |   udp: udp
        """.trimMargin("| ")

        val configFile = File(cacheDir, TUN2SOCKS_CONFIG_FILE)
        try {
            configFile.writeText(tun2socksConfig)
        } catch (e: Exception) {
            Log.e(TAG, "Failed to create config file", e)
            throw e
        }

        val existingFd = tunFd
        val fd = existingFd ?: createBuilder(dns, ipv6, tunnelMtu).establish()
            ?: run {
                runCatching { configFile.delete() }
                throw IllegalStateException("VPN connection failed")
            }

        this.tunFd = fd

        if (!TProxyService.TProxyStartService(configFile.absolutePath, fd.fd)) {
            runCatching { configFile.delete() }
            if (existingFd == null) {
                tunFd = null
                fd.close()
            }
            throw IllegalStateException("Tun2Socks worker did not start")
        }
        var running = false
        for (attempt in 0 until 6) {
            Thread.sleep(25)
            if (TProxyService.TProxyIsRunning()) {
                running = true
                break
            }
        }
        if (!running) {
            runCatching { configFile.delete() }
            if (existingFd == null) {
                tunFd = null
                fd.close()
            }
            throw IllegalStateException("Tun2Socks stopped while reading its configuration")
        }

        Log.i(TAG, "Tun2Socks started (mtu=$tunnelMtu)")
    }

    @Suppress("DEPRECATION")
    private fun chooseUnderlyingNetwork(): Network? {
        val connectivityManager = getSystemService(ConnectivityManager::class.java)
        val pool = LinkedHashSet<Network>().apply {
            addAll(trackedNetworks)
            runCatching { addAll(connectivityManager.allNetworks) }
        }
        val candidates = pool.filter { network ->
            if (network in blockedNetworks) return@filter false
            val capabilities = connectivityManager.getNetworkCapabilities(network)
                ?: return@filter false
            capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                !capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
                (Build.VERSION.SDK_INT < Build.VERSION_CODES.P ||
                    capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_SUSPENDED))
        }
        return candidates.maxByOrNull { network ->
            val caps = connectivityManager.getNetworkCapabilities(network)
            (if (caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true) 100 else 0) +
                (when {
                    caps?.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) == true -> 30
                    caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true -> 20
                    caps?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true -> 10
                    else -> 0
                }) + (if (network == underlyingNetwork) 1 else 0)
        }
    }

    private fun isUsablePhysicalNetwork(network: Network): Boolean {
        if (network in blockedNetworks) return false
        val capabilities = getSystemService(ConnectivityManager::class.java)
            .getNetworkCapabilities(network) ?: return false
        return capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
            (Build.VERSION.SDK_INT < Build.VERSION_CODES.P ||
                capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_SUSPENDED))
    }

    private fun networkFingerprint(network: Network): String {
        val properties = getSystemService(ConnectivityManager::class.java)
            .getLinkProperties(network) ?: return ""
        return listOf(
            properties.interfaceName.orEmpty(),
            properties.linkAddresses
                .map { it.address }
                .filterIsInstance<Inet4Address>()
                .mapNotNull { it.hostAddress }
                .sorted()
                .joinToString(),
        ).joinToString("|")
    }

    private fun bindToUnderlyingNetwork(network: Network? = chooseUnderlyingNetwork()): Boolean {
        val connectivityManager = getSystemService(ConnectivityManager::class.java)

        if (network == null) {
            Log.w(TAG, "No physical underlying network is available")
            underlyingNetwork = null
            return false
        }

        if (connectivityManager.bindProcessToNetwork(network)) {
            underlyingNetwork = network
            underlyingFingerprint = networkFingerprint(network)
            dnsOverHttpsProxy.updatePreferredNetwork(network)
            val capabilities = connectivityManager.getNetworkCapabilities(network)
            val transport = when {
                capabilities?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true -> "cellular"
                capabilities?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true -> "wifi"
                capabilities?.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) == true -> "ethernet"
                else -> "other"
            }
            Log.i(TAG, "Proxy process bound to physical $transport network $network")
            DiagnosticsRepository.append(
                applicationContext,
                TAG,
                "Bound to physical $transport network; validated=" +
                    (capabilities?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true),
            )
        } else {
            underlyingNetwork = null
            Log.w(TAG, "Android rejected binding to physical network $network")
            DiagnosticsRepository.append(applicationContext, TAG, "Android rejected physical network binding")
            return false
        }
        return true
    }

    private fun registerNetworkMonitor() {
        if (networkCallback != null) return
        trackedNetworks.clear()
        blockedNetworks.clear()
        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                trackedNetworks.add(network)
                blockedNetworks.remove(network)
                onPhysicalNetworkEvent()
            }

            override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) {
                trackedNetworks.add(network)
                onPhysicalNetworkEvent()
            }

            override fun onLinkPropertiesChanged(network: Network, properties: LinkProperties) {
                trackedNetworks.add(network)
                onPhysicalNetworkEvent()
            }

            override fun onBlockedStatusChanged(network: Network, blocked: Boolean) {
                if (blocked) {
                    blockedNetworks.add(network)
                    if (network == underlyingNetwork) needsNetworkRecovery = true
                } else {
                    blockedNetworks.remove(network)
                }
                onPhysicalNetworkEvent()
            }

            override fun onLost(network: Network) {
                trackedNetworks.remove(network)
                blockedNetworks.remove(network)
                onPhysicalNetworkEvent(network)
            }
        }
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        val connectivity = getSystemService(ConnectivityManager::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            connectivity.registerNetworkCallback(request, callback, Handler(Looper.getMainLooper()))
        } else {
            connectivity.registerNetworkCallback(request, callback)
        }
        networkCallback = callback
    }

    private fun onPhysicalNetworkEvent(lostNetwork: Network? = null) {
        lifecycleScope.launch {
            if (!desiredRunning) return@launch
            if (lostNetwork != null) {
                DiagnosticsRepository.append(applicationContext, TAG, "Physical network lost: $lostNetwork")
                if (lostNetwork == underlyingNetwork) needsNetworkRecovery = true
            }
            scheduleNetworkRecovery()
        }
    }

    private fun unregisterNetworkMonitor() {
        networkCallback?.let {
            runCatching { getSystemService(ConnectivityManager::class.java).unregisterNetworkCallback(it) }
                .onFailure { error -> Log.w(TAG, "Cannot unregister network monitor", error) }
        }
        networkCallback = null
        trackedNetworks.clear()
        blockedNetworks.clear()
    }

    private fun scheduleNetworkRecovery() {
        if (!desiredRunning || networkRecoveryJob?.isActive == true) return
        val gen = sessionGeneration.get()
        networkRecoveryJob = lifecycleScope.launch {
            delay(750)
            var pendingCandidate: Network? = null
            var pendingSince = 0L
            while (desiredRunning && sessionGeneration.get() == gen) {
                if (tunFd == null) return@launch
                val candidate = chooseUnderlyingNetwork()
                if (candidate == null) {
                    needsNetworkRecovery = true
                    setStatus(AppStatus.Reconnecting, Mode.VPN)
                    setUnderlyingNetworks(emptyArray())
                    getSystemService(ConnectivityManager::class.java).bindProcessToNetwork(null)
                    delay(1_000)
                    continue
                }
                if (!needsNetworkRecovery && candidate == underlyingNetwork &&
                    networkFingerprint(candidate) == underlyingFingerprint
                ) return@launch
                val current = underlyingNetwork
                if (!needsNetworkRecovery && current != null && candidate != current &&
                    isUsablePhysicalNetwork(current)
                ) {
                    val now = SystemClock.elapsedRealtime()
                    if (pendingCandidate != candidate) {
                        pendingCandidate = candidate
                        pendingSince = now
                        DiagnosticsRepository.append(
                            applicationContext,
                            TAG,
                            "Better network $candidate appeared; waiting for it to settle",
                        )
                    }
                    if (now - pendingSince < NETWORK_SWITCH_SETTLE_MS) {
                        delay(750)
                        continue
                    }
                }
                pendingCandidate = null
                setStatus(AppStatus.Reconnecting, Mode.VPN)
                acquireTransitionWakeLock()
                try {
                    mutex.withLock {
                        if (!desiredRunning || sessionGeneration.get() != gen) return@withLock
                        DiagnosticsRepository.append(
                            applicationContext,
                            TAG,
                            "Recovering transport: network $underlyingNetwork -> $candidate; keeping VPN interface",
                        )
                        stopping = true
                        try {
                            stopTransportForRecovery()
                            if (!desiredRunning || sessionGeneration.get() != gen) return@withLock
                            check(bindToUnderlyingNetwork(candidate)) { "Cannot bind to replacement network" }
                            check(setUnderlyingNetworks(arrayOf(candidate))) { "Cannot update VPN underlying network" }
                            startTransport(getPreferences().getBoolean("ipv6_enable", false))
                            needsNetworkRecovery = false
                        } finally {
                            stopping = false
                        }
                    }
                    if (!desiredRunning || sessionGeneration.get() != gen) return@launch
                    if (candidate == chooseUnderlyingNetwork() &&
                        networkFingerprint(candidate) == underlyingFingerprint && !needsNetworkRecovery
                    ) {
                        updateStatus(ServiceStatus.Connected)
                        DiagnosticsRepository.append(
                            applicationContext,
                            TAG,
                            "Transport recovered on network $candidate",
                        )
                    }
                } catch (_: CancellationException) {
                    return@launch
                } catch (error: Exception) {
                    needsNetworkRecovery = true
                    DiagnosticsRepository.append(applicationContext, TAG, error)
                    Log.w(TAG, "Network recovery failed; retrying", error)
                    delay(3_000)
                } finally {
                    releaseWakeLock()
                }
                delay(750)
            }
        }
    }

    private suspend fun startTransport(ipv6: Boolean) {
        val proxyPrefs = startProxy()
        val byeDpiPort = resolveByeDpiPort(proxyPrefs)
        var relayAddress = ""
        val port = if (selectedTransport == TransportMode.ByeDpi) byeDpiPort else {
            relayAddress = withContext(Dispatchers.IO) { startDnsRelay(ipv6) }
            startAutoRouter(byeDpiPort, relayAddress)
        }
        withContext(Dispatchers.IO) { startTun2Socks(port, ipv6) }
        dnsRelayAddress = relayAddress
        transportSocksPort = port
    }

    private fun startHealthWatchdog() {
        healthWatchdogJob?.cancel()
        healthWatchdogJob = lifecycleScope.launch {
            var failures = 0
            while (isActive && desiredRunning) {
                delay(HEALTH_CHECK_INTERVAL_MS)
                if (tunFd == null || mutex.isLocked || networkRecoveryJob?.isActive == true ||
                    !isValidatedNetwork(underlyingNetwork)
                ) {
                    failures = 0
                    continue
                }
                val relay = dnsRelayAddress
                val socksPort = transportSocksPort
                val problem = withContext(Dispatchers.IO) {
                    when {
                        relay.isNotBlank() && !TransportHealthProbe.dnsRelayAnswers(relay) ->
                            "DNS relay does not answer"
                        socksPort > 0 && !TransportHealthProbe.socksPassesHttp(socksPort) ->
                            "no HTTP response through the transport"
                        else -> null
                    }
                }
                if (!desiredRunning || mutex.isLocked || networkRecoveryJob?.isActive == true) continue
                if (problem == null) {
                    if (failures > 0) {
                        DiagnosticsRepository.append(applicationContext, TAG, "Health check recovered")
                    }
                    failures = 0
                    continue
                }
                failures++
                Log.w(TAG, "Health check failed ($failures): $problem")
                DiagnosticsRepository.append(applicationContext, TAG, "Health check failed ($failures): $problem")
                if (failures < HEALTH_FAILURES_BEFORE_RESTART) continue
                val now = SystemClock.elapsedRealtime()
                if (lastWatchdogRestart != 0L && now - lastWatchdogRestart < HEALTH_MIN_RESTART_INTERVAL_MS) {
                    continue
                }
                lastWatchdogRestart = now
                failures = 0
                DiagnosticsRepository.append(applicationContext, TAG, "Watchdog restarting transport: $problem")
                needsNetworkRecovery = true
                scheduleNetworkRecovery()
            }
        }
    }

    private fun stopHealthWatchdog() {
        healthWatchdogJob?.cancel()
        healthWatchdogJob = null
    }

    private fun isValidatedNetwork(network: Network?): Boolean {
        network ?: return false
        return getSystemService(ConnectivityManager::class.java)
            .getNetworkCapabilities(network)
            ?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true
    }

    private suspend fun stopTransportForRecovery() {
        withContext(Dispatchers.IO) {
            stopAutoRouter()
            stopTun2Socks(closeInterface = false)
            stopDnsRelay()
        }
        stopProxy()
    }

    private fun unbindUnderlyingNetwork() {
        val connectivityManager = getSystemService(ConnectivityManager::class.java)
        if (!connectivityManager.bindProcessToNetwork(null)) {
            Log.w(TAG, "Android rejected clearing the physical network binding")
        }
        underlyingNetwork = null
    }

    /**
     * Bounded wake lock held ONLY during startup / network recovery transitions
     * (never permanently across steady-state VPN operation, preserving battery).
     */
    private fun acquireTransitionWakeLock() {
        val lock = wakeLock ?: getSystemService(PowerManager::class.java)
            .newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "$packageName:FlowCloudTransition")
            .apply { setReferenceCounted(false) }
            .also { wakeLock = it }
        if (!lock.isHeld) {
            lock.acquire(TRANSITION_WAKELOCK_MS)
        }
    }

    private fun releaseWakeLock() {
        wakeLock?.let { lock ->
            if (lock.isHeld) runCatching { lock.release() }
        }
        wakeLock = null
    }

    private fun startTrafficMonitor() {
        trafficMonitorJob?.cancel()
        trafficMonitorJob = lifecycleScope.launch(Dispatchers.IO) {
            while (isActive && tunFd != null) {
                delay(5_000)
                val stats = runCatching { TProxyService.TProxyGetStats() }
                    .onFailure { Log.w(TAG, "Cannot read tunnel traffic counters", it) }
                    .getOrNull()
                    ?: continue
                if (stats.size >= 4) {
                    Log.i(
                        TAG,
                        "Tunnel traffic: tx=${stats[0]} packets/${stats[1]} bytes, " +
                            "rx=${stats[2]} packets/${stats[3]} bytes",
                    )
                }
            }
        }
    }

    private fun stopTrafficMonitor() {
        trafficMonitorJob?.cancel()
        trafficMonitorJob = null
    }

    private fun startDiagnosticsCollector() {
        diagnosticsJob?.cancel()
        diagnosticsJob = lifecycleScope.launch(Dispatchers.IO) {
            while (isActive) {
                drainRouterDiagnostics()
                delay(250)
            }
        }
    }

    private fun stopDiagnosticsCollector() {
        diagnosticsJob?.cancel()
        diagnosticsJob = null
    }

    private fun drainRouterDiagnostics() {
        runCatching { autoRouteProxy.drainDiagnostics() }
            .onFailure { Log.w(TAG, "Cannot drain native diagnostics", it) }
            .getOrDefault("")
            .takeIf { it.isNotBlank() }
            ?.let { DiagnosticsRepository.append(applicationContext, "Native", it) }
    }

    private fun applyMobileNetworkCompatibility(
        preferences: android.content.SharedPreferences,
    ) {
        val editor = preferences.edit()
        var changed = false
        if (!preferences.getBoolean(MOBILE_IPV6_FIX_KEY, false)) {
            editor.putBoolean("ipv6_enable", false)
                .putBoolean(MOBILE_IPV6_FIX_KEY, true)
            changed = true
            Log.i(TAG, "IPv6 disabled for mobile network compatibility")
        }
        if (!preferences.getBoolean(MOBILE_SPLIT_FIX_KEY, false)) {
            val method = preferences.getString("byedpi_desync_method", null)
            if (!preferences.getBoolean("byedpi_enable_cmd_settings", false) &&
                (method == null || method == "disorder")
            ) {
                editor.putString("byedpi_desync_method", "split")
                Log.i(TAG, "ByeDPI strategy changed from disorder to mobile-compatible split")
            }
            editor.putBoolean(MOBILE_SPLIT_FIX_KEY, true)
            changed = true
        }
        if (!preferences.getBoolean(MOBILE_TLS_DESYNC_FIX_KEY, false)) {
            if (!preferences.getBoolean("byedpi_enable_cmd_settings", false)) {
                editor
                    .putString("byedpi_desync_method", "disorder")
                    .putString("byedpi_split_position", "1")
                    .putBoolean("byedpi_tlsrec_enabled", true)
                    .putString("byedpi_tlsrec_position", "1")
                    .putBoolean("byedpi_tlsrec_at_sni", true)
                Log.i(TAG, "Enabled mobile TLS desync profile: disorder + TLS record split")
            }
            editor.putBoolean(MOBILE_TLS_DESYNC_FIX_KEY, true)
            changed = true
        }
        if (changed) editor.apply()
    }

    private fun stopTun2Socks(closeInterface: Boolean = true) {
        Log.i(TAG, "Stopping tun2socks")

        if (tunFd == null) {
            return
        }
        if (!TProxyService.TProxyStopService()) {
            Log.w(TAG, "Tun2Socks worker reported a stop failure")
        }

        runCatching { File(cacheDir, TUN2SOCKS_CONFIG_FILE).delete() }

        if (closeInterface) {
            runCatching { tunFd?.close() }
            tunFd = null
        }

        Log.i(TAG, "Tun2socks stopped")
    }

    private fun getByeDpiPreferences(): ByeDpiProxyPreferences =
        ByeDpiProxyPreferences.fromSharedPreferences(getPreferences())

    private fun updateStatus(newStatus: ServiceStatus) {
        Log.d(TAG, "VPN status changed from $status to $newStatus")

        status = newStatus

        setStatus(
            when (newStatus) {
                ServiceStatus.Connected -> AppStatus.Running

                ServiceStatus.Disconnected,
                ServiceStatus.Failed -> AppStatus.Halted
            },
            Mode.VPN,
        )

        val intent = Intent(
            when (newStatus) {
                ServiceStatus.Connected -> STARTED_BROADCAST
                ServiceStatus.Disconnected -> STOPPED_BROADCAST
                ServiceStatus.Failed -> FAILED_BROADCAST
            }
        ).setPackage(packageName)
        intent.putExtra(SENDER, Sender.VPN.ordinal)
        sendBroadcast(intent)
    }

    private fun createNotification(): Notification =
        createConnectionNotification(
            this,
            NOTIFICATION_CHANNEL_ID,
            R.string.notification_title,
            when (selectedTransport) {
                TransportMode.Auto -> R.string.auto_notification_content
                TransportMode.ByeDpi -> R.string.vpn_notification_content
                TransportMode.Warp -> R.string.warp_notification_content
            },
            ByeDpiVpnService::class.java,
        )

    private fun createBuilder(dns: String, ipv6: Boolean, mtu: Int): Builder {
        Log.d(TAG, "DNS: $dns, ipv6=$ipv6, mtu=$mtu")
        val prefs = getPreferences()
        val allowLan = prefs.getBoolean("allow_lan", false)
        val builder = Builder()
        builder.setSession(
            when (selectedTransport) {
                TransportMode.Auto -> "FlowCloud Auto"
                TransportMode.ByeDpi -> "ByeDPI"
                TransportMode.Warp -> "FlowCloud WARP"
            }
        )
        builder.setConfigureIntent(
            PendingIntent.getActivity(
                this,
                0,
                Intent(this, MainActivity::class.java),
                PendingIntent.FLAG_IMMUTABLE,
            )
        )

        builder.addAddress("10.10.10.10", 32)
            .addAddress("fd00::1", 128)
            .setBlocking(false)
            .setMtu(mtu)

        // Always capture IPv6 routes into TUN (even when ipv6_enable=false) so dual-stack
        // IPv6 traffic never leaks directly outside the VPN; when ipv6 is off, flowrouter
        // drops IPv6 and clients fall back cleanly to IPv4 via Happy Eyeballs.
        val dnsList = if (dns.isNotBlank()) listOf(dns) else emptyList()
        val routePlan = VpnRoutePlanner.plan(allowLan = allowLan, includeIpv6 = true, dnsServers = dnsList)
        if (allowLan && Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            builder.addRoute("0.0.0.0", 0)
            builder.addRoute("::", 0)
            (routePlan.excludedV4 + routePlan.excludedV6).forEach { cidr ->
                VpnRoutePlanner.parseNumericAddress(cidr.address)?.let { addr ->
                    builder.excludeRoute(IpPrefix(addr, cidr.prefixLength))
                }
            }
        } else {
            (routePlan.includedV4 + routePlan.includedV6).forEach { cidr ->
                builder.addRoute(cidr.address, cidr.prefixLength)
            }
        }

        builder.setUnderlyingNetworks(underlyingNetwork?.let { arrayOf(it) })

        if (dns.isNotBlank()) {
            builder.addDnsServer(dns)
        }

        // Per-app routing: Include (VPN only selected apps) or Exclude (bypass selected apps).
        val (appMode, packages) = AppBypassRepository(applicationContext).loadActivePackages()
        if (appMode == AppRoutingMode.Include && packages.isNotEmpty()) {
            var added = 0
            packages.forEach { pkg ->
                runCatching {
                    builder.addAllowedApplication(pkg)
                    added++
                }.onFailure { error ->
                    Log.w(TAG, "Cannot include $pkg in VPN", error)
                }
            }
            if (added == 0) {
                // Fail safe: fall back to disallowing only self so VPN still starts.
                builder.addDisallowedApplication(applicationContext.packageName)
            }
        } else {
            builder.addDisallowedApplication(applicationContext.packageName)
            packages.forEach { pkg ->
                runCatching { builder.addDisallowedApplication(pkg) }
                    .onFailure { error ->
                        Log.w(TAG, "Cannot exclude $pkg from VPN", error)
                    }
            }
        }

        return builder
    }
}
