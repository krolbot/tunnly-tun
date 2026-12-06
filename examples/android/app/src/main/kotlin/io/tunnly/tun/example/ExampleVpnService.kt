package io.tunnly.tun.example

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.InetAddresses
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.ParcelFileDescriptor
import android.os.ResultReceiver
import io.tunnly.tun.AndroidLink
import io.tunnly.tun.LatencyProbe
import io.tunnly.tun.ProfileKind
import io.tunnly.tun.TunnlyTun
import io.tunnly.tun.TunnelException
import io.tunnly.tun.TunnelNetworkPlan
import io.tunnly.tun.TunnelSession
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import org.json.JSONArray
import org.json.JSONObject

/** Minimal host: the system TUN remains owned by this VpnService. */
class ExampleVpnService : VpnService() {
    private val worker: ExecutorService = Executors.newSingleThreadExecutor()
    private val connectivity by lazy { getSystemService(ConnectivityManager::class.java) }
    private var nativeSession: TunnelSession? = null
    private var probe: LatencyProbe? = null
    private var tun: ParcelFileDescriptor? = null
    private var physicalNetwork: Network? = null
    private val availableNetworks = linkedMapOf<Network, LinkProperties>()
    private var epoch = 0L

    private val networkCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) =
            enqueue {
                val changed = availableNetworks.put(network, linkProperties) != linkProperties
                val next = selectNetwork()
                if (next != physicalNetwork || (next == network && changed)) useNetwork(next)
            }

        override fun onLost(network: Network) = enqueue {
            availableNetworks.remove(network)
            if (network == physicalNetwork) {
                useNetwork(selectNetwork(excluding = network))
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        connectivity.registerNetworkCallback(
            NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build(),
            networkCallback,
        )
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_CONNECT -> {
                startForeground(NOTIFICATION_ID, notification())
                val request = ConnectRequest.from(intent) ?: run {
                    stopForeground(STOP_FOREGROUND_REMOVE)
                    stopSelf(startId)
                    return START_NOT_STICKY
                }
                enqueue { start(request) }
            }
            ACTION_STOP -> enqueue {
                closeSession()
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf(startId)
            }
            ACTION_DIAGNOSTICS -> enqueue { diagnostics(intent, startId) }
        }
        return START_NOT_STICKY
    }

    override fun onRevoke() {
        enqueue {
            closeSession()
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
        }
    }

    override fun onDestroy() {
        try {
            worker.submit { closeSession() }.get(STOP_TIMEOUT_MS + 1_000, TimeUnit.MILLISECONDS)
        } finally {
            runCatching { connectivity.unregisterNetworkCallback(networkCallback) }
            worker.shutdownNow()
            super.onDestroy()
        }
    }

    private fun start(request: ConnectRequest) {
        closeSession()
        try {
            val profile = TunnlyTun.prepare(request.kind, request.rawProfile, request.assets)
            val plan = request.interfacePlanJson?.let(VpnPlan::parse) ?: VpnPlan.from(profile.networkPlan)
            val network = selectNetwork() ?: error("No physical network")
            physicalNetwork = network
            val descriptor = establish(plan)
            tun = descriptor
            nativeSession = TunnlyTun.start(profile, descriptor, plan.mtu, AndroidLink(this, network))
            setUnderlyingNetworks(arrayOf(network))
        } catch (_: Exception) {
            closeSession()
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
        }
    }

    private fun useNetwork(network: Network?) {
        physicalNetwork = network
        nativeSession?.let { it.updateNetwork(++epoch, network?.let { next -> AndroidLink(this, next) }) }
        setUnderlyingNetworks(network?.let { arrayOf(it) } ?: emptyArray())
    }

    private fun closeSession() {
        probe?.cancel()
        probe = null
        nativeSession?.let { session -> runCatching { session.stop(STOP_TIMEOUT_MS) } }
        nativeSession = null
        tun?.close()
        tun = null
        setUnderlyingNetworks(null)
    }

    @Suppress("DEPRECATION") // API 31 and 32 use the original Parcelable accessor.
    private fun diagnostics(intent: Intent, startId: Int) {
        val reply: ResultReceiver? = intent.getParcelableExtra(EXTRA_REPLY)
        fun report(message: String) = reply?.send(0, Bundle().apply { putString(EXTRA_RESULT, message) })
        val session = nativeSession ?: run {
            report("No tunnel session")
            stopSelf(startId)
            return
        }
        val url = intent.getStringExtra(EXTRA_URL).orEmpty()
        val name = intent.getStringExtra(EXTRA_NAME).orEmpty()
        val status = intent.getIntExtra(EXTRA_STATUS, 204)
        try {
            when (intent.getStringExtra(EXTRA_COMMAND)) {
                Command.STATE.name -> {
                    val state = session.state()
                    report("${state.phase} · network ${state.networkEpoch} · engine ${state.engineGeneration}\n" +
                        "Selected: ${state.selectedOutbound ?: "—"}" +
                        listOfNotNull(state.errorCode?.name, state.autoStatus).joinToString("") { " · $it" })
                }
                Command.START_AUTO.name -> {
                    session.startAuto(name, url, status)
                    report("Automatic selection requested")
                }
                Command.STOP_AUTO.name -> {
                    session.stopAuto()
                    report("Automatic selection stopped")
                }
                Command.CANCEL_PROBE.name -> {
                    probe?.cancel() ?: report("No measurement in progress")
                }
                Command.PROBE.name -> {
                    if (probe != null) {
                        report("Measurement in progress")
                        return
                    }
                    val pending = session.probe(name, url, status, timeoutMs = 10_000)
                    probe = pending
                    Thread({
                        val result = try { "Probe: ${pending.awaitLatencyMs()} ms" }
                        catch (error: TunnelException) { "Probe: ${error.code.name}" }
                        enqueue {
                            if (probe === pending) {
                                probe = null
                                report(result)
                            }
                        }
                    }, "tunnly-example-probe").start()
                }
            }
        } catch (error: TunnelException) {
            report(error.code.name)
        }
    }

    private fun establish(plan: VpnPlan): ParcelFileDescriptor {
        val builder = Builder().setSession("Tunnly tunnel").setMtu(plan.mtu).setBlocking(false)
        plan.addresses.forEach { builder.addAddress(it.address, it.prefixLength) }
        plan.routes.forEach { builder.addRoute(it.address, it.prefixLength) }
        plan.dnsServers.forEach(builder::addDnsServer)
        plan.searchDomains.forEach(builder::addSearchDomain)
        return checkNotNull(builder.establish()) { "VpnService.Builder rejected the interface" }
    }

    private fun selectNetwork(excluding: Network? = null): Network? {
        fun usable(network: Network) = network != excluding && isPhysical(network)
        return connectivity.activeNetwork?.takeIf(::usable) ?: physicalNetwork?.takeIf(::usable)
            ?: availableNetworks.keys.firstOrNull(::usable)
    }

    private fun isPhysical(network: Network): Boolean = connectivity.getNetworkCapabilities(network)
        ?.let { it.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) &&
            it.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) } == true

    private fun enqueue(block: () -> Unit) {
        runCatching { worker.execute(block) }
    }

    private fun notification(): Notification {
        val manager = getSystemService(NotificationManager::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            manager.createNotificationChannel(
                NotificationChannel(CHANNEL_ID, "Tunnly tunnel", NotificationManager.IMPORTANCE_LOW),
            )
        }
        return Notification.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.stat_sys_warning)
            .setContentTitle("Tunnly Tun example")
            .build()
    }

    private data class ConnectRequest(
        val kind: ProfileKind,
        val rawProfile: String,
        val assets: String,
        val interfacePlanJson: String?,
    ) {
        companion object {
            fun from(intent: Intent): ConnectRequest? = runCatching {
                ConnectRequest(
                    kind = ProfileKind.valueOf(requireNotNull(intent.getStringExtra(EXTRA_KIND))),
                    rawProfile = requireNotNull(intent.getStringExtra(EXTRA_PROFILE)),
                    assets = intent.getStringExtra(EXTRA_ASSETS).orEmpty(),
                    interfacePlanJson = intent.getStringExtra(EXTRA_INTERFACE_PLAN),
                )
            }.getOrNull()
        }
    }

    private data class Cidr(val address: String, val prefixLength: Int) {
        companion object {
            fun parse(value: String): Cidr {
                val parts = value.split('/', limit = 2)
                require(parts.size == 2 && parts[0].isNotBlank()) { "CIDR is required" }
                val address = InetAddresses.parseNumericAddress(parts[0])
                val prefixLength = parts[1].toIntOrNull() ?: error("CIDR prefix is invalid")
                require(prefixLength in 0..(address.address.size * 8)) { "CIDR prefix is invalid" }
                return Cidr(parts[0], prefixLength)
            }
        }
    }

    private data class VpnPlan(
        val addresses: List<Cidr>,
        val routes: List<Cidr>,
        val dnsServers: List<String>,
        val searchDomains: List<String>,
        val mtu: Int,
    ) {
        companion object {
            fun parse(raw: String): VpnPlan {
                val json = JSONObject(raw)
                return from(TunnelNetworkPlan(
                    addresses = json.strings("addresses"),
                    routes = json.strings("routes"),
                    dns = json.strings("dns"),
                    searchDomains = json.strings("searchDomains"),
                    mtu = json.getInt("mtu"),
                ))
            }

            fun from(plan: TunnelNetworkPlan): VpnPlan {
                require(plan.mtu in 576..65_535) { "MTU must be between 576 and 65535" }
                return VpnPlan(
                    addresses = plan.addresses.map(Cidr::parse).also {
                        require(it.isNotEmpty()) { "At least one interface address is required" }
                    },
                    routes = plan.routes.map(Cidr::parse).also {
                        require(it.isNotEmpty()) { "At least one route is required" }
                    },
                    dnsServers = plan.dns.onEach { InetAddresses.parseNumericAddress(it) },
                    searchDomains = plan.searchDomains,
                    mtu = plan.mtu,
                )
            }

            private fun JSONObject.strings(name: String): List<String> {
                val values: JSONArray = optJSONArray(name) ?: JSONArray()
                return List(values.length()) { index -> values.getString(index) }
            }
        }
    }

    internal enum class Command { STATE, START_AUTO, STOP_AUTO, PROBE, CANCEL_PROBE }

    companion object {
        private const val ACTION_CONNECT = "io.tunnly.tun.example.CONNECT"
        private const val ACTION_STOP = "io.tunnly.tun.example.STOP"
        private const val ACTION_DIAGNOSTICS = "io.tunnly.tun.example.DIAGNOSTICS"
        private const val CHANNEL_ID = "tunnly-tunnel"
        private const val NOTIFICATION_ID = 1
        private const val STOP_TIMEOUT_MS = 5_000L
        private const val EXTRA_KIND = "kind"
        private const val EXTRA_PROFILE = "profile"
        private const val EXTRA_ASSETS = "assets"
        private const val EXTRA_INTERFACE_PLAN = "interfacePlan"
        private const val EXTRA_REPLY = "reply"
        internal const val EXTRA_RESULT = "result"
        private const val EXTRA_COMMAND = "command"
        private const val EXTRA_URL = "url"
        private const val EXTRA_NAME = "name"
        private const val EXTRA_STATUS = "status"

        fun connect(
            context: Context,
            kind: ProfileKind,
            rawProfile: String,
            assets: String = "",
            interfacePlanJson: String? = null,
        ) {
            val intent = Intent(context, ExampleVpnService::class.java).apply {
                action = ACTION_CONNECT
                putExtra(EXTRA_KIND, kind.name)
                putExtra(EXTRA_PROFILE, rawProfile)
                putExtra(EXTRA_ASSETS, assets)
                putExtra(EXTRA_INTERFACE_PLAN, interfacePlanJson)
            }
            context.startForegroundService(intent)
        }

        fun disconnect(context: Context) {
            context.startService(Intent(context, ExampleVpnService::class.java).setAction(ACTION_STOP))
        }

        internal fun diagnostics(context: Context, command: Command, url: String, name: String, status: Int, reply: ResultReceiver) {
            context.startService(Intent(context, ExampleVpnService::class.java).apply {
                action = ACTION_DIAGNOSTICS
                putExtra(EXTRA_COMMAND, command.name)
                putExtra(EXTRA_URL, url)
                putExtra(EXTRA_NAME, name)
                putExtra(EXTRA_STATUS, status)
                putExtra(EXTRA_REPLY, reply)
            })
        }
    }
}
