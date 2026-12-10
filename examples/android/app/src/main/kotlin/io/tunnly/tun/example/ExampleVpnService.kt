package io.tunnly.tun.example

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.InetAddresses
import android.net.IpPrefix
import android.net.LinkAddress
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.RouteInfo
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.ParcelFileDescriptor
import android.os.ResultReceiver
import io.tunnly.tun.AndroidLink
import io.tunnly.tun.LatencyProbe
import io.tunnly.tun.ProfileKind
import io.tunnly.tun.ProfileReplacementOutcome
import io.tunnly.tun.ProfileReplacementResult
import io.tunnly.tun.TunnlyTun
import io.tunnly.tun.TunnelException
import io.tunnly.tun.TunnelNetworkPlan
import io.tunnly.tun.TunnelSession
import java.net.InetAddress
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import org.json.JSONArray
import org.json.JSONObject

/** Minimal host: the system TUN remains owned by this VpnService. */
class ExampleVpnService : VpnService() {
    private val worker: ExecutorService = Executors.newSingleThreadExecutor()
    private val connectivity by lazy { getSystemService(ConnectivityManager::class.java) }
    private var nativeSession: TunnelSession? = null
    private var probe: LatencyProbe? = null
    private var tun: ParcelFileDescriptor? = null
    private var activePlan: TunnelNetworkPlan? = null
    private var physicalNetwork: Network? = null
    private var physicalLink: PhysicalLink? = null
    private val availableNetworks = linkedMapOf<Network, PhysicalLink>()
    private var epoch = 0L
    private var profileReplacementPending = false

    private val networkCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) = enqueue {
            if (network != physicalNetwork && network !in availableNetworks) return@enqueue
            useNetwork(selectNetwork())
        }

        override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) =
            enqueue {
                availableNetworks[network] = PhysicalLink.from(linkProperties)
                useNetwork(selectNetwork())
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
                val request = ConnectRequest.from(intent)
                enqueue {
                    when {
                        request != null -> startOrReplace(request, startId, intent)
                        else -> {
                            intent.report("CONFIG_INVALID")
                            if (nativeSession == null) finishService(startId)
                        }
                    }
                }
            }
            ACTION_STOP -> enqueue {
                if (tryCloseSession { intent.report(it) }) {
                    intent.reportProfile("Disconnected.", ProfileResult.INACTIVE)
                    finishService(startId)
                }
            }
            ACTION_DIAGNOSTICS -> enqueue { diagnostics(intent, startId) }
        }
        return START_NOT_STICKY
    }

    override fun onRevoke() {
        enqueue {
            if (tryCloseSession()) stopSelf()
        }
    }

    override fun onDestroy() {
        connectivity.unregisterNetworkCallback(networkCallback)
        enqueue { tryCloseSession() }
        worker.shutdown()
        super.onDestroy()
    }

    private fun start(request: ConnectRequest, startId: Int, intent: Intent) {
        if (!tryCloseSession { intent.report(it) }) return
        try {
            val profile = TunnlyTun.prepare(request.kind, request.rawProfile, request.assets)
            val plan = if (request.kind == ProfileKind.AMNEZIA_WG) {
                VpnPlan.from(profile.networkPlan, defaultMtu = DEFAULT_AWG_MTU)
            } else {
                VpnPlan.parse(requireNotNull(request.interfacePlanJson))
            }
            val network = selectNetwork()
            physicalNetwork = network
            physicalLink = linkFor(network)
            val descriptor = establish(plan, network)
            tun = descriptor
            nativeSession = TunnlyTun.start(profile, descriptor, plan.mtu, network?.let { AndroidLink(this, it) })
            activePlan = plan.effectivePlan
            intent.reportProfile("Profile accepted.", ProfileResult.ACTIVE)
        } catch (error: Exception) {
            if (tryCloseSession { intent.report(it) }) {
                intent.reportProfile(
                    (error as? TunnelException)?.code?.name ?: "Could not apply VPN settings.",
                    ProfileResult.INACTIVE,
                )
                finishService(startId)
            }
        }
    }

    private fun startOrReplace(request: ConnectRequest, startId: Int, intent: Intent) {
        if (profileReplacementPending) {
            intent.reportProfile("Profile replacement in progress", ProfileResult.RETAINED)
            return
        }
        if (nativeSession == null) {
            start(request, startId, intent)
            return
        }
        val installedPlan = activePlan ?: run {
            intent.reportProfile("CONFIG_INVALID", ProfileResult.RETAINED)
            return
        }
        try {
            val candidate = TunnlyTun.prepare(request.kind, request.rawProfile, request.assets)
            val candidatePlan = planFor(request.kind, candidate.networkPlan, request.interfacePlanJson)
            if (candidatePlan != installedPlan) {
                intent.reportProfile("NETWORK_PLAN_CHANGE_REQUIRED", ProfileResult.RETAINED)
                return
            }
            val session = requireNotNull(nativeSession)
            val replacement = session.replaceProfile(candidate, installedPlan, candidatePlan)
            profileReplacementPending = true
            try {
                Thread({ awaitReplacement(replacement, session, intent) }, "tunnly-example-replace").start()
            } catch (error: Exception) {
                profileReplacementPending = false
                throw error
            }
        } catch (error: Exception) {
            intent.reportProfile(
                (error as? TunnelException)?.code?.name ?: "Could not replace this profile.",
                ProfileResult.RETAINED,
            )
        }
    }

    private fun awaitReplacement(
        replacement: io.tunnly.tun.ProfileReplacement,
        session: TunnelSession,
        intent: Intent,
    ) {
        while (true) {
            try {
                val result = replacement.awaitResult()
                enqueue {
                    if (nativeSession !== session) return@enqueue
                    profileReplacementPending = false
                    when (result.outcome) {
                        ProfileReplacementOutcome.COMMITTED -> {
                            intent.reportProfile(result.message(), ProfileResult.ACTIVE)
                        }
                        ProfileReplacementOutcome.ROLLED_BACK ->
                            intent.reportProfile(result.message(), ProfileResult.RETAINED)
                        else -> {
                            intent.reportProfile(result.message(), ProfileResult.INACTIVE)
                        }
                    }
                }
                return
            } catch (error: TunnelException) {
                if (error.code == io.tunnly.tun.TunnelErrorCode.TIMEOUT) continue
                enqueue {
                    if (nativeSession !== session) return@enqueue
                    profileReplacementPending = false
                    intent.reportProfile(error.code.name, ProfileResult.RETAINED)
                }
                return
            } catch (_: Exception) {
                enqueue {
                    if (nativeSession !== session) return@enqueue
                    profileReplacementPending = false
                    intent.reportProfile("BRIDGE_FAILURE", ProfileResult.RETAINED)
                }
                return
            }
        }
    }

    private fun useNetwork(network: Network?) {
        val link = linkFor(network)
        if (network == physicalNetwork && link == physicalLink) return
        val session = nativeSession
        try {
            session?.updateNetwork(++epoch, network?.let { AndroidLink(this, it) })
        } catch (error: TunnelException) {
            android.util.Log.w(CHANNEL_ID, error.code.name)
            return
        }
        val networkChanged = network != physicalNetwork
        physicalNetwork = network
        physicalLink = link
        if (session != null && networkChanged) {
            setUnderlyingNetworks(network?.let { arrayOf(it) } ?: emptyArray())
        }
    }

    private fun linkFor(network: Network?): PhysicalLink? = network?.let {
        availableNetworks[it] ?: connectivity.getLinkProperties(it)?.let(PhysicalLink::from)
    }

    // LinkProperties.equals also sees resolver validation bookkeeping and proxy/portal metadata.
    // DnsResolver owns that validation; only changes to the effective path or DNS policy restart the engine.
    private data class PhysicalLink(
        val interfaceName: String?,
        val addresses: Set<LinkAddress>,
        val routes: Set<RouteInfo>,
        val mtu: Int,
        val nat64Prefix: IpPrefix?,
        val dnsServers: List<InetAddress>,
        val searchDomains: String?,
        val privateDnsActive: Boolean,
        val privateDnsServerName: String?,
    ) {
        companion object {
            fun from(link: LinkProperties) = PhysicalLink(
                interfaceName = link.interfaceName,
                addresses = link.linkAddresses.toSet(),
                routes = link.routes.toSet(),
                mtu = link.mtu,
                nat64Prefix = link.nat64Prefix,
                dnsServers = link.dnsServers.toList(),
                searchDomains = link.domains,
                privateDnsActive = link.isPrivateDnsActive,
                privateDnsServerName = link.privateDnsServerName,
            )
        }
    }

    private fun tryCloseSession(report: (String) -> Unit = {}): Boolean {
        probe?.cancel()
        probe = null
        try {
            nativeSession?.stop(STOP_TIMEOUT_MS)
        } catch (error: TunnelException) {
            android.util.Log.w(CHANNEL_ID, error.code.name)
            report(error.code.name)
            return false
        }
        nativeSession = null
        activePlan = null
        profileReplacementPending = false
        tun?.let { descriptor ->
            tun = null
            runCatching { descriptor.close() }
            setUnderlyingNetworks(null)
        }
        return true
    }

    private fun finishService(startId: Int) {
        if (stopSelfResult(startId)) stopForeground(STOP_FOREGROUND_REMOVE)
    }

    @Suppress("DEPRECATION") // API 31 and 32 use the original Parcelable accessor.
    private fun Intent.report(message: String, resultCode: Int = 0) {
        getParcelableExtra<ResultReceiver>(EXTRA_REPLY)
            ?.send(resultCode, Bundle().apply { putString(EXTRA_RESULT, message) })
    }

    @Suppress("DEPRECATION") // API 31 and 32 use the original Parcelable accessor.
    private fun Intent.reportProfile(message: String, outcome: ProfileResult) {
        getParcelableExtra<ResultReceiver>(EXTRA_REPLY)
            ?.send(outcome.resultCode, Bundle().apply {
                putString(EXTRA_RESULT, message)
                putLong(EXTRA_PROFILE_REQUEST_ID, this@reportProfile.getLongExtra(EXTRA_PROFILE_REQUEST_ID, 0L))
            })
    }

    @Suppress("DEPRECATION") // API 31 and 32 use the original Parcelable accessor.
    private fun diagnostics(intent: Intent, startId: Int) {
        val reply: ResultReceiver? = intent.getParcelableExtra(EXTRA_REPLY)
        fun report(message: String) = reply?.send(0, Bundle().apply { putString(EXTRA_RESULT, message) })
        if (profileReplacementPending && intent.getStringExtra(EXTRA_COMMAND) != Command.STATE.name) {
            report("Profile replacement in progress")
            return
        }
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

    private fun establish(plan: VpnPlan, network: Network?): ParcelFileDescriptor {
        val builder = Builder().setSession("Tunnly tunnel").setMtu(plan.mtu).setBlocking(false)
        builder.setUnderlyingNetworks(network?.let { arrayOf(it) } ?: emptyArray())
        plan.addresses.forEach { builder.addAddress(it.address, it.prefixLength) }
        plan.routes.forEach { builder.addRoute(it.address, it.prefixLength) }
        plan.dnsServers.forEach(builder::addDnsServer)
        plan.searchDomains.forEach(builder::addSearchDomain)
        return checkNotNull(builder.establish()) { "VpnService.Builder rejected the interface" }
    }

    private fun planFor(kind: ProfileKind, profilePlan: TunnelNetworkPlan, interfacePlanJson: String?): TunnelNetworkPlan =
        if (kind == ProfileKind.AMNEZIA_WG) {
            VpnPlan.from(profilePlan, defaultMtu = DEFAULT_AWG_MTU).effectivePlan
        } else {
            VpnPlan.parse(requireNotNull(interfacePlanJson)).effectivePlan
        }

    private fun selectNetwork(excluding: Network? = null): Network? {
        var fallback: Network? = null
        val candidates = sequenceOf(connectivity.activeNetwork, physicalNetwork).filterNotNull() + availableNetworks.keys.asSequence()
        for (network in candidates.distinct()) {
            if (network == excluding) continue
            val capabilities = connectivity.getNetworkCapabilities(network) ?: continue
            if (!capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) ||
                !capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue
            if (capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) return network
            if (fallback == null) fallback = network
        }
        return fallback
    }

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

    private data class Cidr(val address: String, val prefixLength: Int, val bits: Int) {
        companion object {
            fun parse(value: String): Cidr {
                val parts = value.split('/', limit = 2)
                require(parts.size == 2 && parts[0].isNotBlank()) { "CIDR is required" }
                val address = InetAddresses.parseNumericAddress(parts[0])
                val prefixLength = parts[1].toIntOrNull() ?: error("CIDR prefix is invalid")
                val bits = address.address.size * 8
                require(prefixLength in 0..bits) { "CIDR prefix is invalid" }
                return Cidr(parts[0], prefixLength, bits)
            }
        }
    }

    private data class VpnPlan(
        val addresses: List<Cidr>,
        val routes: List<Cidr>,
        val dnsServers: List<String>,
        val searchDomains: List<String>,
        val mtu: Int,
        val effectivePlan: TunnelNetworkPlan,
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

            fun from(plan: TunnelNetworkPlan, defaultMtu: Int = 0): VpnPlan {
                val addresses = plan.addresses.map(Cidr::parse)
                require(addresses.isNotEmpty()) { "At least one interface address is required" }
                val families = addresses.map(Cidr::bits).toSet()
                val routes = plan.routes.map(Cidr::parse)
                require(routes.isNotEmpty() && routes.all { it.bits in families }) { "Invalid route family" }
                val dns = plan.dns.onEach {
                    require(InetAddresses.parseNumericAddress(it).address.size * 8 in families) { "Invalid DNS family" }
                }
                val mtu = if (plan.mtu == 0) defaultMtu else plan.mtu
                val minimum = if (128 in families) 1280 else 576
                require(mtu in minimum..65_535) { "MTU is invalid for this interface" }
                return VpnPlan(
                    addresses = addresses,
                    routes = routes,
                    dnsServers = dns,
                    searchDomains = plan.searchDomains,
                    mtu = mtu,
                    effectivePlan = TunnelNetworkPlan(
                        addresses = plan.addresses,
                        routes = plan.routes,
                        dns = plan.dns,
                        searchDomains = plan.searchDomains,
                        mtu = mtu,
                    ),
                )
            }

            private fun JSONObject.strings(name: String): List<String> {
                val values: JSONArray = optJSONArray(name) ?: JSONArray()
                return List(values.length()) { index -> values.getString(index) }
            }
        }
    }

    internal enum class Command { STATE, START_AUTO, STOP_AUTO, PROBE, CANCEL_PROBE }

    internal enum class ProfileResult(val resultCode: Int) {
        ACTIVE(2), RETAINED(3), INACTIVE(4);

        companion object {
            fun fromResultCode(resultCode: Int): ProfileResult? = entries.firstOrNull { it.resultCode == resultCode }
        }
    }

    private fun ProfileReplacementResult.message(): String = when (outcome) {
        ProfileReplacementOutcome.COMMITTED -> "Profile replaced."
        ProfileReplacementOutcome.ROLLED_BACK -> "Replacement rolled back; current profile kept${candidateError?.let { ": ${it.name}" }.orEmpty()}"
        else -> listOfNotNull("Replacement $outcome", candidateError?.name, error?.name).joinToString(" · ")
    }

    companion object {
        private const val ACTION_CONNECT = "io.tunnly.tun.example.CONNECT"
        private const val ACTION_STOP = "io.tunnly.tun.example.STOP"
        private const val ACTION_DIAGNOSTICS = "io.tunnly.tun.example.DIAGNOSTICS"
        private const val CHANNEL_ID = "tunnly-tunnel"
        private const val NOTIFICATION_ID = 1
        private const val STOP_TIMEOUT_MS = 5_000L
        private const val DEFAULT_AWG_MTU = 1280
        private const val EXTRA_KIND = "kind"
        private const val EXTRA_PROFILE = "profile"
        private const val EXTRA_ASSETS = "assets"
        private const val EXTRA_INTERFACE_PLAN = "interfacePlan"
        private const val EXTRA_REPLY = "reply"
        internal const val EXTRA_RESULT = "result"
        internal const val EXTRA_PROFILE_REQUEST_ID = "profileRequestId"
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
            reply: ResultReceiver? = null,
            requestId: Long = 0L,
        ) {
            val intent = Intent(context, ExampleVpnService::class.java).apply {
                action = ACTION_CONNECT
                putExtra(EXTRA_KIND, kind.name)
                putExtra(EXTRA_PROFILE, rawProfile)
                putExtra(EXTRA_ASSETS, assets)
                putExtra(EXTRA_INTERFACE_PLAN, interfacePlanJson)
                putExtra(EXTRA_REPLY, reply)
                putExtra(EXTRA_PROFILE_REQUEST_ID, requestId)
            }
            context.startForegroundService(intent)
        }

        fun disconnect(context: Context, reply: ResultReceiver, requestId: Long = 0L) {
            context.startService(Intent(context, ExampleVpnService::class.java).apply {
                action = ACTION_STOP
                putExtra(EXTRA_REPLY, reply)
                putExtra(EXTRA_PROFILE_REQUEST_ID, requestId)
            })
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
