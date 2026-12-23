// SPDX-License-Identifier: Apache-2.0
package io.tunnly.tun

import android.net.ConnectivityManager
import android.net.DnsResolver
import android.net.Network
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.CancellationSignal
import android.os.ParcelFileDescriptor
import android.system.OsConstants
import io.tunnly.tun.nativebridge.mobile.Link
import io.tunnly.tun.nativebridge.mobile.Mobile
import io.tunnly.tun.nativebridge.mobile.Probe
import io.tunnly.tun.nativebridge.mobile.Profile
import io.tunnly.tun.nativebridge.mobile.Replacement
import io.tunnly.tun.nativebridge.mobile.Session
import io.tunnly.tun.nativebridge.mobile.Diagnostics as NativeDiagnostics
import org.json.JSONArray
import org.json.JSONObject
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

/** Profile formats accepted by the native runtime. */
enum class ProfileKind(internal val wireName: String) {
    XRAY("xray"),
    AMNEZIA_WG("awg"),
}

data class TunnelNetworkPlan(
    val addresses: List<String>,
    val routes: List<String>,
    val dns: List<String>,
    val searchDomains: List<String>,
    val mtu: Int,
) {
    internal fun encode(): String = JSONObject()
        .put("addresses", JSONArray(addresses))
        .put("routes", JSONArray(routes))
        .put("dns", JSONArray(dns))
        .put("searchDomains", JSONArray(searchDomains))
        .put("mtu", mtu)
        .toString()

    internal companion object {
        fun decode(raw: String): TunnelNetworkPlan {
            val json = JSONObject(raw)
            return TunnelNetworkPlan(
                addresses = json.strings("addresses"),
                routes = json.strings("routes"),
                dns = json.strings("dns"),
                searchDomains = json.strings("searchDomains"),
                mtu = json.getInt("mtu"),
            )
        }

        private fun JSONObject.strings(name: String): List<String> {
            val values = getJSONArray(name)
            return List(values.length(), values::getString)
        }
    }
}

class TunnelProfile internal constructor(internal val native: Profile) {
    /** Xray leaves interface settings to the host; its plan is empty. */
    val networkPlan: TunnelNetworkPlan = TunnelNetworkPlan.decode(native.networkPlanJSON())
}

enum class TunnelPhase(internal val wireName: String) {
    STARTING("starting"),
    RUNNING("running"),
    RECOVERING("recovering"),
    OFFLINE("offline"),
    STOPPING("stopping"),
    STOPPED("stopped"),
    FAILED("failed"),
}

enum class TunnelErrorCode {
    CONFIG_INVALID, ENGINE_START_FAILED, PACKET_IO_FAILED, UNSUPPORTED, UNDERLAY_FAILED,
    BUSY, STOPPED, STOP_UNCONFIRMED, NETWORK_UNAVAILABLE, TIMEOUT, CANCELLED,
    PROBE_FAILED, NO_AVAILABLE_CANDIDATE, NETWORK_PLAN_CHANGE_REQUIRED, BRIDGE_FAILURE;

    internal companion object {
        fun decode(raw: String?): TunnelErrorCode = entries.firstOrNull { it.name == raw } ?: BRIDGE_FAILURE
    }
}

class TunnelException internal constructor(val code: TunnelErrorCode) : IOException(code.name)

private inline fun <T> nativeCall(block: () -> T): T = try {
    block()
} catch (error: Exception) {
    throw TunnelException(TunnelErrorCode.decode(error.message))
}

/** Core packet boundary counts, not confirmation of delivery to a remote endpoint. */
data class TunnelTraffic(
    val fromTunPackets: Long,
    val fromTunBytes: Long,
    val toTunPackets: Long,
    val toTunBytes: Long,
    val queueDrops: Long,
)

data class TunnelState(
    val phase: TunnelPhase,
    val errorCode: TunnelErrorCode?,
    val networkEpoch: Long,
    val engineGeneration: Long,
    val selectedOutbound: String?,
    val autoStatus: String?,
    val replacingProfile: Boolean,
    val traffic: TunnelTraffic,
)

data class TunnelAutoResult(
    val outcome: String,
    val selectedOutbound: String?,
    val networkEpoch: Long,
    val engineGeneration: Long,
    val selectionGeneration: Long,
    val pinReleased: Boolean,
)

class TunnelSession internal constructor(private val native: Session) {
    /** RUNNING means the engine started, not that a remote endpoint is reachable. */
    fun state(): TunnelState = nativeCall {
        val json = JSONObject(native.state())
        val status = json.getString("status")
        val traffic = json.getJSONObject("traffic")
        TunnelState(
            phase = TunnelPhase.entries.first { it.wireName == status },
            errorCode = json.optString("error").takeIf { it.isNotEmpty() }?.let { TunnelErrorCode.decode(it) },
            networkEpoch = json.getLong("networkEpoch"),
            engineGeneration = json.getLong("engineGeneration"),
            selectedOutbound = json.optString("selectedOutbound").ifEmpty { null },
            autoStatus = json.optString("autoStatus").ifEmpty { null },
            replacingProfile = json.getBoolean("replacingProfile"),
            traffic = TunnelTraffic(
                fromTunPackets = traffic.getLong("fromTunPackets"),
                fromTunBytes = traffic.getLong("fromTunBytes"),
                toTunPackets = traffic.getLong("toTunPackets"),
                toTunBytes = traffic.getLong("toTunBytes"),
                queueDrops = traffic.getLong("queueDrops"),
            ),
        )
    }

    /** Changes engines on the current TUN. Plans must describe the actual installed and proposed settings. */
    fun replaceProfile(
        profile: TunnelProfile,
        installedPlan: TunnelNetworkPlan,
        desiredPlan: TunnelNetworkPlan,
    ): ProfileReplacement = nativeCall {
        ProfileReplacement(native.replaceProfile(profile.native, installedPlan.encode(), desiredPlan.encode()))
    }

    /** Pass null when no physical network is available. Epochs must increase. */
    fun updateNetwork(epoch: Long, link: AndroidLink?) {
        nativeCall { native.updateNetwork(epoch, link?.native) }
    }

    fun probe(tag: String, url: String, expectedStatus: Int = 204, timeoutMs: Long = 3_000): LatencyProbe =
        nativeCall { LatencyProbe(native.newProbe(tag, url, expectedStatus.toLong(), timeoutMs)) }

    /** Retains the session's diagnostics after stop; never writes or uploads them. */
    val diagnostics: TunnelDiagnostics = TunnelDiagnostics(native.diagnostics())

    fun startAuto(balancer: String, url: String, expectedStatus: Int = 204) {
        nativeCall { native.startAuto(balancer, url, expectedStatus.toLong()) }
    }

    fun stopAuto() { nativeCall { native.stopAuto() } }

    /** Call on a worker; remainingMs is the SDK window already allocated from the host's monotonic deadline. */
    fun signalAuto(epoch: Long, remainingMs: Long): TunnelAutoResult = nativeCall {
        val result = native.signalAuto(epoch, remainingMs)
        TunnelAutoResult(result.outcome, result.selectedOutbound.ifEmpty { null },
            result.networkEpoch, result.engineGeneration, result.selectionGeneration, result.pinReleased)
    }

    /** One bounded retry after an address-level 204 did not restore the system TUN; pass a fresh allocated window. */
    fun signalAutoTunFailed(selection: TunnelAutoResult, remainingMs: Long): TunnelAutoResult = nativeCall {
        val result = native.signalAutoTunFailed(
            selection.networkEpoch, selection.engineGeneration, selection.selectionGeneration, remainingMs,
        )
        TunnelAutoResult(result.outcome, result.selectedOutbound.ifEmpty { null },
            result.networkEpoch, result.engineGeneration, result.selectionGeneration, result.pinReleased)
    }

    fun stopAutoForSelection(epoch: Long, generation: Long, selectionGeneration: Long) {
        nativeCall { native.stopAutoForSelection(epoch, generation, selectionGeneration) }
    }

    /** Pins an outbound in the expected generation, or clears the pin with an empty tag. */
    fun setBalancerOverride(balancer: String, outboundTag: String, expectedGeneration: Long) {
        nativeCall { native.setBalancerOverride(balancer, outboundTag, expectedGeneration) }
    }

    /** Blocks until native shutdown is confirmed or the deadline expires. Call off the main thread. */
    fun stop(timeoutMs: Long = 5_000) { nativeCall { native.stop(timeoutMs) } }
}

enum class ProfileReplacementOutcome(internal val wireName: String) {
    COMMITTED("committed"), ROLLED_BACK("rolledBack"), ROLLBACK_FAILED("rollbackFailed"),
    CANCELLED("cancelled"), STOP_UNCONFIRMED("stopUnconfirmed"),
}

data class ProfileReplacementResult(
    val outcome: ProfileReplacementOutcome,
    val candidateError: TunnelErrorCode?,
    val error: TunnelErrorCode?,
    val networkEpoch: Long,
    val engineGeneration: Long,
)

class ProfileReplacement internal constructor(private val native: Replacement) {
    /** Call off the main and lifecycle threads. TIMEOUT stops only this wait, not the operation. */
    fun awaitResult(timeoutMs: Long = 5_000): ProfileReplacementResult = nativeCall {
        val result = native.awaitResult(timeoutMs)
        ProfileReplacementResult(
            outcome = ProfileReplacementOutcome.entries.first { it.wireName == result.outcome },
            candidateError = result.candidateError.ifEmpty { null }?.let { TunnelErrorCode.decode(it) },
            error = result.errorCode.ifEmpty { null }?.let { TunnelErrorCode.decode(it) },
            networkEpoch = result.networkEpoch,
            engineGeneration = result.engineGeneration,
        )
    }
}

class LatencyProbe internal constructor(private val native: Probe) {
    fun cancel() { native.cancel() }

    /** Waits for the bounded probe on the caller's thread; result is in milliseconds. */
    fun awaitLatencyMs(): Long = nativeCall { native.awaitResult().latencyMs }
}

enum class DiagnosticLogLevel(internal val wireName: String) {
    OFF("off"), ERROR("error"), WARNING("warning"), INFO("info"), DEBUG("debug"),
}

class TunnelDiagnostics internal constructor(private val native: NativeDiagnostics) {
    fun setLogLevel(level: DiagnosticLogLevel) { nativeCall { native.setLogLevel(level.wireName) } }

    /** Zero disables the corresponding capture. Capture is scoped to the current engine. */
    fun configureCapture(maxFlows: Int = 0, maxPackets: Int = 0, snapLength: Int = 0) {
        nativeCall { native.configureCapture(maxFlows.toLong(), maxPackets.toLong(), snapLength.toLong()) }
    }

    /** Enables flow-only capture with best-effort UID attribution by the active VPN. */
    fun configureAppCapture(maxFlows: Int, service: VpnService) {
        val connectivity = service.getSystemService(ConnectivityManager::class.java)
        nativeCall {
            native.configureAppCapture(maxFlows.toLong()) lookup@{ network, local, localPort, remote, remotePort ->
                val protocol = when (network) {
                    "tcp" -> OsConstants.IPPROTO_TCP
                    "udp" -> OsConstants.IPPROTO_UDP
                    else -> return@lookup -1L
                }
                try {
                    connectivity?.getConnectionOwnerUid(
                        protocol,
                        InetSocketAddress(InetAddress.getByAddress(local), localPort.toInt()),
                        InetSocketAddress(InetAddress.getByAddress(remote), remotePort.toInt()),
                    )?.toLong() ?: -1L
                } catch (_: Exception) {
                    -1L
                }
            }
        }
    }

    /** Both JSON views may contain sensitive local observations. */
    fun snapshotJson(): String = native.snapshotJSON()
    fun readEventsJson(after: Long = 0, limit: Int = 128): String =
        nativeCall { native.readEventsJSON(after, limit.toLong()) }

    fun closeFlow(generation: Long, id: Long): Boolean = native.closeFlow(generation, id)

    /** Returns a complete PCAPNG section, or empty bytes if nothing is pending. */
    fun drainPcapng(generation: Long, maxPackets: Int = 256): ByteArray =
        nativeCall { native.drainPCAPNG(generation, maxPackets.toLong()).data ?: ByteArray(0) }
}

/** Socket binding and DNS for a single physical [Network]. */
class AndroidLink private constructor(network: Network, vpnService: VpnService?) {
    constructor(vpnService: VpnService, network: Network) : this(network, vpnService)

    internal val native: Link = object : Link {
        override fun protect(fd: Long): Boolean {
            if (fd !in 0..Int.MAX_VALUE.toLong()) return false
            val socket = fd.toInt()
            return try {
                if (vpnService != null && !vpnService.protect(socket)) return false
                ParcelFileDescriptor.fromFd(socket).use { network.bindSocket(it.fileDescriptor) }
                true
            } catch (_: IOException) {
                false
            } catch (_: SecurityException) {
                false
            }
        }

        override fun resolve(host: String): String {
            val cancellation = CancellationSignal()
            val result = CompletableFuture<String>()
            return try {
                DnsResolver.getInstance().query(
                    network, host, DnsResolver.FLAG_EMPTY, { it.run() }, cancellation,
                    object : DnsResolver.Callback<List<InetAddress>> {
                        override fun onAnswer(answer: List<InetAddress>, rcode: Int) {
                            val addresses = if (rcode == 0) answer.mapNotNull { it.hostAddress } else emptyList()
                            result.complete(addresses.joinToString("\n"))
                        }

                        override fun onError(error: DnsResolver.DnsException) {
                            result.complete("")
                        }
                    },
                )
                result.get(2, TimeUnit.SECONDS)
            } catch (_: TimeoutException) {
                ""
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                ""
            } catch (_: SecurityException) {
                ""
            } finally {
                cancellation.cancel()
            }
        }
    }
    companion object {
        internal fun probeOnly(network: Network): AndroidLink = AndroidLink(network, null)
    }
}

object TunnlyTun {
    @JvmStatic
    fun prepare(kind: ProfileKind, raw: String, assets: String = ""): TunnelProfile =
        nativeCall { TunnelProfile(Mobile.prepare(kind.wireName, raw, assets)) }

    /** No VpnService or VPN permission. Requires a non-VPN network and ACCESS_NETWORK_STATE. */
    @JvmStatic
    fun probeOffline(
        profile: TunnelProfile,
        connectivity: ConnectivityManager,
        network: Network,
        url: String,
        outboundTag: String = "",
        destinationIp: String = "",
        expectedStatus: Int = 204,
        timeoutMs: Long = 5_000,
    ): LatencyProbe {
        val link = offlineLink(connectivity, network)
        return nativeCall {
            LatencyProbe(Mobile.newOfflineProbe(
                profile.native, link, outboundTag, url,
                destinationIp, expectedStatus.toLong(), timeoutMs,
            ))
        }
    }

    /** Measures one HTTPS request using the prepared Xray profile's rules, without a VPN. */
    @JvmStatic
    fun probeOfflineRoute(
        profile: TunnelProfile,
        connectivity: ConnectivityManager,
        network: Network,
        url: String,
        expectedStatus: Int = 204,
        timeoutMs: Long = 5_000,
    ): LatencyProbe {
        val link = offlineLink(connectivity, network)
        return nativeCall {
            LatencyProbe(Mobile.newOfflineRouteProbe(profile.native, link, url, expectedStatus.toLong(), timeoutMs))
        }
    }

    private fun offlineLink(connectivity: ConnectivityManager, network: Network): Link {
        val capabilities = connectivity.getNetworkCapabilities(network)
        if (capabilities == null || !capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) ||
            capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
        ) throw TunnelException(TunnelErrorCode.NETWORK_UNAVAILABLE)
        return AndroidLink.probeOnly(network).native
    }

    /** Starts on a duplicate of [tun]. Pass null for [link] to wait offline for a network update. */
    @JvmStatic
    fun start(profile: TunnelProfile, tun: ParcelFileDescriptor, mtu: Int, link: AndroidLink?): TunnelSession =
        nativeCall { TunnelSession(Mobile.startFD(profile.native, tun.fd.toLong(), mtu.toLong(), link?.native)) }
}
