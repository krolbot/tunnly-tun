// SPDX-License-Identifier: Apache-2.0
package io.tunnly.tun

import android.net.DnsResolver
import android.net.Network
import android.net.VpnService
import android.os.CancellationSignal
import android.os.ParcelFileDescriptor
import io.tunnly.tun.nativebridge.mobile.Link
import io.tunnly.tun.nativebridge.mobile.Mobile
import io.tunnly.tun.nativebridge.mobile.Probe
import io.tunnly.tun.nativebridge.mobile.Profile
import io.tunnly.tun.nativebridge.mobile.Session
import org.json.JSONObject
import java.io.IOException
import java.net.InetAddress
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
    PROBE_FAILED, NO_AVAILABLE_CANDIDATE, BRIDGE_FAILURE;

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

data class TunnelState(
    val phase: TunnelPhase,
    val errorCode: TunnelErrorCode?,
    val networkEpoch: Long,
    val engineGeneration: Long,
    val selectedOutbound: String?,
    val autoStatus: String?,
)

class TunnelSession internal constructor(private val native: Session) {
    /** RUNNING means the engine started, not that a remote endpoint is reachable. */
    fun state(): TunnelState = nativeCall {
        val json = JSONObject(native.state())
        val status = json.getString("status")
        TunnelState(
            phase = TunnelPhase.entries.first { it.wireName == status },
            errorCode = json.optString("error").takeIf { it.isNotEmpty() }?.let { TunnelErrorCode.decode(it) },
            networkEpoch = json.getLong("networkEpoch"),
            engineGeneration = json.getLong("engineGeneration"),
            selectedOutbound = json.optString("selectedOutbound").ifEmpty { null },
            autoStatus = json.optString("autoStatus").ifEmpty { null },
        )
    }

    /** Pass null when no physical network is available. Epochs must increase. */
    fun updateNetwork(epoch: Long, link: AndroidLink?) {
        nativeCall { native.updateNetwork(epoch, link?.native) }
    }

    fun probe(tag: String, url: String, expectedStatus: Int = 204, timeoutMs: Long = 3_000): LatencyProbe =
        nativeCall { LatencyProbe(native.newProbe(tag, url, expectedStatus.toLong(), timeoutMs)) }

    fun startAuto(balancer: String, url: String, expectedStatus: Int = 204) {
        nativeCall { native.startAuto(balancer, url, expectedStatus.toLong()) }
    }

    fun stopAuto() { nativeCall { native.stopAuto() } }

    /** Blocks until native shutdown is confirmed or the deadline expires. Call off the main thread. */
    fun stop(timeoutMs: Long = 5_000) { nativeCall { native.stop(timeoutMs) } }
}

class LatencyProbe internal constructor(private val native: Probe) {
    fun cancel() { native.cancel() }

    /** Waits for the bounded probe on the caller's thread; result is in milliseconds. */
    fun awaitLatencyMs(): Long = nativeCall { native.awaitResult().latencyMs }
}

/** Protection, socket binding, and DNS for a single physical [Network]. */
class AndroidLink(vpnService: VpnService, network: Network) {
    internal val native: Link = object : Link {
        override fun protect(fd: Long): Boolean {
            if (fd !in 0..Int.MAX_VALUE.toLong()) return false
            val socket = fd.toInt()
            return try {
                if (!vpnService.protect(socket)) return false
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
}

object TunnlyTun {
    @JvmStatic
    fun prepare(kind: ProfileKind, raw: String, assets: String = ""): TunnelProfile =
        nativeCall { TunnelProfile(Mobile.prepare(kind.wireName, raw, assets)) }

    /** Starts on a duplicate of [tun]. Pass null for [link] to wait offline for a network update. */
    @JvmStatic
    fun start(profile: TunnelProfile, tun: ParcelFileDescriptor, mtu: Int, link: AndroidLink?): TunnelSession =
        nativeCall { TunnelSession(Mobile.startFD(profile.native, tun.fd.toLong(), mtu.toLong(), link?.native)) }
}
