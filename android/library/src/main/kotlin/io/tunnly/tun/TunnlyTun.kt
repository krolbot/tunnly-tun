package io.tunnly.tun

import android.net.Network
import android.net.VpnService
import android.os.ParcelFileDescriptor
import io.tunnly.tun.nativebridge.mobile.Link
import io.tunnly.tun.nativebridge.mobile.Mobile
import io.tunnly.tun.nativebridge.mobile.Profile
import io.tunnly.tun.nativebridge.mobile.Session

typealias TunnelProfile = Profile
typealias TunnelSession = Session

/** Profile formats accepted by the native runtime. */
enum class ProfileKind(internal val wireName: String) {
    XRAY("xray"),
    AMNEZIA_WG("awg"),
}

/**
 * Android implementation of the native physical-network callback.
 *
 * One instance belongs to one [Network] generation: protection, socket binding,
 * and DNS resolution therefore always use the same physical network.
 */
class AndroidLink(
    private val vpnService: VpnService,
    private val network: Network,
) : Link {
    override fun protect(fd: Long): Boolean {
        if (fd !in 0..Int.MAX_VALUE.toLong()) return false
        return try {
            vpnService.protect(fd.toInt()) &&
                ParcelFileDescriptor.fromFd(fd.toInt()).use { descriptor ->
                    network.bindSocket(descriptor.fileDescriptor)
                    true
                }
        } catch (_: Exception) {
            false
        }
    }

    override fun resolve(host: String): String = try {
        network.getAllByName(host)
            .mapNotNull { it.hostAddress }
            .joinToString(separator = "\n")
    } catch (_: Exception) {
        ""
    }
}

/** Android entry points around the generated gomobile API. */
object TunnlyTun {
    /** Parses an Xray JSON or AmneziaWG quick-config profile once. */
    @JvmStatic
    fun prepare(kind: ProfileKind, raw: String, assets: String = ""): TunnelProfile {
        require(raw.isNotBlank()) { "Profile is empty" }
        return Mobile.prepare(kind.wireName, raw, assets)
    }

    /**
     * Starts a session on the host-owned TUN descriptor.
     *
     * The native runtime duplicates [tun]'s descriptor; this facade never detaches
     * or closes the host descriptor.
     */
    @JvmStatic
    fun start(
        profile: TunnelProfile,
        tun: ParcelFileDescriptor,
        mtu: Int,
        link: AndroidLink,
    ): TunnelSession {
        require(tun.fd >= 0) { "TUN descriptor is closed" }
        require(mtu > 0) { "MTU must be positive" }
        return Mobile.startFD(profile, tun.fd.toLong(), mtu.toLong(), link)
    }

    /** Sends the active physical network generation to the Go-owned session. */
    @JvmStatic
    fun updateNetwork(session: TunnelSession, epoch: Long, link: AndroidLink?) {
        require(epoch >= 0) { "Network epoch must not be negative" }
        session.updateNetwork(epoch, link)
    }
}
