// SPDX-License-Identifier: Apache-2.0
package io.tunnly.tun.example

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.ResultReceiver
import android.view.WindowInsets
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import io.tunnly.tun.ProfileKind
import io.tunnly.tun.example.ExampleVpnService.Command
import org.json.JSONObject

class HostActivity : Activity() {
    private var profile: JSONObject? = null
    private lateinit var status: TextView
    private lateinit var diagnostics: LinearLayout
    private var nextRequestId = 0L
    private var diagnosticsOwner: DiagnosticsOwner = DiagnosticsOwner.Inactive(Long.MIN_VALUE)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setDecorFitsSystemWindows(false)
        status = TextView(this).apply { text = "Import a profile to connect." }
        val content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setOnApplyWindowInsetsListener { view, insets ->
                val safe = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout())
                view.setPadding(safe.left, safe.top, safe.right, safe.bottom)
                insets
            }
            addView(status)
            addView(Button(context).apply {
                text = "Import, connect, or replace"
                setOnClickListener {
                    startActivityForResult(Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                        addCategory(Intent.CATEGORY_OPENABLE)
                        type = "application/json"
                    }, IMPORT)
                }
            })
            addView(Button(context).apply {
                text = "Disconnect"
                setOnClickListener {
                    status.text = "Disconnect requested."
                    val reply = statusReply()
                    ExampleVpnService.disconnect(this@HostActivity, reply.receiver, reply.requestId)
                }
            })
            diagnostics = LinearLayout(context).apply { orientation = LinearLayout.VERTICAL }
            addView(diagnostics)
        }
        setContentView(ScrollView(this).apply { addView(content) })
    }

    @Deprecated("Activity compatibility API; the sample uses no AndroidX dependencies.")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (resultCode != RESULT_OK) {
            profile = null
            return
        }
        try {
            if (requestCode == IMPORT) {
                val uri = requireNotNull(data?.data)
                val bytes = ByteArray(MAX_PROFILE + 1)
                val size = requireNotNull(contentResolver.openInputStream(uri)).use { input ->
                    var total = 0
                    while (total < bytes.size) {
                        val read = input.read(bytes, total, bytes.size - total)
                        if (read == -1) break
                        total += read
                    }
                    total
                }
                require(size <= MAX_PROFILE)
                profile = JSONObject(bytes.decodeToString(endIndex = size, throwOnInvalidSequence = true))
                val permission = VpnService.prepare(this)
                if (permission != null) {
                    startActivityForResult(permission, VPN_PERMISSION)
                    return
                }
            } else if (requestCode != VPN_PERMISSION) {
                return
            }
            val config = requireNotNull(profile)
            profile = null
            val kind = when (config.getString("kind")) {
                "xray" -> ProfileKind.XRAY
                "awg" -> ProfileKind.AMNEZIA_WG
                else -> error("Unknown profile kind")
            }
            val plan = config.optJSONObject("interfacePlan")
            require(kind != ProfileKind.XRAY || plan != null)
            status.text = "Connection requested."
            val reply = statusReply(config.optJSONObject("diagnostics"))
            ExampleVpnService.connect(
                this,
                kind,
                config.getString("raw"),
                config.optString("assets"),
                plan?.toString(),
                reply.receiver,
                reply.requestId,
            )
        } catch (_: Exception) {
            profile = null
            status.text = "Could not import or start this profile."
        }
    }

    private fun statusReply(candidateDiagnostics: JSONObject? = null): StatusReply {
        val requestId = ++nextRequestId
        return StatusReply(requestId, object : ResultReceiver(mainHandler) {
            override fun onReceiveResult(resultCode: Int, resultData: Bundle?) {
                if (isDestroyed) return
                val message = resultData?.getString(ExampleVpnService.EXTRA_RESULT) ?: return
                val outcome = ExampleVpnService.ProfileResult.fromResultCode(resultCode)
                if (requestId == nextRequestId) status.text = message
                if (outcome == null || resultData.getLong(ExampleVpnService.EXTRA_PROFILE_REQUEST_ID) != requestId) return
                // A newer rejected command must not hide an older successful commit.
                if (requestId <= diagnosticsOwner.requestId) return
                diagnosticsOwner = when (outcome) {
                    ExampleVpnService.ProfileResult.ACTIVE ->
                        DiagnosticsOwner.Active(requestId, candidateDiagnostics)
                    ExampleVpnService.ProfileResult.RETAINED -> diagnosticsOwner
                    ExampleVpnService.ProfileResult.INACTIVE -> DiagnosticsOwner.Inactive(requestId)
                }
                if (outcome != ExampleVpnService.ProfileResult.RETAINED) {
                    showDiagnostics((diagnosticsOwner as? DiagnosticsOwner.Active)?.config)
                }
            }
        })
    }

    private data class StatusReply(val requestId: Long, val receiver: ResultReceiver)

    private sealed interface DiagnosticsOwner {
        val requestId: Long

        data class Active(override val requestId: Long, val config: JSONObject?) : DiagnosticsOwner
        data class Inactive(override val requestId: Long) : DiagnosticsOwner
    }

    private fun showDiagnostics(config: JSONObject?) {
        diagnostics.removeAllViews()
        if (config == null) return
        val url = config.optString("url").takeIf { it.isNotBlank() } ?: return
        val expectedStatus = config.optInt("expectedStatus", 204)
        val state = TextView(this)
        val measurement = TextView(this)
        fun action(label: String, command: Command, output: TextView, name: String = "") {
            diagnostics.addView(Button(this).apply {
                text = label
                setOnClickListener {
                    if (command == Command.PROBE) output.text = "Measuring…"
                    val reply = object : ResultReceiver(mainHandler) {
                        override fun onReceiveResult(resultCode: Int, resultData: Bundle?) {
                            output.text = resultData?.getString(ExampleVpnService.EXTRA_RESULT).orEmpty()
                        }
                    }
                    ExampleVpnService.diagnostics(this@HostActivity, command, url, name, expectedStatus, reply)
                }
            })
        }
        action("Read tunnel state", Command.STATE, state)
        config.optString("balancer").takeIf { it.isNotEmpty() }?.let {
            action("Start automatic selection", Command.START_AUTO, state, it)
            action("Stop automatic selection", Command.STOP_AUTO, state)
        }
        diagnostics.addView(state)
        config.optString("tag").takeIf { it.isNotEmpty() }?.let {
            action("Measure outbound latency", Command.PROBE, measurement, it)
            action("Cancel measurement", Command.CANCEL_PROBE, measurement)
            diagnostics.addView(measurement)
        }
    }

    private companion object {
        val mainHandler = Handler(Looper.getMainLooper())
        const val IMPORT = 1
        const val VPN_PERMISSION = 2
        const val MAX_PROFILE = 128 * 1024
    }
}
