// SPDX-License-Identifier: Apache-2.0
package io.tunnly.tun.example

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.view.WindowInsets
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import io.tunnly.tun.ProfileKind
import org.json.JSONObject

class HostActivity : Activity() {
    private var profile: JSONObject? = null
    private lateinit var status: TextView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setDecorFitsSystemWindows(false)
        status = TextView(this).apply { text = "Import a profile to connect." }
        setContentView(LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setOnApplyWindowInsetsListener { view, insets ->
                val safe = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout())
                view.setPadding(safe.left, safe.top, safe.right, safe.bottom)
                insets
            }
            addView(status)
            addView(Button(context).apply {
                text = "Import and connect"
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
                    ExampleVpnService.disconnect(this@HostActivity)
                    status.text = "Disconnect requested."
                }
            })
        })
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
            ExampleVpnService.connect(this, kind, config.getString("raw"), config.optString("assets"), plan?.toString())
            status.text = "Connection requested."
        } catch (_: Exception) {
            profile = null
            status.text = "Could not import or start this profile."
        }
    }

    private companion object {
        const val IMPORT = 1
        const val VPN_PERMISSION = 2
        const val MAX_PROFILE = 128 * 1024
    }
}
