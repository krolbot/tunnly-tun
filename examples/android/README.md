# Android host example

Build the [standalone AAR](../../android/README.md), then install the debug sample produced in `app/build/outputs/apk/debug/`. On a phone, open **Tunnly Tun example → Import and connect**, pick the JSON file from Files, and accept Android's VPN prompt. Use **Disconnect** to stop. No service credentials are bundled.

The [iOS sample README](../ios/README.md#import-format) describes the shared profile envelope. For Xray, `interfacePlan` is required; AWG uses its profile plan unless supplied with a host override. Do not send profile credentials in `adb` commands or logs.

To exercise the Kotlin SDK's probe and automatic selection on a running Xray session, add this optional top-level field to the envelope. Use your own HTTPS control URL and the exact names from the Xray profile:

```json
"diagnostics": {"url":"https://probe.example.test/", "expectedStatus":204, "tag":"out-b", "balancer":"main"}
```

Read tunnel state to see the engine generation and selected outbound. Starting automatic selection and measuring a specific outbound are independent; cancelling a measurement does not disable automatic selection. The example displays SDK error codes, not profile contents.
