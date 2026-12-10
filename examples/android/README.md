# Android host example

Build the [standalone AAR](../../android/README.md), then install the debug sample produced in `app/build/outputs/apk/debug/`. On a phone, open **Tunnly Tun example → Import, connect, or replace**, pick the JSON file from Files, and accept Android's VPN prompt. Importing another Xray or AWG profile with the same effective interface plan replaces the engine on the existing VPN interface. A different plan reports `NETWORK_PLAN_CHANGE_REQUIRED` and keeps the current profile. A failed replacement that rolls back also keeps the current profile. Use **Disconnect** to stop. No service credentials are bundled.

The [iOS sample README](../ios/README.md#import-format) describes the shared profile envelope. For Xray, `interfacePlan` is required. AWG uses its profile plan; if `MTU` is omitted, the sample uses 1280 for the system interface and the engine. A route or DNS server whose IP family has no tunnel address is rejected. Do not send profile credentials in `adb` commands or logs.

If Disconnect reports `STOP_UNCONFIRMED`, the sample keeps the current session instead of closing its TUN or replacing it. Retry Disconnect to check whether cleanup has completed.

If you connect before a physical network is available, the sample waits offline on the same TUN. It prefers networks Android has validated, but can still use an unvalidated network when there is no validated option. On the selected network, changes to routes, addresses, or DNS policy restart the engine on the existing TUN. Changes limited to Private DNS endpoint validation do not restart it; Android's network-scoped resolver handles them.

To exercise the Kotlin SDK's probe and automatic selection on a running Xray session, add this optional top-level field to the envelope. Use your own HTTPS control URL and the exact names from the Xray profile:

```json
"diagnostics": {"url":"https://probe.example.test/", "expectedStatus":204, "tag":"out-b", "balancer":"main"}
```

Read tunnel state to see the engine generation and selected outbound. Starting automatic selection and measuring a specific outbound are independent; cancelling a measurement does not disable automatic selection. The example displays SDK error codes, not profile contents.
