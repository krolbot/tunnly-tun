# Android host example

Build the [standalone AAR](../../android/README.md), then install the debug sample produced in `app/build/outputs/apk/debug/`. On a phone, open **Tunnly Tun example → Import and connect**, pick the JSON file from Files, and accept Android's VPN prompt. Use **Disconnect** to stop. No service credentials are bundled.

The [iOS sample README](../ios/README.md#import-format) describes the shared profile envelope. For Xray, `interfacePlan` is required; AWG uses its profile plan unless supplied with a host override. Do not send profile credentials in `adb` commands or logs.
