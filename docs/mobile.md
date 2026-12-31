# Mobile

**Status: experimental.** The Android app is tested on an emulator against a fake
gateway. One phone has connected to a real FortiGate with an early build.

## How it works

```mermaid
flowchart LR
    Screens[Expo screens] --> Module[Native module]
    Module --> Service[VPN service]
    Service --> Core[Go core: sign-in, PPP, reconnects]
    Core --> Gateway[VPN gateway]
```

The tunnel runs in the system's VPN service, not in the app's screens, so it
continues while the app is closed. `mobile/core` binds the same native backend the
desktop apps use; there is no openfortivpn on mobile.

- **Reconnects.** The VPN interface stays up while the gateway connection is
  replaced, so apps see a short pause instead of a network change. A new Wi-Fi or
  cellular network replaces the connection at once, and an unreachable gateway is
  tried until it answers or you disconnect.
- **Sign-in after a drop** uses the password you entered, which stays in memory while the
  VPN runs. A rejected password stops at once and is forgotten, and a sign-in the
  gateway never confirms is tried three times at most, so retries cannot lock the
  account. A session that used a code or push approval ends with the drop or network
  change instead: only you can sign it in again.
- **Split DNS.** Listed domains resolve only through the VPN and fail while it
  is reconnecting. Every other name uses the phone's normal DNS and, on Android
  10 and later, keeps automatic Private DNS encryption.
- **All traffic.** Every name resolves through the VPN's DNS servers, unlike on the
  desktop, unless the gateway names none. Devices on the local network are not
  reachable, because Android gives the VPN priority over it; to reach them, enter that
  network as kept outside the VPN. A gateway can limit this mode to its own list of
  networks, and then it behaves like a split tunnel.
- **When the VPN ends** for good, after a rejected password or a lost session that used
  a code, traffic and lookups take the normal network again. The app shows it, and a
  notification does if you allow them. Only Android's own "Block connections without
  VPN" prevents that.

## Android

Requires Android 8.0 or later. A saved password is encrypted with a key in the Android
Keystore, and app data is excluded from backups. Profiles use the native backend; an
imported openfortivpn profile is switched to it.

| Setting | Effect |
| --- | --- |
| Always-on VPN | Connects after a restart, with the profile used last; it needs a saved password, and a code or push approval still needs you |
| Block connections without VPN | Also stops all traffic the VPN does not carry; use it only with full routing |
| Private DNS set to a provider | Bypasses the VPN's resolver, so internal names do not resolve; choose Automatic |

**Connection log** in the app lists times, states, networks and error messages, and on
Android 11 or later why the system last ended the app. It stays on the phone until you
share it, and holds no password, traffic or visited site.

Apps that send DNS over TCP only are not supported for split DNS. IPv6 stays
outside a split tunnel and is blocked when the VPN carries all traffic, because the
gateway connection carries IPv4 only.

## Build and test

Needs Go, [Bun](https://bun.sh), Java 17, and an Android SDK with an NDK.

```sh
scripts/build-mobile-core.sh android
cd mobile
bun install
bun run android
```

Run the core tests with `go test -race ./...` in `mobile/core`. To try the whole app
without a VPN, start the fake gateway, then add a profile for `10.0.2.2`, port
18443, any username, and the password `synthetic` in an emulator:

```sh
cd mobile/core
FORTIX_DEMO_GATEWAY=127.0.0.1:18443 go test -run '^TestDemoGateway$' -v -timeout 0 .
curl -k https://127.0.0.1:18443/demo/drop # cuts the tunnel
```

Signed builds come only from release tags; see [release](release.md#android-signing).
