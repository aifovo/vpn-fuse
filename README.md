<p align="center"><a href="README.md">English</a> | <a href="README.ru.md">Русский</a></p>

# VPN Fuse

VPN Fuse protects your real IP address when the VPN connection drops.

When the VPN disconnects, unprotected traffic goes straight to the network and
external services see your real address. While protection is on, such
connections are blocked until the VPN returns.

The app does not replace a VPN: it keeps traffic from leaving outside it. It is a
local firewall controller for macOS. It owns one `pf` anchor, watches an existing
tunnel and blocks direct egress when that tunnel drops. It does not create a
tunnel.

![VPN Fuse menu in English](docs/screenshots/menu-en.png)

## What it is

- A firewall controller: it owns one `pf` anchor and decides what may leave the
  machine directly.
- A menu bar indicator with one action opposite to the current state.
- A small CLI (`vpnfuse`) for scripting and recovery.

## What it is not

- Not a VPN client, server or subscription: it does not provide access to
  blocked resources, does not change your IP address and does not encrypt
  traffic.
- Not a replacement for a VPN: the tunnel must be created by your own client.
- Not an anonymity tool: it only prevents traffic from leaving outside the
  tunnel while protection is on.

## How it works

While protection is on, outgoing traffic on physical interfaces is limited to:

- tunnel interfaces (`utun*`) and loopback;
- the VPN server address: for a verified connected Network Extension VPN it
  is refreshed automatically; for other clients (Amnezia-style root helpers,
  legacy or unsigned clients) set it manually with `vpnfuse endpoint`;
- the local subnet, DHCP and IPv6 neighbour discovery;
- destinations with a specific split-tunnel route through a physical interface;
- processes running as `root`, which some clients use for their own direct
  routing rules.

Everything else is blocked. IPv4 is dropped; IPv6 is rejected, so applications
fall back to IPv4 immediately instead of waiting for a timeout.

Split-tunnel destinations stay reachable directly when the VPN drops. If you
need the kill switch to cover them too, turn split tunneling off in your VPN
client.

When the VPN drops, macOS can send traffic over the physical interface. With
protection on, ordinary apps lose internet access until the tunnel returns.
The exceptions above let the VPN client reconnect and keep local networking
available. Client helpers running as `root` can still use direct routes.

## Requirements

- macOS 14 or newer.
- Apple Command Line Tools. VPN Fuse uses Python for the network helper and
  the Swift compiler to build the menu bar app.
- Administrator rights for installation.

## Installation

If Command Line Tools are missing, run `xcode-select --install` and wait for
Apple's installer to finish.

For a release, download and unpack `VPNFuse-0.1.1.zip`. If you cloned the
source repository instead, use the checkout folder. Open Terminal in that
folder and run:

```sh
sudo ./install.sh
vpnfuse status
```

On a fresh install, protection starts off. Open **VPN Fuse** from Applications
if it isn't already running (after a reinstall the menu opens manually or at the
next login). Connect your VPN before turning protection on. For a verified
Network Extension VPN the menu can detect the server with **Detect server
automatically**; if detection fails or you use another VPN client, uncheck
**Detect server automatically** and click the **Server: …** row to enter the
VPN server address manually.

The installer places a privileged helper and a launchd job, adds an anchor to a
copy of `/etc/pf.conf` (the system file is not edited) and builds the menu bar
app when `swiftc` is available. It also runs a connectivity check against
`https://example.com` after applying rules.

Uninstall restores the system ruleset and removes everything the installer
added:

```sh
sudo ./install.sh --uninstall
```

## Menu bar

The app shows a shield with a lightning bolt: filled when protection is on,
outlined when it is off, and a shield with an exclamation mark for an error or
unconfirmed apply. From top to bottom the menu contains a prominent status
header, the main action, a hint when needed, the server block, the startup
block, `About VPN Fuse…` and `Quit`.

- The status header shows `Protection off`, `Protection on`, `Protection on —
  VPN not connected`, `Protection armed — server not set`, or `Paused until
  HH:MM`. While paused the action is `Resume protection`; without a server it
  is disabled.
- The `Server: …` row shows the first address and `(+N)` when several addresses
  are stored; the full list is available in the tooltip and VoiceOver. With no
  address it shows `Server not set`; on error it shows `Server: unavailable`.
- `Detect server automatically` toggles automatic endpoint refresh (checked in
  automatic mode). It works only with verified connected Network Extension
  providers (app extensions and system extensions); other clients use a manual
  address. While it is checked, the `Server: …` row is gray and cannot be
  clicked. Uncheck it and the row turns white and opens the server dialog when
  clicked (even when no server is set yet); saving an address switches the mode
  to manual.
- `Start at login` launches the menu at login. `Turn protection on at login`
  takes effect only at the next login, does not arm protection when checked,
  and automatically enables `Start at login`; unchecking `Start at login` also
  clears it. A fresh install has `Start at login` on and `Turn protection on at
  login` off.
- The server dialog accepts an IPv4 address and port with optional `/tcp` or
  `/udp`; validation errors stay in the dialog without losing the typed text.
  If several different servers are saved, replacing them requires confirmation
  and lists the addresses that will be removed.
- `Quit` asks for confirmation when protection is on, paused, unreadable, or
  unknown and explains that protection stays or may stay on; turn it off with
  `sudo vpnfuse off`. While an apply is pending it warns that the apply may
  finish without the menu icon.
- Option-click on the menu bar icon toggles protection (including resuming a
  pause); a normal click opens the menu. The tooltip and VoiceOver describe the
  state and gesture.
- `About VPN Fuse…` explains startup behavior and the automatic-detection limit
  and closes with the standard window button.

If an apply is not confirmed (for example, the helper failed after saving a
setting), the menu shows `Rules not confirmed` and retries; the warning clears
after a successful apply. When protection is on and the VPN is not connected,
the menu says internet is blocked and tells you to connect the VPN or turn
protection off. If the state file is unreadable, the menu shows a distinct
error icon and a copy item for `sudo vpnfuse reset` (the menu does not run it);
when the CLI is unavailable, the reset advice is not shown.

- Actions do not ask for a password: `/etc/sudoers.d/vpnfuse` allows exactly
  arming, disarming and changing the server address. A process running as the
  same logged-in user can invoke those same commands, so do not run untrusted
  programs under your account while relying on the switch.

## CLI

```sh
vpnfuse status          # armed / paused / off and known endpoints
vpnfuse status --json   # menu snapshot: status, endpoints, mode, pause, apply confirmation
vpnfuse mode            # auto or manual endpoint ownership
sudo vpnfuse on         # arm protection
sudo vpnfuse off        # disarm
sudo vpnfuse pause 15   # allow direct internet for 15 minutes
sudo vpnfuse resume     # end a pause
sudo vpnfuse endpoint 203.0.113.10:443
sudo vpnfuse endpoint --replace 203.0.113.10:443
sudo vpnfuse endpoint --auto   # return to automatic detection
sudo vpnfuse endpoint --manual # keep endpoints, stop automatic refresh
sudo vpnfuse endpoint --clear
sudo vpnfuse reset      # reset unreadable state to safe off defaults
sudo vpnfuse apply      # re-apply rules after editing state by hand
```

Apply diagnostics from the root helper go to `/var/log/com.vpnfuse.log`
(readable with `sudo tail /var/log/com.vpnfuse.log`).

## What is blocked

Rules live in the anchor `com.vpnfuse`. `/etc/pf.conf` is never modified: the
main ruleset is assembled from it on first apply. With protection on:

- allowed: tunnel interfaces, loopback, the VPN server address, the local
  subnet, DHCP, IPv6 neighbour discovery, and direct egress for `root`;
- blocked: every other outgoing packet on physical interfaces.

## Privacy

- No telemetry, analytics or crash reporting.
- The only outbound request the project makes is the installer's connectivity
  check to `https://example.com`.
- The app writes a local log to `~/Library/Logs/VPNFuse.log`: launch, state
  changes and action results. It is not sent anywhere.
- The root helper writes apply diagnostics to `/var/log/com.vpnfuse.log`
  (rotated locally via `newsyslog`); read it with `sudo`.
- Server detection reads local socket tables and verifies provider code
  signatures locally; nothing is uploaded.

## Cryptography

The utility implements no cryptography and no VPN protocol. It does not
encrypt, decrypt or inspect tunnel traffic; it only permits or blocks packets.
Your VPN client remains responsible for the tunnel and its cryptography.

## Distribution

The release ZIP contains the installer, CLI and menu bar source. The installer
builds the menu bar app locally and signs it ad hoc. The app is not notarized.

There are no servers, configurations or support services.

## Limitations

- Protection depends on the `pf` rules being applied; a manual reload of
  `/etc/pf.conf` removes the anchor until the next apply.
- Automatic server refresh is limited to verified connected Network Extension
  providers. Amnezia-style root helpers, legacy VPN services and unsigned
  clients need a manual endpoint (or rely on the existing `root` exception).
  A client that cannot connect at all must be started while protection is off.
- If `state.json` becomes unreadable, mutations fail closed and the menu shows
  a copy item for the recovery command `sudo vpnfuse reset`.
- `Start at login` is stored in a LaunchAgent without `KeepAlive`; after a
  reinstall the menu opens manually or at the next login until launchd picks up
  the plist. Apply confirmation is stored in a separate `apply-status.json`
  record and does not change the `state.json` schema.
- The tool does not manage VPN clients, profiles or subscriptions.

## Disclaimer

The software is provided "as is", under the MIT license, without warranty of
any kind. It is not legal advice. You are responsible for how you use it and
for complying with the laws that apply to you.

## Security reports

See [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE) © 2026 Alex V (aifovo)
