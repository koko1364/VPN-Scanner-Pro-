# VPN Scanner Pro

The scanner runs on macOS with Python 3 and the project Xray ARM64 binary at
`../tools/xray-26.11.9/xray`. Run from this checkout.

```sh
/usr/bin/python3 -B -m unittest discover -s tests
/usr/bin/python3 -B scanner.py once --limit 48 --deep 8
/usr/bin/python3 -B scanner.py daemon
/usr/bin/python3 -B launch_agent.py
```

Local mode does not modify the four tracked subscription files. The last verified nonempty results,
SQLite history, discovery candidates and status are kept in the ignored `.local/` directory.
The status includes each retained feed's age. The active profiles are retested first. A failed
quick test for an active profile gets a second attempt. Sources refresh every ten minutes in normal
operation. The original HTTP source remains in the list and is read through its added HTTPS equivalent.
Auto-discovery lists recently updated public, licensed repositories for review before using their feeds.

The scanner uses up to 300 distinct profiles per cycle. It supports the four protocol families shared
by V2Box and TIZY: VLESS, VMess, Trojan and Shadowsocks, with supported URI transport options.
The baseline verifies the physical IPv4 route and refuses measurements when a detected VPN is active.
The candidate connection must return HTTPS and a Google search response through Xray. Final publication
also requires measured download throughput, repeat requests, and a successful reconnect.
Social access is measured without account login. TIZY requires all three download samples to sustain
at least 25 Mbps, successful YouTube access and all stability samples to pass. Packet loss, TV playback,
and render time in a browser are not inferred from these curl metrics.

Only one scanner instance runs per checkout. A cycle that exceeds five minutes does not overlap the next.
Source freshness and publication cannot be guaranteed while the Mac sleeps or its direct internet is down.
V2Box polling is independent of the Mac cycle. Its documented subscription update header uses whole hours.

## Deployment after approval

Merge the branch before enabling publication. The updated GitHub Workflow validates changes with
read-only access. The local publisher checks the current `main` code and Workflow before writing
and only updates the four existing subscription paths in a single non-forced Git ref update.
An empty or invalid result never overwrites a feed. When only some device feeds have a fresh result,
the remaining feeds retain their previous contents.

Create a repository-scoped GitHub fine-grained token with Contents read/write and store it as a generic
password named `VPN-Scanner-Pro GitHub publisher` in the login Keychain. Verify access from the service
while the user session is unlocked. Generate the publishing plist using `launch_agent.py --publish`.
After approval, install the generated plist as a user LaunchAgent via macOS and verify the service
with `launchctl print`. It starts on login and restarts after abnormal exit. It continues without Codex
or V2Box. An independent boot-time service before login would require a separately approved system
daemon and service credential, because it cannot assume the login Keychain is available.

To stop, unload the LaunchAgent with `launchctl bootout gui/$(id -u)/local.vpn-scanner-pro.repository`.
Remove that LaunchAgent entry to prevent restart on a subsequent login. Keep `.local/` if the last
verified results and logs are needed.
