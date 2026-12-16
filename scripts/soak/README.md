# Loopback session QA

These opt-in fixtures use Linux, a disposable user profile and loopback only. Build
the checkout with `npm ci` and `npm run build` first. Run from the checkout root.
Keep the same Electron, CPU allocation, display and Go versions on both revisions.
Use the same fixtures on the baseline, even if the revision predates this directory.

## Electron sessions

Use a private desktop (Xvfb is sufficient) and an isolated D-Bus session with a
disposable, unlocked Secret Service. The Go backend needs Secret Service to store
synthetic secrets. Avoid a personal keyring. The test creates a disposable database,
Electron profile, random credentials and an in-memory SSH server key. Update checks
are disabled in this profile. The SSH fixture accepts the test user's password and
only emits synthetic output. It never executes shell commands.

Install the optional harness dependencies outside the checkout. For example, on
Linux with Xvfb, gnome-keyring, xauth, D-Bus and a working Electron runtime:

```sh
qa=$(mktemp -d)
npm install --prefix "$qa" --no-audit --no-fund playwright-core@1.66.0 ssh2@1.17.0
export NODE_PATH="$qa/node_modules"
export QA_SCRIPT="$PWD/scripts/soak/sessions.cjs"
run_loopback() {
  profile=$(mktemp -d)
  HOME="$profile" XDG_RUNTIME_DIR="$profile" XDG_CONFIG_HOME="$profile/config" \
    XDG_DATA_HOME="$profile/data" XDG_CACHE_HOME="$profile/cache" \
    xvfb-run -a -s '-screen 0 1536x960x24 -nolisten tcp' dbus-run-session -- sh -ec '
      head -c 24 /dev/urandom | base64 | gnome-keyring-daemon --unlock --components=secrets >/dev/null
      exec node "$QA_SCRIPT" "$@"
    ' sh "$@"
}
for n in 1 2 3; do
  run_loopback mixed 6 > "mixed-$n.json"
  run_loopback browser 3 > "browser-$n.json"
  run_loopback ssh 3 > "ssh-$n.json"
done
RECONNECT=1 run_loopback mixed 25 > cycles.json
run_loopback mixed 1 120 > steady.json
LONG_IDLE=1 run_loopback mixed 1 120 > retention.json
```

Use a disposable runner and discard the test profiles afterwards. Only for isolated
CI environments where Chromium's sandbox cannot start, the fixture accepts
`WORMHOLE_SOAK_NO_SANDBOX=1`. This option affects the test launch only. Optional
`SHOTS` names an existing output directory. ImageMagick's `import` captures the
entire private display including the native Browser view. Never set it on a shared
display. With the local memory diagnostics flag enabled, the harness additionally
checks the generated samples and includes their numeric fields in the result.

The fixture seeds connections through the regular preload API, reloads the real
app, double-clicks the saved connections and uses the session tab controls. In
`mixed` mode, Go handles tunnel leases, the Browser relay and SOCKS. The launcher
points only the isolated app at the built `wormhole-ovpnproxy --mock` via the
existing environment override. The sidecar uses OS sockets for the local HTTP
and SSH servers. There is no VPN handshake, Stormshield appliance, encrypted
OpenVPN transport or provider-specific split routing. The other two modes use
direct loopback connections.

The final numeric argument is the burst count per cycle. Each 2,129,920-byte
burst ends with a terminal status query. Timing ends when the SSH server sees
xterm's reply. Throughput excludes the 500 ms gaps between consecutive bursts.
The last cycle also closes a session during another burst. The cancellation
traffic and the separate post-reconnect burst are excluded from throughput.
Browser HTTP checks run every 250 ms while the page is active.

JSON output includes samples by PID every 200 ms plus phase boundaries. RSS is
in KiB. CPU is cumulative user + system milliseconds sampled from Linux procfs.
Short-lived children can start or stop between samples. If Linux revokes
access to a child's descriptor directory during exit, the sample retains its RSS
and CPU with `fds: null`. The run counts these in `unreadableFdSamples`. `guests` groups Chromium
renderers other than the app's primary renderer. `renderer` is the app UI. Role
peaks sum concurrent RSS within a role and can include shared pages. The main
process also reports private KiB, V8 heap and external bytes and a count of active
Node resources at start, 700 ms after each close and after another four seconds
idle. No GC is forced. Lag arrays contain sample count, p95, p99 and maximum
milliseconds beyond a 10 ms timer interval. Compare repeated runs and the
post-warmup trend. RSS remaining above startup is insufficient to prove a leak.
`LONG_IDLE=1` adds observations after 10, 20, 30 and 60 seconds of rest. The
`seconds` and lag statistics still end at the first four-second measurement,
while RSS peaks and cumulative CPU include the additional idle period.

## Browser diagnostics control

To compare successful HTTP responses with benign failures, run each status on
each build three times. Alternate which status goes first between replicates.

```sh
HTTP_PROBE_STATUS=200 run_loopback mixed 1 5 > healthy.json
HTTP_PROBE_STATUS=503 run_loopback mixed 1 5 > errors.json
```

The fixture replaces periodic pings with 24 groups of four HTTP requests,
each delayed by 100 ms on the local server. Both phases run five SSH bursts
and return identical bodies. The `probe` field of the first pass includes main
and UI lag from the start of this phase until both workloads finish, with counts
at or above 50 and 100 ms. The test checks for exactly 96 persisted HTTP failure
events on status 503, zero on status 200. No log lines are copied to the result.
This measures the whole failure path including Chromium and the synchronous
logger. Disk latency, caches and background processes can change the result.

## Concurrent Browser VPNs

Use the private Linux display, Secret Service and `run_loopback` function above.
This fixture needs read access to its child processes in procfs. Use a fresh
profile for each order. The second argument is the traffic duration in seconds.

```sh
export QA_SCRIPT="$PWD/scripts/soak/dual-vpn.cjs"
run_loopback standard 90
run_loopback reverse 90
```

The standard run opens two saved Stormshield Browser connections before opening
Fortinet SSL. The reverse run starts with Fortinet. Both sidecars run with
`--mock`. Only the local SOCKS paths, Go broker, Browser relay, Chromium and
renderer are exercised. The test checks the owning process of every HTTP socket
and keeps the original connections busy across the concurrent phase.

One local server then resets resource requests and, separately, document
requests. The fixture checks the warning and recovery without disrupting the
other two pages. A TCP reset can reach Chromium as an empty response, so the
fixture also injects timeout and reset errors for two reloads of that document
through Chromium's Fetch domain. Finally it stops the second mock, checks that
traffic stops only there, reconnects it and closes one shared lease. Set
`SHOTS` only on a private display to capture these states.

### SSH release during Browser traffic

The optional third argument `ssh` exercises the same built app and mock providers.
It also needs OpenSSL for an ephemeral, in-memory TLS certificate. Only that
fixture key is trusted by the isolated test process.

```sh
run_loopback standard 37 ssh
run_loopback reverse 37 ssh
```

The number sets the approximate delay in seconds between SSH A connecting and
opening SSH B. The fixture opens HTTP/1.1 and HTTPS Browser connections on A,
then closes SSH B from the tab bar about 3.1 seconds after it connects. It
reloads the HTTP page at close and again about 830 ms later while eleven
same-origin HTTP/2 responses span the release on the original TLS socket.
Both fresh and reused connections must traverse the expected sidecar. A real
terminal status reply verifies SSH A still works without a new shell.

The first close releases the last B lease. The second leaves a Browser on B
and checks continued traffic until its own tab closes. A third SSH B shell exits
normally. Only then does the test reset the local HTTPS peer under eleven partial
responses, observe Chromium's network errors and retry the failed resources.
This control checks failure detection independently of SSH cleanup.

For local diagnosis, match a VPN Browser network event's `lease` tag or an SSH
event's `session` tag with `VPN lease acquired`. That line carries the provider
and live sidecar PID. The Browser's `originTag` is comparable only within a
single lease. `vpnState` records the route state at the time of the event.
`close-command` describes a backend command and does not identify its initiator.
`shell-exit` indicates a received exit status, and `native-close` covers other
native closures. A shared PID stops identifying a tunnel when that process exits.

## Relay and replay controls

```sh
timeout 60 python3 scripts/soak/relay.py > relay.jsonl
cd tools/wormhole-backend
go test -run '^TestMcpReplay' -bench '^BenchmarkSSHReplaySteady$' -benchmem -benchtime=1s -count=5
```

Use Python 3.10 or newer with assertions enabled. Each relay run verifies two
ordered 8 MiB responses after a request half-close, including a stalled reader
with a blocked writer. It then aborts 128 loopback clients while peers stay idle
and checks sidecar shutdown on stdin EOF. Compare warm and idle socket counts.
The replay microbenchmark measures appending one 16 KiB packet to both full SSH
histories without a waiting MCP reader. Copy the benchmark test into a baseline
checkout to reproduce it. Its timing excludes network, IPC and rendering.
