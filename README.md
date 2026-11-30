# Wormhole

A modern, cross-platform, tabbed, multi-protocol connection manager inspired
by [mRemoteNG](https://mremoteng.org).

> Status: active development. The only product and release target is the
> Electron application. The former .NET 10 / WinUI 3 application has been
> removed from the repository.

## Architecture and development boundary

Wormhole is intentionally split into a thin frontend and a native backend:

- Frontend: React and TypeScript under src/. It renders application state,
  collects user input, and communicates through the preload bridge.
- Desktop shell: Electron code under electron/. It owns window lifecycle,
  isolated Chromium surfaces, and narrow, validated IPC.
- Backend: native, cross-platform Go under tools/. Go owns SQLite, migrations,
  secrets, app authentication, connection inheritance, protocols, sessions,
  VPNs, imports, logging, and updates.

In other words, all application behavior is implemented in native
cross-platform Go except for the frontend. Electron is the desktop shell and
bridge, not a second backend. New feature work must target Electron plus Go;
do not reintroduce the removed WinUI application.

The Go core is designed to run across supported Electron hosts. Unavoidable
operating-system integrations are isolated in Go platform adapters or narrowly
scoped native compatibility helpers; shared domain behavior remains in Go.

## What works today

- Saved connection trees with folders, search, drag-reorder, and folder-level
  inheritance for credentials, ports, connection settings, and VPN tunnels.
- Tabbed SSH, SFTP, SMB, RDP, VNC, HTTP/HTTPS web, and Serial sessions.
- Go-owned SSH and serial terminal sessions with validated terminal frames and
  bounded scrollback delivered to the renderer.
- SFTP file transfer from connected SSH sessions.
- [SMB2/3 shares](docs/smb-file-transfer.md) with an internal file browser and transfers.
- VNC connections with no-auth and classic password authentication.
- HTTP/HTTPS appliance sessions in isolated Electron Chromium surfaces.
- Native app authentication and protected credential storage owned by Go.
- SSH private keys, including encrypted PKCS#8, with optional OpenSSH user
  certificates and independent certificate renewal. See [SSH authentication](docs/ssh-authentication.md).
- Per-connection userspace VPN tunnels for WireGuard, OpenVPN, Fortinet,
  WatchGuard, Stormshield, Azure VPN, and Cisco Secure Client.
- [SSH jump-host tunnels](docs/ssh-tunnels.md) from saved SSH connections or manual
  endpoints, with pinned host keys, local credentials, and chained routes.
- Optional MCP server for controlling already-open SSH sessions.
- Optional Bitwarden integration for saved credential passwords and HTTPS
  browser autofill.
- Versioned SQLite storage and in-app update checks.
- Preview-before-commit mRemoteNG XML import for SSH, RDP, and VNC trees,
  including AES-GCM protected passwords, structure-only fallback, bounded
  parsing, collision-safe credential names, and atomic workspace writes.

## Per-connection VPN

VPN configurations are stored separately from connections and resolved through
the same folder-inheritance path. A connection can inherit a tunnel, select a
different tunnel, or explicitly disable tunneling.

Go owns tunnel configuration, protected payloads, provider selection, ref-counted
leases, and fail-closed routing. Native Go sidecars expose loopback SOCKS5
endpoints or local forwarders to the session implementations. A failed tunnel
never silently falls back to a direct connection.

The providers are:

- WireGuard
- OpenVPN
- Fortinet SSL VPN, including supported SAML flows
- WatchGuard Mobile VPN with SSL
- Stormshield Network SSL VPN
- Azure VPN with Microsoft Entra ID
- Cisco Secure Client / AnyConnect

SSH, SFTP, SMB, VNC, RDP, and HTTP/HTTPS sessions use the tunnel selected by the
effective inherited profile. Serial sessions are local COM-port sessions and
do not use VPN routing.

## AI agent control

Wormhole includes an opt-in
[Model Context Protocol](https://modelcontextprotocol.io) server for opening saved
connections and controlling live SSH sessions. It is loopback-only and protected
by a bearer token owned by the Go backend. The available operations are
intentionally limited to listing saved connections and live sessions, opening a
saved connection in the desktop app, running commands, sending text, and reading
recent terminal output. MCP cannot read saved credentials.

Settings > AI Agent (MCP) offers three approval modes:

- **Full access:** all MCP tools run without approval popups.
- **Always ask:** every tool call needs its own approval, including listing
  connections and sessions or reading terminal output.
- **Ask on first access** (default): approve control once per live SSH session;
  each request to open a saved connection also needs approval.

Disconnect AI Agent cancels active and queued requests without closing SSH.
Later calls follow the selected mode: full access continues authorizing them
automatically; the other modes ask for approval again.

The selection is saved and takes effect immediately. Changing modes clears
remembered decisions and cancels pending approval requests. MCP tools remain
available only while Wormhole is unlocked.

## Requirements

Electron and Go are the primary application runtimes:

- Node.js and npm.
- Go 1.26.10 or newer, matching tools/wormhole-backend/go.mod.
- The Electron runtime downloaded by npm for the desktop shell.
- The .NET 10 SDK on Windows, only for the separate ActiveX RDP host used by
  Electron.
- Platform-native dependencies only where a particular protocol client or OS
  integration requires them.

## Build and test

Install dependencies from the repository root:

    npm install

Run the development app:

    npm run dev

Native development builds are incremental: unchanged Go, VPN, credential-reader,
and RDP-host binaries are reused. Source changes, missing or changed binaries,
architecture changes, and toolchain changes trigger a rebuild. The first Windows
run still initializes and builds the real OpenVPN3 dependencies. Per-component
timings are printed during startup. To force a native rebuild:

    npm run build:dev-backend -- --force

Active Go workspaces and external overlay/modfile/tool-executor/package-directory
flags bypass the native cache, since those can depend on files outside this
repository. Explicit PGO profile paths also bypass reuse; `-pgo=auto` remains
cacheable because the main-package profile is tracked, and `-pgo=off` needs no
profile. Go's `-a` flag bypasses reuse to honor its requested rebuild.
Local Go replacements outside the component's tracked source directories also
bypass reuse. Native compiler identities include the selected executable's
contents and version, using OpenVPN's actual Windows PATH resolution and the
macOS backend's effective Go compiler settings. Compound compiler/wrapper
commands on macOS conservatively bypass reuse.
Go probes use each build's platform, architecture and CGO overrides even when
the calling shell is configured for cross-compilation.
Git revision and working-tree dirty state are part of the context so cached Go
binaries retain accurate VCS build metadata, including after an empty commit.
RDP builds track repository ancestor MSBuild configurations and bypass reuse
when an external ancestor supplies MSBuild, SDK or NuGet configuration.
Custom CMake dependency search roots and toolchain files also bypass reuse,
including `CMAKE_PREFIX_PATH`, `CMAKE_INCLUDE_PATH`, `CMAKE_LIBRARY_PATH`, and
package-specific roots such as `ASIO_ROOT`.
External vcpkg port/triplet overlays also bypass reuse.
Custom C/C++ and CGO compiler/linker flags bypass reuse, including settings
persisted through `go env -w`; empty flags and Go's `-O2 -g` defaults remain cacheable.
Compiler search roots such as `CPATH`, `C_INCLUDE_PATH`, `CPLUS_INCLUDE_PATH`,
`LIBRARY_PATH`, and custom `SDKROOT` also bypass reuse.
The resolved vcpkg checkout's build scripts, ports, versions, triplets and
executable, plus manifest-installed dependencies, are fingerprinted by content
so updating vcpkg at the same path invalidates reuse.
The vcpkg checkout may reside on a different Windows drive from the repository.
Restored dependency files are recorded after a successful build, allowing the
first restore to be reused while source changes during compilation still prevent
cache stamping.
Windows builds without a usable vcpkg toolchain bypass reuse because their
system-resolved dependency libraries are outside the tracked source graph.

`npm run test:dev-runtime` covers cache invalidation and build planning. The
compiler-launch entrypoint is excluded from Node loaded-module coverage because
it invokes external Go/.NET/CMake toolchains; verify it with an actual development
startup as well. The PowerShell compiler-context probe is likewise outside Node
coverage and is verified by a real process test of PATH filtering and upgrades.

Build the renderer, Electron process, and current-host Go backend:

    npm run build

On Windows, run the complete Electron, Go, and helper test suite:

    npm run test:electron

Windows CI executes the same Node and Go tests once, in separate stages:

- `npm run test:unit -- --coverage`: fast Node tests with informational loaded-module coverage.
- `npm run test:integration`: real renderer, window, and cross-process tests without Node coverage instrumentation. This retains native keyboard and focus, preference persistence, credential handling, and browser/session routing tests.
- `npm run test:go -- --coverage`: all maintained Go modules, including the vendored IPsec engine and the dedicated SMB replacement regression check, plus per-module and aggregate statement coverage.
- `npm run test:rdp-host`: unchanged Windows .NET helper tests. Native build and packaging checks for Windows, Linux and macOS remain separate.

`npm run test:coverage` runs the Node and Go lanes above locally, without running
the renderer tests a second time for reporting. The Windows-only Go credential
reader is explicitly marked as not executable on other hosts. Coverage percentages
are not test pass thresholds. Existing focused commands remain available. When adding a
renderer or platform fixture that should not run under V8 instrumentation,
list it in `scripts/test-coverage.ts`.

The sidebar tests verify scaled layout and hit targets, keyboard/focus,
dragging, and preference persistence rather than comparing compositor pixels.
Set `WORMHOLE_TEST_SCREENSHOTS` to an existing directory for diagnostic captures,
or `WORMHOLE_TEST_RENDERER_COVERAGE=1` to inspect V8 blocks in the sidebar fixture.
`WORMHOLE_TEST_NATIVE_COVERAGE=1` opts into the GCC/gcov diagnostic for the
OpenVPN factory fixture where that compiler is available.

WireGuard tests use an in-memory transport while exercising device startup and
cleanup. They do not open host UDP listeners, so Windows Firewall does not prompt
for each temporary Go test executable. No firewall exceptions are required.

Useful focused checks:

    npm run typecheck
    npm run lint
    npm run format:check
    npm run test:rdp-host

The Go backend can also be tested directly:

    Set-Location tools/wormhole-backend
    go test ./...

Windows packaging builds the Go backend and required native integration
artifacts:

    npm run build:windows
    npm run build:windows:arm64
    npm run build:installer
    npm run build:installer:arm64

The Electron application is the only release workflow. Linux releases publish
a portable AppImage plus installable DEB and RPM packages for x86-64 and ARM64.
Windows releases publish the installer and portable ZIP, while macOS releases
publish the DMG.

Push a tag in the form `vX.Y.Z` to release the current commit.

```sh
git tag vX.Y.Z
git push origin vX.Y.Z
```

GitHub Actions builds the tagged commit and uses `X.Y.Z` as the version in the
app and release files.

For a manual run, select an existing tag that contains this workflow as the ref.

```sh
gh workflow run release.yml --ref vX.Y.Z
```

AppImages are named `Wormhole-<version>-x86_64.AppImage` or
`Wormhole-<version>-arm64.AppImage`. They use electron-builder's static runtime,
which does not require the system's libfuse2, and contain AppImageUpdate metadata.
Each release includes a matching `.zsync` file for delta updates and a `.sha256`
file for Wormhole's built-in updater. Building AppImages locally requires
`zsyncmake` (on Debian/Ubuntu, install the `zsync` package). The Electron payload
still requires a compatible glibc-based Linux distribution.
When migrating from releases that used `-linux-` in the AppImage filename,
download the renamed AppImage manually once; its updater recognizes both naming
formats for subsequent updates.

## macOS Gatekeeper notice

The macOS release is not currently signed with an Apple Developer ID or
notarized by Apple. As a result, Gatekeeper displays a warning that the
developer cannot be verified when Wormhole is opened for the first time. This
warning is expected and does not by itself mean that malware was detected; it
means that macOS cannot verify the developer or an Apple notarization ticket.

Download Wormhole only from this repository's
[GitHub Releases](https://github.com/xBounceIT/wormhole/releases) page. Each
DMG has an accompanying `.sha256` file that can be checked from Terminal
before installation:

    shasum -a 256 -c Wormhole-*-mac-universal-setup.dmg.sha256

To open Wormhole after verifying the download:

1. Drag `Wormhole.app` to the Applications folder.
2. Try to open it once, then dismiss the Gatekeeper warning.
3. Open **System Settings > Privacy & Security** and scroll down to
   **Security**.
4. Click **Open Anyway** next to Wormhole, then confirm the prompt.

macOS saves this approval as an exception, so the same copy of the app can be
opened normally afterward. Apple documents this process in
[Open apps safely on your Mac](https://support.apple.com/102445).

Advanced users can remove the quarantine attribute instead, after verifying
the download and moving the app to Applications:

    xattr -dr com.apple.quarantine /Applications/Wormhole.app

This command does not sign or notarize the app; it only removes the local
quarantine flag from that copy. End users do not need an Apple Developer
account or any paid subscription to use Wormhole.

## Stack

| Concern | Choice |
|---|---|
| Frontend | React, TypeScript, Vite |
| Desktop shell | Electron |
| Backend | Native cross-platform Go |
| Persistence | SQLite through modernc.org/sqlite |
| Terminal and sessions | Go-native protocol/session services |
| VPN tunnels | Go providers and native Go sidecars |
| Secrets and authentication | Go-owned OS protection and encrypted stores |
| IPC | Validated Electron preload bridge and Go process protocols |
| Import | Go-owned, preview-before-commit mRemoteNG XML importer |
| AI control | Go-owned loopback MCP server |

See [electron/README.md](electron/README.md) for Electron-specific details and
[tools/wormhole-backend/README.md](tools/wormhole-backend/README.md) for the
backend operations and process contracts.

## License

Wormhole is licensed under the **GNU Affero General Public License v3.0 or later**
(AGPL-3.0-or-later). See [LICENSE](LICENSE) for the full text.

Third-party dependencies and their licenses are documented in
[THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
