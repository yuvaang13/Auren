# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Product Purpose

Auren is a local desktop utility that protects a computer from AI-agent overreach. One biometric-gated Protection Mode switch blocks websites, apps, OS-level network access, autofill, and agent file access across browsers, apps, and the terminal.

## Positioning

Endpoint/OS-layer enforcement (DNS, firewall, process, autofill, command gate, default-deny file mounts) that lives below every browser and agent framework, so policy cannot be argued with inside a model conversation. Fail-closed: if Auren cannot verify its own enforcement, gated surfaces refuse by default.

## Operating Context

- macOS and Windows desktop app built with Electron; window 1160×840, minimum 760×640; `titleBarStyle: hiddenInset` on macOS.
- Used alongside AI-agent sessions to contain what an agent can reach on the user's machine.
- Zero accounts, zero telemetry; policy and ephemeral telemetry stay local and encrypted at rest (AES-256-GCM + HMAC).
- Turning protection off requires biometrics/device passcode plus a 5-second cooldown.

## Capabilities and Constraints

- Four modules in one sidebar: Network & Domain, Apps & Controls, File System Guard, Runtime & Sandbox.
- Network: domain blocklist via NXDOMAIN + loopback SNI HTTPS proxy on 127.0.0.1:42792, SSH/SCC/SFTP and ICMP firewall blocks, DoH/DoT blocks.
- Apps: installed-app search and process blocklist (~200 ms check), browser autofill blocking, keystroke shielding.
- File System Guard: default-deny virtual workspace mounts, strict non-overridable exclusions for dotfiles/keys/sensitive dirs/browser stores, canonical path sanitizer, path access tester.
- Runtime & Sandbox: OS sandbox/hardened-runtime/pf/Windows-Firewall status, local deterministic agent detection with approval flow, ephemeral in-memory blocked-call log (200 entries), recent activity.
- Auto-protect (beta) engages protection when AI agent activity is detected; individual tools can be ignored.
- Degraded state with recovery actions: reinstall daemon, view diagnostics, check port 53.
- Public beta v0.5.0; builds are unsigned; no auto-updater.
- Renderer has zero npm runtime dependencies and communicates only via `window.auren` preload IPC; CSP is `default-src 'self'`.

## Brand Commitments

- Name: Auren (lowercase wordmark `auren` in the app chrome), with `src/renderer/assets/logo.png`, `auren.icns`, `build/icon.icns`, `build/icon.ico`.
- Voice: plain, specific, honest about limits ("guardrail, not a sandbox"); no hype or telemetry claims beyond local-only operation.
- Local-only, zero-knowledge, encrypted-at-rest, biometric-gated are factual brand commitments, not slogans to repeat decoratively.

## Evidence on Hand

- `README.md` — product positioning, honest limits, feature documentation.
- `src/renderer/index.html`, `src/renderer/app.js`, `src/renderer/style.css` — complete incumbent UI and all DOM IDs/classes the renderer logic depends on.
- `src/main.js`, `src/preload.js` — window setup and IPC API surface.
- `electron-builder.yml`, `scripts/after-pack.js` — macOS `.dmg` (x64/arm64) and Windows NSIS/portable `.exe` packaging.

## Product Principles

1. One switch governs every enforcement layer; turning it off is deliberately hard for an agent to do.
2. Fail closed and show why — degraded status names the cause and the recovery action.
3. Default deny for agent file access, with explicit user-granted mounts and non-overridable exclusions.
4. Local-first and honest: state where protection does and does not reach.
5. Surface status before configuration; keep every control plainly named for what it does.
