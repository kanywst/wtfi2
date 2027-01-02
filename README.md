<img src="https://raw.githubusercontent.com/kanywst/wtfi2/main/assets/logo.svg" alt="wtfi2 logo: an unimpressed black bat holding up the two ends of a snapped red cable" width="150" align="right">

# wtfi2

[![CI](https://github.com/kanywst/wtfi2/actions/workflows/ci.yml/badge.svg)](https://github.com/kanywst/wtfi2/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/wtfi2)](https://crates.io/crates/wtfi2)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

wtfi2 (What The F\*ck Internet) is a terminal tool that shows where your connection breaks and what to do about it. It runs on macOS and Linux and needs no sudo.

![wtfi -w: the live dashboard catching a DNS-only outage and its recovery](docs/demo.gif)

It checks each hop, `You → Wi-Fi → Gateway → Uplink → Internet → DNS → Portal`, marks the first one that fails, and gives one verdict with a fix and a confidence level. It also measures packet loss and jitter, so a network that answers but drops packets is reported as degraded.

`wtfi -v` prints every hop with what was measured and how:

![wtfi -v: every hop healthy, each with its metrics and the method behind them](docs/report.png)

The recording and the screenshot use made-up data, so no real network appears in them.

## Install

Homebrew (macOS and Linux):

```bash
brew install kanywst/tap/wtfi2
```

Install script (macOS and Linux):

```bash
curl --proto '=https' --tlsv1.2 -LsSf https://github.com/kanywst/wtfi2/releases/latest/download/wtfi2-installer.sh | sh
```

crates.io (Rust 1.88 or later):

```bash
cargo install wtfi2
```

Nix, without installing (for NixOS, see the [manual](https://github.com/kanywst/wtfi2/blob/main/docs/manual.md#nixos)):

```bash
nix run github:kanywst/wtfi2 -- -w
```

The command is `wtfi` in every case.

## Use

```bash
wtfi              # one report: diagram and verdict
wtfi -w           # live dashboard (q to quit, r to probe again now)
wtfi -v           # every metric for every hop
wtfi --json       # for scripts
wtfi --record --every 30s  # keep recording in the background
wtfi --history    # the last 20 recorded sweeps
wtfi --bundle 2h  # the last 2 hours of recordings as Markdown, for an AI agent
wtfi --mcp        # serve the recordings to an agent over MCP (stdio)
```

Nothing is recorded unless you pass `--record`. `--bundle` and `--mcp` mask SSIDs, MAC addresses, public IPv4 addresses (except the ones wtfi probes, such as `8.8.8.8`), this machine's IPv6 addresses and portal query strings by default. They do not mask domain names and hostnames in the OS log lines they include. The [manual](https://github.com/kanywst/wtfi2/blob/main/docs/manual.md#recording) covers recording, the files it writes, starting at login and the MCP tools.

## Exit codes

| Code | Meaning                   |
| ---- | ------------------------- |
| 0    | All good                  |
| 1    | Degraded (warnings)       |
| 2    | Broken                    |
| 3    | Unsupported platform      |
| 4    | Nothing could be measured |

Scripts can depend on these codes and on the shape of `--json`. Code 4 means that the OS tools wtfi uses did not run, so retry instead of treating it as an outage.

## Limits

- macOS hides the SSID and BSSID from programs without Location permission, so they show as *hidden*. Signal, noise and channel still work.
- On systems other than macOS and Linux it prints one line and exits with code 3.
- Prebuilt Linux binaries are for x86_64 and aarch64 with glibc.

[How it works](https://github.com/kanywst/wtfi2/blob/main/docs/manual.md#how-it-works) describes each probe.

## Verifying a release

Each release has a CycloneDX SBOM (`wtfi2.cdx.xml`), `.sha256` files and a GitHub build attestation for the binaries:

```bash
gh attestation verify wtfi2-aarch64-apple-darwin.tar.xz --repo kanywst/wtfi2
```

## Roadmap

- Show the real SSID and BSSID on macOS, from a signed `.app` that can hold Location permission.

## License

[MIT](LICENSE)
