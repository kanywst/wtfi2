# wtfi2 manual

[README](../README.md). `wtfi --help` lists every flag.

## NixOS

A development shell with the toolchain and the network tools wtfi runs (`ip`, `iw`, `ping`, `traceroute`):

```bash
nix develop
cargo run -- -w
```

To install it into a flake-based NixOS system, add the flake as an input and use its overlay:

```nix
# flake.nix
inputs.wtfi2.url = "github:kanywst/wtfi2";

outputs = { nixpkgs, ... }@inputs: {
  nixosConfigurations.myhost = nixpkgs.lib.nixosSystem {
    specialArgs = { inherit inputs; };
    modules = [ ./configuration.nix ];
  };
};
```

```nix
# configuration.nix
{ inputs, pkgs, ... }:
{
  nixpkgs.overlays = [ inputs.wtfi2.overlays.default ];
  environment.systemPackages = [ pkgs.wtfi2 ];
}
```

`imports = [ inputs.wtfi2.nixosModules.default ];` sets up the same overlay. On Linux the package falls back to its own `ip`, `iw`, `ping` and `traceroute` when the system has none.

## Recording

Recording is off unless you pass `--record`, which also works with `-w`. Each finished sweep becomes one JSON line in `$XDG_STATE_HOME/wtfi/history.jsonl` (`~/.local/state/wtfi/history.jsonl` when that is unset, on macOS too; `WTFI_HISTORY` overrides the path). The file trims itself to its newer half past 4 MiB. `wtfi -w --record` starts its latency graphs from the last recorded sweeps.

Next to it, `sweeps.jsonl` keeps the full `--json` document for the sweeps on either side of every change of state, and one every 10 minutes while the network stays broken (not merely degraded). It is trimmed past 16 MiB.

`--history` prints the last 20 recorded sweeps, `--history 100` the last 100, and `--history --json` prints them as JSON.

### In the background

`--record --every 30s` keeps sweeping without the dashboard. While the network is broken it probes again as often as every 5 seconds, although a sweep on a broken network can itself take up to `--timeout`.

To start it at login, use one of these. Fix the binary path in the file first.

- launchd: copy [`contrib/dev.kanywst.wtfi.plist`](../contrib/dev.kanywst.wtfi.plist) to `~/Library/LaunchAgents/` and `launchctl load` it.
- systemd: install [`contrib/wtfi-record.service`](../contrib/wtfi-record.service) and run `systemctl --user enable --now` on it.

## Handing recordings to an agent

### As Markdown

`--bundle` prints one Markdown document to paste into an agent once you are back online. It covers the last 24 hours, or the time you give it, such as `--bundle 2h`:

- the outages, and the gaps where nothing was recording
- latency percentiles
- a timeline that also marks every Wi-Fi channel change
- the full sweeps around each change
- the OS's own network log around each outage (`log show` on macOS, `journalctl` on Linux, which needs the `systemd-journal` group)
- a request for a root-cause analysis

SSIDs, MAC addresses, public IPv4 addresses (other than the anchors wtfi probes), this machine's IPv6 addresses and portal query strings are masked unless you pass `--no-redact`. Domain names and hostnames that show up in OS log lines are not masked.

### Over MCP

`--mcp` serves the same data to an MCP client over stdio. The tools are `list_episodes`, `get_timeline`, `get_sweeps`, `get_os_log`, `get_bundle`, and `diagnose_now` for a live sweep. Every tool masks identity fields unless called with `redact: false`. For Claude Code:

```bash
claude mcp add wtfi -- wtfi --mcp
```

## How it works

The probes run at the same time and the diagram fills in as they finish.

1. Host: the address this machine holds. IPv4 and prefix, routable IPv6, whether DHCP answered or IPv4 autoconfiguration took over, whether the gateway is inside your subnet, and whether the lease is behind carrier-grade NAT.
2. Wi-Fi: RSSI, noise, SNR, channel, PHY mode, security and tx rate, graded into a signal quality.
3. Gateway: finds the default route and sends a short ICMP burst to the router for RTT, packet loss and jitter. It flags VPN and tunnel interfaces and an MTU below 1500.
4. Uplink: only when something upstream is already broken, an ICMP TTL sweep looks at the hops between your gateway and the internet. Where the replies stop decides whether the break is on your own line (modem, ONU, WAN cable) or inside your ISP's network, and the report names the last address that answered.
5. Internet: TCP handshakes to Cloudflare, Google and Quad9 over IPv4 and IPv6, which separate "the internet is unreachable" from "this network blocks that address". It repeats the handshake against the quickest one to measure loss and jitter.
   - One HTTPS request checks that the handshakes carry traffic. When the certificate is refused because it isn't valid yet, the verdict blames this machine's clock.
   - Don't Fragment pings go to two of the operators, some the size of the interface's MTU (capped at 1500) and some of 1200 bytes. When every full-size one vanishes without a "fragmentation needed" reply and every small one comes back, it reports a path MTU blackhole, which can explain small requests working while uploads and big pages hang.
6. DNS: compares the system resolver with Cloudflare and Google, to separate "DNS is down" from "your resolver is slow".
7. Captive portal: a plain-HTTP hotspot check that finds login pages.

The diagnosis takes the first break in the chain and treats everything after it as a consequence. With no break it looks at quality: a hop that answers but loses 25% or more of a burst counts as degraded, and where the loss starts decides whether the verdict names your Wi-Fi, your router or your ISP.

![wtfi on an ISP outage: the trace dies past hop 2, inside the provider's network](uplink.png)

## Where the data comes from

On macOS (checked on macOS 26), Wi-Fi data comes from CoreWLAN, with `system_profiler` as a fallback, and routes and resolvers from `route` and `scutil`. Since macOS 14 the OS hides the SSID and BSSID unless the calling app holds Location permission.

On Linux, routes, addresses and tunnels come from `ip -j`, signal, frequency, bitrate and noise from `iw`, and resolvers from `/etc/resolv.conf`, or from systemd-resolved's upstream list behind the `127.0.0.53` stub. The SSID and BSSID are shown. Without `iw` it reads `/proc/net/wireless` for the signal, and without `ip`, `/proc/net/route`. No root is needed.

On any other OS the crate builds, but `wtfi` exits with code 3 instead of probing.

## Recording the README images

`--demo` replays made-up sweeps on documentation addresses (RFC 5737). It needs the `demo` feature. The tapes are in this folder.
