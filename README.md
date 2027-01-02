# zora-modules

Official **Ed25519-signed L2 hot-loadable modules** for [Zora](https://github.com/rheatin/Zora) (`zorad` v4.4+).

This repository is physically decoupled from the Zora host core (`rheatin/Zora`) so plugins can iterate, build static `musl` binaries (`x86_64` / `aarch64`), sign releases, and ship native LuCI Bento cards independently without rebuilding `zorad` or touching the router firewall.

## Available Modules

| ID | Package | Latest | Description |
|---|---|---|---|
| `zora.ap.ssh` | [`zora-mod-ap-ssh`](./zora-mod-ap-ssh) | `0.2.5` | Read-only-by-default AP SSH telemetry (`qca_wlanconfig` RD08 + `iw nl80211`), UniFi-style `APs` Bento card (health KPIs, radio load bars, collapsed station list, `List \| Flow \| Roaming` views with Flow SNR bars), multi-AP roaming tracker (Min-RSSI steering, 802.11k/v/r capability probe, 11k neighbor sync), and wireless link badges (`6G/5G/2.4G` / `LAN`) published to Zora's `Clients` card |
| `zora.game.boost` | [`zora-mod-game-boost`](./zora-mod-game-boost) | `0.1.7` | Passive 4-dim UDP game match detection on conntrack, server subnet learning, offline GeoIP + read-only AppID badges, surgical 90s `DSCP EF (46)` nftables tagging (`inet zora_game_boost`), and live downstream QoS consumer detection (`QoSmate` / `SQM CAKE diffserv`) |
| `zora.bufferbloat` | [`zora-mod-bufferbloat`](./zora-mod-bufferbloat) | `0.2.7` | On-demand WAN bufferbloat workbench (Standard Waveform + RRUL bidirectional dual-mode, Ookla Speedtest nearby node auto-discovery & 1-click selection, steady-state idle vs loaded DL/UL p50/p95/p99/loss, Waveform A+~F grade, Apple RPM, 4-scenario scores, 3-track CS1/CS0/EF DSCP proof via ephemeral `inet zora_bufferbloat`, Overview Bento live card, and dedicated CDN/history Settings drawer) |

## Game Boost: DSCP Mechanism & Downstream QoS Requirement

`zora.game.boost` is a **local router-side DSCP tagger**, not an external VPN/proxy game accelerator tunnel:

1. **Detection**: Every 2 seconds, it reads `/proc/net/nf_conntrack` in pure Rust (zero subprocess fork) and identifies direct UDP game match 5-tuples `(src_ip, dst_ip, udp dport)` using 4-dimensional behavioral fingerprints (packet rate, small-packet TX/RX size profile, RX/TX symmetry, and sustained duration) plus learned server fast-path.
2. **Surgical Tagging**: Confirmed match tuples are inserted into a standalone `table inet zora_game_boost` set (`@active_flows`, `postrouting priority mangle - 5`) with a **90-second automatic kernel timeout** and tagged `ip dscp set ef` (DSCP 46). Proxied flows and bulk download/update traffic are not tagged.
3. **Downstream QoS Consumer (Required for Queue Prioritization)**: DSCP `EF` marks only reduce bufferbloat/jitter when a downstream DSCP-aware shaper on the WAN egress interface consumes them:
   - **QoSmate (`HFSC + CAKE/fq_codel` + `table inet dscptag`)** — maps `ef → 1:11` highest-priority class.
   - **SQM CAKE (`diffserv3` / `diffserv4` / `diffserv8`)** — maps `ef → Voice` highest-priority tin.
   - **No DSCP shaper or `CAKE besteffort`** — packets are still marked `EF`, but no local queue prioritizes them; `zora.game.boost` probes `tc qdisc show dev <wan>` and `nft list table inet dscptag` (cached 30s) and honestly surfaces `qos_consumer` plus an amber `Tagging EF · No QoS Shaper` warning pill in `ui_schema` v1, LuCI, and the sandboxed UI.

## Install from Zora UI (Recommended)

Zora ships with the official catalog URL pre-configured:

```
https://github.com/rheatin/zora-modules/releases/latest/download/index.json
```

1. Open Zora → **Settings → Modules** (`设置 → 模块`).
2. Click **Browse Catalog** (`浏览目录`) — Zora fetches `index.json` on demand (never auto-polls in the background).
3. Click **Install** (or **Upgrade**) on a module.
4. `zorad` automatically verifies the **SHA-256** digest and **Ed25519** signature, extracts:
   - `manifest.json` → `/etc/zora/modules.d/<id>.json` (`0644`)
   - `bin/<binary>` → `/etc/zora/modules/<id>/bin/<binary>` (`0755`)
   - `ui/*` → `/www/luci-static/zora-modules/<id>/ui/*` (`0644`)
   - `luci/*.js` → `/www/luci-static/resources/zora/modules/*.js` (`0644`, **official signed sources only**)
5. Starts the isolated L2 module service via procd on `/tmp/run/zora-modules/<id>.sock` and reloads without restarting `zorad`.

> **Uninstall & Rollback**: Uninstalling preserves `/etc/zora/modules/<id>/data/` by default. Version history lets you switch or roll back to previous releases directly from **Settings → Modules → Versions**.

## Manual Install (CLI / Offline)

Download the matching `*-<arch>-musl.tar.gz` and `.sha256` from [GitHub Releases](https://github.com/rheatin/zora-modules/releases/latest), verify the checksum, then:

1. Extract `manifest.json` → `/etc/zora/modules.d/<id>.json` (`chmod 644`)
2. Extract `bin/<binary>` → `/etc/zora/modules/<id>/bin/<binary>` (`chmod 755`)
3. Extract `ui/*` → `/www/luci-static/zora-modules/<id>/ui/*` (`chmod 644`, dirs `755`)
4. *(Optional, official signed only)* Extract `luci/*.js` → `/www/luci-static/resources/zora/modules/*.js` (`chmod 644`)
5. Start the L2 binary with `--socket /tmp/run/zora-modules/<id>.sock` (on OpenWrt `/run` and `/var` symlink to `/tmp/run`)
6. Trigger hot reload without restarting `zorad`:

```sh
ubus call zora.core module_manage '{"op":"reload"}'
ubus call zora.core module_list
```

## Package Layout

Each signed release tarball (`<pkg>-<version>-<arch>-musl.tar.gz`) contains:

```text
manifest.json          # id, kind ("l2"), version, min_zorad_version, permissions, ui_module, sha256
bin/<binary>           # Stripped static musl binary communicating over UDS (SO_PEERCRED)
ui/                    # CSP-sandboxed static UI assets (optional)
luci/<name>.js         # Zero-build LuCI Bento card / settings drawer module (optional, official-signed only)
```

## Security Model

- **Fail-closed signing**: Unsigned modules are rejected by default. Local dev builds require explicitly creating `/etc/zora/modules.d/.allow_unsigned`.
- **Native UI trust boundary**: Only packages verified by the built-in **Official** Ed25519 public key may hot-deliver `luci/*.js` into `/www/luci-static/resources/zora/modules/`. Custom third-party catalog sources must supply a trusted 64-hex Ed25519 pubkey or be manually confirmed as unsigned (no `luci/*.js` delivery).
- **Least privilege**: Modules declare exact `read_actions` and `write_actions` in `manifest.json`; `zorad` enforces action allowlists and request timeouts.
- **No secrets in git**: Never store plaintext AP passwords, private SSH keys, real LAN IPs/MACs, or Ed25519 signing keys in this repository.

## Adding a New Module

1. Create a crate directory (e.g. `zora-mod-foo/`) following [`zora-mod-ap-ssh`](./zora-mod-ap-ssh).
2. Define `manifest.json` with `id`, `kind: "l2"`, `version` (matching `Cargo.toml`), `min_zorad_version`, `read_actions`/`write_actions`, `ui_module`, and updated payload `sha256`.
3. Provide unit tests and verify:
   ```sh
   cargo test --manifest-path zora-mod-foo/Cargo.toml
   cargo clippy --manifest-path zora-mod-foo/Cargo.toml --all-targets -- -D warnings
   node --check zora-mod-foo/luci/*.js
   ```
4. Tag a release to trigger the CI workflow that cross-compiles static `musl` tarballs, signs them with Ed25519, and updates `index.json`.

See the host SDK contract at [`rheatin/Zora/docs/module-sdk.md`](https://github.com/rheatin/Zora/blob/main/docs/module-sdk.md).
