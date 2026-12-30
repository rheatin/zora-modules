# zora-modules

Official and community **L2 hot-loadable modules** for [Zora](https://github.com/rheatin/Zora) (`zorad` v4.4+).

## Modules

| ID | Package | Version | Description |
|---|---|---|---|
| `zora.ap.ssh` | [`zora-mod-ap-ssh`](./zora-mod-ap-ssh) | `0.1.1` | Read-only-by-default AP SSH telemetry (`qca_wlanconfig` RD08 + `iw nl80211`), MLO/radio/station UI |

## Hot-Loading onto OpenWrt

Download the matching `*-<arch>-musl.tar.gz` artifact from GitHub Actions, verify its `.sha256`, and install:

1. Extract `manifest.json` -> `/etc/zora/modules.d/<id>.json` (`chmod 644`)
2. Extract `bin/<binary>` -> `/etc/zora/modules/<id>/bin/<binary>` (`chmod 755`)
3. Extract `ui/*` -> `/www/luci-static/zora-modules/<id>/ui/*` (`chmod 644`, dirs `755`)
4. Start the L2 binary with `--socket /tmp/run/zora-modules/<id>.sock` (OpenWrt `/run` and `/var` are symlinks to `/tmp/run`)
5. Trigger hot reload without restarting `zorad`:

```sh
ubus call zora.core module_manage '{"op":"reload"}'
ubus call zora.core module_list
```

> Unsigned dev modules require `/etc/zora/modules.d/.allow_unsigned` (fail-closed by default). Never store plaintext AP passwords in the repo or config files.
