# SNI-Spoofing for PattN & v2rayN

On-demand, headless integration of [patterniha/SNI-Spoofing](https://github.com/patterniha/SNI-Spoofing) for [PattN](https://github.com/patterniha/PattN) and [v2rayN](https://github.com/2dust/v2rayN) on Windows.

## Features

- **Multi-client & update-proof install:** Installs into `C:\ProgramData\SNI-Spoofing\` so client updates never overwrite it, while creating convenient per-file symlinks (`config.json`, `sni-spoofing.log`, `manage.ps1`) in each detected client's `bin\sni-spoofing\` folder.
- **Near-zero idle overhead:** Runs silently as an elevated Scheduled Task (`pythonw.exe`, ~21 MB RAM). Sleeps `1.5s` when clients are closed; while clients are open, `ProcessTracker` miss cooldown + `binConfigs` directory-mtime caching keep idle watcher CPU around `~0.16%` of one core. WinDivert stays closed and port `40443` stays free until needed.
- **Auto-triggers on active config & ping/speedtests:** Starts within ~250 ms whenever `PattN.exe` or `v2rayN.exe` is open and either the active config (`config.json` / `configPre.json`) or a recent test (`configTest*.json`) targets `127.0.0.1`, `0.0.0.0`, or `localhost` on `LISTEN_PORT` (`40443`). Stops automatically when you switch away or close the clients.
- **TUN-mode compatible:** Uses `iphlpapi.dll` (`GetIpForwardTable` / `GetIpAddrTable`) and `IP_UNICAST_IF` (`setsockopt`) to bind outbound traffic directly to the physical uplink NIC, bypassing `singbox_tun` / virtual TUN routes without routing loops.
- **Dual DPI bypass:** Injects an out-of-window fake TLS `ClientHello` (`FAKE_SNI`) **and** splits the real TLS `ClientHello` across its SNI hostname.
- **Windows fixes:** Fixes the `WinError 6` (`Cancelling an overlapped future failed`) `ProactorEventLoop` close race, accepts UTF-8 BOM (`utf-8-sig`) JSON configs, eliminates orphan venv stub processes, and auto-restarts if your physical outbound interface changes.
- **Optional 200-concurrent ping helper:** Sets `SpeedTestPageSize=200` and `SpeedTestDelayInterval=0` in `guiNConfig.json` (`manage.ps1 fast-ping`).

## Prerequisites

- Windows 10 / 11 (x64)
- [Python 3.10+](https://www.python.org/downloads/) installed (available via `py -3` or `python`)
- [PattN](https://github.com/patterniha/PattN) and/or [v2rayN](https://github.com/2dust/v2rayN)
- Administrator PowerShell for install / uninstall / restart / fast-ping

## Quick Install

Open **PowerShell as Administrator** in this repository folder:

```powershell
.\install.ps1
```

If your client is in a custom folder (not auto-detected under `C:\Program Files`), or if you also want 200-concurrent ping enabled (close the client first):

```powershell
.\install.ps1 -PattNDir "D:\Tools\v2rayN-windows-64" -FastPing
```

## Client Config Example

Point any VLESS / VMess / Trojan profile in PattN or v2rayN to `127.0.0.1:40443` while keeping your real server's `SNI`, `Host`, `UUID`, and `Path`:

```text
Address : 127.0.0.1
Port    : 40443
```

Edit `C:\ProgramData\SNI-Spoofing\config.json` (or the symlinked `bin\sni-spoofing\config.json` inside your PattN / v2rayN folder) to set your Cloudflare / clean `CONNECT_IP`, `CONNECT_PORT`, and whitelisted `FAKE_SNI` (saving automatically reloads the running engine):

```json
{
  "LISTEN_HOST": "127.0.0.1",
  "LISTEN_PORT": 40443,
  "CONNECT_IP": "188.114.98.0",
  "CONNECT_PORT": 443,
  "FAKE_SNI": "python.org"
}
```

## Management CLI (`manage.ps1`)

After installation, manage everything from `C:\ProgramData\SNI-Spoofing\manage.ps1` (or via the symlink in `<Client>\bin\sni-spoofing\manage.ps1`):

```powershell
.\manage.ps1 status              # Task state, watcher/engine PIDs, config, port 40443
.\manage.ps1 logs -Tail 50       # View recent logs (add -Follow to stream live)
.\manage.ps1 config              # Open config.json in Notepad (auto-reloads on save)
.\manage.ps1 restart             # Restart the background watcher (Admin)
.\manage.ps1 fast-ping           # Set 200-concurrent pings in guiNConfig.json (Admin, client closed)
.\manage.ps1 uninstall           # Stop and unregister Scheduled Task (Admin)
.\manage.ps1 uninstall -Purge    # Also remove C:\ProgramData\SNI-Spoofing (Admin)
```

## Troubleshooting

- **Check status & logs:** `.\manage.ps1 status` and `.\manage.ps1 logs -Tail 50`.
- **Port `40443` not listening:** Make sure `PattN.exe` or `v2rayN.exe` is open and the selected profile (or active test) uses `127.0.0.1:40443` / `0.0.0.0:40443`.
- **Execution policy blocked script:** Run with `powershell -ExecutionPolicy Bypass -File .\install.ps1`.
- **Self-check tests:** `C:\ProgramData\SNI-Spoofing\venv\Scripts\python.exe C:\ProgramData\SNI-Spoofing\test_selfcheck.py`.

## Credits & License

Built on [patterniha/SNI-Spoofing](https://github.com/patterniha/SNI-Spoofing) by `@patterniha`. Licensed under the GNU General Public License v3.0 — see [LICENSE](LICENSE).
