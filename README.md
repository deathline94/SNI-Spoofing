# SNI-Spoofing for PattN

On-demand, headless integration of [patterniha/SNI-Spoofing](https://github.com/patterniha/SNI-Spoofing) for [PattN](https://github.com/patterniha/PattN) on Windows.

## Features

- **Zero idle overhead:** Runs silently as an elevated Scheduled Task (`pythonw.exe`, ~14 MB RAM, ~0% idle CPU). WinDivert stays closed and port `40443` stays free until needed.
- **Auto-triggers on active config & ping/speedtests:** Starts within ~200 ms whenever `PattN.exe` is open and either the active config (`config.json` / `configPre.json`) or a live test (`configTest*.json`) targets `127.0.0.1`, `0.0.0.0`, or `localhost` on `LISTEN_PORT` (`40443`). Stops automatically when you switch away or close PattN.
- **Dual DPI bypass:** Injects an out-of-window fake TLS `ClientHello` (`FAKE_SNI`) **and** splits the real TLS `ClientHello` across its SNI hostname.
- **Windows fixes:** Fixes the `WinError 6` (`Cancelling an overlapped future failed`) `ProactorEventLoop` close race, eliminates orphan venv stub processes, and auto-restarts if your default outbound interface changes (e.g. toggling another VPN).
- **Optional 500-concurrent ping helper:** Sets PattN's `SpeedTestPageSize=500` and `SpeedTestDelayInterval=0` in `guiNConfig.json`.

## Prerequisites

- Windows 10 / 11 (x64)
- [Python 3.10+](https://www.python.org/downloads/) installed (available via `py -3` or `python`)
- [PattN](https://github.com/patterniha/PattN)
- Administrator PowerShell for install / uninstall / restart

## Quick Install

Open **PowerShell as Administrator** in this repository folder:

```powershell
.\install.ps1
```

If PattN is in a custom folder (not auto-detected), or if you also want 500-concurrent ping enabled (close PattN first):

```powershell
.\install.ps1 -PattNDir "D:\Tools\PattN-windows-64" -FastPing
```

## PattN Config Example

Point any VLESS / VMess / Trojan profile in PattN to `127.0.0.1:40443` while keeping your real server's `SNI`, `Host`, `UUID`, and `Path`:

```text
Address : 127.0.0.1
Port    : 40443
```

Edit `bin\sni-spoofing\config.json` inside your PattN folder to set your Cloudflare / clean `CONNECT_IP` and whitelisted `FAKE_SNI` (saving automatically reloads the running engine):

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

After installation, manage everything from `<PattN>\bin\sni-spoofing\manage.ps1` (or from this repo):

```powershell
.\manage.ps1 status              # Task state, watcher/engine PIDs, config, port 40443
.\manage.ps1 logs -Tail 50       # View recent logs (add -Follow to stream live)
.\manage.ps1 config              # Open config.json in Notepad (auto-reloads on save)
.\manage.ps1 restart             # Restart the background watcher (Admin)
.\manage.ps1 fast-ping           # Set 500-concurrent pings in guiNConfig.json (Admin, PattN closed)
.\manage.ps1 uninstall           # Stop and unregister Scheduled Task (Admin)
.\manage.ps1 uninstall -Purge    # Also remove bin\sni-spoofing folder (Admin)
```

## Troubleshooting

- **Check status & logs:** `.\manage.ps1 status` and `.\manage.ps1 logs -Tail 50`.
- **Port `40443` not listening:** Make sure `PattN.exe` is open and the selected profile (or active test) uses `127.0.0.1:40443` / `0.0.0.0:40443`.
- **Execution policy blocked script:** Run with `powershell -ExecutionPolicy Bypass -File .\install.ps1`.
- **Self-check tests:** `<PattN>\bin\sni-spoofing\venv\Scripts\python.exe <PattN>\bin\sni-spoofing\test_selfcheck.py`.

## Credits & License

Built on [patterniha/SNI-Spoofing](https://github.com/patterniha/SNI-Spoofing) by `@patterniha`. Licensed under the GNU General Public License v3.0 — see [LICENSE](LICENSE).
