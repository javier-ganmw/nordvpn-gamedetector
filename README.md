# 🛡️ NordVPN Guard

Automatically disconnects NordVPN when you launch a game, and reconnects when you're done — so you always have protection during daily use and maximum speed while gaming.

---

## Features

- 🎮 **Auto-disconnect** — detects when a game launches and disconnects NordVPN instantly
- ✅ **Auto-reconnect** — reconnects VPN when the game closes (with configurable delay)
- 🚫 **Exclusions** — prevent specific apps from triggering a disconnect
- 📁 **Folder monitoring** — watch entire Steam/Epic/GOG library folders
- 🔔 **Desktop notifications** — get notified when VPN state changes
- 🖥️ **System tray** — runs quietly in the background, right-click for quick actions

---

## Requirements

- Windows 10 / 11
- [NordVPN](https://nordvpn.com) installed and logged in
- [Python 3.9+](https://www.python.org/downloads/) *(check "Add Python to PATH" during install)*

---

## Installation & Running

### Option A — Run directly with Python

```bash
pip install pystray pillow psutil
python main.py
```

> **Run as Administrator** for full VPN control (right-click → "Run as administrator")

### Option B — Build a standalone .exe

1. Double-click **`BUILD_ON_WINDOWS.bat`**
2. Wait ~30 seconds
3. Find `NordVPN_Guard.exe` in the `dist\` folder
4. Right-click → "Run as administrator"

---

## Usage

| Action | How |
|---|---|
| Open dashboard | Double-click tray icon |
| Quick connect/disconnect | Right-click tray icon |
| Add a game | Dashboard → Watched Games → + Add Game .exe |
| Watch a folder | Dashboard → Watched Folders → + Add Folder |
| Exclude an app | Dashboard → Exclusions → + Add |

### Tray icon colours
- 🟢 **Teal** — VPN connected, monitoring active
- 🔴 **Red** — VPN disconnected
- 🟡 **Yellow** — Game running, VPN disconnected for max speed

---

## How it works

NordVPN's Windows app ignores command-line arguments when run headlessly, so NordVPN Guard controls the VPN at the OS level:

- **Disconnect** — kills `nordvpn-service.exe` and disables the NordLynx network adapter via `netsh`
- **Reconnect** — re-enables the adapter and relaunches NordVPN (which auto-connects)
- **Status detection** — checks running processes and network adapter state every 3 seconds

---

## Config file

Settings are saved to:
```
%APPDATA%\NordVPNGuard\config.json
```

Logs (for troubleshooting) are at:
```
%APPDATA%\NordVPNGuard\error.log
```

---

## Troubleshooting

**VPN isn't disconnecting automatically**
- Make sure you're running as Administrator
- Check `%APPDATA%\NordVPNGuard\error.log` for errors

**App not detecting NordVPN**
- Ensure NordVPN is installed in `C:\Program Files\NordVPN\`
- Make sure you're logged into NordVPN

**False game detections**
- Add the offending app to the Exclusions list in the dashboard

---

## License

MIT
