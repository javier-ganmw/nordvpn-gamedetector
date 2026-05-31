import sys
import os
import json
import threading
import time
import subprocess
import traceback
import psutil
import tkinter as tk
from tkinter import filedialog
import pystray
from pystray import MenuItem as item
from PIL import Image, ImageDraw

# ── Error log ─────────────────────────────────────────────────────────────────
LOG_DIR  = os.path.join(os.environ.get("APPDATA", os.path.expanduser("~")), "NordVPNGuard")
LOG_FILE = os.path.join(LOG_DIR, "error.log")
os.makedirs(LOG_DIR, exist_ok=True)

def log(msg):
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')}  {msg}\n")
    except Exception:
        pass

log("=== NordVPN Guard starting ===")

# ── Config ────────────────────────────────────────────────────────────────────
CONFIG_FILE = os.path.join(LOG_DIR, "config.json")
DEFAULT_CONFIG = {
    "watched_exes":    [],
    "watched_folders": [],
    "excluded_exes":   [],
    "auto_reconnect":  True,
    "reconnect_delay": 5,
    "start_minimized": False,
    "notifications":   True,
}

def load_config():
    if os.path.exists(CONFIG_FILE):
        try:
            with open(CONFIG_FILE) as f:
                data = json.load(f)
            cfg = DEFAULT_CONFIG.copy()
            cfg.update(data)
            return cfg
        except Exception as e:
            log(f"load_config error: {e}")
    return DEFAULT_CONFIG.copy()

def save_config(cfg):
    try:
        with open(CONFIG_FILE, "w") as f:
            json.dump(cfg, f, indent=2)
    except Exception as e:
        log(f"save_config error: {e}")

# ── NordVPN control ───────────────────────────────────────────────────────────
# NordVPN 8.x on Windows: NordVPN.exe is a GUI-only app, ignores CLI args.
# The actual VPN tunnel runs via:
#   - nordvpn-service.exe  (the background service process)
#   - NordLynx adapter     (the WireGuard tunnel network interface)
#
# Most reliable approach: kill/restart nordvpn-service.exe + toggle NordLynx adapter.
# We also find the real Windows service name by scanning sc query output.

NORDVPN_EXE_PATH    = None
NORDVPN_SERVICE_NAME = None   # discovered at startup

def _run(cmd, timeout=10):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                           creationflags=subprocess.CREATE_NO_WINDOW)
        out = (r.stdout + r.stderr).strip()
        log(f"CMD {cmd} => [{r.returncode}] {out[:200]}")
        return r.returncode, out
    except subprocess.TimeoutExpired:
        log(f"CMD {cmd} timed out")
        return -1, ""
    except Exception as e:
        log(f"CMD {cmd} error: {e}")
        return -1, ""

def _find_service_name():
    """Scan all Windows services for one whose binary is nordvpn-service.exe."""
    global NORDVPN_SERVICE_NAME
    try:
        r = subprocess.run(["sc", "query", "type=", "all", "state=", "all"],
                           capture_output=True, text=True, timeout=15,
                           creationflags=subprocess.CREATE_NO_WINDOW)
        current = None
        for line in r.stdout.splitlines():
            line = line.strip()
            if line.startswith("SERVICE_NAME:"):
                current = line.split(":", 1)[1].strip()
            if current and "nordvpn" in line.lower():
                NORDVPN_SERVICE_NAME = current
                log(f"Found NordVPN service: '{current}' (line: {line})")
                break
    except Exception as e:
        log(f"Service scan error: {e}")

    # Also try querying by known names
    if not NORDVPN_SERVICE_NAME:
        for name in ["nordvpn", "NordVPN", "nordvpnservice", "NordVPNService",
                     "nordvpn-service", "NordVpnService", "nord vpn"]:
            rc, out = _run(["sc", "query", name])
            if rc == 0 and "RUNNING" in out or "STOPPED" in out:
                NORDVPN_SERVICE_NAME = name
                log(f"Service found by name guess: '{name}'")
                break

def find_nordvpn():
    global NORDVPN_EXE_PATH
    for c in [r"C:\Program Files\NordVPN\NordVPN.exe",
               r"C:\Program Files (x86)\NordVPN\NordVPN.exe"]:
        if os.path.exists(c):
            NORDVPN_EXE_PATH = c
            log(f"NordVPN GUI: {c}")
            break

    # Log folder for diagnostics
    folder = r"C:\Program Files\NordVPN"
    if os.path.isdir(folder):
        log(f"NordVPN files: {os.listdir(folder)}")

    _find_service_name()

    # Log all nord-related services for diagnostics
    try:
        r = subprocess.run(["sc", "query", "type=", "all", "state=", "all"],
                           capture_output=True, text=True, timeout=15,
                           creationflags=subprocess.CREATE_NO_WINDOW)
        nord_lines = [l.strip() for l in r.stdout.splitlines()
                      if "nord" in l.lower() or "vpn" in l.lower()]
        log(f"Nord/VPN services found: {nord_lines}")
    except Exception as e:
        log(f"Service enum error: {e}")

    # Log network adapters for diagnostics
    try:
        r = subprocess.run(["netsh", "interface", "show", "interface"],
                           capture_output=True, text=True, timeout=10,
                           creationflags=subprocess.CREATE_NO_WINDOW)
        nord_adapters = [l.strip() for l in r.stdout.splitlines()
                         if "nord" in l.lower() or "lync" in l.lower() or "tun" in l.lower()]
        log(f"Nord adapters: {nord_adapters}")
    except Exception as e:
        log(f"Adapter enum error: {e}")

# ── Adapter name discovery ────────────────────────────────────────────────────
def _get_nordvpn_adapter():
    """Return the name of the active NordVPN network adapter, or None."""
    try:
        r = subprocess.run(["netsh", "interface", "show", "interface"],
                           capture_output=True, text=True, timeout=5,
                           creationflags=subprocess.CREATE_NO_WINDOW)
        for line in r.stdout.splitlines():
            ll = line.lower()
            if "nord" in ll or "nordlynx" in ll or "nordtun" in ll:
                # Extract adapter name (last token on the line)
                parts = line.split()
                if parts:
                    # netsh output: "Admin State  State  Type  Interface Name"
                    # Name is the last column, may have spaces
                    name = line.strip().rsplit(None, 1)[-1] if len(parts) > 1 else parts[0]
                    log(f"Found NordVPN adapter: '{name}' from line: '{line.strip()}'")
                    return name
    except Exception as e:
        log(f"_get_nordvpn_adapter error: {e}")
    # Fallback: known names
    for name in ["NordLynx", "nordlynx", "Nord Lynx", "NordTun"]:
        rc, out = _run(["netsh", "interface", "show", "interface", name])
        if rc == 0:
            log(f"Adapter confirmed: '{name}'")
            return name
    return None

# ── VPN Status ────────────────────────────────────────────────────────────────
def get_vpn_status():
    # Method 1: check nordvpn-service.exe process
    vpn_procs = {"nordvpn-service.exe", "nordvpnd.exe", "nordlynx.exe"}
    service_running = False
    try:
        for p in psutil.process_iter(["name"]):
            if p.info.get("name", "").lower() in vpn_procs:
                service_running = True
                break
    except Exception:
        pass

    if not service_running:
        return "disconnected"

    # Method 2: check if adapter is enabled and connected
    try:
        r = subprocess.run(["netsh", "interface", "show", "interface"],
                           capture_output=True, text=True, timeout=5,
                           creationflags=subprocess.CREATE_NO_WINDOW)
        out = r.stdout.lower()
        if ("nordlynx" in out or "nordtun" in out or "nord" in out):
            # Check it's "Connected" not just "Disconnected"
            for line in r.stdout.splitlines():
                if ("nord" in line.lower()) and "connected" in line.lower():
                    return "connected"
                if ("nord" in line.lower()) and "disconnected" in line.lower():
                    return "disconnected"
    except Exception as e:
        log(f"get_vpn_status netsh error: {e}")

    # Method 3: ipconfig tunnel check
    try:
        r = subprocess.run(["ipconfig"], capture_output=True, text=True, timeout=5,
                           creationflags=subprocess.CREATE_NO_WINDOW)
        out = r.stdout.lower()
        if "nordlynx" in out or "nordvpn" in out:
            return "connected"
    except Exception:
        pass

    return "connected" if service_running else "disconnected"

# ── Disconnect ────────────────────────────────────────────────────────────────
def disconnect_vpn():
    log("--- disconnect_vpn() ---")

    # Step 1: Disable adapter via netsh (works as admin, confirmed in logs)
    adapter = _get_nordvpn_adapter() or "NordLynx"
    rc, out = _run(["netsh", "interface", "set", "interface", adapter, "admin=disabled"])
    log(f"Disable adapter '{adapter}': [{rc}] {out}")

    # Step 2: Kill nordvpn-service.exe
    killed = []
    for proc in psutil.process_iter(["name", "pid"]):
        try:
            name = proc.info.get("name", "").lower()
            if name == "nordvpn-service.exe":
                proc.kill()
                killed.append(proc.info["name"])
                log(f"Killed {proc.info['name']} (pid {proc.info['pid']})")
        except Exception as e:
            log(f"Kill error: {e}")

    # Step 3: Stop via service name if found
    if NORDVPN_SERVICE_NAME:
        _run(["sc", "stop", NORDVPN_SERVICE_NAME])

    time.sleep(1)
    status = get_vpn_status()
    log(f"Status after disconnect: {status}")

# ── Connect ───────────────────────────────────────────────────────────────────
def connect_vpn():
    log("--- connect_vpn() ---")

    # Step 1: Re-enable adapter
    adapter = _get_nordvpn_adapter() or "NordLynx"
    rc, out = _run(["netsh", "interface", "set", "interface", adapter, "admin=enabled"])
    log(f"Enable adapter '{adapter}': [{rc}] {out}")

    # Step 2: Start service if found
    if NORDVPN_SERVICE_NAME:
        _run(["sc", "start", NORDVPN_SERVICE_NAME], timeout=20)

    # Step 3: Launch NordVPN GUI (it auto-connects when started)
    if NORDVPN_EXE_PATH:
        try:
            subprocess.Popen([NORDVPN_EXE_PATH],
                             creationflags=subprocess.CREATE_NO_WINDOW)
            log("Launched NordVPN.exe for reconnect")
        except Exception as e:
            log(f"GUI launch error: {e}")

    time.sleep(3)
    status = get_vpn_status()
    log(f"Status after connect: {status}")

# ── Tray icon ─────────────────────────────────────────────────────────────────
def make_tray_icon(status):
    size = 64
    img  = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    d    = ImageDraw.Draw(img)
    palettes = {
        "vpn_on":  ("#4ECDC4", "#1A535C"),
        "vpn_off": ("#FF6B6B", "#C0392B"),
        "gaming":  ("#F7DC6F", "#B8860B"),
    }
    bg, fg = palettes.get(status, palettes["vpn_off"])
    d.ellipse([2, 2, size-2, size-2], fill=bg)
    if status == "vpn_on":
        pts = [32,8, 52,16, 52,36, 32,56, 12,36, 12,16]
        d.polygon(pts, fill=fg)
        d.ellipse([27,17,37,27], fill="white")
        d.line([32,22,32,42], fill="white", width=3)
    elif status == "vpn_off":
        d.line([18,18,46,46], fill=fg, width=6)
        d.line([46,18,18,46], fill=fg, width=6)
    else:
        d.rectangle([16,24,48,40], fill=fg)
        d.ellipse([20,28,28,36], fill="white")
        d.line([44,28,44,36], fill="white", width=2)
        d.line([40,32,48,32], fill="white", width=2)
    return img

# ── Colours ───────────────────────────────────────────────────────────────────
C = {
    "bg":     "#0F1923",
    "card":   "#1A2535",
    "accent": "#4ECDC4",
    "danger": "#FF6B6B",
    "warn":   "#F7DC6F",
    "excl":   "#FF9F43",
    "text":   "#E8F4F8",
    "sub":    "#7A8EA0",
    "border": "#243447",
    "green":  "#27AE60",
    "red":    "#E74C3C",
}

# ── Scrollable frame ──────────────────────────────────────────────────────────
class ScrollableFrame(tk.Frame):
    def __init__(self, parent, bg, **kw):
        super().__init__(parent, bg=bg, **kw)
        self._canvas = tk.Canvas(self, bg=bg, bd=0, highlightthickness=0)
        self._sb     = tk.Scrollbar(self, orient="vertical",
                                    command=self._canvas.yview,
                                    troughcolor=C["border"], bg=C["border"])
        self._canvas.configure(yscrollcommand=self._sb.set)
        self._sb.pack(side="right", fill="y")
        self._canvas.pack(side="left", fill="both", expand=True)
        self.inner = tk.Frame(self._canvas, bg=bg)
        self._win_id = self._canvas.create_window((0, 0), window=self.inner, anchor="nw")
        self.inner.bind("<Configure>", self._on_inner_resize)
        self._canvas.bind("<Configure>", self._on_canvas_resize)
        self._canvas.bind_all("<MouseWheel>", self._on_wheel)

    def _on_inner_resize(self, _):
        self._canvas.configure(scrollregion=self._canvas.bbox("all"))

    def _on_canvas_resize(self, e):
        self._canvas.itemconfig(self._win_id, width=e.width)

    def _on_wheel(self, e):
        self._canvas.yview_scroll(int(-1 * (e.delta / 120)), "units")

# ── Dashboard ─────────────────────────────────────────────────────────────────
class Dashboard(tk.Tk):
    def __init__(self, app):
        super().__init__()
        self.app = app
        self.title("NordVPN Guard")
        self.geometry("640x740")
        self.minsize(560, 500)
        self.configure(bg=C["bg"])
        self.resizable(True, True)
        self.protocol("WM_DELETE_WINDOW", self._hide)
        self.update_idletasks()
        x = (self.winfo_screenwidth()  - 640) // 2
        y = (self.winfo_screenheight() - 740) // 2
        self.geometry(f"640x740+{x}+{y}")
        self._build()
        self._tick()

    def _hide(self): self.withdraw()

    def _tick(self):
        self.refresh()
        self.after(3000, self._tick)

    def _build(self):
        hdr = tk.Frame(self, bg=C["bg"])
        hdr.pack(fill="x", padx=24, pady=(18, 6))
        tk.Label(hdr, text="🛡️  NordVPN Guard",
                 font=("Segoe UI", 22, "bold"), bg=C["bg"], fg=C["text"]).pack(side="left")
        tk.Label(hdr, text="Auto VPN for gaming",
                 font=("Segoe UI", 10), bg=C["bg"], fg=C["sub"]).pack(side="left", padx=14, pady=8)
        self._scroll = ScrollableFrame(self, bg=C["bg"])
        self._scroll.pack(fill="both", expand=True)
        body = self._scroll.inner
        self._status_card(body)
        self._games_card(body)
        self._folders_card(body)
        self._exclusions_card(body)
        self._settings_card(body)
        tk.Label(body,
                 text="Close window → hides to system tray  •  Right-click tray icon for quick actions",
                 font=("Segoe UI", 9), bg=C["bg"], fg=C["sub"]).pack(pady=12)

    def _card(self, parent):
        f = tk.Frame(parent, bg=C["card"],
                     highlightbackground=C["border"], highlightthickness=1)
        f.pack(fill="x", padx=24, pady=5)
        return f

    def _head(self, parent, text, color=None):
        tk.Label(parent, text=text, font=("Segoe UI", 11, "bold"),
                 bg=C["card"], fg=color or C["accent"]).pack(anchor="w", padx=16, pady=(12, 4))

    def _btn(self, parent, text, bg, cmd, fg=None):
        fg = fg or C["text"]
        return tk.Button(parent, text=text, bg=bg, fg=fg, relief="flat",
                         font=("Segoe UI", 10, "bold"), padx=14, pady=6,
                         activebackground=bg, activeforeground=fg,
                         cursor="hand2", command=cmd)

    def _listbox(self, parent, height=4):
        lb = tk.Listbox(parent, bg=C["bg"], fg=C["text"],
                        selectbackground=C["accent"], selectforeground=C["bg"],
                        font=("Segoe UI", 10), height=height, bd=0, highlightthickness=0)
        lb.pack(fill="x", padx=16)
        return lb

    def _status_card(self, parent):
        c = self._card(parent)
        self._head(c, "Current Status")
        row = tk.Frame(c, bg=C["card"])
        row.pack(fill="x", padx=16, pady=(0, 8))
        self._dot = tk.Label(row, text="●", font=("Segoe UI", 26), bg=C["card"])
        self._dot.pack(side="left")
        info = tk.Frame(row, bg=C["card"])
        info.pack(side="left", padx=12)
        self._lbl_main = tk.Label(info, font=("Segoe UI", 13, "bold"), bg=C["card"], fg=C["text"])
        self._lbl_main.pack(anchor="w")
        self._lbl_sub  = tk.Label(info, font=("Segoe UI", 10), bg=C["card"], fg=C["sub"])
        self._lbl_sub.pack(anchor="w")
        br = tk.Frame(c, bg=C["card"])
        br.pack(fill="x", padx=16, pady=(4, 14))
        self._btn(br, "⚡ Connect VPN",   C["green"],
                  lambda: threading.Thread(target=lambda: [connect_vpn(),    self.after(0, self.refresh)], daemon=True).start()
                  ).pack(side="left", padx=(0, 8))
        self._btn(br, "✕ Disconnect VPN", C["red"],
                  lambda: threading.Thread(target=lambda: [disconnect_vpn(), self.after(0, self.refresh)], daemon=True).start()
                  ).pack(side="left")

    def refresh(self):
        vpn  = self.app.vpn_status
        game = self.app.active_game
        if game:
            self._dot.config(fg=C["warn"])
            self._lbl_main.config(text=f"🎮 Gaming: {game}", fg=C["warn"])
            self._lbl_sub.config(text="VPN disconnected for max speed — reconnects when you quit")
        elif vpn == "connected":
            self._dot.config(fg=C["accent"])
            self._lbl_main.config(text="VPN Connected", fg=C["accent"])
            self._lbl_sub.config(text="Protected  •  Will auto-disconnect when a game launches")
        elif vpn == "disconnected":
            self._dot.config(fg=C["danger"])
            self._lbl_main.config(text="VPN Disconnected", fg=C["danger"])
            self._lbl_sub.config(text="Not protected  •  Connect to enable auto-management")
        else:
            self._dot.config(fg=C["sub"])
            self._lbl_main.config(text="NordVPN not detected", fg=C["sub"])
            self._lbl_sub.config(text="Is NordVPN installed and logged in?")
        self.app._update_tray()

    def _games_card(self, parent):
        c = self._card(parent)
        self._head(c, "Watched Games (.exe files)")
        self._games_lb = self._listbox(c, height=4)
        self._reload_games()
        br = tk.Frame(c, bg=C["card"])
        br.pack(fill="x", padx=16, pady=(6, 12))
        self._btn(br, "+ Add Game .exe", C["accent"], self._add_game, fg=C["bg"]).pack(side="left", padx=(0,8))
        self._btn(br, "Remove Selected", C["border"], self._del_game).pack(side="left")

    def _reload_games(self):
        self._games_lb.delete(0, tk.END)
        for p in self.app.cfg["watched_exes"]:
            self._games_lb.insert(tk.END, f"  {os.path.basename(p)}   →  {p}")

    def _add_game(self):
        p = filedialog.askopenfilename(title="Select game .exe",
                                       filetypes=[("Executable","*.exe"),("All files","*.*")])
        if p and p not in self.app.cfg["watched_exes"]:
            self.app.cfg["watched_exes"].append(p)
            save_config(self.app.cfg)
            self._reload_games()

    def _del_game(self):
        sel = self._games_lb.curselection()
        if sel:
            self.app.cfg["watched_exes"].pop(sel[0])
            save_config(self.app.cfg)
            self._reload_games()

    def _folders_card(self, parent):
        c = self._card(parent)
        self._head(c, "Watched Game Folders")
        self._folders_lb = self._listbox(c, height=3)
        self._reload_folders()
        tk.Label(c, text="  Any .exe running from these folders triggers VPN disconnect",
                 font=("Segoe UI", 9), bg=C["card"], fg=C["sub"]).pack(anchor="w", padx=16)
        br = tk.Frame(c, bg=C["card"])
        br.pack(fill="x", padx=16, pady=(6, 12))
        self._btn(br, "+ Add Folder", C["accent"], self._add_folder, fg=C["bg"]).pack(side="left", padx=(0,8))
        self._btn(br, "Remove Selected", C["border"], self._del_folder).pack(side="left")

    def _reload_folders(self):
        self._folders_lb.delete(0, tk.END)
        for p in self.app.cfg["watched_folders"]:
            self._folders_lb.insert(tk.END, f"  {p}")

    def _add_folder(self):
        p = filedialog.askdirectory(title="Select game folder")
        if p and p not in self.app.cfg["watched_folders"]:
            self.app.cfg["watched_folders"].append(p)
            save_config(self.app.cfg)
            self._reload_folders()

    def _del_folder(self):
        sel = self._folders_lb.curselection()
        if sel:
            self.app.cfg["watched_folders"].pop(sel[0])
            save_config(self.app.cfg)
            self._reload_folders()

    def _exclusions_card(self, parent):
        c = self._card(parent)
        self._head(c, "🚫  Exclusions  —  Never disconnect VPN for these", color=C["excl"])
        tip = tk.Frame(c, bg="#1e2d1e")
        tip.pack(fill="x", padx=16, pady=(0, 8))
        tk.Label(tip,
                 text="  Add any app wrongly detected as a game. VPN stays connected\n"
                      "  even if these .exe files run inside a watched folder.",
                 font=("Segoe UI", 9), bg="#1e2d1e", fg="#88c988",
                 justify="left").pack(anchor="w", padx=8, pady=6)
        self._excl_lb = self._listbox(c, height=4)
        self._excl_lb.config(fg=C["excl"])
        self._reload_excl()
        entry_row = tk.Frame(c, bg=C["card"])
        entry_row.pack(fill="x", padx=16, pady=(6, 0))
        tk.Label(entry_row, text="Type name:", font=("Segoe UI", 10),
                 bg=C["card"], fg=C["sub"]).pack(side="left")
        self._excl_var = tk.StringVar()
        tk.Entry(entry_row, textvariable=self._excl_var, width=26,
                 bg=C["bg"], fg=C["text"], insertbackground=C["text"],
                 font=("Segoe UI", 10), bd=0, highlightthickness=1,
                 highlightbackground=C["border"], highlightcolor=C["excl"]
                 ).pack(side="left", padx=8, ipady=4)
        tk.Label(entry_row, text="(e.g. Discord.exe)", font=("Segoe UI", 9),
                 bg=C["card"], fg=C["sub"]).pack(side="left")
        br = tk.Frame(c, bg=C["card"])
        br.pack(fill="x", padx=16, pady=(6, 12))
        self._btn(br, "+ Add .exe File",  C["excl"],  self._add_excl_browse, fg=C["bg"]).pack(side="left", padx=(0,8))
        self._btn(br, "+ Add from Name",  C["border"], self._add_excl_typed).pack(side="left", padx=(0,8))
        self._btn(br, "Remove Selected",  C["border"], self._del_excl).pack(side="left")

    def _reload_excl(self):
        self._excl_lb.delete(0, tk.END)
        for e in self.app.cfg.get("excluded_exes", []):
            self._excl_lb.insert(tk.END, f"  🚫  {e}")

    def _add_excl_browse(self):
        p = filedialog.askopenfilename(title="Select .exe to exclude",
                                       filetypes=[("Executable","*.exe"),("All files","*.*")])
        if p:
            name = os.path.basename(p)
            excl = self.app.cfg.setdefault("excluded_exes", [])
            if name.lower() not in [x.lower() for x in excl]:
                excl.append(name)
                save_config(self.app.cfg)
                self._reload_excl()

    def _add_excl_typed(self):
        name = self._excl_var.get().strip()
        if not name: return
        if not name.lower().endswith(".exe"):
            name += ".exe"
        excl = self.app.cfg.setdefault("excluded_exes", [])
        if name.lower() not in [x.lower() for x in excl]:
            excl.append(name)
            save_config(self.app.cfg)
            self._excl_var.set("")
            self._reload_excl()

    def _del_excl(self):
        sel = self._excl_lb.curselection()
        if sel:
            self.app.cfg["excluded_exes"].pop(sel[0])
            save_config(self.app.cfg)
            self._reload_excl()

    def _settings_card(self, parent):
        c = self._card(parent)
        self._head(c, "Settings")
        inner = tk.Frame(c, bg=C["card"])
        inner.pack(fill="x", padx=16, pady=(0, 14))
        self._v_reconnect = tk.BooleanVar(value=self.app.cfg["auto_reconnect"])
        self._v_notif     = tk.BooleanVar(value=self.app.cfg.get("notifications", True))
        self._v_min       = tk.BooleanVar(value=self.app.cfg.get("start_minimized", False))
        for text, var, key in [
            ("Auto-reconnect VPN when game closes",    self._v_reconnect, "auto_reconnect"),
            ("Show desktop notifications",              self._v_notif,     "notifications"),
            ("Start minimized to tray on next launch",  self._v_min,       "start_minimized"),
        ]:
            tk.Checkbutton(inner, text=text, variable=var,
                           command=lambda k=key, v=var: self._set(k, v.get()),
                           bg=C["card"], fg=C["text"], selectcolor=C["bg"],
                           activebackground=C["card"], activeforeground=C["text"],
                           font=("Segoe UI", 10), bd=0, highlightthickness=0
                           ).pack(anchor="w", pady=2)
        dr = tk.Frame(inner, bg=C["card"])
        dr.pack(fill="x", pady=4)
        tk.Label(dr, text="Reconnect delay after game closes:",
                 font=("Segoe UI", 10), bg=C["card"], fg=C["text"]).pack(side="left")
        self._v_delay = tk.StringVar(value=str(self.app.cfg.get("reconnect_delay", 5)))
        tk.Spinbox(dr, from_=0, to=60, textvariable=self._v_delay, width=4,
                   bg=C["bg"], fg=C["text"], buttonbackground=C["border"],
                   font=("Segoe UI", 10), bd=0,
                   command=lambda: self._set("reconnect_delay", int(self._v_delay.get()))
                   ).pack(side="left", padx=8)
        tk.Label(dr, text="seconds", font=("Segoe UI", 10),
                 bg=C["card"], fg=C["sub"]).pack(side="left")

    def _set(self, key, val):
        self.app.cfg[key] = val
        save_config(self.app.cfg)


# ── App core ──────────────────────────────────────────────────────────────────
class App:
    def __init__(self):
        self.cfg         = load_config()
        self.vpn_status  = "unknown"
        self.active_game = None
        self._vpn_was_on = False
        self.tray        = None
        self.dash        = None
        find_nordvpn()
        threading.Thread(target=self._monitor, daemon=True).start()

    def _monitor(self):
        while True:
            try:
                self.vpn_status = get_vpn_status()
                game = self._detect_game()
                if game and not self.active_game:
                    self.active_game = game
                    self._vpn_was_on = (self.vpn_status == "connected")
                    if self._vpn_was_on:
                        disconnect_vpn()
                        self.vpn_status = get_vpn_status()
                        self._notify(f"🎮 {game} launched — VPN disconnected!")
                    self._update_tray()
                elif not game and self.active_game:
                    closed = self.active_game
                    self.active_game = None
                    if self.cfg["auto_reconnect"] and self._vpn_was_on:
                        delay = int(self.cfg.get("reconnect_delay", 5))
                        if delay:
                            time.sleep(delay)
                        connect_vpn()
                        self.vpn_status = get_vpn_status()
                        self._notify(f"✅ {closed} closed — VPN reconnected.")
                    self._update_tray()
                else:
                    self._update_tray()
            except Exception as e:
                log(f"monitor error: {e}\n{traceback.format_exc()}")
            time.sleep(3)

    def _detect_game(self):
        try:
            running = {p.info["name"].lower()
                       for p in psutil.process_iter(["name"])
                       if p.info.get("name")}
        except Exception:
            return None
        excluded = {x.lower() for x in self.cfg.get("excluded_exes", [])}
        for path in self.cfg["watched_exes"]:
            name = os.path.basename(path).lower()
            if name not in excluded and name in running:
                return os.path.basename(path)
        for folder in self.cfg["watched_folders"]:
            if not os.path.isdir(folder):
                continue
            try:
                for dirpath, _, files in os.walk(folder):
                    for f in files:
                        fl = f.lower()
                        if fl.endswith(".exe") and fl in running and fl not in excluded:
                            return f
            except Exception:
                pass
        return None

    def _notify(self, msg):
        if self.cfg.get("notifications") and self.tray:
            try:
                self.tray.notify(msg, "NordVPN Guard")
            except Exception:
                pass

    def _update_tray(self):
        if not self.tray:
            return
        s = "gaming" if self.active_game else ("vpn_on" if self.vpn_status == "connected" else "vpn_off")
        try:
            self.tray.icon = make_tray_icon(s)
        except Exception:
            pass

    def show_dash(self, *_):
        if self.dash and self.dash.winfo_exists():
            self.dash.deiconify()
            self.dash.lift()
            self.dash.focus_force()
        else:
            threading.Thread(target=self._open_dash, daemon=True).start()

    def _open_dash(self):
        try:
            self.dash = Dashboard(self)
            self.dash.mainloop()
        except Exception:
            log(f"Dashboard error: {traceback.format_exc()}")

    def quit(self, *_):
        log("Quitting")
        if self.tray:
            self.tray.stop()
        sys.exit(0)

    def run(self):
        menu = pystray.Menu(
            item("Open Dashboard",  self.show_dash, default=True),
            pystray.Menu.SEPARATOR,
            item("Connect VPN",    lambda *_: threading.Thread(target=connect_vpn,    daemon=True).start()),
            item("Disconnect VPN", lambda *_: threading.Thread(target=disconnect_vpn, daemon=True).start()),
            pystray.Menu.SEPARATOR,
            item("Quit", self.quit),
        )
        self.tray = pystray.Icon("NordVPNGuard", make_tray_icon("vpn_off"), "NordVPN Guard", menu)
        if not self.cfg.get("start_minimized", False):
            threading.Thread(target=self._open_dash, daemon=True).start()
        self.tray.run()


# ── Entry point ───────────────────────────────────────────────────────────────
if __name__ == "__main__":
    try:
        app = App()
        app.run()
    except Exception:
        err = traceback.format_exc()
        log(f"FATAL: {err}")
        try:
            import tkinter.messagebox as mb
            root = tk.Tk(); root.withdraw()
            mb.showerror("NordVPN Guard — Startup Error",
                         f"Crashed on startup.\n\nLog: {LOG_FILE}\n\n{err}")
            root.destroy()
        except Exception:
            pass
        sys.exit(1)
