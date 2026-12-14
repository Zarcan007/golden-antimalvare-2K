"""Golden AntiMalvare 2K: independent local signature scanner MVP."""
from __future__ import annotations

import hashlib
import io
import json
import os
import queue
import re
import shutil
import sys
import threading
import time
import tkinter as tk
import tempfile
import urllib.parse
import urllib.request
import zipfile
import zlib
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

if os.name == "nt":
    import pystray
    from PIL import Image, ImageDraw
else:
    pystray = None

APP = "Golden AntiMalvare 2K"
APP_VERSION = "0.8.0"
GITHUB_REPOSITORY = "Zarcan007/golden-antimalvare-2K"
GITHUB_API_URL = f"https://api.github.com/repos/{GITHUB_REPOSITORY}/releases/latest"
GOLD, BG, PANEL, TEXT, MUTED, RED, GREEN = "#d7ad48", "#101113", "#191a1d", "#f0e8d2", "#aaa38f", "#ff6565", "#91d7a1"
if os.name == "nt":
    CONFIG_ROOT = Path(os.environ.get("APPDATA", Path.home()))
    CONFIG_NAME = "GoldenAntiMalvare2K"
elif sys.platform == "darwin":
    CONFIG_ROOT = Path.home() / "Library" / "Application Support"
    CONFIG_NAME = "GoldenAntiMalvare2K"
else:
    CONFIG_ROOT = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config"))
    CONFIG_NAME = "golden-antimalvare-2k"
CONFIG = CONFIG_ROOT / CONFIG_NAME
DB_FILE = CONFIG / "signatures.json"
QUARANTINE = CONFIG / "Quarantine"
EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
BUILTIN_DB = {"version": 1, "sha256": {}, "byte_signatures": [{"name": "EICAR test string (harmless test file)", "hex": EICAR.hex()}]}
SUSPICIOUS_COMBOS = [
    ("Encoded PowerShell downloader", (b"powershell", b"-enc", b"frombase64string")),
    ("Script download and execution", (b"downloadstring", b"invoke-expression")),
    ("Hidden script launcher", (b"wscript.shell", b"windowstyle", b"hidden")),
]
MAX_ARCHIVE_MEMBER = 64 * 1024 * 1024
MAX_ARCHIVE_FILES = 2000
MAX_ARCHIVE_DEPTH = 2
MAX_ARCHIVE_TOTAL_SIZE = 256 * 1024 * 1024
MAX_UPDATE_DOWNLOAD_SIZE = 256 * 1024 * 1024
MAX_HASH_ENTRIES = 100000
MAX_BYTE_SIGNATURES = 10000
MAX_BYTE_SIGNATURE_SIZE = 4096


def parse_signature_db(obj):
    if not isinstance(obj, dict):
        raise ValueError("Signature database must be a JSON object")
    hashes = obj.get("sha256", {})
    patterns = obj.get("byte_signatures", [])
    if not isinstance(hashes, dict) or not isinstance(patterns, list):
        raise ValueError("Invalid signature database schema")
    if len(hashes) > MAX_HASH_ENTRIES or len(patterns) > MAX_BYTE_SIGNATURES:
        raise ValueError("Signature database exceeds supported entry limits")

    valid_hashes = {}
    for digest, name in hashes.items():
        if not isinstance(digest, str) or len(digest) != 64 or any(c not in "0123456789abcdefABCDEF" for c in digest):
            raise ValueError("Invalid SHA-256 entry")
        valid_hashes[digest.lower()] = str(name)

    valid_patterns = []
    for pattern in patterns:
        if not isinstance(pattern, dict) or not isinstance(pattern.get("hex"), str):
            raise ValueError("Invalid byte signature entry")
        raw = bytes.fromhex(pattern["hex"])
        if not raw:
            raise ValueError("Byte signatures cannot be empty")
        if len(raw) > MAX_BYTE_SIGNATURE_SIZE:
            raise ValueError("Byte signature exceeds the 4096-byte limit")
        valid_patterns.append((str(pattern.get("name", "Local byte signature")), raw))
    return valid_hashes, valid_patterns, str(obj.get("version", "custom"))


def load_db():
    builtin_patterns = [(p["name"], bytes.fromhex(p["hex"])) for p in BUILTIN_DB["byte_signatures"]]
    try:
        obj = json.loads(DB_FILE.read_text(encoding="utf-8"))
        hashes, patterns, version = parse_signature_db(obj)
        return hashes, builtin_patterns + patterns, version
    except (OSError, ValueError, TypeError):
        return {}, builtin_patterns, "builtin"


def _scan_bytes(data: bytes, rules):
    hashes, patterns, _ = rules
    digest = hashlib.sha256(data).hexdigest()
    if digest in hashes: return ("high", "Known hash signature: " + hashes[digest])
    lower = data.lower()
    for name, pattern in patterns:
        if pattern.lower() in lower: return ("high", "Byte signature: " + name)
    for name, combo in SUSPICIOUS_COMBOS:
        if all(bit in lower for bit in combo): return ("medium", "Suspicious behavior pattern: " + name)
    return ("unknown", "No local signature match; this is not proof of safety")


def _scan_archive(source, rules, depth=0, parent="", budget=None):
    if budget is None:
        budget = {"files": MAX_ARCHIVE_FILES, "bytes": MAX_ARCHIVE_TOTAL_SIZE}
    if depth > MAX_ARCHIVE_DEPTH:
        return None
    try:
        with zipfile.ZipFile(source) as archive:
            for item in archive.infolist():
                if budget["files"] <= 0:
                    return ("incomplete", "Archive scan file-count limit reached")
                budget["files"] -= 1
                if item.is_dir():
                    continue
                if item.file_size > MAX_ARCHIVE_MEMBER or item.file_size > budget["bytes"]:
                    return ("incomplete", "Archive scan size limit reached")
                budget["bytes"] -= item.file_size
                with archive.open(item) as member:
                    data = member.read(item.file_size + 1)
                if len(data) != item.file_size:
                    return ("incomplete", "Archive member size did not match its directory entry")
                name = f"{parent}!{item.filename}" if parent else item.filename
                verdict = _scan_bytes(data, rules)
                if verdict[0] in {"high", "medium"}:
                    return verdict[0], f"Archive member {name}: {verdict[1]}"
                if zipfile.is_zipfile(io.BytesIO(data)):
                    if depth >= MAX_ARCHIVE_DEPTH:
                        return ("incomplete", "Archive nesting depth limit reached")
                    verdict = _scan_archive(io.BytesIO(data), rules, depth + 1, name, budget)
                    if verdict:
                        return verdict
    except (OSError, EOFError, zipfile.BadZipFile, RuntimeError, zlib.error):
        return ("incomplete", "Archive could not be fully inspected")
    return None


def _version_tuple(value):
    match = re.fullmatch(r"v?(\d+)\.(\d+)\.(\d+)", value.strip())
    if not match:
        raise ValueError(f"Unsupported release version: {value!r}")
    return tuple(int(part) for part in match.groups())


def parse_latest_release(payload, current_version=APP_VERSION, platform=None):
    if not isinstance(payload, dict) or payload.get("draft") or payload.get("prerelease"):
        raise ValueError("Latest release metadata is invalid or not stable")
    tag = payload.get("tag_name")
    if not isinstance(tag, str):
        raise ValueError("Latest release has no version tag")
    version = _version_tuple(tag)
    if version <= _version_tuple(current_version):
        return None

    platform = platform or ("windows" if os.name == "nt" else sys.platform)
    if platform == "windows":
        expected_name = "GoldenAntiMalvare2KSetup.exe"
    elif platform.startswith("linux"):
        expected_name = f"golden-antimalvare-2k_{'.'.join(map(str, version))}_all.deb"
    elif platform == "darwin":
        expected_name = "GoldenAntiMalvare2K-macOS.dmg"
    else:
        raise ValueError(f"Updates are not supported on {platform}")

    assets = payload.get("assets")
    if not isinstance(assets, list):
        raise ValueError("Latest release has no downloadable assets")
    asset = next((item for item in assets if isinstance(item, dict) and item.get("name") == expected_name), None)
    if asset is None:
        return {
            "version": ".".join(map(str, version)),
            "asset_available": False,
            "release_url": payload.get("html_url", ""),
        }
    url = asset.get("browser_download_url")
    parsed_url = urllib.parse.urlparse(url or "")
    expected_path = f"/{GITHUB_REPOSITORY}/releases/download/"
    if parsed_url.scheme != "https" or parsed_url.hostname != "github.com" or not parsed_url.path.startswith(expected_path):
        raise ValueError("Release asset URL is not from the official GitHub repository")
    digest = asset.get("digest")
    if not isinstance(digest, str) or not re.fullmatch(r"sha256:[0-9a-fA-F]{64}", digest):
        raise ValueError("Release asset does not provide a valid SHA-256 digest")
    return {
        "version": ".".join(map(str, version)),
        "name": expected_name,
        "url": url,
        "sha256": digest.split(":", 1)[1].lower(),
        "release_url": payload.get("html_url", ""),
    }


def fetch_latest_release(current_version=APP_VERSION, platform=None):
    request = urllib.request.Request(
        GITHUB_API_URL,
        headers={"Accept": "application/vnd.github+json", "User-Agent": APP.replace(" ", "-")},
    )
    with urllib.request.urlopen(request, timeout=15) as response:
        payload = json.loads(response.read(2 * 1024 * 1024 + 1))
    return parse_latest_release(payload, current_version, platform)


def download_release_asset(asset, download_dir=None):
    name = asset.get("name")
    if (
        not isinstance(name, str)
        or Path(name).name != name
        or "/" in name
        or "\\" in name
        or name in {"", ".", ".."}
    ):
        raise ValueError("Invalid release asset filename")
    expected_digest = asset.get("sha256")
    if not isinstance(expected_digest, str) or not re.fullmatch(r"[0-9a-f]{64}", expected_digest):
        raise ValueError("Invalid release asset SHA-256 digest")
    url = urllib.parse.urlparse(asset.get("url", ""))
    if url.scheme != "https" or url.hostname != "github.com" or not url.path.startswith(f"/{GITHUB_REPOSITORY}/releases/download/"):
        raise ValueError("Refusing to download from an untrusted URL")

    destination_dir = Path(download_dir) if download_dir else Path.home() / "Downloads"
    destination_dir.mkdir(parents=True, exist_ok=True)
    destination = destination_dir / name
    temporary = None
    digest = hashlib.sha256()
    total = 0
    try:
        request = urllib.request.Request(asset["url"], headers={"User-Agent": APP.replace(" ", "-")})
        with urllib.request.urlopen(request, timeout=30) as response:
            final_url = urllib.parse.urlparse(response.geturl())
            if final_url.scheme != "https" or final_url.hostname not in {
                "github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com",
            }:
                raise ValueError("Release download redirected to an untrusted host")
            length = response.headers.get("Content-Length")
            if length and int(length) > MAX_UPDATE_DOWNLOAD_SIZE:
                raise ValueError("Release asset exceeds the download size limit")
            with tempfile.NamedTemporaryFile(dir=destination_dir, prefix=f".{name}.", suffix=".part", delete=False) as output:
                temporary = Path(output.name)
                while chunk := response.read(1024 * 1024):
                    total += len(chunk)
                    if total > MAX_UPDATE_DOWNLOAD_SIZE:
                        raise ValueError("Release asset exceeds the download size limit")
                    digest.update(chunk)
                    output.write(chunk)
        if digest.hexdigest() != expected_digest:
            raise ValueError("Downloaded file SHA-256 does not match GitHub's release digest")
        os.replace(temporary, destination)
        temporary = None
        return destination
    finally:
        if temporary and temporary.exists():
            temporary.unlink()


def scan_file(path: Path, depth=0):
    try:
        rules = load_db()
        h = hashlib.sha256()
        sample = bytearray()
        tail = b""
        matched = None
        hashes, patterns, _ = rules
        max_sig = max([len(x[1]) for x in patterns] + [1])
        with path.open("rb") as f:
            while chunk := f.read(1024 * 1024):
                h.update(chunk)
                if len(sample) < 2 * 1024 * 1024: sample.extend(chunk[:2 * 1024 * 1024 - len(sample)])
                joined = tail + chunk
                lower = joined.lower()
                if not matched:
                    for name, pattern in patterns:
                        if pattern.lower() in lower:
                            matched = ("high", "Byte signature: " + name); break
                tail = joined[-(max_sig - 1):] if max_sig > 1 else b""
        digest = h.hexdigest()
        if not matched and digest in hashes: matched = ("high", "Known hash signature: " + hashes[digest])
        if not matched:
            lower = bytes(sample).lower()
            for name, combo in SUSPICIOUS_COMBOS:
                if all(bit in lower for bit in combo):
                    matched = ("medium", "Suspicious behavior pattern: " + name); break
        if not matched and path.suffix.lower() == ".zip":
            matched = _scan_archive(path, rules, depth)
        if matched:
            level, detail = matched
            if level == "incomplete":
                return (path, digest, detail, "Scan incomplete", "error")
            return (path, digest, detail, "Known signature" if level == "high" else "Suspicious", level)
        return (path, digest, "No local signature match; not a clean verdict", "Unknown", "unknown")
    except (OSError, PermissionError) as e:
        return (path, "", str(e), "Could not read", "error")


def compatibility_download_roots(home=None, env=None, platform=None):
    home = Path(home) if home is not None else Path.home()
    env = os.environ if env is None else env
    platform = sys.platform if platform is None else platform
    if platform != "darwin" and not platform.startswith("linux"):
        return []

    prefixes = set()
    wineprefix = env.get("WINEPREFIX")
    if wineprefix:
        prefixes.add(Path(wineprefix).expanduser())
    prefixes.add(home / ".wine")

    bottle_patterns = [
        home / ".local/share/bottles/bottles/*",
        home / ".var/app/com.usebottles.bottles/data/bottles/bottles/*",
        home / ".steam/steam/steamapps/compatdata/*/pfx",
        home / ".steam/root/steamapps/compatdata/*/pfx",
        home / ".local/share/Steam/steamapps/compatdata/*/pfx",
    ]
    if platform == "darwin":
        bottle_patterns.extend([
            home / "Library/Application Support/CrossOver/Bottles/*",
            home / "Library/Application Support/Whisky/Bottles/*",
            home / "Library/Containers/com.isaacmarovitz.Whisky/Bottles/*",
            home / "Library/Application Support/Steam/steamapps/compatdata/*/pfx",
        ])

    for pattern in bottle_patterns:
        prefixes.update(home.glob(str(pattern.relative_to(home))))

    downloads = set()
    for prefix in prefixes:
        users = prefix / "drive_c" / "users"
        try:
            for user in users.iterdir():
                candidate = user / "Downloads"
                if user.is_dir() and candidate.is_dir():
                    downloads.add(candidate)
        except (FileNotFoundError, NotADirectoryError, PermissionError):
            continue
    return sorted(downloads)


def walk_files(root: Path):
    if root.is_file():
        yield root
        return
    skip_names = {".git", "node_modules", "proc", "sys", "dev", "run", "$Recycle.Bin", "System Volume Information"}
    def onerror(_): pass
    for base, dirs, names in os.walk(root, followlinks=False, onerror=onerror):
        dirs[:] = [d for d in dirs if d not in skip_names and not (Path(base) / d).is_symlink()]
        for name in names:
            p = Path(base) / name
            if not p.is_symlink(): yield p


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        CONFIG.mkdir(parents=True, exist_ok=True)
        if not DB_FILE.exists():
            DB_FILE.write_text(json.dumps({"version": 1, "sha256": {}, "byte_signatures": []}, indent=2), encoding="utf-8")
        self.title(APP); self.geometry("1120x730"); self.minsize(900, 620); self.configure(bg=BG)
        self.events = queue.Queue(); self.rows = {}; self.scanning = False; self.observer = None; self.pending = set(); self.tray_icon = None
        self.update_checking = False; self.update_downloading = False; self.available_update = None
        self.status = None; self._style(); self._build()
        if os.name == "nt":
            self.protocol("WM_DELETE_WINDOW", self.hide_to_tray)
            self.bind("<Unmap>", self._on_minimize)
        elif sys.platform == "darwin":
            self.protocol("WM_DELETE_WINDOW", self.withdraw)
            self.createcommand("tk::mac::ReopenApplication", self._reopen_after_close)
            self.createcommand("tk::mac::Quit", self._exit_application)
        else:
            self.protocol("WM_DELETE_WINDOW", self.iconify)
        self.after(100, self._poll); self.start_monitor(); self.after(1500, self.check_for_updates)

    def _style(self):
        s = ttk.Style(self); s.theme_use("clam")
        s.configure("Treeview", background=PANEL, fieldbackground=PANEL, foreground=TEXT, rowheight=30, borderwidth=0)
        s.configure("Treeview.Heading", background="#242326", foreground=GOLD, font=("Segoe UI", 10, "bold"), relief="flat")
        s.map("Treeview", background=[("selected", "#51421f")], foreground=[("selected", "white")])
        s.configure("TProgressbar", troughcolor="#252528", background=GOLD, bordercolor="#252528", lightcolor=GOLD, darkcolor=GOLD)

    def _build(self):
        top = tk.Frame(self, bg=BG, padx=26, pady=18); top.pack(fill="x")
        tk.Label(top, text="✦", fg=GOLD, bg=BG, font=("Segoe UI Symbol", 31)).pack(side="left", padx=(0, 14))
        title = tk.Frame(top, bg=BG); title.pack(side="left")
        tk.Label(title, text=APP, fg=TEXT, bg=BG, font=("Segoe UI", 22, "bold")).pack(anchor="w")
        tk.Label(title, text=f"BAĞIMSIZ YEREL İMZA MOTORU • v{APP_VERSION}", fg=GOLD, bg=BG, font=("Segoe UI", 9, "bold")).pack(anchor="w")
        self.status = tk.Label(top, text="●  Yerel tarayıcı hazır", fg=GREEN, bg=BG, font=("Segoe UI", 10, "bold")); self.status.pack(side="right", anchor="n", pady=8)
        cards = tk.Frame(self, bg=BG, padx=26); cards.pack(fill="x", pady=(0, 14)); self.stat_labels = {}
        for key, label, color in [("scanned", "TARANAN", GOLD), ("threats", "İMZA EŞLEŞMESİ", RED), ("unknown", "BELİRSİZ", MUTED)]:
            box = tk.Frame(cards, bg=PANEL, padx=16, pady=10); box.pack(side="left", fill="x", expand=True, padx=(0, 10))
            tk.Label(box, text=label, fg=MUTED, bg=PANEL, font=("Segoe UI", 9, "bold")).pack(anchor="w")
            v = tk.Label(box, text="0", fg=color, bg=PANEL, font=("Segoe UI", 20, "bold")); v.pack(anchor="w"); self.stat_labels[key] = v
        row1 = tk.Frame(self, bg=BG, padx=26); row1.pack(fill="x", pady=(0, 5))
        self._button(row1, "Dosya tara", self.pick_file, True).pack(side="left", padx=(0, 8))
        self._button(row1, "Klasör tara", self.pick_folder, False).pack(side="left", padx=8)
        self._button(row1, "Seçileni karantinaya al", self.quarantine, False).pack(side="left", padx=8)
        self._button(row1, "İzlemeyi durdur", self.toggle_monitor, False).pack(side="left", padx=8)
        row2 = tk.Frame(self, bg=BG, padx=26); row2.pack(fill="x", pady=(0, 10))
        self._button(row2, "Hızlı tarama", lambda: self.start_scan("quick"), True).pack(side="left", padx=(0, 8))
        self._button(row2, "Tam tarama", lambda: self.start_scan("full"), False).pack(side="left", padx=8)
        self._button(row2, "İmza veritabanı içe aktar", self.import_db, False).pack(side="left", padx=8)
        self._button(row2, "Sonuçları temizle", self.clear, False).pack(side="right")
        row3 = tk.Frame(self, bg=BG, padx=26); row3.pack(fill="x", pady=(0, 10))
        self.check_update_button = self._button(row3, "Güncellemeleri denetle", self.check_for_updates, False)
        self.check_update_button.pack(side="left", padx=(0, 8))
        self.download_update_button = self._button(row3, "Güncellemeyi indir", self.download_update, False)
        self.download_update_button.configure(state="disabled")
        self.download_update_button.pack(side="left", padx=8)
        self.update_info = tk.Label(row3, text="GitHub release denetimi bekleniyor", fg=MUTED, bg=BG, font=("Segoe UI", 9))
        self.update_info.pack(side="left", padx=10)
        self.progress = ttk.Progressbar(self, mode="indeterminate"); self.progress.pack(fill="x", padx=26, pady=(0, 12))
        frame = tk.Frame(self, bg=BG, padx=26); frame.pack(fill="both", expand=True)
        self.table = ttk.Treeview(frame, columns=("file", "verdict", "sha", "detail"), show="headings", selectmode="browse")
        for col, label, width in [("file", "DOSYA", 320), ("verdict", "MOTOR SONUCU", 170), ("sha", "SHA-256", 230), ("detail", "AYRINTI", 330)]:
            self.table.heading(col, text=label); self.table.column(col, width=width, anchor="w")
        for tag, color in [("high", RED), ("medium", GOLD), ("unknown", MUTED), ("error", MUTED)]: self.table.tag_configure(tag, foreground=color)
        scroll = ttk.Scrollbar(frame, orient="vertical", command=self.table.yview); self.table.configure(yscrollcommand=scroll.set)
        self.table.pack(side="left", fill="both", expand=True); scroll.pack(side="right", fill="y")
        foot = tk.Frame(self, bg="#17181a", padx=26, pady=9); foot.pack(fill="x", pady=(10, 0))
        tk.Label(foot, text="Kendi imza motorumuz: SHA-256 ve dosya içi imza eşleşmeleri, birkaç açıklanabilir betik kuralı, ZIP içi tarama, klasör izleme ve karantina. Linux/macOS'ta Wine, Bottles, CrossOver, Whisky ve Steam Proton indirme klasörleri de izlenir. macOS'ta pencereyi kapatmak uygulamayı arka planda bırakır; Dock'tan geri açabilir, uygulama menüsünden tamamen kapatabilirsin. 'Belirsiz' sonucu güvenli demek değildir.", fg=MUTED, bg="#17181a", font=("Segoe UI", 9), wraplength=1050, justify="left").pack(anchor="w")

    def _button(self, parent, text, fn, primary):
        return tk.Button(parent, text=text, command=fn, bg=GOLD if primary else "#272629", fg="#17140c" if primary else TEXT, activebackground="#f0cc70", activeforeground="#17140c", relief="flat", padx=13, pady=8, font=("Segoe UI", 9, "bold"), cursor="hand2")

    def pick_file(self):
        f = filedialog.askopenfilename(title="Select a file")
        if f: self._start_paths([Path(f)])

    def pick_folder(self):
        d = filedialog.askdirectory(title="Select a folder")
        if d: self._start_paths(walk_files(Path(d)))

    def start_scan(self, kind):
        if self.scanning: return
        if kind == "quick":
            targets = [Path.home() / p for p in ("Downloads", "Desktop", "Documents") if (Path.home() / p).exists()]
            targets.extend(compatibility_download_roots())
            if not targets: targets = [Path.home()]
        elif os.name == "nt":
            targets = [Path(os.environ.get("SystemDrive", "C:") + "\\")]
        else:
            targets = [Path("/")]
        roots = (Path("/proc"), Path("/sys"), Path("/dev"), Path("/run"), Path("/var/lib/clamav")) if os.name != "nt" else ()
        def files():
            for target in targets:
                for p in walk_files(target):
                    if any(p == x or x in p.parents for x in roots): continue
                    yield p
        self._start_paths(files())

    def _start_paths(self, paths):
        if self.scanning: return
        self.scanning = True; self.status.config(text="●  Kendi imza motorumuz tarıyor", fg=GOLD); self.progress.start(12)
        def worker():
            count = hits = unknown = errors = 0
            for p in paths:
                result = scan_file(Path(p)); self.events.put(result); count += 1
                if result[4] in {"high", "medium"}: hits += 1
                elif result[4] == "unknown": unknown += 1
                elif result[4] == "error": errors += 1
            self.events.put(("__FINISH__", count, hits, unknown, errors))
        threading.Thread(target=worker, daemon=True).start()

    def start_monitor(self):
        if self.observer and self.observer.is_alive(): return
        roots = [Path.home() / "Desktop", Path.home() / "Downloads", Path(tempfile.gettempdir())]
        compatibility_roots = compatibility_download_roots()
        roots.extend(compatibility_roots)
        roots = list(dict.fromkeys(roots))
        app = self
        class Handler(FileSystemEventHandler):
            def on_created(self, event): self.send(event)
            def on_modified(self, event): self.send(event)
            def on_moved(self, event):
                if not event.is_directory: self.queue_path(event.dest_path)
            def send(self, event):
                if not event.is_directory: self.queue_path(event.src_path)
            def queue_path(self, raw):
                p = Path(raw)
                if p in app.pending: return
                app.pending.add(p)
                def worker():
                    try:
                        time.sleep(1.0)
                        result = scan_file(p); app.events.put(result)
                    finally: app.pending.discard(p)
                threading.Thread(target=worker, daemon=True).start()
        self.observer = Observer()
        for root in roots:
            if root.is_dir():
                try: self.observer.schedule(Handler(), str(root), recursive=True)
                except OSError: pass
        self.observer.start()
        suffix = " + Wine/Proton indirmeleri" if compatibility_roots else ""
        self.status.config(text=f"●  Masaüstü, İndirilenler ve geçici klasör izleniyor{suffix}", fg=GREEN)

    def toggle_monitor(self):
        if self.observer and self.observer.is_alive():
            self.observer.stop(); self.observer.join(timeout=2); self.observer = None
            self.status.config(text="●  Klasör izleme duraklatıldı", fg=MUTED)
        else: self.start_monitor()

    @staticmethod
    def _make_tray_image():
        image = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
        draw = ImageDraw.Draw(image)
        gold = (215, 173, 72, 255)
        draw.polygon([(32, 4), (56, 13), (53, 39), (32, 59), (11, 39), (8, 13)], fill=(25, 26, 29, 255), outline=gold, width=4)
        draw.line([(20, 31), (28, 39), (44, 23)], fill=gold, width=5)
        return image

    def _on_minimize(self, event):
        if event.widget is self and self.state() == "iconic":
            self.after_idle(self.hide_to_tray)

    def hide_to_tray(self):
        if os.name != "nt" or pystray is None:
            self.iconify()
            return
        self.withdraw()
        if self.tray_icon is None:
            menu = pystray.Menu(
                pystray.MenuItem("Golden AntiMalvare 2K'yi aç", self._tray_show, default=True),
                pystray.MenuItem("Uygulamadan çık", self._tray_exit),
            )
            self.tray_icon = pystray.Icon(APP, self._make_tray_image(), APP, menu)
            threading.Thread(target=self.tray_icon.run, daemon=True).start()
        self.status.config(text="●  Sistem tepsisinde çalışıyor", fg=GREEN)

    def _tray_show(self, _icon, _item):
        self.after(0, self._show_from_tray)

    def _show_from_tray(self):
        self.deiconify(); self.lift(); self.focus_force()
        self.status.config(text="●  Yerel tarayıcı hazır", fg=GREEN)

    def _tray_exit(self, _icon, _item):
        self.after(0, self._exit_application)

    def _exit_application(self):
        if self.observer:
            self.observer.stop()
            self.observer.join(timeout=2)
        if self.tray_icon:
            self.tray_icon.stop()
        self.destroy()

    def _reopen_after_close(self):
        self.deiconify()
        self.lift()
        self.focus_force()

    def check_for_updates(self):
        if self.update_checking or self.update_downloading:
            return
        self.update_checking = True
        self.check_update_button.configure(state="disabled")
        self.update_info.config(text="GitHub'daki son sürüm denetleniyor…", fg=MUTED)

        def worker():
            try:
                update = fetch_latest_release()
                self.events.put(("__UPDATE_CHECK_RESULT__", update, None))
            except Exception as error:
                self.events.put(("__UPDATE_CHECK_RESULT__", None, str(error)))

        threading.Thread(target=worker, daemon=True).start()

    def download_update(self):
        if not self.available_update or self.update_downloading:
            return
        update = self.available_update
        self.update_downloading = True
        self.download_update_button.configure(state="disabled")
        self.update_info.config(text=f"v{update['version']} indiriliyor…", fg=GOLD)

        def worker():
            try:
                path = download_release_asset(update)
                self.events.put(("__UPDATE_DOWNLOAD_RESULT__", str(path), None))
            except Exception as error:
                self.events.put(("__UPDATE_DOWNLOAD_RESULT__", None, str(error)))

        threading.Thread(target=worker, daemon=True).start()

    def _handle_update_event(self, event):
        event_type = event[0]
        if event_type == "__UPDATE_CHECK_RESULT__":
            _, update, error = event
            self.update_checking = False
            self.check_update_button.configure(state="normal")
            self.available_update = update
            if error:
                self.update_info.config(text=f"Güncelleme denetlenemedi: {error}", fg=RED)
            elif update:
                if update.get("asset_available", True):
                    self.update_info.config(text=f"Yeni sürüm bulundu: v{update['version']}", fg=GREEN)
                    self.download_update_button.configure(state="normal")
                else:
                    self.update_info.config(
                        text=f"v{update['version']} yayımlandı; bu platform için kurulum dosyası yok.",
                        fg=MUTED,
                    )
                    self.download_update_button.configure(state="disabled")
            else:
                self.update_info.config(text="Uygulama güncel.", fg=GREEN)
                self.download_update_button.configure(state="disabled")
            return

        _, path, error = event
        self.update_downloading = False
        self.download_update_button.configure(state="normal" if self.available_update else "disabled")
        if error:
            self.update_info.config(text=f"İndirme başarısız: {error}", fg=RED)
            return
        self.update_info.config(text=f"Güncelleme indirildi: {path}", fg=GREEN)
        messagebox.showinfo(
            APP,
            f"Güncelleme indirildi:\n{path}\n\nKurulumu başlatmadan önce uygulamayı kapatın.",
        )

    def import_db(self):
        file = filedialog.askopenfilename(title="Import signature database", filetypes=[("JSON signatures", "*.json")])
        if not file: return
        try:
            obj = json.loads(Path(file).read_text(encoding="utf-8"))
            hashes, _, _ = parse_signature_db(obj)
            CONFIG.mkdir(parents=True, exist_ok=True); shutil.copy2(file, DB_FILE)
            messagebox.showinfo(APP, f"Signature database imported ({len(hashes)} hashes).")
        except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as e:
            messagebox.showerror(APP, f"Could not import signatures: {e}")

    def quarantine(self):
        sel = self.table.selection()
        if not sel: return messagebox.showinfo(APP, "Önce listeden bir dosya seç.")
        row = self.rows.get(sel[0]); src = row[0]
        if row[4] not in {"high", "medium"}: return messagebox.showinfo(APP, "Yalnızca riskli işaretlenen dosyalar karantinaya alınabilir.")
        if not messagebox.askyesno(APP, f"Dosya bulunduğu konumdan karantinaya taşınsın mı?\n\n{src}"): return
        try:
            QUARANTINE.mkdir(parents=True, exist_ok=True); dest = QUARANTINE / (row[1] + "_" + src.name); shutil.move(str(src), str(dest))
            messagebox.showinfo(APP, f"Karantinaya taşındı:\n{dest}")
        except OSError as e: messagebox.showerror(APP, f"Karantina işlemi başarısız: {e}")

    def clear(self):
        if self.scanning: return
        self.rows.clear()
        for item in self.table.get_children(): self.table.delete(item)
        self._stats()

    def _poll(self):
        try:
            while True:
                row = self.events.get_nowait()
                if row and row[0] in {"__UPDATE_CHECK_RESULT__", "__UPDATE_DOWNLOAD_RESULT__"}:
                    self._handle_update_event(row)
                    continue
                if row and row[0] == "__FINISH__":
                    _, count, hits, unknown, errors = row
                    self.scanning = False; self.progress.stop()
                    self.status.config(text=f"●  Tarama bitti • {count} dosya • {hits} eşleşme • {unknown} belirsiz • {errors} okunamadı", fg=RED if hits else GOLD)
                    continue
                if len(row) != 5: continue
                path, digest, detail, verdict, level = row
                iid = str(path); vals = (iid, verdict, digest[:20] + "…" if digest else "—", detail)
                if self.table.exists(iid): self.table.item(iid, values=vals, tags=(level,))
                else: self.table.insert("", "end", iid=iid, values=vals, tags=(level,))
                self.rows[iid] = row
        except queue.Empty: pass
        self._stats(); self.after(100, self._poll)

    def _stats(self):
        vals = list(self.rows.values())
        self.stat_labels["scanned"].config(text=str(len(vals)))
        self.stat_labels["threats"].config(text=str(sum(1 for r in vals if r[4] in {"high", "medium"})))
        self.stat_labels["unknown"].config(text=str(sum(1 for r in vals if r[4] == "unknown")))


if __name__ == "__main__":
    App().mainloop()
