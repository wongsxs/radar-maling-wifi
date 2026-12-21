#!/usr/bin/env python3
"""YuuDev Wi-Fi Intruder Radar & Telegram Alert — Zero-dependency Python 3 tool.

Discovers active devices on your local Wi-Fi subnet using parallel ping/UDP probes +
OS ARP/neighbor tables (Windows, Linux, macOS, Termux), flags unknown MAC addresses
as potential intruders against `known_devices.json`, sends Telegram Bot alerts, and
serves a real-time dark security dashboard (`POWERED BY YuuDev | FB : Tri Wahyudi`).
"""

from __future__ import annotations

import concurrent.futures
import html
import http.server
import ipaddress
import json
import os
import platform
import re
import socket
import socketserver
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
WHITELIST_FILE = os.path.join(BASE_DIR, "known_devices.json")


def load_dotenv(path: str) -> None:
    if not os.path.isfile(path):
        return
    try:
        with open(path, "r", encoding="utf-8") as f:
            for raw in f:
                line = raw.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                k = k.strip()
                v = v.strip().strip('"').strip("'")
                if k and k not in os.environ:
                    os.environ[k] = v
    except OSError:
        pass


load_dotenv(os.path.join(BASE_DIR, ".env"))

PORT = int(os.environ.get("RADAR_PORT", "8090"))
SCAN_INTERVAL = max(10, int(os.environ.get("SCAN_INTERVAL", "30")))
BOT_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
CHAT_ID = os.environ.get("TELEGRAM_CHAT_ID", "").strip()
OVERRIDE_SUBNET = os.environ.get("SCAN_SUBNET", "").strip()

# Common OUI prefixes found in Indonesian home Wi-Fi networks (phones, laptops, routers, IoT)
OUI_VENDORS: dict[str, str] = {
    "ac:64:62": "Huawei / ZTE Router",
    "dc:9f:db": "Ubiquiti / Router",
    "f4:f2:6d": "TP-Link",
    "50:c7:bf": "TP-Link",
    "98:da:c4": "TP-Link",
    "c0:25:e9": "TP-Link",
    "e8:de:27": "TP-Link",
    "14:cc:20": "TP-Link",
    "b0:be:76": "TP-Link",
    "c4:e9:84": "TP-Link",
    "d4:6e:0e": "TP-Link",
    "30:b5:c2": "TP-Link",
    "00:e0:4c": "Realtek NIC",
    "00:1a:11": "Google",
    "3c:5a:b4": "Google",
    "f4:f5:d8": "Google",
    "18:d6:c7": "TP-Link",
    "04:d9:f5": "ASUS",
    "2c:fd:a1": "ASUS",
    "38:d5:47": "ASUS",
    "ac:22:0b": "ASUS",
    "70:8b:cd": "ASUS",
    "48:2c:a0": "Xiaomi",
    "64:cc:2e": "Xiaomi",
    "74:23:44": "Xiaomi",
    "78:11:dc": "Xiaomi",
    "98:fa:e3": "Xiaomi",
    "f8:a4:5f": "Xiaomi",
    "28:e3:1f": "Xiaomi",
    "04:cf:8c": "Xiaomi",
    "34:80:b3": "Xiaomi",
    "50:8f:4c": "Xiaomi",
    "58:44:98": "Xiaomi",
    "7c:1d:d9": "Xiaomi",
    "88:c3:97": "Xiaomi",
    "b0:e2:35": "Xiaomi",
    "dc:bf:e9": "Samsung",
    "cc:07:ab": "Samsung",
    "5c:3c:27": "Samsung",
    "34:23:ba": "Samsung",
    "94:35:0a": "Samsung",
    "f4:42:8f": "Samsung",
    "8c:77:12": "Samsung",
    "1c:5a:3e": "Samsung",
    "a8:7c:01": "Samsung",
    "bc:72:b1": "Samsung",
    "e4:58:b8": "Samsung",
    "00:17:c9": "Samsung",
    "38:aa:3c": "Samsung",
    "c0:bd:d1": "Samsung",
    "3c:28:6d": "Apple",
    "a4:83:e7": "Apple",
    "f0:18:98": "Apple",
    "ac:bc:32": "Apple",
    "dc:a9:04": "Apple",
    "7c:04:d0": "Apple",
    "28:cf:da": "Apple",
    "d0:03:4b": "Apple",
    "00:1c:b3": "Apple",
    "b8:27:eb": "Raspberry Pi",
    "dc:a6:32": "Raspberry Pi",
    "e4:5f:01": "Raspberry Pi",
    "24:0a:c4": "Espressif (ESP32)",
    "30:ae:a4": "Espressif (ESP32)",
    "84:cc:a8": "Espressif (ESP32)",
    "c8:c9:a3": "Espressif (ESP32/8266)",
    "ec:fa:bc": "Espressif (ESP)",
    "a4:cf:12": "Espressif (ESP)",
    "94:b9:7e": "Espressif (ESP32)",
    "08:3a:f2": "Espressif (ESP32)",
    "a8:48:fa": "Espressif",
    "2c:f0:5d": "Micro-Star (MSI)",
    "a4:bb:6d": "Dell",
    "d4:be:d9": "Dell",
    "00:50:56": "VMware",
    "08:00:27": "VirtualBox",
    "20:7c:8f": "Intel",
    "8c:ec:4b": "Dell",
    "18:60:24": "HP",
    "3c:d9:2b": "HP",
    "f0:9f:c2": "Ubiquiti",
    "00:0c:43": "MediaTek (Oppo/Vivo/Router)",
    "54:25:ea": "Huawei",
    "48:46:fb": "Huawei",
    "88:cf:98": "Huawei",
    "d0:d7:83": "OPPO",
    "2c:5b:b8": "OPPO",
    "a4:3b:fa": "OPPO / Realme",
    "70:4d:7b": "ASUS",
    "cc:2d:e0": "MikroTik",
    "4c:5e:0c": "MikroTik",
    "b8:69:f4": "MikroTik",
    "d4:ca:6d": "MikroTik",
}


def lookup_vendor(mac: str) -> str:
    prefix = mac.lower()[:8]
    if prefix in OUI_VENDORS:
        return OUI_VENDORS[prefix]
    # Check locally administered bit (randomized MAC on modern Android/iOS)
    try:
        first_octet = int(mac.split(":")[0], 16)
        if first_octet & 0x02:
            return "HP Modern (Random MAC)"
    except ValueError:
        pass
    return "Perangkat Jaringan"


def normalize_mac(raw: str) -> str:
    hex_chars = re.sub(r"[^0-9a-fA-F]", "", raw)
    if len(hex_chars) != 12:
        return ""
    pairs = [hex_chars[i : i + 2].lower() for i in range(0, 12, 2)]
    mac = ":".join(pairs)
    if mac in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"):
        return ""
    return mac


def detect_local_ip() -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"


def detect_subnet(local_ip: str) -> str:
    if OVERRIDE_SUBNET:
        return OVERRIDE_SUBNET
    if local_ip.startswith("127."):
        return "192.168.1.0/24"
    net = ipaddress.ip_network(f"{local_ip}/24", strict=False)
    return str(net)


def ping_one(ip: str) -> None:
    is_win = platform.system().lower() == "windows"
    cmd = ["ping", "-n", "1", "-w", "250", ip] if is_win else ["ping", "-c", "1", "-W", "1", ip]
    extra = {"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0)} if is_win else {}
    try:
        subprocess.run(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=1.5,
            **extra,
        )
    except (subprocess.SubprocessError, OSError):
        pass
    # Also send quick UDP nudge on mDNS/discard port to populate ARP on sleeping phones
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(0.05)
            s.sendto(b"\x00", (ip, 9))
    except OSError:
        pass


def parse_arp_table(local_ip: str) -> dict[str, str]:
    found: dict[str, str] = {}
    is_win = platform.system().lower() == "windows"

    raw_outputs: list[str] = []
    if is_win:
        try:
            out = subprocess.check_output(["arp", "-a"], text=True, errors="ignore", timeout=5)
            raw_outputs.append(out)
        except (subprocess.SubprocessError, OSError):
            pass
    else:
        for cmd in (["ip", "neigh", "show"], ["arp", "-an"]):
            try:
                out = subprocess.check_output(cmd, text=True, errors="ignore", timeout=5)
                raw_outputs.append(out)
            except (subprocess.SubprocessError, OSError):
                pass
        if os.path.isfile("/proc/net/arp"):
            try:
                with open("/proc/net/arp", "r", encoding="utf-8", errors="ignore") as f:
                    raw_outputs.append(f.read())
            except OSError:
                pass

    try:
        net = ipaddress.ip_network(detect_subnet(local_ip), strict=False)
    except ValueError:
        net = None

    for block in raw_outputs:
        for line in block.splitlines():
            ip_match = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", line)
            mac_match = re.search(r"([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})", line)
            if not ip_match or not mac_match:
                continue
            ip_str = ip_match.group(1)
            mac = normalize_mac(mac_match.group(1))
            if not mac:
                continue
            try:
                ip_obj = ipaddress.ip_address(ip_str)
            except ValueError:
                continue
            if ip_obj.is_multicast or ip_obj.is_loopback or ip_str.endswith(".255"):
                continue
            if net and ip_obj not in net:
                continue
            found[ip_str] = mac

    return found


def resolve_hostname(ip: str) -> str:
    try:
        old = socket.getdefaulttimeout()
        socket.setdefaulttimeout(0.25)
        try:
            host, _, _ = socket.gethostbyaddr(ip)
            return host
        finally:
            socket.setdefaulttimeout(old)
    except OSError:
        return "-"


def load_whitelist() -> dict[str, dict]:
    if not os.path.isfile(WHITELIST_FILE):
        return {}
    try:
        with open(WHITELIST_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def save_whitelist(data: dict[str, dict]) -> None:
    with open(WHITELIST_FILE, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)


def send_telegram(text: str) -> tuple[bool, str]:
    if not BOT_TOKEN or not CHAT_ID:
        return False, "TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID belum diset di .env"
    url = f"https://api.telegram.org/bot{BOT_TOKEN}/sendMessage"
    payload = json.dumps({
        "chat_id": CHAT_ID,
        "text": text,
        "parse_mode": "HTML",
    }).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            return resp.status == 200, "Terkirim ke Telegram"
    except (urllib.error.URLError, OSError) as exc:
        return False, f"Gagal kirim Telegram: {exc}"


class RadarState:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.local_ip = detect_local_ip()
        self.subnet = detect_subnet(self.local_ip)
        self.devices: list[dict] = []
        self.last_scan_str = "-"
        self.scan_count = 0
        self.is_scanning = False
        self.logs: list[str] = []
        self.alerted_macs: dict[str, float] = {}

        # Bootstrap whitelist with local router on initial empty state if desired
        self.whitelist = load_whitelist()
        if not self.whitelist:
            self.whitelist = {}
            save_whitelist(self.whitelist)
        self.add_log("Radar Wi-Fi aktif siap memantau jaringan lokal.")

    def add_log(self, msg: str) -> None:
        ts = time.strftime("%H:%M:%S")
        line = f"[{ts}] {msg}"
        with self.lock:
            self.logs.append(line)
            if len(self.logs) > 80:
                self.logs = self.logs[-80:]
        print(f"\033[36m[YuuDev Radar | FB: Tri Wahyudi]\033[0m {line}", flush=True)

    def run_scan(self, notify: bool = True) -> dict:
        with self.lock:
            if self.is_scanning:
                return {"status": "busy"}
            self.is_scanning = True

        try:
            self.local_ip = detect_local_ip()
            self.subnet = detect_subnet(self.local_ip)
            net = ipaddress.ip_network(self.subnet, strict=False)
            hosts = [str(ip) for ip in net.hosts()]

            # Fast 48-thread ping/UDP sweep across local /24
            with concurrent.futures.ThreadPoolExecutor(max_workers=48) as ex:
                ex.map(ping_one, hosts)

            arp_map = parse_arp_table(self.local_ip)

            # Resolve hostnames concurrently
            ips = sorted(arp_map.keys(), key=lambda x: tuple(int(o) for o in x.split(".")))
            with concurrent.futures.ThreadPoolExecutor(max_workers=16) as ex:
                hostnames = dict(zip(ips, ex.map(resolve_hostname, ips)))

            whitelist = load_whitelist()
            scanned: list[dict] = []

            # Always display this host first cleanly
            scanned.append({
                "ip": self.local_ip,
                "mac": "THIS-HOST",
                "vendor": f"{platform.system()} ({platform.machine()})",
                "hostname": socket.gethostname(),
                "known": True,
                "label": "Perangkat Radar Ini",
                "is_router": False,
                "is_self": True,
            })

            now = time.time()
            new_intruders: list[dict] = []

            for ip_str in ips:
                if ip_str == self.local_ip:
                    continue
                mac = arp_map[ip_str]
                vendor = lookup_vendor(mac)
                is_router = ip_str.endswith(".1")
                wl_entry = whitelist.get(mac)
                known = bool(wl_entry)
                label = wl_entry.get("label", "") if wl_entry else ("Router / Gateway" if is_router else "Belum Dikenal")

                dev = {
                    "ip": ip_str,
                    "mac": mac,
                    "vendor": vendor,
                    "hostname": hostnames.get(ip_str, "-"),
                    "known": known,
                    "label": label,
                    "is_router": is_router,
                    "is_self": False,
                }
                scanned.append(dev)

                if not known and not is_router:
                    last_alert = self.alerted_macs.get(mac, 0)
                    if notify and (now - last_alert > 300):
                        new_intruders.append(dev)
                        self.alerted_macs[mac] = now

            with self.lock:
                self.whitelist = whitelist
                self.devices = scanned
                self.scan_count += 1
                self.last_scan_str = time.strftime("%H:%M:%S")

            unknown_cnt = sum(1 for d in scanned if not d["known"])
            self.add_log(
                f"Scan #{self.scan_count} selesai: {len(scanned)} online ({unknown_cnt} perangkat asing)."
            )

            for d in new_intruders:
                alert_msg = (
                    "🚨 <b>PERANGKAT ASING MASUK WI-FI!</b>\n"
                    f"IP: <code>{html.escape(d['ip'])}</code>\n"
                    f"MAC: <code>{html.escape(d['mac'])}</code>\n"
                    f"Vendor: {html.escape(d['vendor'])}\n"
                    f"Waktu: {time.strftime('%Y-%m-%d %H:%M:%S')}\n\n"
                    "⚡ <i>YuuDev Wi-Fi Radar • FB: Tri Wahyudi</i>"
                )
                ok, info = send_telegram(alert_msg)
                self.add_log(f"Alert penyusup {d['ip']} ({d['mac']}): {info}")

            return {"ok": True, "total": len(scanned), "unknown": unknown_cnt}
        finally:
            with self.lock:
                self.is_scanning = False

    def trust_mac(self, mac: str, label: str = "Perangkat Dikenal") -> None:
        norm = normalize_mac(mac)
        if not norm:
            return
        with self.lock:
            wl = load_whitelist()
            wl[norm] = {
                "label": label.strip() or "Perangkat Dikenal",
                "added_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            }
            save_whitelist(wl)
            self.whitelist = wl
            for d in self.devices:
                if d["mac"] == norm:
                    d["known"] = True
                    d["label"] = wl[norm]["label"]
        self.add_log(f"Tandai dikenal: {norm} ({label})")

    def untrust_mac(self, mac: str) -> None:
        norm = normalize_mac(mac)
        if not norm:
            return
        with self.lock:
            wl = load_whitelist()
            wl.pop(norm, None)
            save_whitelist(wl)
            self.whitelist = wl
            for d in self.devices:
                if d["mac"] == norm:
                    d["known"] = False
                    d["label"] = "Belum Dikenal"
        self.add_log(f"Hapus dari whitelist: {norm}")

    def trust_all_current(self) -> int:
        count = 0
        with self.lock:
            wl = load_whitelist()
            for d in self.devices:
                mac = d["mac"]
                if mac != "THIS-HOST" and not d["known"]:
                    lbl = "Router Utama" if d["is_router"] else f"{d['vendor']}"
                    wl[mac] = {
                        "label": lbl,
                        "added_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                    }
                    d["known"] = True
                    d["label"] = lbl
                    count += 1
            save_whitelist(wl)
            self.whitelist = wl
        self.add_log(f"Whitelist semua perangkat saat ini ({count} ditambahkan).")
        return count

    def snapshot(self) -> dict:
        with self.lock:
            return {
                "local_ip": self.local_ip,
                "subnet": self.subnet,
                "last_scan": self.last_scan_str,
                "scan_count": self.scan_count,
                "is_scanning": self.is_scanning,
                "telegram_ready": bool(BOT_TOKEN and CHAT_ID),
                "devices": list(self.devices),
                "logs": list(self.logs),
                "python": platform.python_version(),
                "os": f"{platform.system().lower()} ({platform.machine()})",
                "port": PORT,
            }


STATE = RadarState()


def background_loop() -> None:
    # Run initial scan immediately in background
    STATE.run_scan(notify=True)
    while True:
        time.sleep(SCAN_INTERVAL)
        STATE.run_scan(notify=True)


DASHBOARD_HTML = """<!doctype html>
<html lang="id"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="dark">
<title>YuuDev Wi-Fi Radar | FB: Tri Wahyudi</title>
<style>
:root{color-scheme:dark;scrollbar-color:#30363d #0d1117}
*{box-sizing:border-box}
body{margin:0;background:#0d1117;color:#e6edf3;font-family:system-ui,-apple-system,Segoe UI,sans-serif;line-height:1.45}
.nav{background:#161b22;border-bottom:1px solid #30363d;padding:12px 20px;display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap}
.brand{display:flex;align-items:center;gap:10px;font-weight:800;font-size:17px;color:#f0f6fc}
.brand-sub{color:#8b949e;font-weight:500;font-size:13px}
.badges{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.badge{font-size:12px;font-weight:700;padding:5px 11px;border-radius:99px;border:1px solid #30363d;background:#0d1117;white-space:nowrap}
.b-green{color:#7ee787;border-color:#238636;background:rgba(35,134,54,.15)}
.b-blue{color:#79c0ff;border-color:#1f6feb;background:rgba(31,111,235,.15)}
.b-red{color:#ffa198;border-color:#f85149;background:rgba(248,81,73,.16)}
.b-amber{color:#f2cc60;border-color:#9e6a03;background:rgba(158,106,3,.16)}
.wrap{max-width:1120px;margin:0 auto;padding:20px 16px 38px}
.hero{display:grid;grid-template-columns:250px 1fr;gap:16px;margin-bottom:16px}
@media(max-width:820px){.hero{grid-template-columns:1fr}.col-host{display:none}}
.card{background:#161b22;border:1px solid #30363d;border-radius:14px;padding:16px}
.radar-card{display:flex;flex-direction:column;align-items:center;justify-content:center;text-align:center}
.radar-wrap{position:relative;width:148px;height:148px;border-radius:50%;border:2px solid #238636;background:radial-gradient(circle,rgba(35,134,54,.16) 0%,rgba(13,17,23,.95) 72%);overflow:hidden;margin-bottom:10px}
.radar-ring{position:absolute;inset:24px;border-radius:50%;border:1px dashed rgba(126,231,135,.32)}
.radar-ring2{position:absolute;inset:50px;border-radius:50%;border:1px dashed rgba(126,231,135,.32)}
.radar-sweep{position:absolute;inset:0;border-radius:50%;background:conic-gradient(from 0deg,rgba(63,185,80,.48) 0deg,rgba(63,185,80,0) 70deg);animation:spin 3.2s linear infinite}
@keyframes spin{to{transform:rotate(360deg)}}
.blip{position:absolute;width:10px;height:10px;border-radius:50%;transform:translate(-50%,-50%)}
.blip-ok{background:#4ade80;box-shadow:0 0 10px #4ade80}
.blip-alert{background:#f85149;box-shadow:0 0 12px #f85149;animation:pulse 1s ease-in-out infinite}
@keyframes pulse{50%{transform:translate(-50%,-50%) scale(1.45)}}
.stats-grid{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-bottom:14px}
@media(max-width:720px){.stats-grid{grid-template-columns:repeat(2,1fr)}}
.stat-box{background:#0d1117;border:1px solid #30363d;border-radius:12px;padding:12px 14px}
.label{font-size:11px;font-weight:700;letter-spacing:.06em;color:#8b949e;text-transform:uppercase;margin-bottom:4px}
.val{font-size:24px;font-weight:800;color:#f0f6fc}
.actions{display:flex;gap:10px;flex-wrap:wrap}
.btn{border:0;border-radius:9px;padding:10px 16px;font-weight:700;font-size:13px;cursor:pointer;display:inline-flex;align-items:center;gap:6px;color:#fff}
.btn-blue{background:#1f6feb}.btn-blue:hover{background:#388bfd}
.btn-green{background:#238636}.btn-green:hover{background:#2ea043}
.btn-slate{background:#21262d;border:1px solid #30363d;color:#c9d1d9}.btn-slate:hover{border-color:#58a6ff;color:#58a6ff}
.grid-main{display:grid;grid-template-columns:1.55fr 1fr;gap:16px}
@media(max-width:920px){.grid-main{grid-template-columns:1fr}}
table{width:100%;border-collapse:collapse;font-size:13px}
th{text-align:left;font-size:11px;text-transform:uppercase;letter-spacing:.05em;color:#8b949e;padding:8px;border-bottom:1px solid #30363d}
td{padding:10px 8px;border-bottom:1px solid #21262d;vertical-align:middle}
tr.intruder td{background:rgba(248,81,73,.08)}
.mono{font-family:ui-monospace,SFMono-Regular,Consolas,monospace}
.btn-mini{padding:5px 10px;border-radius:7px;background:#21262d;border:1px solid #30363d;color:#c9d1d9;font-size:12px;font-weight:600;cursor:pointer;white-space:nowrap}
.btn-mini:hover{border-color:#58a6ff;color:#79c0ff}
.log-box{background:#090d14;border:1px solid #30363d;border-radius:10px;padding:12px;height:320px;overflow-y:auto;font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:12px;color:#8b949e}
.log-line{margin-bottom:5px;word-break:break-word}
.toast{display:none;background:rgba(31,111,235,.16);border:1px solid #388bfd;color:#79c0ff;padding:10px 14px;border-radius:10px;font-size:13px;font-weight:600;margin-bottom:14px}
.footer{margin-top:20px;display:flex;justify-content:space-between;flex-wrap:wrap;gap:8px;font-size:12px;color:#8b949e;border-top:1px solid #21262d;padding-top:14px}
</style></head><body>
<header class="nav">
  <div class="brand">📡 YuuDev Wi-Fi Radar <span class="brand-sub">/ Network Intruder Guard</span></div>
  <div class="badges">
    <span class="badge b-green" id="subnetPill">🛡️ Subnet ...</span>
    <span class="badge b-green">📘 FB : Tri Wahyudi</span>
    <span class="badge b-blue">POWERED BY YuuDev</span>
  </div>
</header>

<main class="wrap">
  <div class="toast" id="toast"></div>

  <section class="hero">
    <div class="card radar-card">
      <div class="radar-wrap" id="radarBlips">
        <div class="radar-ring"></div>
        <div class="radar-ring2"></div>
        <div class="radar-sweep"></div>
      </div>
      <div class="label" style="margin:0">STATUS RADAR WI-FI</div>
      <div id="radarStateText" style="font-weight:700;font-size:14px;color:#7ee787;margin-top:4px">Aktif Memantau</div>
    </div>

    <div class="card" style="display:flex;flex-direction:column;justify-content:space-between">
      <div class="stats-grid">
        <div class="stat-box"><div class="label">Total Online</div><div class="val" id="stTotal">0</div></div>
        <div class="stat-box"><div class="label">Dikenal (Aman)</div><div class="val" style="color:#4ade80" id="stKnown">0</div></div>
        <div class="stat-box"><div class="label">Asing / Waspada</div><div class="val" style="color:#f85149" id="stUnknown">0</div></div>
        <div class="stat-box"><div class="label">Bot Telegram</div><div class="val" style="font-size:16px;margin-top:6px" id="stTele">Cek...</div></div>
      </div>
      <div class="actions">
        <button class="btn btn-blue" onclick="triggerScan()" id="btnScan">📡 Scan Wi-Fi Sekarang</button>
        <button class="btn btn-green" onclick="trustAll()">✅ Tandai Semua Dikenal</button>
        <button class="btn btn-slate" onclick="testTelegram()">🔔 Test Alert Telegram</button>
      </div>
    </div>
  </section>

  <section class="grid-main">
    <div class="card">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px">
        <div class="label" style="margin:0">Perangkat Aktif di Jaringan</div>
        <span style="font-size:12px;color:#8b949e" id="lastScan">Scan terakhir: -</span>
      </div>
      <table>
        <thead><tr><th>IP &amp; Label</th><th>MAC Address</th><th class="col-host">Vendor / Host</th><th>Status</th><th style="text-align:right">Aksi</th></tr></thead>
        <tbody id="devBody"></tbody>
      </table>
    </div>

    <div class="card">
      <div class="label" style="margin-bottom:10px">Log Deteksi Real-Time</div>
      <div class="log-box" id="logBox"></div>
    </div>
  </section>

  <footer class="footer">
    <span>📡 <strong>POWERED BY YuuDev</strong> • 📘 <strong>FB : Tri Wahyudi</strong> — Wi-Fi Intruder Radar &amp; Telegram Notifier</span>
    <span id="sysMeta">Python • Local Network Guard</span>
  </footer>
</main>

<script>
function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

function showToast(msg) {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.style.display = 'block';
  setTimeout(() => { el.style.display = 'none'; }, 4000);
}

async function fetchStats() {
  const res = await fetch('/api/stats');
  const data = await res.json();
  document.getElementById('subnetPill').textContent = '🛡️ ' + data.subnet;
  document.getElementById('lastScan').textContent = 'Scan #' + data.scan_count + ' • ' + data.last_scan;
  document.getElementById('sysMeta').textContent = 'Python ' + data.python + ' • ' + data.os + ' • :' + data.port;

  const devs = data.devices || [];
  const unknown = devs.filter(d => !d.known).length;
  const known = devs.length - unknown;

  document.getElementById('stTotal').textContent = devs.length;
  document.getElementById('stKnown').textContent = known;
  document.getElementById('stUnknown').textContent = unknown;
  document.getElementById('stTele').innerHTML = data.telegram_ready
    ? '<span style="color:#4ade80">🟢 Aktif</span>'
    : '<span style="color:#f2cc60">🟡 Belum Di-.env</span>';

  document.getElementById('radarStateText').innerHTML = unknown > 0
    ? '<span style="color:#ff7b72">🚨 ' + unknown + ' Perangkat Asing!</span>'
    : '<span style="color:#7ee787">✅ Jaringan Bersih</span>';

  // Render radar blips deterministically
  const wrap = document.getElementById('radarBlips');
  wrap.querySelectorAll('.blip').forEach(b => b.remove());
  devs.forEach((d, idx) => {
    const angle = (idx * 137.5) * Math.PI / 180;
    const dist = d.is_self ? 0 : (20 + ((idx * 17) % 42));
    const x = 50 + Math.cos(angle) * dist;
    const y = 50 + Math.sin(angle) * dist;
    const dot = document.createElement('div');
    dot.className = 'blip ' + (d.known ? 'blip-ok' : 'blip-alert');
    dot.style.left = x + '%';
    dot.style.top = y + '%';
    dot.title = d.ip + ' (' + d.label + ')';
    wrap.appendChild(dot);
  });

  const tbody = document.getElementById('devBody');
  tbody.innerHTML = '';
  devs.forEach(d => {
    const tr = document.createElement('tr');
    if (!d.known) tr.className = 'intruder';
    const statusBadge = d.known
      ? '<span class="badge b-green">✅ Aman</span>'
      : '<span class="badge b-red">🚨 ASING!</span>';
    let actBtn = '';
    if (!d.is_self) {
      actBtn = d.known
        ? `<button class="btn-mini" onclick="untrust('${esc(d.mac)}')">Cabut</button>`
        : `<button class="btn-mini" style="color:#7ee787;border-color:#238636" onclick="trust('${esc(d.mac)}','${esc(d.vendor)}')">Tandai Dikenal</button>`;
    }
    tr.innerHTML = `
      <td><div class="mono" style="font-weight:700">${esc(d.ip)}</div><div style="font-size:12px;color:#8b949e">${esc(d.label)}</div></td>
      <td class="mono">${esc(d.mac)}</td>
      <td class="col-host"><div>${esc(d.vendor)}</div><div style="font-size:11px;color:#8b949e">${esc(d.hostname)}</div></td>
      <td>${statusBadge}</td>
      <td style="text-align:right">${actBtn}</td>
    `;
    tbody.appendChild(tr);
  });

  const logBox = document.getElementById('logBox');
  logBox.innerHTML = (data.logs || []).slice().reverse().map(l => `<div class="log-line">${esc(l)}</div>`).join('');
}

async function triggerScan() {
  const btn = document.getElementById('btnScan');
  btn.textContent = '⏳ Memindai...';
  btn.disabled = true;
  try {
    const res = await fetch('/api/scan', { method: 'POST' });
    const d = await res.json();
    showToast('Scan selesai: ' + (d.total || 0) + ' perangkat online (' + (d.unknown || 0) + ' asing).');
    await fetchStats();
  } finally {
    btn.textContent = '📡 Scan Wi-Fi Sekarang';
    btn.disabled = false;
  }
}

async function trust(mac, defLabel) {
  const label = prompt('Beri nama perangkat ini (misal: HP Adik / TV Ruang Tamu):', defLabel || 'Perangkat Dikenal');
  if (label === null) return;
  await fetch('/api/trust', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ mac, label })
  });
  showToast('Perangkat ' + mac + ' ditandai sebagai aman.');
  await fetchStats();
}

async function untrust(mac) {
  await fetch('/api/untrust', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ mac })
  });
  showToast('Status aman untuk ' + mac + ' dicabut.');
  await fetchStats();
}

async function trustAll() {
  const res = await fetch('/api/trust-all', { method: 'POST' });
  const d = await res.json();
  showToast((d.added || 0) + ' perangkat saat ini dimasukkan ke whitelist.');
  await fetchStats();
}

async function testTelegram() {
  const res = await fetch('/api/test-telegram', { method: 'POST' });
  const d = await res.json();
  showToast(d.message || 'Selesai.');
}

fetchStats();
setInterval(fetchStats, 4000);
</script>
</body></html>
"""


class RadarHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args) -> None:
        pass

    def _send_json(self, code: int, obj: dict) -> None:
        raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def _send_html(self, html_text: str) -> None:
        raw = html_text.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        path = urllib.parse.urlparse(self.path).path
        if path == "/api/stats":
            return self._send_json(200, STATE.snapshot())
        if path == "/health":
            return self._send_json(200, {"ok": True, "service": "yuudev-wifi-radar"})
        if path in ("/", "/index.html"):
            return self._send_html(DASHBOARD_HTML)
        self._send_json(404, {"error": "Not found"})

    def do_POST(self) -> None:
        path = urllib.parse.urlparse(self.path).path
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length) if length > 0 else b"{}"
        try:
            payload = json.loads(body.decode("utf-8", errors="ignore")) if body.strip() else {}
        except json.JSONDecodeError:
            payload = {}

        if path == "/api/scan":
            return self._send_json(200, STATE.run_scan(notify=True))
        if path == "/api/trust":
            STATE.trust_mac(payload.get("mac", ""), payload.get("label", "Perangkat Dikenal"))
            return self._send_json(200, {"ok": True})
        if path == "/api/untrust":
            STATE.untrust_mac(payload.get("mac", ""))
            return self._send_json(200, {"ok": True})
        if path == "/api/trust-all":
            added = STATE.trust_all_current()
            return self._send_json(200, {"ok": True, "added": added})
        if path == "/api/test-telegram":
            ok, msg = send_telegram(
                "📡 <b>TEST RADAR WI-FI BERHASIL!</b>\n"
                f"Subnet: <code>{html.escape(STATE.subnet)}</code>\n"
                "Bot siap mengirim alert kalau ada penyusup masuk.\n\n"
                "⚡ <i>YuuDev Wi-Fi Radar • FB: Tri Wahyudi</i>"
            )
            STATE.add_log(f"Test Telegram: {msg}")
            return self._send_json(200, {"ok": ok, "message": msg})
        self._send_json(404, {"error": "Unknown API"})


class ReusableTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    print(
        f"""
\033[36m╔══════════════════════════════════════════════════════════════╗
║   📡  YuuDev WI-FI RADAR • INTRUDER GUARD & TELEGRAM ALERT   ║
║   🚀 POWERED BY YuuDev   |   📘 FB : Tri Wahyudi             ║
╠══════════════════════════════════════════════════════════════╣\033[0m
  Panel Web  : http://localhost:{PORT}
  Subnet     : {STATE.subnet} (Host: {STATE.local_ip})
  Interval   : {SCAN_INTERVAL}s otomatis
  Telegram   : {'AKTIF' if (BOT_TOKEN and CHAT_ID) else 'Belum diset di .env (opsional)'}
\033[36m╚══════════════════════════════════════════════════════════════╝\033[0m
""",
        flush=True,
    )
    t = threading.Thread(target=background_loop, daemon=True)
    t.start()
    with ReusableTCPServer(("0.0.0.0", PORT), RadarHandler) as httpd:
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("\nRadar Wi-Fi dihentikan.")
            sys.exit(0)
