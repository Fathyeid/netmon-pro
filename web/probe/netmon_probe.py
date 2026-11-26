#!/usr/bin/env python3
"""
NetMon Pro probe (collector).

Runs INSIDE the monitored network (Windows or Linux, Python 3.8+, standard library only).
It discovers devices, checks them continuously, records outages and pushes everything
to the NetMon backend (Supabase). The web dashboard reads from that backend.

Nothing here changes any network device configuration: it only reads (ping, TCP connect,
ARP table, DNS, SNMP GET).

Usage:  python netmon_probe.py [--config config.json] [--once] [--selftest]
"""
import argparse, concurrent.futures as cf, csv, io, ipaddress, json, os, platform, re, smtplib, socket, ssl
import struct, subprocess, sys, threading, time, traceback, uuid, urllib.request, urllib.error
from email.message import EmailMessage
from datetime import datetime, timezone

VERSION = "1.0.0"
IS_WIN = platform.system().lower().startswith("win")
LOG_LOCK = threading.Lock()


def log(*a):
    with LOG_LOCK:
        print(datetime.now().strftime("%Y-%m-%d %H:%M:%S"), *a, flush=True)


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


# ----------------------------------------------------------------------------- vendors (OUI)
OUI_MIN = {
    "00:50:56": "VMware", "00:0C:29": "VMware", "08:00:27": "VirtualBox", "52:54:00": "QEMU/KVM", "00:15:5D": "Microsoft Hyper-V",
    "B8:27:EB": "Raspberry Pi", "DC:A6:32": "Raspberry Pi", "E4:5F:01": "Raspberry Pi", "D8:3A:DD": "Raspberry Pi",
    "FC:EC:DA": "Ubiquiti", "24:5A:4C": "Ubiquiti", "78:8A:20": "Ubiquiti", "F0:9F:C2": "Ubiquiti", "74:AC:B9": "Ubiquiti", "68:D7:9A": "Ubiquiti", "44:D9:E7": "Ubiquiti", "80:2A:A8": "Ubiquiti",
    "00:0C:42": "MikroTik", "4C:5E:0C": "MikroTik", "6C:3B:6B": "MikroTik", "E4:8D:8C": "MikroTik", "2C:C8:1B": "MikroTik", "CC:2D:E0": "MikroTik",
    "00:1B:21": "Intel", "3C:97:0E": "Intel", "A4:4C:C8": "Intel", "00:1E:67": "Intel",
    "00:1A:A0": "Dell", "F8:BC:12": "Dell", "14:18:77": "Dell", "B0:83:FE": "Dell",
    "3C:D9:2B": "HP", "00:1F:29": "HP", "94:57:A5": "HP", "10:E7:C6": "HP", "EC:B1:D7": "HP",
    "00:21:5A": "HP", "A0:D3:C1": "HP", "00:1C:C4": "HP",
    "00:00:0C": "Cisco", "00:1B:54": "Cisco", "00:1E:13": "Cisco", "F4:CF:E2": "Cisco", "00:26:CB": "Cisco", "70:69:5A": "Cisco",
    "00:1D:7E": "Cisco-Linksys", "00:18:F8": "Cisco-Linksys",
    "00:0B:86": "Aruba", "24:DE:C6": "Aruba", "6C:F3:7F": "Aruba", "94:B4:0F": "Aruba", "20:4C:03": "Aruba",
    "00:1F:33": "Netgear", "A0:63:91": "Netgear", "C0:3F:0E": "Netgear", "9C:3D:CF": "Netgear",
    "50:C7:BF": "TP-Link", "98:DA:C4": "TP-Link", "F4:F2:6D": "TP-Link", "14:CC:20": "TP-Link", "EC:08:6B": "TP-Link", "B0:95:75": "TP-Link", "C0:06:C3": "TP-Link", "1C:3B:F3": "TP-Link",
    "00:1D:0F": "TP-Link", "60:32:B1": "TP-Link", "30:DE:4B": "TP-Link", "D8:07:B6": "TP-Link",
    "C8:3A:35": "Tenda", "00:90:4C": "Epigram/Broadcom", "00:E0:4C": "Realtek", "52:54:AB": "Realtek",
    "00:0C:E7": "MediaTek", "04:D4:C4": "ASUS", "1C:87:2C": "ASUS", "AC:22:0B": "ASUS", "00:1A:92": "ASUS", "2C:56:DC": "ASUS",
    "28:CF:E9": "Apple", "A4:5E:60": "Apple", "F0:18:98": "Apple", "3C:07:54": "Apple", "BC:92:6B": "Apple", "14:7D:DA": "Apple",
    "00:16:6F": "Intel", "00:15:17": "Intel", "74:D4:35": "Giga-Byte", "00:1F:C6": "ASUS",
    "00:12:FB": "Samsung", "5C:0A:5B": "Samsung", "A8:F2:74": "Samsung", "8C:77:12": "Samsung", "00:07:AB": "Samsung",
    "00:0E:7F": "HP", "00:80:77": "Brother", "00:1B:A9": "Brother", "30:05:5C": "Brother",
    "00:00:48": "Epson", "00:26:AB": "Epson", "64:EB:8C": "Epson", "00:00:85": "Canon", "00:BB:C1": "Canon", "00:1E:8F": "Canon",
    "00:00:AA": "Xerox", "00:00:74": "Ricoh", "00:26:73": "Ricoh", "00:17:C8": "Kyocera", "00:C0:EE": "Kyocera",
    "00:40:8C": "Axis", "AC:CC:8E": "Axis", "B8:A4:4F": "Axis", "00:0F:7C": "ACTi", "4C:11:BF": "Hikvision", "C0:56:E3": "Hikvision", "BC:AD:28": "Hikvision",
    "44:19:B6": "Hikvision", "28:57:BE": "Hikvision", "A4:14:37": "Hikvision", "3C:EF:8C": "Dahua", "E0:50:8B": "Dahua", "9C:8E:CD": "Dahua", "90:02:A9": "Dahua",
    "00:11:32": "Synology", "00:08:9B": "QNAP", "24:5E:BE": "QNAP", "00:14:FD": "Thecus",
    "EC:71:DB": "Reolink", "B0:A7:32": "Espressif", "24:6F:28": "Espressif", "A4:CF:12": "Espressif", "30:AE:A4": "Espressif", "84:0D:8E": "Espressif",
    "18:B4:30": "Nest", "00:17:88": "Philips Hue", "D0:73:D5": "LIFX", "7C:2F:80": "Gigaset",
    "00:1E:C9": "Dell", "00:24:E8": "Dell", "F0:1F:AF": "Dell", "D4:BE:D9": "Dell",
    "68:05:CA": "Intel", "00:0D:3A": "Microsoft", "7C:1E:52": "Microsoft", "28:18:78": "Microsoft",
    "00:1A:6C": "Cisco", "00:23:EB": "Cisco", "C4:71:54": "Cisco", "E8:65:49": "Cisco",
    "00:04:96": "Extreme", "00:E0:2B": "Extreme", "00:1B:63": "Apple", "00:25:90": "Supermicro", "0C:C4:7A": "Supermicro",
    "00:30:48": "Supermicro", "AC:1F:6B": "Supermicro", "00:1B:78": "HP", "70:10:6F": "HP",
    "00:0F:E2": "H3C", "3C:E5:A6": "H3C", "00:E0:FC": "Huawei", "00:9A:CD": "Huawei", "AC:E2:15": "Huawei", "48:46:FB": "Huawei", "00:18:82": "Huawei",
    "0C:96:E6": "Huawei", "F8:E8:11": "Huawei", "20:F3:A3": "Huawei", "04:C0:6F": "Huawei", "E0:19:1D": "Huawei", "70:72:3C": "Huawei",
    "00:25:9E": "Huawei", "28:6E:D4": "Huawei", "BC:76:70": "Huawei", "F4:C7:14": "Huawei", "8C:34:FD": "Huawei",
    "34:CE:00": "Xiaomi", "64:09:80": "Xiaomi", "78:11:DC": "Xiaomi", "50:EC:50": "Xiaomi", "28:6C:07": "Xiaomi",
    "00:0A:E4": "Wistron", "00:19:21": "Elitegroup", "A0:36:9F": "Intel", "00:50:F2": "Microsoft", "00:03:FF": "Microsoft",
    "C8:D7:19": "Cisco", "00:1C:0E": "Cisco", "B4:A5:EF": "Sercomm", "D8:47:32": "TP-Link", "E8:94:F6": "TP-Link",
    "00:E0:4B": "Jump", "B0:BE:76": "TP-Link", "F8:1A:67": "TP-Link", "00:27:19": "TP-Link", "10:FE:ED": "TP-Link",
    "74:DA:88": "TP-Link", "30:B5:C2": "TP-Link", "00:0A:EB": "TP-Link", "54:C8:0F": "TP-Link",
    "04:18:D6": "Ubiquiti", "00:27:22": "Ubiquiti", "B4:FB:E4": "Ubiquiti", "E0:63:DA": "Ubiquiti", "FC:EC:DA": "Ubiquiti", "AC:8B:A9": "Ubiquiti", "70:A7:41": "Ubiquiti",
    "84:D8:1B": "TP-Link", "00:1F:A4": "Shenzhen", "00:1E:58": "D-Link", "00:17:9A": "D-Link", "1C:7E:E5": "D-Link", "28:10:7B": "D-Link", "00:05:5D": "D-Link", "00:13:46": "D-Link",
    "00:11:95": "D-Link", "90:94:E4": "D-Link", "C8:BE:19": "D-Link", "00:0D:88": "D-Link",
    "E0:CB:4E": "ASUS", "F0:79:59": "ASUS", "30:5A:3A": "ASUS", "00:23:54": "ASUS", "BC:EE:7B": "ASUS",
    "00:19:5B": "D-Link", "00:15:E9": "D-Link", "00:22:B0": "D-Link", "B8:A3:86": "D-Link",
    "00:0A:B8": "Cisco", "00:07:7D": "Cisco", "00:0E:84": "Cisco", "00:22:55": "Cisco", "00:24:14": "Cisco",
    "00:22:6B": "Cisco-Linksys", "00:25:9C": "Cisco-Linksys", "C0:C1:C0": "Cisco-Linksys", "00:14:BF": "Cisco-Linksys",
    "00:90:7F": "WatchGuard", "00:0B:6B": "Wistron", "00:14:78": "TP-Link", "00:19:E0": "TP-Link",
    "6C:AD:F8": "Azurewave", "00:1C:F0": "D-Link", "F0:7D:68": "D-Link",
    "00:0C:43": "Ralink/MediaTek", "00:90:A9": "Western Digital", "00:14:EE": "Western Digital",
    "00:1D:60": "ASUS", "00:1E:8C": "ASUS", "00:22:15": "ASUS", "00:24:8C": "ASUS",
    "FC:AA:14": "Giga-Byte", "1C:1B:0D": "Giga-Byte", "00:24:1D": "Giga-Byte",
    "00:19:99": "Fujitsu", "00:80:0F": "SMSC", "00:10:5A": "3Com", "00:50:DA": "3Com",
    "00:1E:0B": "HP", "00:25:B3": "HP", "2C:76:8A": "HP", "D4:85:64": "HP", "E4:11:5B": "HP", "00:11:0A": "HP", "00:0F:20": "HP", "00:11:85": "HP",
    "00:16:35": "HP", "00:17:A4": "HP", "00:18:FE": "HP", "00:19:BB": "HP", "00:1A:4B": "HP", "00:1C:C4": "HP", "00:1E:0B": "HP",
}

AP_VENDORS = ("ubiquiti", "ruckus", "aruba", "meraki", "engenius", "cambium", "grandstream", "tp-link", "mikrotik", "cisco", "huawei", "d-link", "tenda", "netgear", "asus")


class Vendors:
    def __init__(self, data_dir):
        self.table = {k.replace(":", "").upper(): v for k, v in OUI_MIN.items()}
        self.path = os.path.join(data_dir, "oui.csv")
        self.loaded_full = False
        self._load_cache()

    def _load_cache(self):
        if os.path.exists(self.path):
            try:
                with open(self.path, encoding="utf-8", errors="ignore", newline="") as f:
                    for row in csv.reader(f):
                        if len(row) >= 3 and re.fullmatch(r"[0-9A-Fa-f]{6}", row[1] or ""):
                            self.table[row[1].upper()] = row[2].strip()
                self.loaded_full = True
            except Exception as e:
                log("oui cache read failed:", e)

    def refresh_async(self):
        if self.loaded_full:
            return

        def run():
            try:
                req = urllib.request.Request("https://standards-oui.ieee.org/oui/oui.csv", headers={"User-Agent": "netmon-probe"})
                data = urllib.request.urlopen(req, timeout=30).read()
                with open(self.path, "wb") as f:
                    f.write(data)
                self._load_cache()
                log("IEEE OUI table loaded:", len(self.table), "prefixes")
            except Exception as e:
                log("could not download the full IEEE OUI list (using the built-in short list):", e)
        threading.Thread(target=run, daemon=True).start()

    def lookup(self, mac):
        if not mac:
            return None
        m = re.sub(r"[^0-9A-Fa-f]", "", mac).upper()
        if len(m) < 6:
            return None
        first = int(m[:2], 16)
        if first & 2:  # locally administered (randomised / virtual) MAC
            return self.table.get(m[:6]) or "Private/virtual MAC"
        return self.table.get(m[:6])


# ----------------------------------------------------------------------------- system helpers
def run_cmd(args, timeout=30):
    try:
        cp = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout, text=True,
                            errors="replace", creationflags=(0x08000000 if IS_WIN else 0))
        return cp.returncode, cp.stdout
    except FileNotFoundError:
        return 127, "command not found: " + str(args[0])
    except subprocess.TimeoutExpired as e:
        return 124, (e.stdout or "") if isinstance(e.stdout, str) else "timeout"


def valid_ipv4(s):
    try:
        return isinstance(ipaddress.ip_address(s), ipaddress.IPv4Address)
    except Exception:
        return False


def valid_host(s):
    return bool(re.fullmatch(r"[A-Za-z0-9._-]{1,253}", s or ""))


_ICMP_OK = None


def icmp_works():
    global _ICMP_OK
    if _ICMP_OK is None:
        rc, out = ping_raw("127.0.0.1", 1, 1000)
        _ICMP_OK = bool(rc[0]) if isinstance(rc, tuple) else False
    return _ICMP_OK


def ping_raw(ip, count, timeout_ms):
    """Returns ((replies>0), replies, [rtts]) wrapped as (tuple, text)."""
    if not valid_ipv4(ip):
        return (False, 0, []), "invalid ip"
    if IS_WIN:
        args = ["ping", "-n", str(count), "-w", str(int(timeout_ms)), ip]
    else:
        args = ["ping", "-n", "-c", str(count), "-W", str(max(1, int(round(timeout_ms / 1000.0)))), ip]
    rc, out = run_cmd(args, timeout=count * (timeout_ms / 1000.0 + 1.5) + 3)
    rtts = []
    for m in re.finditer(r"time[=<]\s*([0-9.]+)\s*ms", out, re.I):
        rtts.append(float(m.group(1)))
    # Windows prints "Reply from X: ... TTL=" also for "Destination host unreachable" replies from a router: require time= and TTL=
    if IS_WIN:
        good = len(re.findall(r"TTL=", out, re.I))
        rtts = rtts[:good]
    return (len(rtts) > 0, len(rtts), rtts), out


def tcp_try(ip, port, timeout_s):
    """Returns ('open'|'refused'|'closed', rtt_ms)."""
    t0 = time.time()
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout_s)
    try:
        s.connect((ip, int(port)))
        return "open", (time.time() - t0) * 1000.0
    except ConnectionRefusedError:
        return "refused", (time.time() - t0) * 1000.0   # host answered with RST: it is alive
    except socket.timeout:
        return "closed", None
    except OSError as e:
        # WSAECONNREFUSED on Windows maps to ConnectionRefusedError too; everything else = no answer
        return "closed", None
    finally:
        try:
            s.close()
        except Exception:
            pass


DEFAULT_TCP_PORTS = [443, 80, 22, 445, 3389, 135, 139, 53, 8080, 9100, 554, 23, 8291, 631, 8443]


def read_arp():
    table = {}
    if IS_WIN:
        rc, out = run_cmd(["arp", "-a"])
        for m in re.finditer(r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})\s+(\w+)", out):
            if m.group(3).lower().startswith("dyn") or m.group(3).lower().startswith("sta"):
                table[m.group(1)] = m.group(2).replace("-", ":").upper()
    else:
        rc, out = run_cmd(["ip", "neigh", "show"])
        if rc == 0:
            for m in re.finditer(r"(\d+\.\d+\.\d+\.\d+)\s+dev\s+\S+\s+lladdr\s+([0-9a-fA-F:]{17})", out):
                table[m.group(1)] = m.group(2).upper()
        if not table:
            rc, out = run_cmd(["arp", "-an"])
            for m in re.finditer(r"\((\d+\.\d+\.\d+\.\d+)\)\s+at\s+([0-9a-fA-F:]{11,17})", out):
                table[m.group(1)] = m.group(2).upper()
    table = {k: v for k, v in table.items() if v not in ("FF:FF:FF:FF:FF:FF", "00:00:00:00:00:00")}
    return table


def local_ip_guess():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("10.255.255.255", 1))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return None


def local_networks():
    """Best effort list of local IPv4 networks (as ipaddress networks, /24 or smaller), gateway guess."""
    nets = []
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("10.255.255.255", 1))
        ip = s.getsockname()[0]
        s.close()
        nets.append(ipaddress.ip_network(ip + "/24", strict=False))
    except Exception:
        pass
    if IS_WIN:
        rc, out = run_cmd(["ipconfig"])
        for m in re.finditer(r"IPv4[^\n]*?:\s*(\d+\.\d+\.\d+\.\d+)[\s\S]*?Subnet Mask[^\n]*?:\s*(\d+\.\d+\.\d+\.\d+)", out):
            try:
                n = ipaddress.ip_network(m.group(1) + "/" + m.group(2), strict=False)
                if n.prefixlen < 22:
                    n = ipaddress.ip_network(m.group(1) + "/24", strict=False)
                nets.append(n)
            except Exception:
                pass
    else:
        rc, out = run_cmd(["ip", "-o", "-4", "addr", "show"])
        for m in re.finditer(r"inet\s+(\d+\.\d+\.\d+\.\d+/\d+)", out):
            try:
                n = ipaddress.ip_network(m.group(1), strict=False)
                if n.is_loopback or n.is_link_local:
                    continue
                if n.prefixlen < 22:
                    n = ipaddress.ip_network(m.group(1).split("/")[0] + "/24", strict=False)
                nets.append(n)
            except Exception:
                pass
    seen, res = set(), []
    for n in nets:
        if str(n) not in seen and not n.is_loopback:
            seen.add(str(n)); res.append(n)
    return res


def default_gateway():
    try:
        if IS_WIN:
            rc, out = run_cmd(["ipconfig"])
            m = re.search(r"Default Gateway[^\n]*?:\s*(\d+\.\d+\.\d+\.\d+)", out)
            return m.group(1) if m else None
        rc, out = run_cmd(["ip", "route", "show", "default"])
        m = re.search(r"default via (\d+\.\d+\.\d+\.\d+)", out)
        return m.group(1) if m else None
    except Exception:
        return None


# ----------------------------------------------------------------------------- SNMP v2c (GET / GETNEXT), pure python
def _enc_len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _tlv(t, v):
    return bytes([t]) + _enc_len(len(v)) + v


def _enc_int(i):
    if i == 0:
        return _tlv(2, b"\x00")
    n = (i.bit_length() + 8) // 8
    return _tlv(2, i.to_bytes(n, "big", signed=True))


def _enc_oid(oid):
    p = [int(x) for x in oid.strip(".").split(".")]
    b = bytearray([40 * p[0] + p[1]])
    for x in p[2:]:
        chunk = [x & 0x7F]
        x >>= 7
        while x:
            chunk.append(0x80 | (x & 0x7F))
            x >>= 7
        b.extend(reversed(chunk))
    return _tlv(6, bytes(b))


def _read_tlv(buf, i):
    t = buf[i]; i += 1
    l = buf[i]; i += 1
    if l & 0x80:
        n = l & 0x7F
        l = int.from_bytes(buf[i:i + n], "big"); i += n
    return t, buf[i:i + l], i + l


def _dec_oid(b):
    out = [b[0] // 40, b[0] % 40]
    v = 0
    for x in b[1:]:
        v = (v << 7) | (x & 0x7F)
        if not x & 0x80:
            out.append(v); v = 0
    return ".".join(map(str, out))


def _dec_val(t, v):
    if t == 2:
        return int.from_bytes(v, "big", signed=True)
    if t in (0x41, 0x42, 0x43, 0x46, 0x47):
        return int.from_bytes(v, "big")
    if t == 4:
        try:
            s = v.decode("utf-8")
            return s if s.isprintable() or s == "" else v.hex()
        except Exception:
            return v.hex()
    if t == 6:
        return _dec_oid(v)
    if t == 0x40 and len(v) == 4:
        return ".".join(str(x) for x in v)
    if t in (0x80, 0x81, 0x82):
        return None
    return None


def snmp_request(ip, community, oids, pdu=0xA0, timeout=1.5, port=161):
    rid = int.from_bytes(os.urandom(3), "big")
    vbs = b"".join(_tlv(0x30, _enc_oid(o) + b"\x05\x00") for o in oids)
    pdu_b = _tlv(pdu, _enc_int(rid) + _enc_int(0) + _enc_int(0) + _tlv(0x30, vbs))
    msg = _tlv(0x30, _enc_int(1) + _tlv(4, community.encode()) + pdu_b)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(msg, (ip, port))
        data, _ = s.recvfrom(65535)
    finally:
        s.close()
    t, body, _ = _read_tlv(data, 0)
    i = 0
    _, _, i = _read_tlv(body, i)           # version
    _, _, i = _read_tlv(body, i)           # community
    t, pdu_body, _ = _read_tlv(body, i)
    j = 0
    _, rid_v, j = _read_tlv(pdu_body, j)
    _, err, j = _read_tlv(pdu_body, j)
    _, erri, j = _read_tlv(pdu_body, j)
    if int.from_bytes(err, "big"):
        return {}
    _, vbl, j = _read_tlv(pdu_body, j)
    res, k = {}, 0
    while k < len(vbl):
        _, vb, k = _read_tlv(vbl, k)
        _, ob, m = _read_tlv(vb, 0)
        tv, vv, _ = _read_tlv(vb, m)
        res[_dec_oid(ob)] = _dec_val(tv, vv)
    return res


def snmp_get(ip, community, oids, timeout=1.5):
    return snmp_request(ip, community, oids, 0xA0, timeout)


def snmp_walk(ip, community, base, max_items=300, timeout=1.5):
    out, cur = {}, base
    for _ in range(max_items):
        r = snmp_request(ip, community, [cur], 0xA1, timeout)
        if not r:
            break
        o, v = next(iter(r.items()))
        if not (o == base or o.startswith(base + ".")):
            break
        out[o] = v
        cur = o
    return out


OID = {
    "sysDescr": "1.3.6.1.2.1.1.1.0", "sysObjectID": "1.3.6.1.2.1.1.2.0", "sysUpTime": "1.3.6.1.2.1.1.3.0",
    "sysName": "1.3.6.1.2.1.1.5.0", "sysLocation": "1.3.6.1.2.1.1.6.0",
    "ifDescr": "1.3.6.1.2.1.2.2.1.2", "ifOper": "1.3.6.1.2.1.2.2.1.8", "ifInOct": "1.3.6.1.2.1.2.2.1.10", "ifOutOct": "1.3.6.1.2.1.2.2.1.16",
    "ifHCIn": "1.3.6.1.2.1.31.1.1.1.6", "ifHCOut": "1.3.6.1.2.1.31.1.1.1.10", "ifName": "1.3.6.1.2.1.31.1.1.1.1",
    "hrProcLoad": "1.3.6.1.2.1.25.3.3.1.2", "hrStorType": "1.3.6.1.2.1.25.2.3.1.2", "hrStorDescr": "1.3.6.1.2.1.25.2.3.1.3",
    "hrStorUnits": "1.3.6.1.2.1.25.2.3.1.4", "hrStorSize": "1.3.6.1.2.1.25.2.3.1.5", "hrStorUsed": "1.3.6.1.2.1.25.2.3.1.6",
}


def snmp_collect(ip, community, prev=None, timeout=1.5):
    """Read-only SNMP poll. Returns dict with only values the device really returned."""
    r = snmp_get(ip, community, [OID["sysDescr"], OID["sysObjectID"], OID["sysUpTime"], OID["sysName"], OID["sysLocation"]], timeout)
    if not r:
        return None
    info = {"sysDescr": r.get(OID["sysDescr"]), "sysName": r.get(OID["sysName"]), "sysObjectID": r.get(OID["sysObjectID"]),
            "sysLocation": r.get(OID["sysLocation"]), "polled_at": now_iso()}
    up = r.get(OID["sysUpTime"])
    if isinstance(up, int):
        info["uptime_s"] = up // 100
    try:
        names = snmp_walk(ip, community, OID["ifName"], 128, timeout) or snmp_walk(ip, community, OID["ifDescr"], 128, timeout)
        oper = snmp_walk(ip, community, OID["ifOper"], 128, timeout)
        inn = snmp_walk(ip, community, OID["ifHCIn"], 128, timeout) or snmp_walk(ip, community, OID["ifInOct"], 128, timeout)
        outn = snmp_walk(ip, community, OID["ifHCOut"], 128, timeout) or snmp_walk(ip, community, OID["ifOutOct"], 128, timeout)
        ifs = []
        now = time.time()
        pv = (prev or {}).get("_counters", {})
        counters = {}
        for o, nm in names.items():
            idx = o.rsplit(".", 1)[1]
            st = oper.get("%s.%s" % (OID["ifOper"], idx))
            i_c = next((v for k, v in inn.items() if k.endswith("." + idx)), None)
            o_c = next((v for k, v in outn.items() if k.endswith("." + idx)), None)
            row = {"index": int(idx), "name": nm, "oper": {1: "up", 2: "down"}.get(st, str(st))}
            counters[idx] = [now, i_c, o_c]
            if idx in pv and pv[idx][1] is not None and i_c is not None and now > pv[idx][0]:
                dt = now - pv[idx][0]
                di, do = i_c - pv[idx][1], (o_c or 0) - (pv[idx][2] or 0)
                if di >= 0 and do >= 0:
                    row["in_bps"] = int(di * 8 / dt); row["out_bps"] = int(do * 8 / dt)
            ifs.append(row)
        info["interfaces"] = ifs[:64]
        info["_counters"] = counters
    except Exception:
        pass
    try:
        cpu = list(snmp_walk(ip, community, OID["hrProcLoad"], 64, timeout).values())
        if cpu:
            info["cpu_pct"] = round(sum(cpu) / len(cpu), 1)
        st = snmp_walk(ip, community, OID["hrStorType"], 64, timeout)
        for o, t in st.items():
            if t == "1.3.6.1.2.1.25.2.1.2":  # hrStorageRam
                idx = o.rsplit(".", 1)[1]
                g = snmp_get(ip, community, ["%s.%s" % (OID["hrStorUnits"], idx), "%s.%s" % (OID["hrStorSize"], idx), "%s.%s" % (OID["hrStorUsed"], idx)], timeout)
                vals = list(g.values())
                if len(vals) == 3 and vals[1]:
                    info["mem_total_mb"] = round(vals[0] * vals[1] / 1048576, 1)
                    info["mem_used_pct"] = round(100.0 * vals[2] / vals[1], 1)
                break
    except Exception:
        pass
    return info


# ----------------------------------------------------------------------------- classification
def guess_type(dev):
    vendor = (dev.get("vendor") or "").lower()
    host = (dev.get("hostname") or "").lower()
    ports = set(dev.get("open_ports") or [])
    sd = ((dev.get("snmp") or {}).get("sysDescr") or "").lower()
    ip = dev.get("ip", "")
    if dev.get("is_gateway"):
        return "router"
    if re.search(r"access point|wireless|\bap\b|unifi|airos|capsman|wlan", sd) or re.search(r"(^|[-_.])(ap|wap|uap|eap|wifi)[-_.0-9]|access.?point", host):
        return "ap"
    if re.search(r"\bswitch\b|catalyst|procurve|aruba.*switch", sd) or re.search(r"(^|[-_.])(sw|switch)[-_.0-9]", host):
        return "switch"
    if re.search(r"router|routeros|mikrotik|edgerouter|gateway|firewall|fortigate|pfsense", sd + " " + host):
        return "router"
    if 9100 in ports or 631 in ports or re.search(r"printer|laserjet|officejet|brother|epson|canon|ricoh|kyocera|xerox", sd + " " + vendor + " " + host):
        return "printer"
    if 554 in ports or re.search(r"hikvision|dahua|axis|reolink|acti|camera|cam[-_0-9]|ipc", vendor + " " + host):
        return "camera"
    if re.search(r"synology|qnap|thecus|western digital|nas", vendor + " " + host):
        return "nas"
    if re.search(r"espressif|philips hue|nest|lifx|tuya|sonoff|shelly", vendor):
        return "iot"
    if re.search(r"raspberry", vendor):
        return "iot"
    if re.search(r"apple|samsung|xiaomi|huawei", vendor) and not ports.intersection({445, 3389, 22}):
        return "phone"
    if 3389 in ports or 445 in ports or 135 in ports:
        if re.search(r"srv|server|dc[0-9]|sql|fs[0-9]|exch", host):
            return "server"
        return "computer"
    if 22 in ports and (80 in ports or 443 in ports) and re.search(r"srv|server|vm|esx|proxmox", host + " " + vendor):
        return "server"
    if re.search(r"vmware|virtualbox|qemu|hyper-v|supermicro", vendor):
        return "server"
    if re.search(r"ubiquiti|tp-link|tenda|mikrotik|d-link|netgear|cisco|huawei|aruba|ruckus|asus", vendor) and (80 in ports or 443 in ports or 23 in ports or 22 in ports or 8291 in ports):
        return "network"
    if 80 in ports or 443 in ports or 22 in ports:
        return "other"
    return "unknown"


# ----------------------------------------------------------------------------- the probe
class Probe:
    def __init__(self, cfg_path):
        self.cfg_path = cfg_path
        self.cfg = json.load(open(cfg_path, encoding="utf-8"))
        self.data_dir = self.cfg.get("data_dir") or os.path.join(os.path.dirname(os.path.abspath(cfg_path)), "data")
        os.makedirs(self.data_dir, exist_ok=True)
        self.state_path = os.path.join(self.data_dir, "state.json")
        self.lock = threading.RLock()
        self.devices = {}        # id -> dict
        self.pending = {"outages": {}, "alerts": [], "samples": [], "results": []}
        self.settings = {"monitoring": {}, "alerts": {}}
        self.server_ids = None
        self.pool = cf.ThreadPoolExecutor(max_workers=int(self.cfg.get("workers", 96)))
        self.cmd_pool = cf.ThreadPoolExecutor(max_workers=4)
        self.vendors = Vendors(self.data_dir)
        self.vendors.refresh_async()
        self.stop = threading.Event()
        self.baseline_done = False
        self.buckets = {}        # id -> [minute, checks, ok, loss_sum, rtts]
        self.recent_down = []    # timestamps of confirmed downs (group alert)
        self.flaps = {}          # id -> [timestamps]
        self.last_discovery = 0
        self.last_snmp = {}
        self.last_maint = 0
        self.rescan_now = False
        self.last_sync_ok = None
        self.gateway = None
        self.load_state()

    # ---- config accessors
    def mon(self, k, d):
        return (self.settings.get("monitoring") or {}).get(k, d)

    def alr(self, k, d):
        return (self.settings.get("alerts") or {}).get(k, d)

    # ---- persistence
    def load_state(self):
        try:
            st = json.load(open(self.state_path, encoding="utf-8"))
            self.devices = st.get("devices", {})
            self.pending = st.get("pending", self.pending)
            self.baseline_done = st.get("baseline_done", bool(self.devices))
            for d in self.devices.values():
                d.setdefault("fails", 0); d.setdefault("pushed", True)
            log("state loaded:", len(self.devices), "devices,", len(self.pending.get("outages", {})), "queued outages")
        except FileNotFoundError:
            pass
        except Exception as e:
            log("state file unreadable, starting fresh:", e)

    def save_state(self):
        with self.lock:
            tmp = self.state_path + ".tmp"
            clean = {k: {kk: vv for kk, vv in d.items() if kk != "_tmp"} for k, d in self.devices.items()}
            json.dump({"devices": clean, "pending": self.pending, "baseline_done": self.baseline_done}, open(tmp, "w", encoding="utf-8"))
            os.replace(tmp, self.state_path)

    # ---- backend
    def rpc(self, fn, body, timeout=30):
        url = self.cfg["supabase_url"].rstrip("/") + "/rest/v1/rpc/" + fn
        req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST", headers={
            "apikey": (self.cfg.get("anon_key") or self.cfg.get("supabase_anon_key")), "Authorization": "Bearer " + (self.cfg.get("anon_key") or self.cfg.get("supabase_anon_key")),
            "Content-Type": "application/json", "Content-Profile": "netmon", "Accept-Profile": "netmon"})
        try:
            return json.loads(urllib.request.urlopen(req, timeout=timeout, context=ssl.create_default_context()).read().decode() or "null")
        except urllib.error.HTTPError as e:
            raise RuntimeError("HTTP %s: %s" % (e.code, e.read().decode()[:300]))

    def snapshot_device(self, d):
        keys = ["id", "ip", "mac", "hostname", "vendor", "model", "dtype", "status", "rtt_ms", "loss_pct", "open_ports", "first_seen",
                "last_seen", "last_checked", "last_change", "snmp", "ap", "parent_id"]
        o = {k: d.get(k) for k in keys}
        if o["snmp"]:
            o["snmp"] = {k: v for k, v in o["snmp"].items() if not k.startswith("_")}
        return o

    def sync(self):
        with self.lock:
            devs = [self.snapshot_device(d) for d in self.devices.values() if d.get("dirty", True) or True]
            pend_out = list(self.pending["outages"].values())
            samples = list(self.pending["samples"][:3000])
            alerts = list(self.pending["alerts"][:200])
            results = list(self.pending["results"])
        payload = {"version": VERSION, "host": socket.gethostname(), "info": {"os": platform.platform(), "python": platform.python_version(),
                   "icmp": icmp_works(), "gateway": self.gateway, "devices": len(devs), "ipmap": getattr(self, "ipmap", None)},
                   "devices": devs, "outages": pend_out, "samples": samples, "alerts": alerts, "results": results}
        resp = self.rpc("probe_sync", {"p_key": self.cfg["probe_key"], "p": payload}, timeout=60)
        with self.lock:
            for o in pend_out:
                if self.pending["outages"].get(o["id"]) == o:
                    if o.get("ended_at"):
                        self.pending["outages"].pop(o["id"], None)
            self.pending["samples"] = self.pending["samples"][len(samples):]
            self.pending["alerts"] = self.pending["alerts"][len(alerts):]
            self.pending["results"] = [r for r in self.pending["results"] if r not in results]
            for d in self.devices.values():
                d["pushed"] = True
            self.apply_server_config(resp)
        self.last_sync_ok = time.time()
        return resp

    def apply_server_config(self, resp):
        self.settings = resp.get("settings") or self.settings
        srv = {d["id"]: d for d in resp.get("devices", [])}
        self.server_ids = set(srv)
        for did, s in srv.items():
            d = self.devices.get(did)
            if d is None:
                self.devices[did] = {"id": did, "ip": s["ip"], "mac": s.get("mac"), "status": "unknown", "fails": 0, "pushed": False,
                                     "dtype": "unknown", "first_seen": now_iso(), "monitored": s.get("monitored", True),
                                     "critical": s.get("critical", False), "parent_id": s.get("parent_id"), "method": s.get("check_method", "auto"),
                                     "port": s.get("check_port"), "is_new": s.get("is_new", True)}
                continue
            d["monitored"] = s.get("monitored", True)
            d["critical"] = s.get("critical", False)
            d["parent_id"] = s.get("parent_id")
            d["method"] = s.get("check_method") or "auto"
            d["port"] = s.get("check_port")
            d["is_new"] = s.get("is_new", d.get("is_new"))
            if s.get("origin") != "discovered" or d.get("ip") != s["ip"]:
                if s["ip"] and s["ip"] != d.get("ip") and s.get("origin") != "discovered":
                    d["ip"] = s["ip"]
        for did in [k for k, d in self.devices.items() if d.get("pushed") and k not in srv]:
            log("device removed from the dashboard, no longer monitored:", self.devices[did].get("ip"))
            self.devices.pop(did, None)
        self.pending_commands = resp.get("commands", [])
        self.schedules = resp.get("report_schedules", [])
        for c in self.pending_commands:
            if c["id"] not in getattr(self, "_running_cmds", set()):
                self._running_cmds = getattr(self, "_running_cmds", set()) | {c["id"]}
                self.cmd_pool.submit(self.run_command, c)

    # ---- checks
    def check_device(self, d):
        """One monitoring cycle for a device. Returns dict(ok, loss, rtt, ports)."""
        timeout = int(self.mon("timeout_ms", 1500))
        attempts = max(1, int(self.mon("retries", 3)))
        method = d.get("method") or "auto"
        ip = d["ip"]
        rtts, replies = [], 0
        used = None
        if method in ("auto", "icmp") and icmp_works():
            (ok, replies, rtts), _ = ping_raw(ip, attempts, timeout)
            used = "icmp"
        if (method == "tcp") or (method == "auto" and replies == 0) or (method == "icmp" and not icmp_works()):
            ports = [d["port"]] if d.get("port") else (list(d.get("open_ports") or []) + DEFAULT_TCP_PORTS)
            seen = []
            for p in ports:
                if p in seen:
                    continue
                seen.append(p)
                if len(seen) > 6:
                    break
            rtts, replies = [], 0
            for _ in range(attempts):
                got = None
                for p in seen:
                    st, rtt = tcp_try(ip, p, timeout / 1000.0)
                    if st in ("open", "refused"):
                        got = rtt
                        break
                if got is not None:
                    replies += 1; rtts.append(got)
            used = "tcp"
        loss = round(100.0 * (attempts - replies) / attempts, 1)
        return {"ok": replies > 0, "loss": loss, "rtt": (sum(rtts) / len(rtts)) if rtts else None, "rtt_max": max(rtts) if rtts else None, "method": used}

    def ancestors(self, d):
        seen, out, cur = set(), [], d
        while cur and cur.get("parent_id") and cur["parent_id"] not in seen:
            seen.add(cur["parent_id"])
            cur = self.devices.get(cur["parent_id"])
            if cur:
                out.append(cur)
        return out

    def depth(self, d):
        return len(self.ancestors(d))

    def add_alert(self, severity, kind, d, title, message, external=True):
        a = {"id": str(uuid.uuid4()), "ts": now_iso(), "severity": severity, "kind": kind, "device_id": d["id"] if d else None,
             "title": title, "message": message, "notified": {}}
        log("ALERT [%s] %s - %s" % (severity, title, message))
        send_ext = external and (not self.alr("only_critical_external", True) or (d and d.get("critical")) or severity == "critical" and (d is None or d.get("critical")))
        if kind in ("new", "info"):
            send_ext = send_ext and False
        if send_ext:
            a["notified"] = self.notify_external(title, message)
        with self.lock:
            self.pending["alerts"].append(a)

    def notify_external(self, title, message):
        res = {}
        text = "NetMon: %s\n%s" % (title, message)
        tok, chat = self.cfg.get("telegram_bot_token"), self.cfg.get("telegram_chat_id") or self.alr("telegram_chat_id", "")
        if tok and chat:
            try:
                req = urllib.request.Request("https://api.telegram.org/bot%s/sendMessage" % tok, method="POST",
                                             data=json.dumps({"chat_id": chat, "text": text}).encode(), headers={"Content-Type": "application/json"})
                urllib.request.urlopen(req, timeout=15).read()
                res["telegram"] = "sent"
            except Exception as e:
                res["telegram"] = "failed: " + str(e)[:80]
        to = self.alr("email_to", "") or self.cfg.get("alert_email_to", "")
        if to and self.cfg.get("smtp"):
            try:
                self.send_mail(to, "NetMon: " + title, message)
                res["email"] = "sent"
            except Exception as e:
                res["email"] = "failed: " + str(e)[:80]
        return res

    def send_mail(self, to, subject, body, attachments=()):
        s = self.cfg["smtp"]
        m = EmailMessage()
        m["From"] = s.get("from") or s["user"]; m["To"] = to; m["Subject"] = subject
        m.set_content(body)
        for name, data in attachments:
            m.add_attachment(data, maintype="text", subtype="csv", filename=name)
        if s.get("ssl"):
            srv = smtplib.SMTP_SSL(s["host"], int(s.get("port", 465)), timeout=30)
        else:
            srv = smtplib.SMTP(s["host"], int(s.get("port", 587)), timeout=30)
            if s.get("starttls", True):
                srv.starttls(context=ssl.create_default_context())
        try:
            if s.get("user"):
                srv.login(s["user"], s["password"])
            srv.send_message(m)
        finally:
            srv.quit()

    def name_of(self, d):
        return d.get("custom_name") or d.get("hostname") or d["ip"]

    def open_outage(self, d, kind, via=None):
        oid = str(uuid.uuid4())
        o = {"id": oid, "device_id": d["id"], "kind": kind, "via_device_id": via, "started_at": d.get("first_fail") or now_iso(),
             "ended_at": None, "ip": d["ip"], "mac": d.get("mac"), "note": None}
        d["outage_id"] = oid
        with self.lock:
            self.pending["outages"][oid] = o

    def close_outage(self, d):
        oid = d.pop("outage_id", None)
        if not oid:
            return None
        with self.lock:
            o = self.pending["outages"].get(oid)
            if o is None:
                o = {"id": oid, "device_id": d["id"], "kind": "confirmed", "started_at": d.get("down_since") or now_iso(), "ip": d["ip"], "mac": d.get("mac")}
            o["ended_at"] = now_iso()
            self.pending["outages"][oid] = o
        return o

    def evaluate(self, d, r):
        """State machine for one device after a cycle. Never marks a device offline on a single failure."""
        confirm = int(self.mon("confirm_fails", 3))
        warn_loss, warn_rtt = float(self.mon("unstable_loss_pct", 10)), float(self.mon("rtt_warn_ms", 300))
        t = now_iso()
        d["last_checked"] = t
        hist = d.setdefault("hist", [])
        hist.append([r["loss"], r["rtt"]])
        del hist[:-6]
        prev = d.get("status", "unknown")
        if r["ok"]:
            d["fails"] = 0
            d.pop("first_fail", None)
            d["last_seen"] = t
            d["rtt_ms"] = round(r["rtt"], 2) if r["rtt"] is not None else None
            d["loss_pct"] = round(sum(h[0] for h in hist) / len(hist), 1)
            rt = [h[1] for h in hist if h[1] is not None]
            avg_rtt = sum(rt) / len(rt) if rt else 0
            unstable = d["loss_pct"] >= warn_loss or avg_rtt >= warn_rtt
            new = "unstable" if unstable else "online"
            if prev in ("offline", "unreachable"):
                o = self.close_outage(d)
                dur = ""
                if o:
                    try:
                        s = datetime.strptime(o["started_at"][:19], "%Y-%m-%dT%H:%M:%S"); e = datetime.strptime(o["ended_at"][:19], "%Y-%m-%dT%H:%M:%S")
                        dur = " after %s" % fmt_dur((e - s).total_seconds())
                    except Exception:
                        pass
                d["status"] = new; d["last_change"] = t
                if prev == "offline" and self.baseline_done:
                    self.add_alert("info", "up", d, "%s is back online" % self.name_of(d), "%s (%s) recovered%s." % (self.name_of(d), d["ip"], dur))
            elif prev != new:
                d["status"] = new; d["last_change"] = t
                if new == "unstable" and prev == "online" and self.baseline_done:
                    why = "packet loss %.0f%%" % d["loss_pct"] if d["loss_pct"] >= warn_loss else "high latency %.0f ms" % avg_rtt
                    self.add_alert("warning", "unstable", d, "%s is unstable" % self.name_of(d), "%s (%s): %s." % (self.name_of(d), d["ip"], why))
            else:
                d["status"] = new
            # high loss / latency alerts (once until cleared)
            hl, hr = float(self.alr("loss_pct", 20)), float(self.alr("rtt_ms", 500))
            if d["loss_pct"] >= hl and not d.get("al_loss"):
                d["al_loss"] = True
                self.add_alert("warning", "high_loss", d, "High packet loss on %s" % self.name_of(d), "%.0f%% loss (threshold %.0f%%)." % (d["loss_pct"], hl))
            elif d["loss_pct"] < hl / 2:
                d["al_loss"] = False
            if avg_rtt >= hr and not d.get("al_rtt"):
                d["al_rtt"] = True
                self.add_alert("warning", "high_latency", d, "High latency on %s" % self.name_of(d), "%.0f ms average (threshold %.0f ms)." % (avg_rtt, hr))
            elif avg_rtt < hr / 2:
                d["al_rtt"] = False
        else:
            d["fails"] = d.get("fails", 0) + 1
            d["rtt_ms"] = None
            d["loss_pct"] = 100.0
            if d["fails"] == 1:
                d["first_fail"] = t
            if d["fails"] >= confirm:
                anc = [a for a in self.ancestors(d) if a.get("status") == "offline"]
                if anc:
                    if prev != "unreachable":
                        if prev == "offline":
                            self.close_outage(d)
                        d["status"] = "unreachable"; d["last_change"] = t; d["down_since"] = d.get("first_fail", t)
                        self.open_outage(d, "unreachable", anc[0]["id"])
                else:
                    if prev != "offline":
                        if prev == "unreachable":
                            self.close_outage(d)
                        d["status"] = "offline"; d["last_change"] = t; d["down_since"] = d.get("first_fail", t)
                        self.open_outage(d, "confirmed")
                        self.on_confirmed_down(d)
        # keep minute bucket
        minute = t[:16] + ":00.000Z"
        b = self.buckets.get(d["id"])
        if b and b[0] != minute:
            self.flush_bucket(d["id"], b)
            b = None
        if not b:
            b = self.buckets[d["id"]] = [minute, 0, 0, 0.0, []]
        b[1] += 1; b[2] += 1 if r["ok"] else 0; b[3] += r["loss"]
        if r["rtt"] is not None:
            b[4].append(r["rtt"])

    def flush_bucket(self, did, b):
        minute, checks, ok, loss_sum, rtts = b
        if not checks:
            return
        with self.lock:
            self.pending["samples"].append({"device_id": did, "ts": minute, "checks": checks, "ok": ok, "loss_pct": round(loss_sum / checks, 2),
                                            "rtt_avg": round(sum(rtts) / len(rtts), 2) if rtts else None, "rtt_max": round(max(rtts), 2) if rtts else None})
            del self.pending["samples"][:-20000]

    def on_confirmed_down(self, d):
        if not self.baseline_done:
            return
        kind = "ap_down" if d.get("dtype") == "ap" else "down"
        sev = "critical" if d.get("critical") or d.get("dtype") in ("router", "switch", "ap", "server") else "warning"
        if kind == "ap_down" and not self.alr("on_ap_down", True):
            pass
        elif self.alr("on_down", True):
            self.add_alert(sev, kind, d, "%s is DOWN" % self.name_of(d), "%s (%s%s) stopped responding after %d consecutive failed checks." %
                           (self.name_of(d), d["ip"], ", " + d["mac"] if d.get("mac") else "", d["fails"]))
        ts = time.time()
        self.recent_down = [x for x in self.recent_down if ts - x < 90] + [ts]
        n = int(self.alr("group_down", 3))
        if len(self.recent_down) >= n and not getattr(self, "_group_alerted", 0) > ts - 300:
            self._group_alerted = ts
            self.add_alert("critical", "group_down", None, "%d devices went down together" % len(self.recent_down),
                           "Several devices stopped responding within 90 seconds. Check shared equipment (switch, power, uplink).", external=True)
        fl = self.flaps.setdefault(d["id"], [])
        fl[:] = [x for x in fl if ts - x < float(self.alr("flap_window_min", 60)) * 60] + [ts]
        if len(fl) >= int(self.alr("flap_count", 4)):
            fl.clear()
            self.add_alert("warning", "flapping", d, "%s keeps dropping" % self.name_of(d), "%d outages within %s minutes." % (int(self.alr("flap_count", 4)), self.alr("flap_window_min", 60)))

    # ---- monitoring loop
    def monitor_cycle(self):
        with self.lock:
            targets = [d for d in self.devices.values() if d.get("monitored", True) and d.get("ip")]
        if not targets:
            return
        futs = {self.pool.submit(self.check_device, d): d for d in targets}
        results = {}
        for f in cf.as_completed(futs):
            d = futs[f]
            try:
                results[d["id"]] = f.result()
            except Exception as e:
                log("check error", d.get("ip"), e)
        # evaluate ancestors first so "unreachable" is decided on this cycle's results
        order = sorted((futs[f] for f in futs if futs[f]["id"] in results), key=lambda d: self.depth(d))
        with self.lock:
            for d in order:
                self.evaluate(d, results[d["id"]])
            # an unreachable device whose ancestors recovered but which still fails becomes a confirmed outage
            for d in order:
                if d.get("status") == "unreachable" and not [a for a in self.ancestors(d) if a.get("status") == "offline"]:
                    self.close_outage(d)
                    d["status"] = "offline"; d["last_change"] = now_iso()
                    self.open_outage(d, "confirmed")
                    self.on_confirmed_down(d)

    # ---- discovery
    def target_ranges(self):
        rs = self.mon("ranges", []) or []
        nets = []
        for r in rs:
            try:
                nets.append(ipaddress.ip_network(r.strip(), strict=False))
            except Exception:
                log("bad range ignored:", r)
        if not nets:
            nets = local_networks()
        return nets

    def probe_host_alive(self, ip):
        ports = [80, 443, 22, 445, 139, 3389, 135, 9100, 554, 8080, 53, 23, 8291, 631, 8443, 5000, 8000]
        alive, open_p, rtt = False, [], None
        if icmp_works():
            (ok, rep, rt), _ = ping_raw(ip, 1, 800)
            if ok:
                alive, rtt = True, rt[0]
        for p in ports:
            st, r = tcp_try(ip, p, 0.5 if alive else 0.4)
            if st == "open":
                open_p.append(p); alive = True; rtt = rtt or r
            elif st == "refused":
                alive = True; rtt = rtt or r
        return alive, open_p, rtt

    def discover(self, nets=None):
        nets = nets or self.target_ranges()
        hosts = []
        cap = int(self.cfg.get("max_hosts_per_scan", 70000))
        for n in nets:
            if n.num_addresses > 2:
                hosts.extend(str(h) for h in n.hosts())
            else:
                hosts.extend(str(h) for h in n)
        hosts = hosts[:cap]
        log("discovery: scanning %d addresses in %s" % (len(hosts), ", ".join(map(str, nets))))
        found = {}
        futs = {self.pool.submit(self.probe_host_alive, h): h for h in hosts}
        for f in cf.as_completed(futs):
            try:
                a, ports, rtt = f.result()
                if a:
                    found[futs[f]] = (ports, rtt)
            except Exception:
                pass
        arp = read_arp()
        gw = default_gateway(); self.gateway = gw
        for ip in arp:   # neighbours seen in ARP but silent to our probes
            if ip not in found and any(ipaddress.ip_address(ip) in n for n in nets):
                found[ip] = ([], None)
        log("discovery: %d live addresses" % len(found))
        try:
            n0 = nets[0]
            base = int(n0.network_address)
            if n0.prefixlen < 24:
                n0 = ipaddress.ip_network("%s/24" % ipaddress.ip_address(base), strict=False)
            first = int(n0.network_address)
            span = min(256, n0.num_addresses)
            alive_list = sorted(ip for ip in found if first <= int(ipaddress.ip_address(ip)) < first + span)
            self.ipmap = {"cidr": str(n0), "scanned_at": now_iso(), "alive": alive_list, "span": span,
                          "probe_ip": local_ip_guess(), "auto": not bool(self.mon("ranges", []))}
        except Exception as e:
            log("ipmap error", e)
        names = {}
        nf = {self.pool.submit(lambda i: socket.gethostbyaddr(i)[0], ip): ip for ip in found}
        for f in cf.as_completed(nf):
            try:
                names[nf[f]] = f.result()
            except Exception:
                pass
        new_devs = []
        t = now_iso()
        with self.lock:
            by_mac = {d["mac"]: d for d in self.devices.values() if d.get("mac")}
            by_ip = {d["ip"]: d for d in self.devices.values()}
            for ip, (ports, rtt) in found.items():
                mac = arp.get(ip)
                d = by_mac.get(mac) if mac else None
                if d is None:
                    d = by_ip.get(ip)
                    if d is not None and mac and d.get("mac") and d["mac"] != mac:
                        d = None   # different hardware now on this IP
                if d is None:
                    d = {"id": str(uuid.uuid4()), "ip": ip, "mac": mac, "status": "unknown", "fails": 0, "pushed": False, "dtype": "unknown",
                         "first_seen": t, "is_new": True, "monitored": True, "critical": False}
                    self.devices[d["id"]] = d
                    new_devs.append(d)
                elif d["ip"] != ip:
                    old = d["ip"]; d["ip"] = ip
                    if self.baseline_done:
                        self.add_alert("info", "ip_changed", d, "%s changed IP" % self.name_of(d), "%s moved from %s to %s." % (self.name_of(d), old, ip))
                if mac and not d.get("mac"):
                    d["mac"] = mac
                if names.get(ip) and names[ip] != ip:
                    d["hostname"] = names[ip].split(".")[0] if not names[ip].replace(".", "").isdigit() else None
                d["vendor"] = self.vendors.lookup(d.get("mac")) or d.get("vendor")
                if ports:
                    d["open_ports"] = sorted(set(ports))
                d["is_gateway"] = (ip == gw)
                d["dtype_auto"] = guess_type(d)
                d["dtype"] = d.get("dtype") if d.get("dtype") not in (None, "unknown") else d["dtype_auto"]
                if d["dtype_auto"] and d.get("dtype") == "unknown":
                    d["dtype"] = d["dtype_auto"]
                if d["status"] == "unknown":
                    d["status"] = "online"; d["last_seen"] = t; d["last_change"] = t
                    d["rtt_ms"] = round(rtt, 2) if rtt else None
            # default topology: everything hangs off the gateway until the admin edits it
            gdev = next((x for x in self.devices.values() if x.get("is_gateway")), None)
            if gdev:
                for x in self.devices.values():
                    if x is not gdev and not x.get("parent_id") and not x.get("parent_set") and x["id"] != gdev["id"]:
                        x["parent_id"] = gdev["id"]
            if new_devs:
                if not self.baseline_done:
                    self.add_alert("info", "info", None, "Initial discovery finished", "%d devices found in %s." % (len(new_devs), ", ".join(map(str, nets))), external=False)
                elif self.alr("on_new", True):
                    for d in new_devs:
                        self.add_alert("info", "new", d, "New device: %s" % self.name_of(d), "%s (%s) %s appeared on the network." % (d["ip"], d.get("mac") or "no MAC", d.get("vendor") or "unknown vendor"))
            self.baseline_done = True
        self.last_discovery = time.time()
        self.save_state()
        return len(found)

    # ---- SNMP polling
    def snmp_cycle(self):
        comms = self.cfg.get("snmp_communities", ["public"])
        if not self.cfg.get("snmp_enabled", True):
            return
        with self.lock:
            targets = [d for d in self.devices.values() if d.get("status") in ("online", "unstable") and time.time() - self.last_snmp.get(d["id"], 0) > 120]
        def work(d):
            self.last_snmp[d["id"]] = time.time()
            if d.get("snmp_comm") == "none":
                if time.time() - d.get("snmp_try", 0) < 3600:
                    return
            for c in ([d["snmp_comm"]] if d.get("snmp_comm") not in (None, "none") else comms):
                try:
                    info = snmp_collect(d["ip"], c, d.get("snmp"))
                except Exception:
                    info = None
                if info:
                    d["snmp_comm"] = c
                    d["snmp"] = info
                    sd = (info.get("sysDescr") or "")
                    if sd and not d.get("model"):
                        d["model"] = sd[:80]
                    if not d.get("hostname") and info.get("sysName"):
                        d["hostname"] = info["sysName"][:60]
                    d["dtype_auto"] = guess_type(d)
                    if d.get("dtype") == "unknown":
                        d["dtype"] = d["dtype_auto"]
                    return
            d["snmp_comm"] = "none"; d["snmp_try"] = time.time()
        for f in [self.pool.submit(work, d) for d in targets]:
            try:
                f.result()
            except Exception:
                pass

    # ---- manual diagnostics from the dashboard
    def run_command(self, c):
        res = {"status": "done", "result": {}}
        try:
            ip = c.get("ip")
            p = c.get("params") or {}
            k = c["kind"]
            if k == "scan":
                self.rescan_now = True
                res["result"] = {"text": "Scan requested; it starts on the next cycle."}
            elif k in ("ping", "loss"):
                n = int(p.get("count") or (4 if k == "ping" else 20))
                n = max(1, min(n, 50))
                if icmp_works():
                    (ok, rep, rtts), out = ping_raw(ip, n, 1500)
                    res["result"] = {"text": out[-3000:], "sent": n, "received": rep, "loss_pct": round(100.0 * (n - rep) / n, 1),
                                     "rtt_min": min(rtts) if rtts else None, "rtt_avg": round(sum(rtts) / len(rtts), 2) if rtts else None, "rtt_max": max(rtts) if rtts else None}
                else:
                    rtts = []
                    for _ in range(n):
                        for port in DEFAULT_TCP_PORTS[:6]:
                            st, r = tcp_try(ip, port, 1.0)
                            if st in ("open", "refused"):
                                rtts.append(r); break
                    res["result"] = {"text": "ICMP is not available on this probe, TCP connect used instead.", "sent": n, "received": len(rtts),
                                     "loss_pct": round(100.0 * (n - len(rtts)) / n, 1), "rtt_avg": round(sum(rtts) / len(rtts), 2) if rtts else None,
                                     "rtt_max": max(rtts) if rtts else None, "method": "tcp"}
            elif k == "traceroute":
                if not valid_ipv4(ip):
                    raise ValueError("bad ip")
                args = ["tracert", "-d", "-h", "20", "-w", "800", ip] if IS_WIN else ["traceroute", "-n", "-m", "20", "-w", "1", ip]
                rc, out = run_cmd(args, timeout=90)
                if rc == 127 and not IS_WIN:
                    rc, out = run_cmd(["tracepath", "-n", ip], timeout=90)
                res["result"] = {"text": out[-4000:]}
            elif k == "dns":
                host = p.get("host") or ip
                if not valid_host(host):
                    raise ValueError("bad host")
                t0 = time.time()
                try:
                    infos = sorted({x[4][0] for x in socket.getaddrinfo(host, None, socket.AF_INET)})
                except Exception as e:
                    infos = []
                rev = None
                if valid_ipv4(host):
                    try:
                        rev = socket.gethostbyaddr(host)[0]
                    except Exception:
                        rev = None
                res["result"] = {"host": host, "addresses": infos, "reverse": rev, "ms": round((time.time() - t0) * 1000, 1),
                                 "text": "%s -> %s%s" % (host, ", ".join(infos) or "no result", ("; PTR " + rev) if rev else "")}
            elif k in ("port", "tcp"):
                port = int(p.get("port") or 80)
                if not (1 <= port <= 65535):
                    raise ValueError("bad port")
                st, rtt = tcp_try(ip, port, 3.0)
                res["result"] = {"port": port, "state": {"open": "open", "refused": "closed (host answered)", "closed": "no answer / filtered"}[st],
                                 "ms": round(rtt, 1) if rtt else None, "text": "TCP %s:%d -> %s" % (ip, port, st)}
            elif k == "arp":
                arp = read_arp()
                res["result"] = {"mac": arp.get(ip), "text": ("%s -> %s" % (ip, arp.get(ip))) if arp.get(ip) else "%s is not in the probe's ARP table (only same-subnet hosts appear)." % ip}
            elif k == "snmp":
                comms = [p.get("community")] if p.get("community") else self.cfg.get("snmp_communities", ["public"])
                info = None
                for cm in comms:
                    try:
                        info = snmp_collect(ip, cm)
                    except Exception:
                        info = None
                    if info:
                        break
                if info:
                    info.pop("_counters", None)
                    res["result"] = {"snmp": info, "text": "SNMP answered: %s" % (info.get("sysName") or info.get("sysDescr"))}
                else:
                    res["result"] = {"text": "No SNMP answer (SNMP off on the device, wrong community, or blocked)."}
            else:
                raise ValueError("unknown command")
        except Exception as e:
            res = {"status": "error", "result": {"text": "error: %s" % e}}
        with self.lock:
            self.pending["results"].append({"id": c["id"], **res})
        self._running_cmds.discard(c["id"])

    # ---- scheduled e-mail reports
    def reports_cycle(self):
        if not self.cfg.get("smtp"):
            return
        for s in getattr(self, "schedules", []) or []:
            try:
                last = s.get("last_sent")
                days = {"daily": 1, "weekly": 7, "monthly": 30}[s["frequency"]]
                if last:
                    lt = datetime.strptime(last[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
                    if (datetime.now(timezone.utc) - lt).total_seconds() < days * 86400 - 600:
                        continue
                to_ = datetime.now(timezone.utc); fr = to_.timestamp() - days * 86400
                rows = self.rpc("probe_report_data", {"p_key": self.cfg["probe_key"], "p_from": datetime.fromtimestamp(fr, timezone.utc).isoformat(), "p_to": to_.isoformat()}, 60)
                buf = io.StringIO(); w = csv.writer(buf)
                w.writerow(["name", "ip", "mac", "type", "status", "outages", "downtime_s", "availability_pct", "stability_pct", "loss_pct", "rtt_avg_ms", "rtt_max_ms"])
                for r in rows:
                    w.writerow([r["name"], r["ip"], r["mac"], r["type"], r["status"], r["outages"], round(r["downtime_s"] or 0), r["avail"], r["stability"], r["loss"], r["rtt_avg"], r["rtt_max"]])
                self.send_mail(s["recipients"], "NetMon report: " + s["name"], "Scheduled %s report (%s). CSV attached." % (s["frequency"], s["report"]),
                               [("netmon-%s.csv" % s["report"], buf.getvalue().encode("utf-8-sig"))])
                self.rpc("probe_report_sent", {"p_key": self.cfg["probe_key"], "p_id": s["id"]})
                log("scheduled report sent:", s["name"])
            except Exception as e:
                log("report error:", e)

    # ---- main loops
    def loop_monitor(self):
        while not self.stop.is_set():
            t0 = time.time()
            try:
                self.monitor_cycle()
            except Exception:
                log("monitor error:", traceback.format_exc())
            self.stop.wait(max(0.5, float(self.mon("interval_s", 10)) - (time.time() - t0)))

    def loop_sync(self):
        backoff = 5
        while not self.stop.is_set():
            try:
                self.sync()
                self.save_state()
                backoff = 5
                if time.time() - self.last_maint > 86400:
                    self.rpc("probe_maintenance", {"p_key": self.cfg["probe_key"], "p_keep_days": int(self.cfg.get("keep_sample_days", 14))})
                    self.last_maint = time.time()
                self.reports_cycle() if int(time.time()) % 600 < 6 else None
                self.stop.wait(5)
            except Exception as e:
                log("sync failed (data is queued locally, will retry):", str(e)[:200])
                self.stop.wait(backoff)
                backoff = min(backoff * 2, 120)

    def loop_discovery(self):
        while not self.stop.is_set():
            try:
                due = (not self.mon("auto_discover", True) is False) and time.time() - self.last_discovery > float(self.mon("discovery_interval_min", 15)) * 60
                cur_r = tuple(self.mon("ranges", []) or [])
                if getattr(self, "_last_ranges", cur_r) != cur_r:
                    self.rescan_now = True
                self._last_ranges = cur_r
                if due or self.rescan_now or not self.last_discovery:
                    self.rescan_now = False
                    self.discover()
                self.snmp_cycle()
            except Exception:
                log("discovery error:", traceback.format_exc())
            self.stop.wait(5)

    def loop_flush(self):
        while not self.stop.is_set():
            self.stop.wait(20)
            cur = now_iso()[:16] + ":00.000Z"
            for did, b in list(self.buckets.items()):
                if b[0] != cur:
                    self.flush_bucket(did, b)
                    self.buckets.pop(did, None)

    def run(self):
        log("NetMon probe %s starting. ICMP ping available: %s. Backend: %s" % (VERSION, icmp_works(), self.cfg["supabase_url"]))
        # first sync gets the dashboard settings (ranges, intervals) before the first discovery
        for _ in range(5):
            try:
                self.sync(); break
            except Exception as e:
                log("first sync failed:", str(e)[:200]); time.sleep(3)
        ths = [threading.Thread(target=f, daemon=True) for f in (self.loop_sync, self.loop_monitor, self.loop_discovery, self.loop_flush)]
        for t in ths:
            t.start()
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            self.stop.set(); self.save_state()


def fmt_dur(s):
    s = int(s)
    h, r = divmod(s, 3600); m, sec = divmod(r, 60)
    return ("%dh " % h if h else "") + ("%dm " % m if m or h else "") + "%ds" % sec


def selftest():
    ok = True
    r = snmp_request  # noqa
    # BER round trip for OID encoding
    enc = _enc_oid("1.3.6.1.2.1.1.1.0")
    t, v, _ = _read_tlv(enc, 0)
    assert _dec_oid(v) == "1.3.6.1.2.1.1.1.0", "oid roundtrip"
    assert _tlv(2, b"\x00")[:1] == b"\x02"
    print("selftest ok; icmp:", icmp_works(), "networks:", [str(n) for n in local_networks()])
    return ok


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "config.json"))
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--once", action="store_true", help="discover once, check once, sync, exit")
    a = ap.parse_args()
    if a.selftest:
        selftest(); sys.exit(0)
    p = Probe(a.config)
    if a.once:
        p.sync(); p.discover(); p.monitor_cycle()
        for k, b in list(p.buckets.items()):
            p.flush_bucket(k, b)
        p.sync(); p.save_state(); sys.exit(0)
    p.run()
