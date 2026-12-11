"""Scan passif : écoute les beacons/probe responses et extrait la config de sécurité."""
import json
import time

from scapy.all import Dot11, Dot11Beacon, Dot11Elt, Dot11ProbeResp, sniff
from mac_vendor_lookup import MacLookup

_vendor = MacLookup()


def _vendor_of(bssid: str) -> str:
    try:
        return _vendor.lookup(bssid)
    except Exception:
        return "inconnu"


def _parse_rsn(payload: bytes):
    """Retourne (cipher, akm) depuis l'IE RSN (id 48)."""
    ciphers = {2: "TKIP", 4: "CCMP", 8: "GCMP", 9: "GCMP-256"}
    akms = {1: "802.1X", 2: "PSK", 4: "FT-802.1X", 5: "FT-PSK", 8: "SAE", 9: "FT-SAE",
            18: "OWE"}
    try:
        if len(payload) < 14:
            return "inconnu", "inconnu"
        mc_off = 8
        mc = payload[mc_off:mc_off + 4]
        cipher = ciphers.get(mc[3], "inconnu")
        akm_off = mc_off + 4 + 2
        if akm_off + 4 <= len(payload):
            akm = akms.get(payload[akm_off + 3], "inconnu")
        else:
            akm = "inconnu"
        return cipher, akm
    except Exception:
        return "inconnu", "inconnu"


def _parse_frame(pkt) -> dict | None:
    if not pkt.haslayer(Dot11Beacon) and not pkt.haslayer(Dot11ProbeResp):
        return None

    ssid, channel = "", None
    security, cipher, akm, pmf = "OPEN", None, None, False
    wps = False

    elt = pkt.getlayer(Dot11Elt)
    while elt:
        if elt.ID == 0:
            ssid = elt.info.decode("utf-8", "ignore")
        elif elt.ID == 3 and elt.info:
            channel = elt.info[0]
        elif elt.ID == 48:
            security = "WPA2/WPA3"
            cipher, akm = _parse_rsn(bytes(elt.info))
            if akm in ("SAE", "FT-SAE"):
                security = "WPA3-SAE"
        elif elt.ID == 221 and bytes(elt.info[:4]) == b"\x00\x50\xf2\x04":
            wps = True
        elif elt.ID == 48 and len(elt.info) > 14:
            caps = int.from_bytes(bytes(elt.info[6:8]), "little")
            pmf = bool(caps & 0x0080)
        elif elt.ID == 7:
            security = "WEP" if security == "OPEN" else security
        elt = elt.payload.getlayer(Dot11Elt) if elt.payload else None

    if security == "OPEN" and pkt.haslayer(Dot11Beacon):
        cap = int.from_bytes(bytes(pkt[Dot11Beacon].cap), "little")
        if cap & 0x0010:
            security = "WEP"

    return {
        "bssid": pkt[Dot11].addr3,
        "ssid": ssid,
        "hidden": ssid == "",
        "channel": channel,
        "rssi": getattr(pkt, "dBm_AntSignal", None),
        "security": security,
        "cipher": cipher,
        "akm": akm,
        "pmf": pmf,
        "wps": wps,
        "vendor": _vendor_of(pkt[Dot11].addr3),
        "first_seen": time.time(),
    }


def passive_scan(iface: str, duration: int = 45) -> list[dict]:
    """Écoute passive, déduplique par BSSID, renvoie la liste des AP."""
    found: dict[str, dict] = {}

    def handler(pkt):
        info = _parse_frame(pkt)
        if not info:
            return
        b = info["bssid"]
        if b in found:
            if info["rssi"] and (found[b]["rssi"] is None or info["rssi"] > found[b]["rssi"]):
                found[b]["rssi"] = info["rssi"]
            found[b]["beacons"] = found[b].get("beacons", 0) + 1
        else:
            info["beacons"] = 1
            found[b] = info

    sniff(iface=iface, prn=handler, store=False, timeout=duration)
    return sorted(found.values(), key=lambda x: x.get("rssi") or -999, reverse=True)


def save(aps: list[dict], path: str):
    with open(path, "w") as f:
        json.dump(aps, f, indent=2, ensure_ascii=False)