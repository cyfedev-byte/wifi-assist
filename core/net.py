"""Pilotage de l'interface radio. Root requis. Linux uniquement."""
import re
import shutil
import subprocess
import threading
import time


def sh(*args, check=True):
    return subprocess.run(args, capture_output=True, text=True, check=check)


def require(tool: str):
    if not shutil.which(tool):
        raise RuntimeError(f"Outil manquant : {tool}")


def get_phy(iface: str) -> int:
    out = sh("iw", "dev", iface, "info").stdout
    m = re.search(r"wiphy (\d+)", out)
    if not m:
        raise RuntimeError(f"phy introuvable pour {iface}")
    return int(m.group(1))


def set_monitor(iface: str):
    """Passe l'interface en mode moniteur. Coupe NetworkManager pour éviter les conflits."""
    require("iw")
    get_phy(iface)  # valide l'existence
    sh("nmcli", "device", "set", iface, "managed", "no", check=False)
    sh("ip", "link", "set", iface, "down", check=False)
    sh("iw", "dev", iface, "set", "type", "monitor")
    sh("ip", "link", "set", iface, "up")
    time.sleep(0.5)
    return iface


def set_managed(iface: str):
    sh("ip", "link", "set", iface, "down", check=False)
    sh("iw", "dev", iface, "set", "type", "managed", check=False)
    sh("ip", "link", "set", iface, "up", check=False)
    sh("nmcli", "device", "set", iface, "managed", "yes", check=False)


def set_channel(iface: str, channel: int):
    sh("iw", "dev", iface, "set", "channel", str(channel))


def supported_channels(iface: str):
    out = sh("iw", "dev", iface, "info").stdout
    phy = re.search(r"wiphy (\d+)", out).group(1)
    dump = sh("iw", "phy", f"phy{phy}", "info", check=False).stdout
    channels, current = [], None
    for line in dump.splitlines():
        m = re.search(r"^\s*\* (\d{4}) MHz \[(\d+)\]", line)
        if m:
            current = int(m.group(2))
        elif current and "disabled" not in line:
            channels.append(current)
            current = None
    return channels or list(range(1, 14))


class ChannelHopper(threading.Thread):
    """Saut de canal en tâche de fond pendant une capture passive."""

    def __init__(self, iface: str, dwell: float = 0.35, channels=None):
        super().__init__(daemon=True)
        self.iface = iface
        self.dwell = dwell
        self.channels = channels or list(range(1, 14))
        self._stop = threading.Event()

    def run(self):
        while not self._stop.is_set():
            for ch in self.channels:
                if self._stop.is_set():
                    return
                try:
                    set_channel(self.iface, ch)
                except Exception:
                    pass
                time.sleep(self.dwell)

    def stop(self):
        self._stop.set()
        self.join(timeout=3)