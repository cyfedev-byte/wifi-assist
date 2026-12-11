"""Déchiffrement : conversion hcxtools puis hashcat / aircrack-ng."""
import os
import subprocess


def to_hashcat(pcap: str, out: str) -> str:
    if not os.path.exists(pcap):
        raise FileNotFoundError(pcap)
    subprocess.run(["hcxpcapngtool", "-o", out, pcap],
                   capture_output=True, text=True, check=True)
    if not os.path.exists(out) or os.path.getsize(out) == 0:
        raise RuntimeError("Aucun hash exploitable (handshake/PMKID incomplet).")
    return out


def hashcat(hash_file: str, wordlist: str | None = None, mask: str | None = None,
            rules: str | None = None, timeout: int = 1800) -> dict:
    cmd = ["hashcat", "-m", "22000", hash_file, "--potfile-path", "wifi.pot",
           "--status", "--status-timer", "10", "--quiet"]
    if mask:
        cmd += ["-a", "3", mask]
    elif wordlist:
        cmd.append(wordlist)
        if rules:
            cmd += ["-r", rules]
    else:
        cmd += ["-a", "0", "/usr/share/wordlists/rockyou.txt"]

    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    return {"cmd": " ".join(cmd), "returncode": proc.returncode,
            "stdout": proc.stdout[-4000:], "stderr": proc.stderr[-2000:]}


def show(hash_file: str) -> str:
    r = subprocess.run(["hashcat", "-m", "22000", hash_file, "--show",
                        "--potfile-path", "wifi.pot"],
                       capture_output=True, text=True)
    return r.stdout.strip()


def aircrack(pcap: str, wordlist: str) -> str:
    r = subprocess.run(["aircrack-ng", "-w", wordlist, "-b", "0", pcap],
                       capture_output=True, text=True, timeout=1800)
    return r.stdout[-4000:]