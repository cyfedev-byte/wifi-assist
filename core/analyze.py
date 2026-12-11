"""Analyse de risque : mappe la config observée sur des constats + remédiations."""
from collections import defaultdict

DEFAULT_SSIDS = ("linksys", "netgear", "dlink", "belkin", "tp-link", "tplink",
                 "livebox-", "freebox-", "sfr_", "bbox-", "orange-", "asus",
                 "dlink-", "wifi-", "default")

RULES = {
    "OPEN":     ("CRITIQUE", "Réseau ouvert : tout le trafic est en clair.",
                 "Migrer vers WPA3-SAE ou au minimum WPA2-CCMP ; isoler les clients."),
    "WEP":      ("ÉLEVÉ", "WEP cassable en quelques minutes.",
                 "Passer en WPA2-CCMP/WPA3 ; remplacer le matériel si WEP seul supporté."),
    "WPA-TKIP": ("MOYEN", "TKIP hérité, débits et robustesse dégradés.",
                 "Forcer CCMP (WPA2) et désactiver TKIP."),
    "WPS":      ("ÉLEVÉ", "WPS actif : PIN souvent attaquable (PixieDust / PIN).",
                 "Désactiver WPS ou passer en WPS2 avec verrouillage après échecs."),
    "NO_PMF":   ("MOYEN", "802.11w (PMF) absent : deauth forgées et evil twin facilités.",
                 "Activer PMF en mode obligatoire sur WPA3, optionnel sur WPA2."),
    "DEFAULT_SSID": ("FAIBLE", "SSID par défaut : indique souvent une config usine.",
                     "Renommer le SSID et changer les identifiants par défaut."),
    "HIDDEN":   ("INFO", "SSID masqué : fausse sécurité, mais réduit le bruit.",
                 "Conserver seulement si besoin métier."),
    "ROGUE_AP": ("ÉLEVÉ", "SSID vu sur plusieurs BSSID/sécurités : suspect d'AP pirate.",
                 "Vérifier chaque BSSID, durcir la détection de rogue AP (WIDS)."),
    "CHANNEL_CROWD": ("FAIBLE", "Canal 2,4 GHz saturé : collisions et instabilité.",
                      "Basculer en 5/6 GHz ou réduire la largeur de canal."),
}

WEIGHTS = {"CRITIQUE": 40, "ÉLEVÉ": 20, "MOYEN": 10, "FAIBLE": 4, "INFO": 0}


def analyze(aps: list[dict]) -> dict:
    findings, seen = [], set()

    def add(rule, bssid, detail=""):
        sev, desc, fix = RULES[rule]
        key = (rule, bssid)
        if key in seen:
            return
        seen.add(key)
        findings.append({"rule": rule, "severity": sev, "bssid": bssid,
                         "description": desc, "remediation": fix, "detail": detail})

    by_ssid = defaultdict(set)
    by_channel = defaultdict(int)

    for ap in aps:
        b, sec = ap["bssid"], ap["security"]
        if sec == "OPEN":
            add("OPEN", b)
        if sec == "WEP":
            add("WEP", b)
        if sec == "WPA2/WPA3" and ap.get("cipher") == "TKIP":
            add("WPA-TKIP", b)
        if ap.get("wps"):
            add("WPS", b)
        if sec in ("WPA2/WPA3", "WPA3-SAE") and not ap.get("pmf"):
            add("NO_PMF", b)
        if any(ap["ssid"].lower().startswith(d) for d in DEFAULT_SSIDS):
            add("DEFAULT_SSID", b, ap["ssid"])
        if ap.get("hidden"):
            add("HIDDEN", b)
        if ap["ssid"]:
            by_ssid[ap["ssid"]].add((b, sec))
        if ap.get("channel") and ap["channel"] <= 14:
            by_channel[ap["channel"]] += 1

    for ssid, entries in by_ssid.items():
        if len(entries) > 1:
            for b, _ in entries:
                add("ROGUE_AP", b, f"SSID « {ssid} » sur {len(entries)} BSSID")

    for ch, count in by_channel.items():
        if count >= 4:
            add("CHANNEL_CROWD", "*", f"canal {ch} : {count} AP")

    score = sum(WEIGHTS[f["severity"]] for f in findings)
    score = min(score, 100)
    grade = ("CRITIQUE" if score >= 70 else "ÉLEVÉ" if score >= 45
             else "MOYEN" if score >= 20 else "FAIBLE" if score else "BON")

    return {
        "score": score,
        "grade": grade,
        "findings": sorted(findings, key=lambda f: -WEIGHTS[f["severity"]]),
        "ap_count": len(aps),
        "summary": {s: sum(1 for f in findings if f["severity"] == s) for s in WEIGHTS},
    }