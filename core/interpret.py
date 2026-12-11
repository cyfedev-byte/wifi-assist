"""Interprétation : rapport lisible, export JSON/Markdown, option synthèse LLM."""
import json
import os
import time

import requests

VENICE_URL = "https://api.venice.ai/api/v1/chat/completions"
PROMPT = """Tu es analyste Wi-Fi. À partir du JSON de scan et des constats,
rédige en français une synthèse opérationnelle : 1) état général,
2) vecteurs d'attaque réalistes dans l'ordre de probabilité,
3) plan de remédiation priorisé. Sois concret, pas de généralités."""


def build_report(aps, analysis, captures=None, target=None) -> dict:
    return {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "target": target,
        "score": analysis["score"],
        "grade": analysis["grade"],
        "summary": analysis["summary"],
        "findings": analysis["findings"],
        "aps": aps,
        "captures": captures or {},
    }


def to_markdown(report: dict) -> str:
    lines = [f"# Audit Wi-Fi — {report['target'] or 'périmètre global'}",
             f"**Note : {report['grade']} ({report['score']}/100)**", ""]
    for f in report["findings"]:
        lines += [f"## [{f['severity']}] {f['rule']} — `{f['bssid']}`",
                  f["description"], f"**Correction :** {f['remediation']}", ""]
    lines.append("## Inventaire des AP")
    for ap in report["aps"]:
        lines.append(f"- `{ap['bssid']}` | {ap['ssid'] or '<masqué>'} | "
                     f"canal {ap['channel']} | {ap['security']} | "
                     f"{ap.get('cipher') or '-'} | {ap['vendor']}")
    return "\n".join(lines)


def llm_summary(report: dict, model: str = "venice-uncensored") -> str:
    key = os.getenv("VENICE_API_KEY")
    if not key:
        return "VENICE_API_KEY absente : synthèse LLM ignorée."
    payload = {
        "model": model,
        "messages": [
            {"role": "system", "content": PROMPT},
            {"role": "user", "content": json.dumps(report, ensure_ascii=False)},
        ],
        "temperature": 0.3,
    }
    r = requests.post(VENICE_URL,
                      headers={"Authorization": f"Bearer {key}"},
                      json=payload, timeout=120)
    r.raise_for_status()
    return r.json()["choices"][0]["message"]["content"]