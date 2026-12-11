#!/usr/bin/env python3
import argparse
import json
import sys

from core import analyze as an
from core import capture, crack, interpret, net, scan, transmit


def cmd_scan(a):
    net.set_monitor(a.iface)
    if a.hopper:
        h = net.ChannelHopper(a.iface); h.start()
        aps = scan.passive_scan(a.iface, a.duration)
        h.stop()
    else:
        net.set_channel(a.iface, a.channel)
        aps = scan.passive_scan(a.iface, a.duration)
    scan.save(aps, a.out)
    print(json.dumps({"aps": len(aps), "out": a.out}, indent=2))


def cmd_analyze(a):
    aps = json.load(open(a.input))
    res = an.analyze(aps)
    print(json.dumps(res, indent=2, ensure_ascii=False))


def cmd_capture(a):
    net.set_monitor(a.iface)
    net.set_channel(a.iface, a.channel)
    st = capture.capture_handshake(a.iface, a.bssid, a.out,
                                  sta=a.sta, timeout=a.timeout, force=not a.passive)
    print(json.dumps(st, indent=2))


def cmd_crack(a):
    h = crack.to_hashcat(a.pcap, a.pcap.replace(".pcap", ".hc22000"))
    res = crack.hashcat(h, wordlist=a.wordlist, mask=a.mask, rules=a.rules)
    print(json.dumps({"result": res, "cracked": crack.show(h)}, indent=2))


def cmd_deauth(a):
    net.set_monitor(a.iface)
    transmit.deauth_flood(a.iface, a.bssid, rounds=a.rounds)
    print("deauth terminé")


def cmd_beacon(a):
    net.set_monitor(a.iface)
    transmit.beacon_flood(a.iface, duration=a.duration)
    print("flood terminé")


def cmd_eviltwin(a):
    p = transmit.evil_twin(a.iface, a.ssid, a.channel, a.upstream)
    print(f"evil twin actif sur {a.iface} (PID {p.pid}) — Ctrl+C pour arrêter")
    try:
        p.wait()
    except KeyboardInterrupt:
        p.terminate()


def cmd_full(a):
    net.set_monitor(a.iface)
    h = net.ChannelHopper(a.iface); h.start()
    aps = scan.passive_scan(a.iface, a.duration)
    h.stop()
    res = an.analyze(aps)
    report = interpret.build_report(aps, res, target=a.target)
    md = interpret.to_markdown(report)
    open(a.out + ".md", "w").write(md)
    json.dump(report, open(a.out + ".json", "w"), indent=2, ensure_ascii=False)
    print(md)
    if a.llm:
        print("\n--- Synthèse ---\n" + interpret.llm_summary(report))


def main():
    p = argparse.ArgumentParser(description="Assistant Wi-Fi — audit éthique")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan"); s.add_argument("-i", "--iface", required=True)
    s.add_argument("-d", "--duration", type=int, default=45)
    s.add_argument("-c", "--channel", type=int, default=6)
    s.add_argument("--no-hopper", dest="hopper", action="store_false")
    s.add_argument("-o", "--out", default="scan.json"); s.set_defaults(f=cmd_scan)

    s = sub.add_parser("analyze"); s.add_argument("-i", "--input", required=True)
    s.set_defaults(f=cmd_analyze)

    s = sub.add_parser("capture"); s.add_argument("-i", "--iface", required=True)
    s.add_argument("-b", "--bssid", required=True)
    s.add_argument("-c", "--channel", type=int, required=True)
    s.add_argument("-s", "--sta"); s.add_argument("-t", "--timeout", type=int, default=90)
    s.add_argument("--passive", action="store_true")
    s.add_argument("-o", "--out", default="hs.pcap"); s.set_defaults(f=cmd_capture)

    s = sub.add_parser("crack"); s.add_argument("-p", "--pcap", required=True)
    s.add_argument("-w", "--wordlist"); s.add_argument("-m", "--mask")
    s.add_argument("-r", "--rules"); s.set_defaults(f=cmd_crack)

    s = sub.add_parser("deauth"); s.add_argument("-i", "--iface", required=True)
    s.add_argument("-b", "--bssid", required=True)
    s.add_argument("-n", "--rounds", type=int, default=20); s.set_defaults(f=cmd_deauth)

    s = sub.add_parser("beacon"); s.add_argument("-i", "--iface", required=True)
    s.add_argument("-d", "--duration", type=int, default=30); s.set_defaults(f=cmd_beacon)

    s = sub.add_parser("eviltwin"); s.add_argument("-i", "--iface", required=True)
    s.add_argument("-u", "--upstream", required=True)
    s.add_argument("-n", "--ssid", required=True)
    s.add_argument("-c", "--channel", type=int, default=6); s.set_defaults(f=cmd_eviltwin)

    s = sub.add_parser("full"); s.add_argument("-i", "--iface", required=True)
    s.add_argument("-d", "--duration", type=int, default=60)
    s.add_argument("-t", "--target", default="")
    s.add_argument("-o", "--out", default="audit")
    s.add_argument("--llm", action="store_true"); s.set_defaults(f=cmd_full)

    a = p.parse_args()
    try:
        a.f(a)
    except Exception as e:
        sys.exit(f"erreur : {e}")


if __name__ == "__main__":
    main()