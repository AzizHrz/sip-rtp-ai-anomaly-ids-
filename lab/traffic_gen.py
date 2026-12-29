"""Générateur de trafic VoIP étiqueté pour entraîner et tester l'IDS.

Produit des PCAP (normal + scénarios d'attaque) et un fichier d'étiquettes CSV.
Tout est hors ligne et déterministe (graine fixée) : aucun paquet n'est émis sur un
réseau réel. Les « attaques » ne sont que des trames fabriquées pour que le détecteur
apprenne à les reconnaître — méthodologie standard d'un IDS (cahier, section 7).

Usage : python lab/traffic_gen.py --out data/raw --seed 42
"""

from __future__ import annotations

import argparse
import csv
import random
import sys
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[0] / ".." / "tests"))
import pcapkit as kit  # noqa: E402

USERS = [f"10{n:02d}" for n in range(1, 21)]
UAS = ["Linphone/5.2", "Zoiper/5.5", "MicroSIP/3.21", "Bria/6.8", "Grandstream/1.0"]
PBX = kit.PBX


@dataclass
class Label:
    """Une période étiquetée dans un PCAP."""

    pcap: str
    start: float
    end: float
    attacker_ip: str
    attack_class: str
    target: str


def _client_ip(n: int) -> str:
    return f"10.0.1.{n}"


def _phones(rng: random.Random) -> dict[str, tuple[str, str]]:
    """Parc stable : chaque usager a une IP et un User-Agent fixes (un seul terminal)."""
    phones: dict[str, tuple[str, str]] = {}
    for idx, user in enumerate(USERS):
        ip = _client_ip(10 + idx)
        ua = UAS[idx % len(UAS)]
        kit.MACS.setdefault(ip, f"02:00:aa:{idx:02x}:00:01")
        phones[user] = (ip, ua)
    return phones


def normal_traffic(rng: random.Random, start: float, calls: int) -> list:
    """Appels et enregistrements normaux : usagers stables, rythmes variés."""
    phones = _phones(rng)
    frames: list = []
    ts = start
    registered: set[str] = set()
    for i in range(calls):
        user = rng.choice(USERS)
        src, ua = phones[user]
        if user not in registered:
            frames += _register(src, user, ua, ts)  # un usager s'enregistre avant d'appeler
            registered.add(user)
            ts += 0.1
        frames += _one_call(rng, src, user, ua, ts, f"n-{i}-{rng.randint(0,99999)}")
        ts += rng.uniform(0.5, 3.0)
    return frames


def _register(src: str, user: str, ua: str, ts: float) -> list:
    cid = f"reg-{user}-{src}-{int(ts*1000)}"
    auth = [f'Authorization: Digest username="{user}", realm="pbx", nonce="n", response="r"']
    return [
        kit.sip(ts, src, PBX, kit.request("REGISTER", src, call_id=cid, from_user=user,
                                          to_user=user, ua=ua)),
        kit.sip(ts + 0.01, PBX, src, kit.response("401 Unauthorized", "REGISTER", PBX,
                call_id=cid, from_user=user, to_user=user)),
        kit.sip(ts + 0.02, src, PBX, kit.request("REGISTER", src, call_id=cid, cseq=2,
                from_user=user, to_user=user, ua=ua, extra=auth)),
        kit.sip(ts + 0.03, PBX, src, kit.response("200 OK", "REGISTER", PBX, call_id=cid,
                cseq=2, from_user=user, to_user=user)),
    ]


def _one_call(rng, src, user, ua, ts, cid, rtp=None, ports=None) -> list:
    tag = f"t{rng.randint(1000,9999)}"
    rtp = rtp if rtp is not None else rng.randint(120, 260)
    if ports is not None:
        sport, pbx_port = ports
    else:
        sport, pbx_port = 20000 + rng.randint(0, 400) * 2, 30000 + rng.randint(0, 80) * 2
    out = [
        kit.sip(ts, src, PBX, kit.invite(src, call_id=cid, from_user=user, ua=ua,
                body=kit.sdp(src, sport))),
        kit.sip(ts + 0.01, PBX, src, kit.response("100 Trying", "INVITE", PBX, call_id=cid)),
        kit.sip(ts + 0.4, PBX, src, kit.response("180 Ringing", "INVITE", PBX, call_id=cid,
                to_tag=tag)),
        kit.sip(ts + 1.0, PBX, src, kit.response("200 OK", "INVITE", PBX, call_id=cid,
                to_tag=tag, body=kit.sdp(PBX, pbx_port))),
        kit.sip(ts + 1.02, src, PBX, kit.request("ACK", src, call_id=cid, to_tag=tag,
                from_user=user)),
    ]
    jitter = [rng.gauss(0, 0.0015) for _ in range(rtp)]
    out += [kit.udp(ts + 1.1 + i * 0.02 + jitter[i], src, PBX, sport, pbx_port,
            kit.rtp_payload(100 + i, 160 * i, 0xA000 + rng.randint(0, 999))) for i in range(rtp)]
    out += [kit.udp(ts + 1.1 + i * 0.02, PBX, src, pbx_port, sport,
            kit.rtp_payload(500 + i, 160 * i, 0xB000 + rng.randint(0, 999))) for i in range(rtp)]
    end = ts + 1.2 + rtp * 0.02
    out += [
        kit.sip(end, src, PBX, kit.request("BYE", src, call_id=cid, cseq=2, to_tag=tag,
                from_user=user)),
        kit.sip(end + 0.01, PBX, src, kit.response("200 OK", "BYE", PBX, call_id=cid, cseq=2,
                to_tag=tag)),
    ]
    return out


# ------------------------------------------------------------------ scénarios d'attaque
def invite_flood(rng, start, rate, dur, attacker) -> tuple[list, Label]:
    """Inondation d'INVITE depuis une seule IP (DoS)."""
    frames, n = [], int(rate * dur)
    for i in range(n):
        ts = start + i / rate
        frames.append(kit.sip(ts, attacker, PBX, kit.invite(attacker, call_id=f"f{i}",
                     from_user=str(rng.randint(1000, 9999)), ua="friendly-scanner")))
    return frames, Label("", start, start + dur, attacker, "invite_flood", PBX)


def register_flood(rng, start, rate, dur, attacker) -> tuple[list, Label]:
    """Inondation de REGISTER (DoS / préparation de brute-force)."""
    frames, n = [], int(rate * dur)
    for i in range(n):
        ts = start + i / rate
        frames.append(kit.sip(ts, attacker, PBX, kit.request("REGISTER", attacker,
                     call_id=f"rf{i}", from_user=rng.choice(USERS), to_user=rng.choice(USERS),
                     ua="VaxSIPUserAgent/3.0")))
    return frames, Label("", start, start + dur, attacker, "register_flood", PBX)


def scan(rng, start, attacker) -> tuple[list, Label]:
    """Balayage d'extensions type SIPVicious (OPTIONS/REGISTER sur plage d'users)."""
    frames = []
    ts = start
    for ext in range(1000, 1100):
        frames.append(kit.sip(ts, attacker, PBX, kit.request("OPTIONS", attacker,
                     call_id=f"sc{ext}", to_user=str(ext), from_user="100",
                     ua="friendly-scanner")))
        ts += 0.05
    return frames, Label("", start, ts, attacker, "scan", PBX)


def bruteforce(rng, start, attacker, target="1019") -> tuple[list, Label]:
    """Force brute sur une extension : REGISTER répétés rejetés en 401/403."""
    frames = []
    ts = start
    for i in range(80):
        cid = f"bf{i}"
        frames.append(kit.sip(ts, attacker, PBX, kit.request("REGISTER", attacker, call_id=cid,
                     from_user=target, to_user=target, ua="friendly-scanner")))
        frames.append(kit.sip(ts + 0.01, PBX, attacker, kit.response("401 Unauthorized",
                     "REGISTER", PBX, call_id=cid, from_user=target, to_user=target)))
        guess = [f'Authorization: Digest username="{target}", realm="pbx", nonce="n", '
                 f'response="{i:032x}"']
        frames.append(kit.sip(ts + 0.02, attacker, PBX, kit.request("REGISTER", attacker,
                     call_id=cid, cseq=2, from_user=target, to_user=target, extra=guess,
                     ua="friendly-scanner")))
        code = "200 OK" if i == 79 else "403 Forbidden"
        frames.append(kit.sip(ts + 0.03, PBX, attacker, kit.response(code, "REGISTER", PBX,
                     call_id=cid, cseq=2, from_user=target, to_user=target)))
        ts += 0.1
    return frames, Label("", start, ts, attacker, "bruteforce", PBX)


def malformed(rng, start, attacker) -> tuple[list, Label]:
    """Messages SIP malformés (fuzzing)."""
    frames = []
    bad = [
        b"INVITE sip:1002@10.0.0.2 SIP/9.9\r\nFrom: broken\r\n\r\n",
        b"INVITE\r\nGarbage\r\n\r\n",
        b"REGISTER sip:10.0.0.2 SIP/2.0\r\nVia: nonsense\r\nCSeq: x y\r\n\r\n",
        b"\x80\x81\x82 not sip at all \xff\xfe",
    ]
    ts = start
    for i in range(40):
        frames.append(kit.sip(ts, attacker, PBX, bad[i % len(bad)]))
        ts += 0.1
    return frames, Label("", start, ts, attacker, "malformed", PBX)


def spoofed_bye(rng, start, attacker) -> tuple[list, Label]:
    """Faux BYE injecté par un tiers pour couper un appel légitime (spoofing)."""
    victim = _client_ip(15)
    kit.MACS.setdefault(victim, "02:00:aa:15:00:01")
    cid = f"legit-{int(start)}"
    frames = _one_call(rng, victim, "1005", "Linphone/5.2", start, cid, rtp=200)
    inject = start + 2.0
    frames.append(kit.sip(inject, attacker, PBX, kit.request("BYE", attacker, call_id=cid,
                 cseq=9, to_tag="t1234", from_user="1005")))
    return frames, Label("", inject, inject + 0.1, attacker, "spoofed_bye", PBX)


def rtp_injection(rng, start, attacker) -> tuple[list, Label]:
    """Injection RTP : flux d'un SSRC étranger vers un port d'appel en cours."""
    victim = _client_ip(16)
    kit.MACS.setdefault(victim, "02:00:aa:16:00:01")
    cid = f"inj-{int(start)}"
    victim_port, pbx_port = 21000, 30100  # ports fixes pour cibler précisément le flux média
    frames = _one_call(rng, victim, "1006", "Zoiper/5.5", start, cid, rtp=200,
                       ports=(victim_port, pbx_port))
    # un SSRC inconnu, venu de l'attaquant, vise le port média réellement annoncé dans le SDP
    inj = start + 2.5
    frames += [kit.udp(inj + i * 0.02, attacker, PBX, 40000, pbx_port,
               kit.rtp_payload(1 + i, 160 * i, 0xDEAD)) for i in range(60)]
    return frames, Label("", inj, inj + 1.2, attacker, "rtp_injection", PBX)


def arp_spoof(rng, start, attacker) -> tuple[list, Label]:
    """ARP spoofing : l'attaquant usurpe la MAC du PBX (MITM, interception)."""
    frames = [
        kit.arp_reply(start, PBX, kit.MACS[PBX], target=_client_ip(17)),
        kit.arp_reply(start + 1.0, PBX, kit.MACS.get(attacker, "02:00:00:00:00:66"),
                      target=_client_ip(17)),
    ]
    return frames, Label("", start, start + 1.1, attacker, "arp_spoof", PBX)


ATTACKS = {
    "invite_flood": lambda rng, t, a: invite_flood(rng, t, 200, 3, a),
    "invite_flood_low": lambda rng, t, a: invite_flood(rng, t, 3, 30, a),
    "register_flood": lambda rng, t, a: register_flood(rng, t, 150, 3, a),
    "scan": lambda rng, t, a: scan(rng, t, a),
    "bruteforce": lambda rng, t, a: bruteforce(rng, t, a),
    "malformed": lambda rng, t, a: malformed(rng, t, a),
    "spoofed_bye": lambda rng, t, a: spoofed_bye(rng, t, a),
    "rtp_injection": lambda rng, t, a: rtp_injection(rng, t, a),
    "arp_spoof": lambda rng, t, a: arp_spoof(rng, t, a),
}


def build_dataset(out_dir: Path, seed: int, normal_calls: int) -> list[Label]:
    """Écrit un PCAP normal et un PCAP par attaque (attaque noyée dans du trafic normal)."""
    out_dir.mkdir(parents=True, exist_ok=True)
    rng = random.Random(seed)
    labels: list[Label] = []

    normal = normal_traffic(rng, 1000.0, normal_calls)
    kit.write(out_dir / "normal.pcap", normal)
    labels.append(Label("normal.pcap", 1000.0, max(float(f.time) for f in normal),
                        "", "normal", ""))

    for name, make in ATTACKS.items():
        rng_a = random.Random(seed + hash(name) % 1000)
        bg = normal_traffic(rng_a, 1000.0, max(normal_calls // 3, 10))
        attacker = kit.EVIL
        kit.MACS.setdefault(attacker, "02:00:00:00:00:66")
        frames, label = make(rng_a, 1000.0 + rng_a.uniform(20, 60), attacker)
        pcap = f"attack_{name}.pcap"
        kit.write(out_dir / pcap, bg + frames)
        label.pcap = pcap
        labels.append(label)
    return labels


def write_labels(labels: list[Label], path: Path) -> None:
    """Écrit data/labels.csv."""
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["pcap", "start", "end", "attacker_ip", "attack_class", "target"])
        for lab in labels:
            writer.writerow([lab.pcap, f"{lab.start:.3f}", f"{lab.end:.3f}",
                             lab.attacker_ip, lab.attack_class, lab.target])


def main() -> None:
    parser = argparse.ArgumentParser(description="Générateur de trafic VoIP étiqueté")
    parser.add_argument("--out", default="data/raw")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--calls", type=int, default=60)
    args = parser.parse_args()
    out = Path(args.out)
    labels = build_dataset(out, args.seed, args.calls)
    write_labels(labels, Path(args.out).parent / "labels.csv")
    print(f"{len(labels)} PCAP écrits dans {out}/ ; étiquettes dans {out.parent}/labels.csv")
    for lab in labels:
        print(f"  {lab.pcap:30s} {lab.attack_class}")


if __name__ == "__main__":
    main()
