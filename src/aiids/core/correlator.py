"""Corrélateur SIP/SDP/RTP/ARP : transforme les paquets en faits pour les détecteurs."""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass
from typing import Any

from aiids.capture.packet import PROTO_TCP, PROTO_UDP, Packet
from aiids.config import load_config
from aiids.core.state import Dialog, MediaEndpoint, RtpStream, SecondBuckets
from aiids.parsers.arp import ArpTable
from aiids.parsers.rtp import STATIC_PT, is_rtcp, ntp_middle, parse_rtcp_reports, parse_rtp
from aiids.parsers.sdp import SdpBody, parse_sdp
from aiids.parsers.sip import SipMessage, looks_like_sip, parse_sip, split_stream

Fact = dict[str, Any]
_IPV4 = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
TOOL_SIGNATURES = (
    ("friendly-scanner", "SIPVicious"), ("sipvicious", "SIPVicious"), ("sipsak", "sipsak"),
    ("sipcli", "sipcli"), ("voipscan", "VoIPSCAN"), ("sundayddr", "sundayddr"),
    ("pplsip", "pplsip"), ("mr.sip", "Mr.SIP"), ("inviteflood", "inviteflood"),
)
MEDIA_GRACE_S = 10.0
RTP_WINDOW_S = 5
SIP_STRESS_S = 10.0
DIALOG_RETENTION_S = 300.0


@dataclass(slots=True)
class Binding:
    """Association d'une extension à son adresse d'enregistrement."""

    ip: str
    contact_host: str
    user_agent: str
    ts: float


@dataclass(slots=True)
class PendingRegister:
    """REGISTER en attente de réponse."""

    user: str
    src_ip: str
    contact_host: str
    user_agent: str
    challenged: bool = False


def identify_tool(user_agent: str) -> str:
    """Reconnaît un outil d'attaque d'après son User-Agent."""
    lowered = user_agent.lower()
    for needle, tool in TOOL_SIGNATURES:
        if needle in lowered:
            return tool
    return ""


class Correlator:
    """Maintient l'état VoIP et produit des faits typés (champ ``type``)."""

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        self.cfg = config or load_config()
        self.sip_ports = frozenset(self.cfg["capture"]["sip_ports"])
        self.relays = frozenset(self.cfg.get("trusted_relays", []))
        self.protected = frozenset(self.cfg.get("protected_hosts", []))
        self.dialogs: dict[str, Dialog] = {}
        self.media: dict[tuple[str, int], MediaEndpoint] = {}
        self.media_hosts: dict[str, int] = defaultdict(int)
        self.streams: dict[tuple[str, int, str, int], RtpStream] = {}
        self.arp = ArpTable()
        self.bindings: dict[str, Binding] = {}
        self.user_agents: dict[str, str] = {}
        self.pending_reg: dict[str, PendingRegister] = {}
        self.src_stats: dict[str, SecondBuckets] = {}
        self.dst_stats: dict[str, SecondBuckets] = {}
        self.tls_flows: set[tuple[str, str]] = set()
        self.counters: dict[str, int] = defaultdict(int)
        self.stress_until = 0.0
        self.sec = 0
        self.last_ts = 0.0

    # ------------------------------------------------------------------ entrée principale
    def process(self, pkt: Packet) -> list[Fact]:
        """Traite un paquet et renvoie les faits produits."""
        facts: list[Fact] = []
        self.counters["packets"] += 1
        self.last_ts = pkt.ts
        sec = int(pkt.ts)
        if sec != self.sec:
            if self.sec:
                self._tick(sec, facts)
            self.sec = sec
        if pkt.arp_op:
            self._on_arp(pkt, facts)
        elif pkt.proto == PROTO_UDP:
            self._on_udp(pkt, facts)
        elif pkt.proto == PROTO_TCP:
            self._on_tcp(pkt, facts)
        return facts

    def flush(self) -> list[Fact]:
        """Termine l'analyse : émet les dernières fenêtres."""
        facts: list[Fact] = []
        self._tick(self.sec + 1, facts)
        ts = self.last_ts
        for stream in self.streams.values():
            if stream.win_packets:
                self._stream_window(stream, ts, facts)
        return facts

    def _on_udp(self, pkt: Packet, facts: list[Fact]) -> None:
        payload = pkt.payload
        if pkt.sport in self.sip_ports or pkt.dport in self.sip_ports:
            if payload.strip(b"\r\n\0 "):
                self._on_sip(pkt, payload, "udp", facts)
            return
        if not payload:
            return
        if payload[0] & 0xC0 == 0x80:
            self._on_media(pkt, facts)
        elif looks_like_sip(payload):
            self._on_sip(pkt, payload, "udp", facts)

    def _on_tcp(self, pkt: Packet, facts: list[Fact]) -> None:
        if 5061 in (pkt.sport, pkt.dport):
            self.tls_flows.add((pkt.src_ip, pkt.dst_ip))
            self.counters["sip_tls_packets"] += 1
            return
        if (pkt.sport in self.sip_ports or pkt.dport in self.sip_ports) and pkt.payload:
            for message in split_stream(pkt.payload):
                if message.strip(b"\r\n\0 "):
                    self._on_sip(pkt, message, "tcp", facts)

    # ------------------------------------------------------------------ ARP
    def _on_arp(self, pkt: Packet, facts: list[Fact]) -> None:
        self.counters["arp"] += 1
        change = self.arp.observe(pkt.src_ip, pkt.src_mac, pkt.ts)
        if change:
            facts.append({
                "type": "arp_change", "ts": pkt.ts, "no": pkt.no, "ip": change.ip,
                "src_ip": change.ip, "dst_ip": "", "new_mac": change.new_mac,
                "old_mac": change.old_mac,
                "protected": change.ip in self.protected or not self.protected,
            })

    # ------------------------------------------------------------------ SIP
    def _on_sip(self, pkt: Packet, data: bytes, transport: str, facts: list[Fact]) -> None:
        self.counters["sip"] += 1
        msg = parse_sip(data, datagram=transport == "udp")
        self._count(pkt, msg)
        fact = self._sip_fact(pkt, msg, transport)
        if msg.malformed:
            self.counters["sip_malformed"] += 1
        else:
            sdp = self._sdp(msg)
            if msg.is_request:
                self._on_request(pkt, msg, sdp, fact, facts)
            else:
                self._on_response(pkt, msg, sdp, fact, facts)
            if sdp is not None and sdp.has_crypto:
                fact["crypto_cleartext"] = True
        facts.insert(0, fact)

    @staticmethod
    def _sdp(msg: SipMessage) -> SdpBody | None:
        if msg.body and "sdp" in msg.content_type:
            return parse_sdp(msg.body)
        return None

    def _sip_fact(self, pkt: Packet, msg: SipMessage, transport: str) -> Fact:
        relay = pkt.src_ip in self.relays
        via = msg.vias[0] if msg.vias else None
        contact_host = msg.contact.host if msg.contact else ""
        request = msg.is_request
        via_mismatch = bool(
            request and via and _IPV4.match(via.host) and via.host != pkt.src_ip
            and not via.received and not relay
        )
        contact_mismatch = bool(
            request and _IPV4.match(contact_host) and contact_host != pkt.src_ip and not relay
        )
        from_user = msg.from_.user
        pai_user = msg.pai.user if msg.pai else ""
        binding = self.bindings.get(from_user)
        elsewhere = bool(
            request and not relay and binding and binding.ip != pkt.src_ip
            and msg.method in ("INVITE", "MESSAGE", "OPTIONS", "SUBSCRIBE")
        )
        ua_prev = self.user_agents.get(from_user, "")
        ua_changed = False
        if request and not relay and from_user and msg.user_agent and not msg.malformed:
            ua_changed = bool(ua_prev and ua_prev != msg.user_agent)
            if msg.method in ("REGISTER", "INVITE") and not ua_prev:
                self.user_agents[from_user] = msg.user_agent
        return {
            "type": "sip", "ts": pkt.ts, "no": pkt.no, "src_ip": pkt.src_ip, "dst_ip": pkt.dst_ip,
            "sport": pkt.sport, "dport": pkt.dport, "src_mac": pkt.src_mac, "transport": transport,
            "is_request": request, "method": msg.method, "status": msg.status,
            "cseq_method": msg.cseq_method, "call_id": msg.call_id, "from_user": from_user,
            "from_host": msg.from_.host, "to_user": msg.to.user, "to_host": msg.to.host,
            "contact_host": contact_host, "via_host": via.host if via else "",
            "user_agent": msg.user_agent, "ua_prev": ua_prev, "ua_changed": ua_changed,
            "pai_user": pai_user, "auth_user": msg.auth_user, "malformed": msg.malformed,
            "errors": msg.errors, "size": msg.raw_size, "relay": relay,
            "via_mismatch": via_mismatch, "contact_mismatch": contact_mismatch,
            "auth_mismatch": bool(msg.auth_user and from_user and msg.auth_user != from_user),
            "pai_mismatch": bool(pai_user and pai_user != (msg.auth_user or from_user)),
            "from_registered_elsewhere": elsewhere,
            "registered_ip": binding.ip if binding else "",
            "tool": identify_tool(msg.user_agent), "bye_foreign": False, "bye_orphan": False,
            "crypto_cleartext": False, "srtp_downgrade": False, "dscp": pkt.dscp,
            "msg": msg,
        }

    def _on_request(
        self, pkt: Packet, msg: SipMessage, sdp: SdpBody | None, fact: Fact, facts: list[Fact]
    ) -> None:
        dialog = self.dialogs.get(msg.call_id)
        if msg.method == "INVITE":
            if dialog is None:
                dialog = Dialog(
                    msg.call_id, {pkt.src_ip, pkt.dst_ip}, msg.from_.user, msg.to.user, pkt.ts
                )
                self.dialogs[msg.call_id] = dialog
            if sdp is not None:
                self._offer(dialog, sdp)
        elif msg.method == "BYE":
            if dialog is None:
                fact["bye_orphan"] = True
            elif pkt.src_ip not in dialog.participants:
                fact["bye_foreign"] = True
                fact["dialog_participants"] = sorted(dialog.participants)
            else:
                self._end(dialog, pkt.ts)
        elif msg.method == "CANCEL" and dialog is not None:
            self._end(dialog, pkt.ts)
        elif msg.method == "REGISTER":
            pending = self.pending_reg.get(msg.call_id)
            contact = msg.contact.host if msg.contact else ""
            challenged = pending.challenged if pending else False
            self.pending_reg[msg.call_id] = PendingRegister(
                msg.to.user, pkt.src_ip, contact, msg.user_agent, challenged
            )

    def _on_response(
        self, pkt: Packet, msg: SipMessage, sdp: SdpBody | None, fact: Fact, facts: list[Fact]
    ) -> None:
        if msg.cseq_method == "REGISTER":
            self._register_response(pkt, msg, facts)
            return
        dialog = self.dialogs.get(msg.call_id)
        if dialog is None or msg.cseq_method != "INVITE":
            return
        if sdp is not None and msg.status < 300:
            self._answer(dialog, sdp, fact, pkt.ts)
        if 200 <= msg.status < 300:
            dialog.state = "established"
        elif msg.status >= 300 and msg.status not in (401, 407):
            self._end(dialog, pkt.ts)

    def _register_response(self, pkt: Packet, msg: SipMessage, facts: list[Fact]) -> None:
        pending = self.pending_reg.get(msg.call_id)
        if pending is None:
            return
        if msg.status in (401, 407):
            pending.challenged = True
        elif 200 <= msg.status < 300:
            del self.pending_reg[msg.call_id]
            previous = self.bindings.get(pending.user)
            self.bindings[pending.user] = Binding(
                pending.src_ip, pending.contact_host, pending.user_agent, pkt.ts
            )
            if previous is not None and previous.ip != pending.src_ip:
                facts.append({
                    "type": "register_rebind", "ts": pkt.ts, "no": pkt.no,
                    "user": pending.user, "src_ip": pending.src_ip, "old_ip": previous.ip,
                    "challenged": pending.challenged, "call_id": msg.call_id,
                })

    def _offer(self, dialog: Dialog, sdp: SdpBody) -> None:
        dialog.offer = []
        dialog.offer_secure = any(media.secure for media in sdp.media)
        for media in sdp.media:
            if media.conn_ip and media.port:
                self._add_endpoint(dialog, media.conn_ip, media.port, media.secure, sdp, media)
                dialog.offer.append((media.conn_ip, media.port))

    def _answer(self, dialog: Dialog, sdp: SdpBody, fact: Fact, ts: float) -> None:
        answer_secure = any(media.secure for media in sdp.media)
        if dialog.offer_secure and not answer_secure and sdp.media:
            fact["srtp_downgrade"] = True
        for index, media in enumerate(sdp.media):
            if not media.conn_ip or not media.port:
                continue
            self._add_endpoint(dialog, media.conn_ip, media.port, media.secure, sdp, media)
            if index < len(dialog.offer):
                offer = dialog.offer[index]
                answer = (media.conn_ip, media.port)
                self.media[answer].peer = offer
                if offer in self.media:
                    self.media[offer].peer = answer

    def _add_endpoint(
        self, dialog: Dialog, ip: str, port: int, secure: bool, sdp: SdpBody, media: Any
    ) -> None:
        clock, pps = 8000, 50.0
        for fmt in media.formats:
            if fmt.isdigit():
                pt = int(fmt)
                if pt in media.rtpmap:
                    clock = media.rtpmap[pt][1]
                elif pt in STATIC_PT:
                    clock, pps = STATIC_PT[pt][1], STATIC_PT[pt][2]
                break
        key = (ip, port)
        if key not in self.media:
            self.media_hosts[ip] += 1
        self.media[key] = MediaEndpoint(dialog.call_id, secure, clock, pps)

    def _end(self, dialog: Dialog, ts: float) -> None:
        dialog.state = "ended"
        dialog.ended_ts = ts
        for endpoint in self.media.values():
            if endpoint.call_id == dialog.call_id and endpoint.ended_ts is None:
                endpoint.ended_ts = ts

    def _count(self, pkt: Packet, msg: SipMessage) -> None:
        sec = int(pkt.ts)
        src = self.src_stats.setdefault(pkt.src_ip, SecondBuckets()).bucket(sec)
        dst = self.dst_stats.setdefault(pkt.dst_ip, SecondBuckets()).bucket(sec)
        if msg.is_request:
            src["requests"] = src.get("requests", 0) + 1
            name = msg.method.lower() + "s"
            src[name] = src.get(name, 0) + 1
            dst[name] = dst.get(name, 0) + 1
            dst.setdefault("sources", set()).add(pkt.src_ip)
            src.setdefault("targets", set()).add(pkt.dst_ip)
            src.setdefault("to_users", set()).add(msg.to.user)
            if msg.method == "INVITE" and msg.call_id:
                src.setdefault("calls", set()).add(msg.call_id)
        else:
            dst["responses"] = dst.get("responses", 0) + 1
            if msg.status in (401, 407):
                dst["challenges"] = dst.get("challenges", 0) + 1
            elif msg.status == 403:
                dst["forbidden"] = dst.get("forbidden", 0) + 1
            elif msg.status == 404:
                dst["not_found"] = dst.get("not_found", 0) + 1
            if msg.cseq_method == "REGISTER" and 200 <= msg.status < 300:
                dst["auth_ok"] = dst.get("auth_ok", 0) + 1
            if msg.cseq_method == "INVITE" and msg.status >= 180 and msg.call_id \
                    and msg.status not in (401, 407):
                dst.setdefault("concluded", set()).add(msg.call_id)
                if msg.status < 300:
                    dst["auth_ok"] = dst.get("auth_ok", 0) + 1

    # ------------------------------------------------------------------ média
    def _on_media(self, pkt: Packet, facts: list[Fact]) -> None:
        payload = pkt.payload
        if is_rtcp(payload):
            self._on_rtcp(pkt, facts)
            return
        parsed = parse_rtp(payload)
        if parsed is None:
            return
        self.counters["rtp"] += 1
        pt, seq, stamp, ssrc = parsed
        key = (pkt.src_ip, pkt.sport, pkt.dst_ip, pkt.dport)
        stream = self.streams.get(key)
        endpoint = self.media.get((pkt.dst_ip, pkt.dport))
        if stream is None:
            clock = endpoint.clock if endpoint else 8000
            stream = RtpStream(key, pkt.ts, clock)
            self.streams[key] = stream
        event = stream.update(pkt.ts, pt, seq, stamp, ssrc, len(payload))
        if event == "ssrc":
            facts.append(self._rtp_fact("rtp_ssrc_change", pkt, stream, endpoint, new_ssrc=ssrc))
        elif event == "jump":
            facts.append(self._rtp_fact("rtp_seq_jump", pkt, stream, endpoint, seq=seq))
        if stream.packets == 3 or (endpoint is not None and not stream.announced):
            self._check_stream(pkt, stream, endpoint, facts)

    def _check_stream(
        self, pkt: Packet, stream: RtpStream, endpoint: MediaEndpoint | None, facts: list[Fact]
    ) -> None:
        if endpoint is not None:
            stream.announced = True
            peer = endpoint.peer
            source = (pkt.src_ip, pkt.sport)
            if peer is not None and peer != source and not stream.mismatch_sent:
                stream.mismatch_sent = True
                facts.append(self._rtp_fact(
                    "rtp_source_mismatch", pkt, stream, endpoint,
                    expected=f"{peer[0]}:{peer[1]}", observed=f"{source[0]}:{source[1]}",
                ))
            dialog = self.dialogs.get(endpoint.call_id)
            if dialog is not None and not endpoint.secure and not dialog.unencrypted_seen:
                dialog.unencrypted_seen = True
                facts.append(self._rtp_fact("rtp_unencrypted", pkt, stream, endpoint))
        elif (
            stream.packets >= 3 and self.media_hosts.get(pkt.dst_ip, 0) > 0
            and not stream.unallocated_sent
        ):
            stream.unallocated_sent = True
            facts.append(self._rtp_fact("rtp_unallocated_port", pkt, stream, None))

    def _rtp_fact(
        self, kind: str, pkt: Packet, stream: RtpStream, endpoint: MediaEndpoint | None,
        **extra: Any,
    ) -> Fact:
        fact: Fact = {
            "type": kind, "ts": pkt.ts, "no": pkt.no, "src_ip": pkt.src_ip, "dst_ip": pkt.dst_ip,
            "sport": pkt.sport, "dport": pkt.dport, "ssrc": stream.ssrc,
            "call_id": endpoint.call_id if endpoint else "",
        }
        fact.update(extra)
        return fact

    def _on_rtcp(self, pkt: Packet, facts: list[Fact]) -> None:
        self.counters["rtcp"] += 1
        size = len(pkt.payload)
        base: Fact = {
            "ts": pkt.ts, "no": pkt.no, "src_ip": pkt.src_ip, "dst_ip": pkt.dst_ip,
            "sport": pkt.sport, "dport": pkt.dport, "size": size,
        }
        if size < 8:
            facts.append({**base, "type": "rtcp_short"})
            return
        for report in parse_rtcp_reports(pkt.payload):
            if report.lsr:
                units = (ntp_middle(pkt.ts) - report.lsr - report.dlsr) & 0xFFFFFFFF
                rtt_ms = units * 1000.0 / 65536
                if rtt_ms < 10_000:
                    facts.append({
                        **base, "type": "rtcp_rtt", "rtt_ms": rtt_ms, "latency_ms": rtt_ms / 2,
                        "sip_stress": pkt.ts < self.stress_until,
                    })

    # ------------------------------------------------------------------ fenêtres
    def _tick(self, sec: int, facts: list[Fact]) -> None:
        closed = sec - 1
        for ip, stats in list(self.src_stats.items()):
            if stats.last_active < closed - 60:
                del self.src_stats[ip]
            elif stats.last_active == self.sec:
                facts.append(self._src_window(ip, stats, self.sec))
                stats.prune(self.sec)
        for ip, stats in list(self.dst_stats.items()):
            if stats.last_active < closed - 60:
                del self.dst_stats[ip]
            elif stats.last_active == self.sec:
                facts.append(self._dst_window(ip, stats, self.sec))
                stats.prune(self.sec)
        if sec // RTP_WINDOW_S != self.sec // RTP_WINDOW_S:
            ts = float(sec)
            for stream in self.streams.values():
                if stream.win_packets and ts - stream.win_ts >= 1.0:
                    self._stream_window(stream, ts, facts)
            self._evict(ts)

    def _src_window(self, ip: str, stats: SecondBuckets, sec: int) -> Fact:
        calls = stats.union("calls", sec, 60)
        concluded = stats.union("concluded", sec, 60) & calls
        requests = stats.total("requests", sec, 10)
        responses = stats.total("responses", sec, 10)
        challenges = stats.total("challenges", sec, 60)
        auth_ok = stats.total("auth_ok", sec, 60)
        # Rejets d'authentification REÇUS par cette IP (le PBX répond 401/403 vers l'attaquant) :
        # signal clé du brute-force, où l'attaquant est la destination des réponses.
        recv = self.dst_stats.get(ip)
        recv_challenges = recv.total("challenges", sec, 60) if recv else 0
        recv_forbidden = recv.total("forbidden", sec, 60) if recv else 0
        invites = stats.total("invites", sec, 1)
        registers = stats.total("registers", sec, 1)
        relay = ip in self.relays
        limits = self.cfg["dos"]
        if not relay and (
            invites >= limits["invite_rate_per_s"] or registers >= limits["register_rate_per_s"]
        ):
            self.stress_until = sec + SIP_STRESS_S
        return {
            "type": "src_window", "ts": float(sec), "no": 0, "src_ip": ip, "relay": relay,
            "invites_1s": invites, "registers_1s": registers,
            "options_1s": stats.total("optionss", sec, 1),
            "requests_10s": requests, "responses_10s": responses,
            "resp_ratio_10s": responses / requests if requests else 1.0,
            "calls_60s": len(calls), "unresolved_60s": len(calls - concluded),
            "unresolved_ratio_60s": len(calls - concluded) / len(calls) if calls else 0.0,
            "challenges_60s": challenges, "auth_ok_60s": auth_ok,
            "recv_challenges_60s": recv_challenges, "recv_forbidden_60s": recv_forbidden,
            "auth_failures_60s": recv_challenges + recv_forbidden,
            "forbidden_60s": stats.total("forbidden", sec, 60),
            "not_found_60s": stats.total("not_found", sec, 60),
            "distinct_to_60s": len(stats.union("to_users", sec, 60)),
            "distinct_targets_60s": len(stats.union("targets", sec, 60)),
        }

    def _dst_window(self, ip: str, stats: SecondBuckets, sec: int) -> Fact:
        return {
            "type": "dst_window", "ts": float(sec), "no": 0, "dst_ip": ip,
            "invites_1s": stats.total("invites", sec, 1),
            "registers_1s": stats.total("registers", sec, 1),
            "sources_10s": len(stats.union("sources", sec, 10)),
            "relay": ip in self.relays,
        }

    def _stream_window(self, stream: RtpStream, ts: float, facts: list[Fact]) -> None:
        src_ip, sport, dst_ip, dport = stream.key
        endpoint = self.media.get((dst_ip, dport))
        dialog = self.dialogs.get(endpoint.call_id) if endpoint else None
        stats = stream.window(ts)
        expected = endpoint.pps if endpoint else 50.0
        facts.append({
            "type": "rtp_window", "ts": ts, "no": 0, "src_ip": src_ip, "dst_ip": dst_ip,
            "sport": sport, "dport": dport, "call_id": endpoint.call_id if endpoint else "",
            "linked": endpoint is not None, "expected_pps": expected,
            "rate_ratio": stats["rate_pps"] / expected,
            "in_call": dialog is not None and dialog.state == "established",
            "sip_stress": ts < self.stress_until, **stats,
        })

    def _evict(self, ts: float) -> None:
        for key, endpoint in list(self.media.items()):
            if endpoint.ended_ts is not None and ts - endpoint.ended_ts > MEDIA_GRACE_S:
                del self.media[key]
                self.media_hosts[key[0]] -= 1
        for key_d, dialog in list(self.dialogs.items()):
            if dialog.ended_ts is not None and ts - dialog.ended_ts > DIALOG_RETENTION_S:
                del self.dialogs[key_d]
        for key_s, stream in list(self.streams.items()):
            if ts - stream.last_ts > 60.0:
                del self.streams[key_s]
