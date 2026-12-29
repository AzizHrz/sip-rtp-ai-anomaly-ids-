"""Parseur SIP strict écrit à la main, d'après la RFC 3261 (EF-02)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

METHODS = frozenset({
    "INVITE", "ACK", "BYE", "CANCEL", "REGISTER", "OPTIONS", "SUBSCRIBE", "NOTIFY",
    "PUBLISH", "INFO", "PRACK", "UPDATE", "REFER", "MESSAGE",
})
SIP_VERSION = "SIP/2.0"
COMPACT = {
    "i": "call-id", "m": "contact", "e": "content-encoding", "l": "content-length",
    "c": "content-type", "f": "from", "s": "subject", "k": "supported", "t": "to", "v": "via",
}
_TOKEN = re.compile(r"^[A-Za-z0-9\-.!%*_+`'~]+$")
_URI = re.compile(
    r"^(?P<scheme>sips?|tel):(?:(?P<user>[^@;:?]+)(?::[^@]*)?@)?"
    r"(?P<host>\[[^\]]+\]|[^;:?>\s]+)?(?::(?P<port>\d+))?"
)
_VIA = re.compile(r"^SIP\s*/\s*2\.0\s*/\s*(?P<transport>[A-Za-z]+)\s+(?P<host>\[[^\]]+\]|[^;:\s]+)"
                  r"(?::(?P<port>\d+))?(?P<params>.*)$")


@dataclass(slots=True)
class NameAddr:
    """Adresse d'en-tête From/To/Contact."""

    uri: str = ""
    user: str = ""
    host: str = ""
    port: int = 0
    display: str = ""
    tag: str = ""


@dataclass(slots=True)
class Via:
    """Valeur d'un en-tête Via."""

    transport: str = ""
    host: str = ""
    port: int = 0
    branch: str = ""
    received: str = ""


@dataclass(slots=True)
class SipMessage:
    """Message SIP analysé ; ``errors`` non vide signifie « malformé »."""

    is_request: bool = False
    method: str = ""
    uri: str = ""
    status: int = 0
    reason: str = ""
    headers: dict[str, list[str]] = field(default_factory=dict)
    call_id: str = ""
    from_: NameAddr = field(default_factory=NameAddr)
    to: NameAddr = field(default_factory=NameAddr)
    vias: list[Via] = field(default_factory=list)
    contact: NameAddr | None = None
    cseq_num: int = 0
    cseq_method: str = ""
    user_agent: str = ""
    pai: NameAddr | None = None
    identity: str = ""
    auth_user: str = ""
    content_type: str = ""
    body: str = ""
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    raw_size: int = 0

    @property
    def malformed(self) -> bool:
        """Vrai si le message viole la RFC 3261."""
        return bool(self.errors)


def looks_like_sip(payload: bytes) -> bool:
    """Test rapide : le paquet commence-t-il comme un message SIP ?"""
    head = payload[:10]
    if head.startswith(b"SIP/2.0"):
        return True
    first = head.split(b" ", 1)[0]
    return first.decode("latin-1") in METHODS


def parse_name_addr(value: str) -> tuple[NameAddr, bool]:
    """Analyse ``"Nom" <sip:user@host>;tag=x`` ; renvoie (adresse, valide)."""
    addr = NameAddr()
    value = value.strip()
    params = ""
    if "<" in value:
        addr.display = value.split("<", 1)[0].strip().strip('"')
        rest = value.split("<", 1)[1]
        if ">" not in rest:
            return addr, False
        addr.uri, params = rest.split(">", 1)
    else:
        addr.uri, _, params = value.partition(";")
        params = ";" + params if params else ""
    for param in params.split(";"):
        key, _, val = param.strip().partition("=")
        if key.lower() == "tag":
            addr.tag = val
    match = _URI.match(addr.uri.strip())
    if not match:
        return addr, addr.uri.strip() == "*"
    addr.user = match["user"] or ""
    addr.host = (match["host"] or "").lower()
    addr.port = int(match["port"] or 0)
    return addr, True


def parse_via(value: str) -> Via | None:
    """Analyse un en-tête Via ; None si invalide."""
    match = _VIA.match(value.strip())
    if not match:
        return None
    via = Via(match["transport"].upper(), match["host"].lower(), int(match["port"] or 0))
    for param in match["params"].split(";"):
        key, _, val = param.strip().partition("=")
        if key.lower() == "branch":
            via.branch = val
        elif key.lower() == "received":
            via.received = val
    return via


def _split_commas(value: str) -> list[str]:
    """Coupe sur les virgules hors guillemets et chevrons."""
    parts: list[str] = []
    cur: list[str] = []
    depth, quoted = 0, False
    for char in value:
        if char == '"':
            quoted = not quoted
        elif not quoted and char == "<":
            depth += 1
        elif not quoted and char == ">":
            depth -= 1
        if char == "," and not quoted and depth <= 0:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(char)
    parts.append("".join(cur))
    return parts


def _start_line(msg: SipMessage, line: str) -> None:
    if line.startswith(SIP_VERSION + " "):
        parts = line.split(" ", 2)
        if not parts[1].isdigit() or not 100 <= int(parts[1]) <= 699:
            msg.errors.append(f"code de statut invalide : {parts[1]!r}")
        else:
            msg.status = int(parts[1])
        msg.reason = parts[2] if len(parts) > 2 else ""
        return
    parts = line.split(" ")
    if len(parts) != 3:
        msg.errors.append("ligne de requête invalide")
        return
    msg.is_request = True
    msg.method, msg.uri = parts[0], parts[1]
    if not _TOKEN.match(parts[0]):
        msg.errors.append("méthode invalide")
    if parts[2] != SIP_VERSION:
        msg.errors.append(f"version invalide : {parts[2]!r}")
    if not re.match(r"^[A-Za-z][A-Za-z0-9+.\-]*:", parts[1]):
        msg.errors.append("Request-URI invalide")


def _headers(msg: SipMessage, lines: list[str]) -> None:
    current: str | None = None
    for line in lines:
        if line[:1] in (" ", "\t") and current is not None:
            msg.headers[current][-1] += " " + line.strip()  # repliement RFC 3261 § 7.3.1
            continue
        name, sep, value = line.partition(":")
        name = name.strip().lower()
        if not sep or not _TOKEN.match(name):
            msg.errors.append(f"en-tête invalide : {line[:40]!r}")
            current = None
            continue
        current = COMPACT.get(name, name)
        msg.headers.setdefault(current, []).append(value.strip())


def _first(msg: SipMessage, name: str) -> str:
    values = msg.headers.get(name)
    return values[0] if values else ""


def _named(msg: SipMessage, name: str, target: str) -> None:
    value = _first(msg, name)
    if not value:
        msg.errors.append(f"en-tête obligatoire absent : {name}")
        return
    addr, valid = parse_name_addr(value)
    setattr(msg, target, addr)
    if not valid:
        msg.errors.append(f"en-tête {name} invalide")


def _auth_user(msg: SipMessage) -> str:
    for name in ("authorization", "proxy-authorization"):
        match = re.search(r'username\s*=\s*"?([^",\s]+)', _first(msg, name), re.I)
        if match:
            return match[1]
    return ""


def _semantics(msg: SipMessage) -> None:
    _named(msg, "from", "from_")
    _named(msg, "to", "to")
    msg.call_id = _first(msg, "call-id")
    if not msg.call_id:
        msg.errors.append("en-tête obligatoire absent : call-id")
    cseq = _first(msg, "cseq").split()
    if len(cseq) == 2 and cseq[0].isdigit():
        msg.cseq_num, msg.cseq_method = int(cseq[0]), cseq[1]
        if msg.is_request and msg.cseq_method != msg.method:
            msg.errors.append("méthode CSeq différente de la méthode de la requête")
        if msg.cseq_num >= 2**31:
            msg.errors.append("numéro CSeq hors limites")
    else:
        msg.errors.append("en-tête CSeq absent ou invalide")
    for value in msg.headers.get("via", []):
        for part in _split_commas(value):
            via = parse_via(part)
            if via is None:
                msg.errors.append("en-tête Via invalide")
            else:
                msg.vias.append(via)
    if not msg.headers.get("via"):
        msg.errors.append("en-tête obligatoire absent : via")
    if msg.is_request and "max-forwards" not in msg.headers:
        msg.warnings.append("Max-Forwards absent")
    contact = _first(msg, "contact")
    if contact:
        msg.contact, valid = parse_name_addr(_split_commas(contact)[0])
        if not valid:
            msg.errors.append("en-tête Contact invalide")
    pai = _first(msg, "p-asserted-identity")
    if pai:
        msg.pai = parse_name_addr(pai)[0]
    msg.identity = _first(msg, "identity")
    msg.user_agent = _first(msg, "user-agent") or _first(msg, "server")
    msg.content_type = _first(msg, "content-type").lower()
    msg.auth_user = _auth_user(msg)


def _body_length(msg: SipMessage, body: bytes, datagram: bool) -> None:
    declared = _first(msg, "content-length")
    if declared and not declared.isdigit():
        msg.errors.append("Content-Length invalide")
    elif declared:
        length = int(declared)
        if length > len(body):
            msg.errors.append("Content-Length supérieur au corps reçu")
        elif datagram and length < len(body):
            body = body[:length]  # RFC 3261 § 18.3 : l'excédent est ignoré
    msg.body = body.decode("latin-1")


def parse_sip(payload: bytes, datagram: bool = True) -> SipMessage:
    """Analyse un message SIP complet. Ne lève jamais d'exception."""
    msg = SipMessage(raw_size=len(payload))
    head, sep, body = payload.partition(b"\r\n\r\n")
    if not sep:
        head, sep, body = payload.partition(b"\n\n")
        if sep:
            msg.warnings.append("fins de ligne LF au lieu de CRLF")
        else:
            msg.errors.append("séparateur en-têtes/corps absent")
    lines = head.decode("latin-1").replace("\r\n", "\n").split("\n")
    if not lines or not lines[0].strip():
        msg.errors.append("ligne de départ vide")
        return msg
    _start_line(msg, lines[0])
    _headers(msg, lines[1:])
    _semantics(msg)
    _body_length(msg, body, datagram)
    return msg


def split_stream(data: bytes) -> list[bytes]:
    """Découpe un segment TCP contenant plusieurs messages SIP (Content-Length)."""
    messages: list[bytes] = []
    while data:
        end = data.find(b"\r\n\r\n")
        if end < 0:
            messages.append(data)
            break
        match = re.search(rb"(?im)^(?:content-length|l)\s*:\s*(\d+)", data[:end])
        total = end + 4 + (int(match[1]) if match else 0)
        messages.append(data[:total])
        data = data[total:]
    return messages
