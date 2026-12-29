"""Parseur SDP (EF-03) : connexion, médias, profils RTP/AVP et RTP/SAVP, a=crypto."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(slots=True)
class SdpMedia:
    """Ligne ``m=`` et ses attributs."""

    media: str
    port: int
    proto: str
    formats: list[str]
    conn_ip: str = ""
    crypto: bool = False
    rtpmap: dict[int, tuple[str, int]] = field(default_factory=dict)

    @property
    def secure(self) -> bool:
        """Vrai si le profil annonce du SRTP."""
        return "SAVP" in self.proto.upper()


@dataclass(slots=True)
class SdpBody:
    """Description de session."""

    conn_ip: str = ""
    media: list[SdpMedia] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def has_crypto(self) -> bool:
        """Vrai si un attribut a=crypto est présent."""
        return any(media.crypto for media in self.media)


def _conn(value: str) -> str:
    parts = value.split()
    return parts[2].split("/")[0] if len(parts) >= 3 else ""


def parse_sdp(text: str) -> SdpBody:
    """Analyse un corps SDP ; les lignes inconnues sont ignorées."""
    sdp = SdpBody()
    current: SdpMedia | None = None
    for line in text.replace("\r\n", "\n").split("\n"):
        key, sep, value = line.partition("=")
        if not sep or len(key) != 1:
            continue
        if key == "c":
            conn = _conn(value)
            if current is None:
                sdp.conn_ip = conn
            else:
                current.conn_ip = conn
        elif key == "m":
            parts = value.split()
            if len(parts) < 4 or not parts[1].split("/")[0].isdigit():
                sdp.errors.append(f"ligne m= invalide : {value[:40]!r}")
                current = None
                continue
            port = int(parts[1].split("/")[0])
            current = SdpMedia(parts[0], port, parts[2], parts[3:], sdp.conn_ip)
            sdp.media.append(current)
        elif key == "a" and current is not None:
            if value.startswith("crypto:"):
                current.crypto = True
            elif value.startswith("rtpmap:"):
                _rtpmap(current, value[7:])
    return sdp


def _rtpmap(media: SdpMedia, value: str) -> None:
    pt, _, spec = value.partition(" ")
    parts = spec.split("/")
    if pt.isdigit() and len(parts) >= 2 and parts[1].isdigit():
        media.rtpmap[int(pt)] = (parts[0], int(parts[1]))
