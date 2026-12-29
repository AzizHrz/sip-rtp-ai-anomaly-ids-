"""Lecture de fichiers PCAP et PCAPNG avec dpkt, et extraction de preuves."""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any

import dpkt

from aiids.capture.packet import Packet, decode_frame

PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"


def _reader(handle: Any) -> Any:
    magic = handle.read(4)
    handle.seek(0)
    return dpkt.pcapng.Reader(handle) if magic == PCAPNG_MAGIC else dpkt.pcap.Reader(handle)


def iter_packets(path: str | Path) -> Iterator[Packet]:
    """Parcourt un PCAP/PCAPNG et produit les paquets décodés (numérotés dès 1)."""
    with open(path, "rb") as handle:
        reader = _reader(handle)
        linktype = reader.datalink()
        for no, (ts, frame) in enumerate(reader, start=1):
            pkt = decode_frame(bytes(frame), linktype, float(ts), no)
            if pkt is not None:
                yield pkt


def extract_frames(source: str | Path, numbers: Iterable[int], target: str | Path) -> int:
    """Copie les trames demandées dans un nouveau PCAP (preuve d'incident)."""
    wanted = set(numbers)
    written = 0
    with open(source, "rb") as src, open(target, "wb") as dst:
        reader = _reader(src)
        writer = dpkt.pcap.Writer(dst, linktype=reader.datalink())
        for no, (ts, frame) in enumerate(reader, start=1):
            if no in wanted:
                writer.writepkt(frame, ts)
                written += 1
    return written
