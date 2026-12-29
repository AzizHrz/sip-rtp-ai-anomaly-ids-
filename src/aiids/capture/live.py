"""Capture en direct : scapy AsyncSniffer avec filtre BPF (EF-01)."""

from __future__ import annotations

import contextlib
import queue
import time
from collections.abc import Iterator
from typing import Any

from aiids.capture.packet import LINK_ETHERNET, Packet, decode_frame


def iter_live(interface: str, bpf: str, duration_s: float | None = None) -> Iterator[Packet]:
    """Capture sur une interface et produit des paquets décodés.

    Nécessite la capacité ``cap_net_raw`` (voir README), jamais le compte root.
    """
    from scapy.all import AsyncSniffer  # import tardif : scapy est lent à charger

    frames: queue.Queue[tuple[float, bytes]] = queue.Queue(maxsize=100_000)

    def on_packet(raw: Any) -> None:
        # sous très forte charge, on préfère perdre un paquet que bloquer la capture
        with contextlib.suppress(queue.Full):
            frames.put_nowait((float(raw.time), bytes(raw)))

    sniffer = AsyncSniffer(iface=interface, filter=bpf, prn=on_packet, store=False)
    sniffer.start()
    deadline = time.monotonic() + duration_s if duration_s else None
    number = 0
    try:
        while deadline is None or time.monotonic() < deadline:
            try:
                ts, frame = frames.get(timeout=0.2)
            except queue.Empty:
                continue
            number += 1
            pkt = decode_frame(frame, LINK_ETHERNET, ts, number)
            if pkt is not None:
                yield pkt
    finally:
        sniffer.stop()
