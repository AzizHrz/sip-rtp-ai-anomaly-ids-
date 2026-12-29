"""Affichage console enrichi (Rich) pour la commande ``detect``.

Rich est optionnel : sans lui, la CLI garde la sortie texte d'origine. L'option ``svg``
enregistre la console telle qu'affichée (couleurs comprises), ce qui donne une capture
fidèle et vectorielle pour un rapport.
"""

from __future__ import annotations

from collections import Counter
from pathlib import Path

from aiids.rules.engine import Alert

SEV_STYLE = {"critical": "bold white on red3", "high": "bold red", "medium": "dark_orange",
             "low": "green", "info": "grey50"}


def rich_available() -> bool:
    """Vrai si Rich est importable."""
    try:
        import rich  # noqa: F401
    except ImportError:  # pragma: no cover
        return False
    return True


def render_alerts(alerts: list[Alert], pcap: str, max_shown: int = 20,
                  svg: Path | None = None, width: int = 120) -> str:
    """Affiche le résumé et la table des alertes ; renvoie le texte brut affiché."""
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table

    console = Console(record=True, width=width)
    by_sev = Counter(a.severity for a in alerts)
    by_class = Counter(a.attack_class for a in alerts)
    by_source = Counter(a.source for a in alerts)
    sev_line = "  ".join(f"[{SEV_STYLE[s]}] {s} {by_sev[s]} [/]"
                         for s in ("critical", "high", "medium", "low", "info") if by_sev[s])
    header = (f"[bold]{pcap}[/] — [bold]{len(alerts)}[/] alerte(s)\n"
              f"gravité : {sev_line or 'aucune'}\n"
              f"classes : {', '.join(f'{c}={n}' for c, n in by_class.most_common()) or '—'}\n"
              f"détecteurs : {', '.join(f'{d}={n}' for d, n in by_source.most_common()) or '—'}")
    console.print(Panel(header, title="AI-IDS-VoIP · detect", border_style="cyan"))
    if alerts:
        table = Table(show_lines=False, header_style="bold cyan", expand=True)
        for name, kwargs in (("gravité", {"no_wrap": True}), ("règle", {"no_wrap": True}),
                             ("t (s)", {"justify": "right"}), ("source", {"no_wrap": True}),
                             ("classe", {}), ("description", {"ratio": 1})):
            table.add_column(name, **kwargs)
        for alert in alerts[:max_shown]:
            table.add_row(f"[{SEV_STYLE.get(alert.severity, '')}]{alert.severity}[/]",
                          alert.rule_id, f"{alert.ts:.1f}", alert.src_ip or "—",
                          alert.attack_class, alert.description)
        console.print(table)
        if len(alerts) > max_shown:
            console.print(f"[grey50]… et {len(alerts) - max_shown} de plus[/]")
    else:
        console.print("[bold green]✓ Aucune alerte : trafic conforme.[/]")
    if svg is not None:
        svg.parent.mkdir(parents=True, exist_ok=True)
        console.save_svg(str(svg), title=f"aiids detect {pcap}", clear=False)
    return console.export_text()
