"""Résumé du rapport en langage naturel via un LLM local Ollama (EF-13, optionnel).

N'influence jamais la détection : il ne fait que reformuler des incidents déjà décidés.
Si Ollama est absent, renvoie un résumé par gabarit (déterministe).
"""

from __future__ import annotations

from typing import Any


def template_summary(data: dict[str, Any]) -> str:
    """Résumé déterministe sans LLM (toujours disponible)."""
    n = data["summary"]["incident_count"]
    if n == 0:
        return "Aucun incident de sécurité n'a été détecté sur cette capture."
    classes = ", ".join(sorted(data["summary"]["by_class"])) or "divers"
    attackers = ", ".join(data["summary"]["attackers"][:5]) or "inconnues"
    sev = data["summary"]["by_severity"]
    worst = next((s for s in ("critical", "high", "medium", "low") if s in sev), "info")
    return (
        f"{n} incident(s) détecté(s), gravité maximale « {worst} ». "
        f"Catégories : {classes}. Sources suspectes : {attackers}. "
        f"Voir les recommandations par incident dans le rapport."
    )


def llm_summary(data: dict[str, Any], model: str = "mistral", host: str = "127.0.0.1",
                port: int = 11434) -> str:
    """Résumé via Ollama si disponible, sinon repli sur le gabarit."""
    try:
        import httpx
    except ImportError:
        return template_summary(data)
    prompt = (
        "Tu es analyste sécurité VoIP. Résume en 4 phrases, en français, ces incidents "
        "déjà détectés (n'invente rien, n'évalue pas toi-même) :\n"
        f"{template_summary(data)}\nDétail: {data['summary']}"
    )
    try:
        response = httpx.post(
            f"http://{host}:{port}/api/generate",
            json={"model": model, "prompt": prompt, "stream": False}, timeout=20.0,
        )
        if response.status_code == 200:
            return str(response.json().get("response", "")).strip() or template_summary(data)
    except Exception:  # pragma: no cover - dépend d'Ollama
        pass
    return template_summary(data)
