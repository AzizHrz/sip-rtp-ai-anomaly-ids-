"""Captures du tableau de bord Wazuh (laboratoire local) avec Playwright + Chrome du poste.

Identifiants : variables WAZUH_USER et WAZUH_PASSWORD (voir siem/wazuh/.env).
Usage : python scripts/wazuh_capture.py DOSSIER_SORTIE [URL_BASE]
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

from playwright.sync_api import Page, sync_playwright

BASE = sys.argv[2] if len(sys.argv) > 2 else "https://127.0.0.1:8443"
USER = os.environ.get("WAZUH_USER", "admin")
PASSWORD = os.environ.get("WAZUH_PASSWORD", "")  # mot de passe admin, voir siem/wazuh/.env
TIME = "_g=(filters:!(),refreshInterval:(pause:!t,value:0),time:(from:now-30m,to:now))"
QUERY = "rule.groups:aiids"


def shot(page: Page, url: str, out: Path, wait: int = 9000) -> None:
    page.goto(BASE + url, wait_until="domcontentloaded")
    page.wait_for_timeout(wait)
    dismiss = page.locator("button:has-text('Dismiss')")  # bandeau « nouvelle version »
    if dismiss.count():
        dismiss.first.click()
        page.wait_for_timeout(800)
    page.screenshot(path=str(out))
    print("capture :", out)


def main() -> None:
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as pw:
        browser = pw.chromium.launch(channel="chrome", headless=True)
        page = browser.new_page(viewport={"width": 1600, "height": 1000},
                                ignore_https_errors=True, locale="fr-FR")
        page.goto(BASE + "/app/login", wait_until="domcontentloaded")
        page.wait_for_selector("input[data-test-subj='user-name']", timeout=60000)
        page.fill("input[data-test-subj='user-name']", USER)
        page.fill("input[data-test-subj='password']", PASSWORD)
        page.click("button[data-test-subj='submit']")
        page.wait_for_timeout(8000)
        q = QUERY.replace(":", "%3A")
        shot(page, f"/app/threat-hunting#/overview/?tab=general&tabView=dashboard&{TIME}"
                   f"&_a=(filters:!(),query:(language:kuery,query:'{q}'))",
             out / "22_wazuh_threat_hunting.png", 14000)
        shot(page, f"/app/threat-hunting#/overview/?tab=general&tabView=events&{TIME}"
                   f"&_a=(filters:!(),query:(language:kuery,query:'{q}'))",
             out / "23_wazuh_evenements.png", 14000)
        shot(page, f"/app/mitre-attack#/overview/?tab=mitre&tabView=dashboard&{TIME}"
                   f"&_a=(filters:!(),query:(language:kuery,query:'{q}'))",
             out / "24_wazuh_mitre.png", 14000)
        hq = "rule.groups%3Aaiids%20and%20rule.level%20>%3D%2012"
        shot(page, f"/app/threat-hunting#/overview/?tab=general&tabView=events&{TIME}"
                   f"&_a=(filters:!(),query:(language:kuery,query:'{hq}'))",
             out / "25_wazuh_alertes_niveau12.png", 14000)
        browser.close()


if __name__ == "__main__":
    main()
