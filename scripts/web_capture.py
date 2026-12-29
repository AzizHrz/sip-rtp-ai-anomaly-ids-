"""Captures d'écran de pages web avec Playwright + Google Chrome du poste (sans téléchargement).

Usage : python scripts/web_capture.py URL sortie.png [--full] [--width 1400] [--height 900]
                                      [--wait 1500] [--login user:motdepasse]
"""

from __future__ import annotations

import argparse

from playwright.sync_api import sync_playwright


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("url")
    p.add_argument("out")
    p.add_argument("--full", action="store_true")
    p.add_argument("--width", type=int, default=1400)
    p.add_argument("--height", type=int, default=900)
    p.add_argument("--wait", type=int, default=1500)
    args = p.parse_args()
    with sync_playwright() as pw:
        browser = pw.chromium.launch(channel="chrome", headless=True)
        page = browser.new_page(viewport={"width": args.width, "height": args.height},
                                device_scale_factor=1, ignore_https_errors=True)
        page.goto(args.url, wait_until="networkidle")
        page.wait_for_timeout(args.wait)
        page.screenshot(path=args.out, full_page=args.full)
        browser.close()


if __name__ == "__main__":
    main()
