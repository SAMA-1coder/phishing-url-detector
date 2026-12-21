"""Phishing URL detector: scores a URL with simple, explainable rules.

It only looks at the text of the URL. It never opens the link, so it is safe
to run on suspicious addresses. It is a learning tool, not a replacement for
a real security product.
"""

import argparse
import ipaddress
import re
import sys
from urllib.parse import urlsplit

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly"}
RISKY_TLDS = {"zip", "mov", "top", "xyz", "click", "country", "gq", "tk", "ml", "cf"}
KEYWORDS = {"login", "signin", "verify", "secure", "account", "update", "password", "bank", "confirm", "wallet"}
BRANDS = {"paypal", "google", "microsoft", "apple", "amazon", "facebook", "netflix", "instagram"}
LOOKALIKE = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "$": "s"})


def _host_parts(host):
    return [p for p in host.lower().split(".") if p]


def _is_ip(host):
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def analyze(url):
    """Return (score, reasons, verdict) for a URL string."""
    reasons = []
    text = url.strip()
    if not text:
        return 0, ["Empty input"], "invalid"
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", text):
        text = "http://" + text
    try:
        parts = urlsplit(text)
        host = (parts.hostname or "").lower()
        port = parts.port
    except ValueError:
        return 0, ["Could not parse the URL"], "invalid"
    if not host:
        return 0, ["No host name found"], "invalid"

    score = 0

    def flag(points, reason):
        nonlocal score
        score += points
        reasons.append(f"{reason} (+{points})")

    if parts.scheme != "https":
        flag(1, "Does not use HTTPS")
    if _is_ip(host):
        flag(3, "Host is a raw IP address")
    if "@" in parts.netloc:
        flag(3, "Contains '@', which can hide the real destination")
    if len(text) > 75:
        flag(1, "Very long URL")
    labels = _host_parts(host)
    if len(labels) > 4:
        flag(2, "Many subdomains")
    if host.count("-") >= 2:
        flag(1, "Several hyphens in the host name")
    if "xn--" in host:
        flag(2, "Punycode host name (may imitate another site)")
    if host in SHORTENERS:
        flag(2, "Link shortener hides the real destination")
    if labels and labels[-1] in RISKY_TLDS:
        flag(1, f"Top-level domain '.{labels[-1]}' is often abused")
    if port not in (None, 80, 443):
        flag(1, f"Unusual port {port}")

    found = sorted(k for k in KEYWORDS if k in host + parts.path.lower())
    if found:
        flag(min(len(found), 3), "Sensitive words: " + ", ".join(found))

    registered = ".".join(labels[-2:]) if len(labels) >= 2 else host
    for label in labels:
        plain = label.translate(LOOKALIKE)
        for brand in BRANDS:
            if brand in plain and brand not in registered.split(".")[0]:
                flag(2, f"Mentions '{brand}' but is not the {brand} site")
                break
            if plain != label and brand in plain:
                flag(2, f"Digits or symbols imitate '{brand}'")
                break

    if score >= 6:
        verdict = "likely phishing"
    elif score >= 3:
        verdict = "suspicious"
    else:
        verdict = "looks ok"
    return score, reasons, verdict


def defang(url):
    """Make a URL safe to paste into reports (cannot be clicked by accident)."""
    return url.replace("http", "hxxp").replace(".", "[.]")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Score URLs for phishing signs without opening them.")
    parser.add_argument("urls", nargs="*", help="URLs to check")
    parser.add_argument("-f", "--file", help="text file with one URL per line")
    args = parser.parse_args(argv)

    urls = list(args.urls)
    if args.file:
        with open(args.file, encoding="utf-8") as handle:
            urls += [line.strip() for line in handle if line.strip() and not line.startswith("#")]
    if not urls:
        parser.error("give at least one URL or --file")

    worst = 0
    for url in urls:
        score, reasons, verdict = analyze(url)
        print(f"{defang(url)}\n  verdict: {verdict} (score {score})")
        for reason in reasons:
            print(f"  - {reason}")
        worst = max(worst, score)
    return 1 if worst >= 3 else 0


if __name__ == "__main__":
    sys.exit(main())
