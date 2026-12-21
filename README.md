# Phishing URL Detector

[![tests](../../actions/workflows/tests.yml/badge.svg)](../../actions/workflows/tests.yml)

A small Python tool that looks at the **text of a URL** and scores how much it looks like a phishing link. Every point it adds comes with a plain-English reason, so you can see *why* a link looks risky and learn the common tricks attackers use.

It **never opens or downloads the link**, so it is safe to run on suspicious addresses. Results are printed "defanged" (`hxxp://example[.]com`) so nobody clicks a bad link by accident when pasting a report.

## What it checks

| Sign | Points |
| --- | --- |
| Host is a raw IP address | +3 |
| `@` in the address (hides the real destination) | +3 |
| Mentions a well-known brand but is not that brand's site, or imitates it with digits (`paypa1`) | +2 |
| Link shortener (bit.ly and similar) | +2 |
| Punycode (`xn--`) host name | +2 |
| Many subdomains | +2 |
| Sensitive words such as login, verify, secure, bank | +1 each, up to +3 |
| No HTTPS, very long URL, several hyphens, unusual port, often-abused top-level domain | +1 each |

Verdicts: **looks ok** (0-2), **suspicious** (3-5), **likely phishing** (6 or more).

## How to run

Python 3.10 or newer, no extra packages.

```
python phishing_url_detector.py "http://paypa1-login.example.top"
python phishing_url_detector.py --file samples/urls.txt
```

The exit code is `1` if any URL scores 3 or more, and `0` otherwise, so you can use it in scripts.

## Example output

Real output from `python phishing_url_detector.py --file samples/urls.txt` (the sample URLs are made up):

```
hxxps://www[.]python[.]org/downloads/
  verdict: looks ok (score 0)
hxxp://192[.]168[.]0[.]10/login
  verdict: suspicious (score 5)
  - Does not use HTTPS (+1)
  - Host is a raw IP address (+3)
  - Sensitive words: login (+1)
hxxps://google[.]com@evil[.]example/
  verdict: suspicious (score 3)
  - Contains '@', which can hide the real destination (+3)
hxxp://paypa1-secure-login[.]example[.]top/verify
  verdict: likely phishing (score 8)
  - Does not use HTTPS (+1)
  - Several hyphens in the host name (+1)
  - Top-level domain '.top' is often abused (+1)
  - Sensitive words: login, secure, verify (+3)
  - Mentions 'paypal' but is not the paypal site (+2)
hxxp://bit[.]ly:8080/abc
  verdict: suspicious (score 4)
  - Does not use HTTPS (+1)
  - Link shortener hides the real destination (+2)
  - Unusual port 8080 (+1)
```

## Limits

- It only reads the URL text. It does not check the page, the domain's age, or any blocklist, so a clean score does **not** prove a link is safe, and a high score does not prove it is malicious.
- The brand, keyword and shortener lists are short and easy to extend at the top of `phishing_url_detector.py`.
- It is a learning project, not a security product. When in doubt, do not click: go to the real site by typing its address yourself.

## Run the tests

```
python -m unittest -v
```

The same tests run on GitHub Actions for Python 3.10 and 3.13.
