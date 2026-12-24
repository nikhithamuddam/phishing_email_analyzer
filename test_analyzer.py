from analyzer import analyze, is_real_site

SAFE_EMAIL = b"""From: "Maple Bank IT" <support@maplebank.example>
To: maria@maplebank.example
Subject: Lunch menu
Authentication-Results: mx.maplebank.example; spf=pass; dkim=pass; dmarc=pass
Content-Type: text/html; charset="utf-8"

<p>See the <a href="https://maplebank.example/menu">menu</a>.</p>
"""


def test_phishing_email_is_high_risk():
    with open("sample.eml", "rb") as file:
        score, verdict, clues = analyze(file.read())
    assert verdict == "HIGH RISK"


def test_safe_email_is_low_risk():
    score, verdict, clues = analyze(SAFE_EMAIL)
    assert verdict == "LOW RISK"


def test_real_subsite_is_accepted():
    assert is_real_site("login.maplebank.example")


def test_lookalike_sites_are_rejected():
    assert not is_real_site("fakemaplebank.example")
    assert not is_real_site("maplebank.example.secure-pay.example")