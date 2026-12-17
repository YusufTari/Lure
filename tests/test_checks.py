from pathlib import Path

from app.checks import base_domain, run_checks
from app.parser import Attachment, Link, ParsedEmail, parse_email
from app.scoring import score_findings

SAMPLES = Path(__file__).parent / "samples"


def ids(email):
    return {f.check for f in run_checks(email)}


def test_base_domain():
    assert base_domain("mail.example.com") == "example.com"
    assert base_domain("shop.example.co.uk") == "example.co.uk"
    assert base_domain("example.com") == "example.com"


def test_phish_sample_triggers_the_expected_checks():
    e = parse_email((SAMPLES / "phish.eml").read_bytes())
    found = ids(e)
    for expected in ("spf_fail", "dmarc_fail", "reply_to_mismatch",
                     "display_name_spoof", "lookalike_homoglyph",
                     "link_text_mismatch", "risky_attachment", "double_extension"):
        assert expected in found, expected


def test_phish_sample_is_likely_phishing():
    e = parse_email((SAMPLES / "phish.eml").read_bytes())
    verdict = score_findings(run_checks(e))
    assert verdict.label == "Likely phishing"
    assert verdict.score >= 60


def test_legit_sample_has_no_findings():
    e = parse_email((SAMPLES / "legit.eml").read_bytes())
    assert run_checks(e) == []
    assert score_findings([]).label == "Likely legitimate"


def test_subdomain_of_real_brand_is_not_flagged():
    e = ParsedEmail(from_name="PayPal", from_addr="a@mail.paypal.com", from_domain="mail.paypal.com")
    assert "display_name_spoof" not in ids(e)
    assert "brand_in_domain" not in ids(e)


def test_link_with_matching_text_is_fine():
    e = ParsedEmail(links=[Link("https://www.example.com/a", "https://www.example.com/a", "www.example.com")])
    assert "link_text_mismatch" not in ids(e)


def test_ip_address_link_flagged():
    e = ParsedEmail(links=[Link("Click here", "http://192.168.4.4/x", "192.168.4.4")])
    assert "link_ip_address" in ids(e)


def test_punycode_domain_flagged():
    e = ParsedEmail(from_domain="xn--pypal-4ve.com", from_addr="a@xn--pypal-4ve.com")
    assert "punycode_domain" in ids(e)


def test_safe_attachment_not_flagged_and_exe_flagged():
    safe = ParsedEmail(attachments=[Attachment("report.pdf", "application/pdf", 10, "0" * 64)])
    bad = ParsedEmail(attachments=[Attachment("setup.exe", "application/octet-stream", 10, "0" * 64)])
    assert ids(safe) == set()
    assert ids(bad) == {"risky_attachment"}


def test_urgency_alone_stays_below_suspicious():
    e = ParsedEmail(subject="Urgent: action required immediately")
    verdict = score_findings(run_checks(e))
    assert verdict.label == "Likely legitimate"


def test_score_is_capped_at_100():
    from app.checks import Finding
    assert score_findings([Finding("x", "m", 80), Finding("y", "m", 80)]).score == 100


def test_low_confidence_near_band_edge():
    from app.checks import Finding
    assert score_findings([Finding("x", "m", 58)]).low_confidence is True
    assert score_findings([Finding("x", "m", 10)]).low_confidence is False