from pathlib import Path

import pytest

from app.parser import EmailTooLarge, MAX_EMAIL_BYTES, parse_email

SAMPLES = Path(__file__).parent / "samples"


def load(name):
    return parse_email((SAMPLES / name).read_bytes())


def test_phish_sender_fields():
    e = load("phish.eml")
    assert e.from_name == "PayPal Support"
    assert e.from_addr == "service@paypa1-support.com"
    assert e.from_domain == "paypa1-support.com"
    assert e.reply_to_addr == "helpdesk@gmail-recovery.example"
    assert e.return_path_addr == "bounce@mailer.example.ru"
    assert e.received_count == 2


def test_phish_authentication():
    e = load("phish.eml")
    assert (e.spf, e.dkim, e.dmarc) == ("fail", "none", "fail")


def test_phish_link_text_differs_from_destination():
    e = load("phish.eml")
    assert len(e.links) == 1
    link = e.links[0]
    assert link.text == "https://www.paypal.com/signin"
    assert link.domain == "paypa1-support.com"


def test_phish_attachment_is_hashed_not_saved():
    e = load("phish.eml")
    assert len(e.attachments) == 1
    a = e.attachments[0]
    assert a.filename == "invoice.pdf.exe"
    assert a.size > 0
    assert len(a.sha256) == 64


def test_legit_email_passes_auth_and_has_clean_link():
    e = load("legit.eml")
    assert (e.spf, e.dkim, e.dmarc) == ("pass", "pass", "pass")
    assert e.attachments == []
    assert [l.domain for l in e.links] == ["www.example.com"]
    assert e.reply_to_addr == ""


def test_oversized_email_rejected():
    with pytest.raises(EmailTooLarge):
        parse_email(b"A" * (MAX_EMAIL_BYTES + 1))


def test_garbage_input_does_not_crash():
    e = parse_email("this is not an email at all")
    assert e.from_addr == ""
    assert e.links == []