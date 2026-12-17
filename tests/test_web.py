from pathlib import Path

from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)
SAMPLES = Path(__file__).parent / "samples"


def analyze(text):
    return client.post("/analyze", data={"raw": text})


def test_form_page_loads():
    r = client.get("/")
    assert r.status_code == 200
    assert "Analyze email" in r.text


def test_phish_sample_shows_verdict_and_evidence():
    r = analyze((SAMPLES / "phish.eml").read_text())
    assert r.status_code == 200
    assert "Likely phishing" in r.text
    assert "paypa1-support.com" in r.text
    assert "invoice.pdf.exe" in r.text


def test_legit_sample_is_likely_legitimate():
    r = analyze((SAMPLES / "legit.eml").read_text())
    assert r.status_code == 200
    assert "Likely legitimate" in r.text


def test_file_upload_works():
    r = client.post("/analyze", files={"file": ("x.eml", (SAMPLES / "phish.eml").read_bytes())})
    assert r.status_code == 200
    assert "Likely phishing" in r.text


def test_empty_input_is_rejected():
    r = analyze("   ")
    assert r.status_code == 400
    assert "Paste an email" in r.text


def test_oversized_upload_is_rejected():
    r = client.post("/analyze", files={"file": ("big.eml", b"A" * 2_100_000)})
    assert r.status_code == 413


def test_html_in_email_is_escaped_not_run():
    evil = "From: a@b.com\nSubject: <script>alert(1)</script>\n\nhi"
    r = analyze(evil)
    assert r.status_code == 200
    assert "<script>alert(1)</script>" not in r.text
    assert "&lt;script&gt;" in r.text