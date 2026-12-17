from pathlib import Path

from fastapi import FastAPI, File, Form, Request, UploadFile
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from app.checks import run_checks
from app.parser import MAX_EMAIL_BYTES, EmailTooLarge, parse_email
from app.scoring import score_findings

BASE_DIR = Path(__file__).resolve().parent

app = FastAPI(title="Lure")
app.mount("/static", StaticFiles(directory=BASE_DIR / "static"), name="static")
templates = Jinja2Templates(directory=BASE_DIR / "templates")


def show_form(request: Request, error: str = "", status_code: int = 200):
    return templates.TemplateResponse(
        request, "index.html", {"name": "Lure", "error": error}, status_code=status_code
    )


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/", response_class=HTMLResponse)
def home(request: Request):
    return show_form(request)


@app.post("/analyze", response_class=HTMLResponse)
async def analyze(
    request: Request,
    raw: str = Form(""),
    file: UploadFile | None = File(None),
):
    # Read the uploaded file (if any), but never more than the size limit + 1 byte.
    data = b""
    if file is not None and file.filename:
        data = await file.read(MAX_EMAIL_BYTES + 1)
    elif raw.strip():
        data = raw.encode("utf-8", errors="replace")

    if not data.strip():
        return show_form(request, "Paste an email or choose an .eml file first.", 400)

    try:
        email = parse_email(data)
    except EmailTooLarge:
        return show_form(request, "That email is over the 2 MB limit.", 413)

    verdict = score_findings(run_checks(email))
    return templates.TemplateResponse(
        request, "result.html", {"name": "Lure", "email": email, "verdict": verdict}
    )