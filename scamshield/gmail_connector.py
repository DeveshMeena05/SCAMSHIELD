"""Read-only Gmail connector for ScamShield.

Requires a Google OAuth client JSON downloaded from Google Cloud Console.
Only Gmail readonly scope is requested. Messages are never changed.
"""
# gmail service not verified yet so only available till login page 


from __future__ import annotations

import base64
import json
import os
import re
import secrets
from email.utils import parseaddr
from html import unescape
from pathlib import Path
from typing import Any

from google.auth.transport.requests import Request
from google.oauth2.credentials import Credentials
from google_auth_oauthlib.flow import Flow
from googleapiclient.discovery import build
from googleapiclient.errors import HttpError

from scamshield.detection import analyze
from scamshield.models import Audit, Finding

SCOPES = [
    "openid",
    "https://www.googleapis.com/auth/userinfo.email",
    "https://www.googleapis.com/auth/userinfo.profile",
    "https://www.googleapis.com/auth/gmail.readonly",
]
ROOT = Path(__file__).resolve().parent.parent
CLIENT_SECRETS_FILE = Path(os.getenv("SCAMSHIELD_GMAIL_CLIENT_SECRETS", ROOT / "credentials.json"))
TOKEN_FILE = Path(os.getenv("SCAMSHIELD_GMAIL_TOKEN", ROOT / "token.json"))
REDIRECT_URI = os.getenv("SCAMSHIELD_GMAIL_REDIRECT_URI", "http://127.0.0.1:8765/gmail/oauth2callback")
# State is kept in memory because this is a single-user, local desktop app.
_pending_oauth_state: str | None = None
_pending_code_verifier: str | None = None
_account_cache: dict[str, str] | None = None


class GmailSetupError(RuntimeError):
    """Raised when Gmail integration has not been configured or authorized."""


def is_configured() -> bool:
    return CLIENT_SECRETS_FILE.is_file()


def create_authorization_url() -> str:
    """Create an OAuth URL and remember a CSRF state for the callback."""
    global _pending_oauth_state, _pending_code_verifier
    if not is_configured():
        raise GmailSetupError(
            f"Google OAuth client file not found: {CLIENT_SECRETS_FILE.name}. "
            "Download a Web application OAuth client JSON and save it as credentials.json."
        )
    flow = Flow.from_client_secrets_file(str(CLIENT_SECRETS_FILE), scopes=SCOPES, redirect_uri=REDIRECT_URI)
    _pending_oauth_state = secrets.token_urlsafe(32)
    url, _ = flow.authorization_url(
        access_type="offline", include_granted_scopes="true", prompt="consent select_account", state=_pending_oauth_state
    )
    _pending_code_verifier = flow.code_verifier
    return url


def complete_authorization(code: str, state: str) -> None:
    """Validate OAuth state, exchange the authorization code, and save the token."""
    global _pending_oauth_state, _account_cache
    if not _pending_oauth_state or not secrets.compare_digest(state, _pending_oauth_state):
        _pending_oauth_state = None
        raise GmailSetupError("OAuth state did not match. Please try connecting Gmail again.")
    if not is_configured():
        raise GmailSetupError("Google OAuth client JSON is missing.")
    flow = Flow.from_client_secrets_file(str(CLIENT_SECRETS_FILE), scopes=SCOPES, redirect_uri=REDIRECT_URI)
    flow.code_verifier = _pending_code_verifier
    flow.fetch_token(code=code)
    _account_cache = None
    TOKEN_FILE.write_text(flow.credentials.to_json(), encoding="utf-8")
    try:
        TOKEN_FILE.chmod(0o600)
    except OSError:
        pass
    _pending_oauth_state = None


def _credentials() -> Credentials:
    if not TOKEN_FILE.is_file():
        raise GmailSetupError("Gmail is not connected yet. Use Connect Gmail from the dashboard.")
    creds = Credentials.from_authorized_user_file(str(TOKEN_FILE), SCOPES)
    if creds.expired and creds.refresh_token:
        creds.refresh(Request())
        TOKEN_FILE.write_text(creds.to_json(), encoding="utf-8")
        try:
            TOKEN_FILE.chmod(0o600)
        except OSError:
            pass
    if not creds.valid:
        raise GmailSetupError("Gmail authorization expired. Disconnect by removing token.json, then reconnect.")
    return creds


def get_account() -> dict[str, str] | None:
    """Name and email of the linked Google account, or None if unavailable."""
    global _account_cache
    if not TOKEN_FILE.is_file():
        _account_cache = None
        return None
    if _account_cache is None:
        try:
            service = build("oauth2", "v2", credentials=_credentials(), cache_discovery=False)
            info = service.userinfo().get().execute()
            _account_cache = {"name": info.get("name", ""), "email": info.get("email", ""), "picture": info.get("picture", "")}
        except Exception:
            return None
    return _account_cache


def disconnect() -> None:
    """Forget the linked account on this computer."""
    global _account_cache
    TOKEN_FILE.unlink(missing_ok=True)
    _account_cache = None


def _decode_part(data: str | None) -> str:
    if not data:
        return ""
    try:
        raw = base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))
        return raw.decode("utf-8", errors="replace")
    except (ValueError, TypeError):
        return ""


def _collect_text(payload: dict[str, Any]) -> tuple[str, str]:
    """Return plain-text body and HTML fallback from a Gmail MIME payload."""
    plain: list[str] = []
    html: list[str] = []

    def walk(part: dict[str, Any]) -> None:
        mime = part.get("mimeType", "")
        body = part.get("body", {}) or {}
        if mime == "text/plain" and body.get("data"):
            plain.append(_decode_part(body["data"]))
        elif mime == "text/html" and body.get("data"):
            html.append(_decode_part(body["data"]))
        for child in part.get("parts", []) or []:
            walk(child)

    walk(payload)
    plain_text = "\n".join(plain).strip()
    html_text = "\n".join(html)
    if not plain_text and html_text:
        html_text = re.sub(r"(?is)<(script|style).*?>.*?</\1>", " ", html_text)
        plain_text = unescape(re.sub(r"(?s)<[^>]+>", " ", html_text))
        plain_text = re.sub(r"\s+", " ", plain_text).strip()
    return plain_text, html_text


def _headers(payload: dict[str, Any]) -> dict[str, str]:
    return {
        str(h.get("name", "")).lower(): str(h.get("value", ""))
        for h in payload.get("headers", []) or []
    }


def scan_inbox(db, max_results: int = 50, query: str = "newer_than:14d in:inbox") -> dict[str, int]:
    """Scan recent inbox messages and save suspicious findings; never modify Gmail."""
    max_results = max(1, min(int(max_results), 100))
    service = build("gmail", "v1", credentials=_credentials(), cache_discovery=False)
    listed = service.users().messages().list(userId="me", q=query, maxResults=max_results).execute()
    messages = listed.get("messages", []) or []
    scanned = imported = updated = skipped = 0

    for item in messages:
        msg_id = str(item.get("id", ""))
        if not msg_id:
            continue
        message = service.users().messages().get(
            userId="me", id=msg_id, format="full"
        ).execute()
        payload = message.get("payload", {}) or {}
        headers = _headers(payload)
        sender_header = headers.get("from", "Unknown")
        sender_name, sender_email = parseaddr(sender_header)
        sender = f"{sender_name} <{sender_email}>" if sender_name and sender_email else (sender_email or sender_header or "Unknown")
        subject = headers.get("subject", "(no subject)")[:500]
        body, _ = _collect_text(payload)
        # Store only a short preview rather than the full email body.
        preview = re.sub(r"\s+", " ", body).strip()[:1200]
        result = analyze(sender, subject, body)
        scanned += 1

        # Only surface meaningful warnings; ordinary mail is not copied into the local DB.
        should_alert = result["risk_score"] >= 30 or result["classification"] == "advertising/spam"
        if not should_alert:
            skipped += 1
            continue

        source_id = f"gmail:{msg_id}"
        finding = db.query(Finding).filter_by(source_item_id=source_id).one_or_none()
        if finding:
            finding.sender = sender
            finding.subject = subject
            finding.preview = preview
            finding.classification = result["classification"]
            finding.risk_score = result["risk_score"]
            finding.reasons_json = json.dumps(result["reasons"])
            finding.status = "active" if finding.status == "active" else finding.status
            finding.synthetic = False
            updated += 1
        else:
            db.add(Finding(
                source="gmail", source_item_id=source_id, sender=sender,
                subject=subject, preview=preview,
                classification=result["classification"], risk_score=result["risk_score"],
                reasons_json=json.dumps(result["reasons"]), status="active", synthetic=False,
            ))
            imported += 1

    db.add(Audit(finding_id=None, event="gmail_scan", detail=(
        f"Read-only Gmail scan: scanned {scanned}, new alerts {imported}, "
        f"updated alerts {updated}, no-alert messages {skipped}."
    )))
    db.commit()
    return {"scanned": scanned, "imported": imported, "updated": updated, "skipped": skipped}