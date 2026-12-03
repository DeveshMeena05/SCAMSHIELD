# ScamShield Desktop

A local-first scam/spam review dashboard with a read-only Gmail scanner.

## Features

- FastAPI dashboard backed by local SQLite
- Explainable heuristic scam/spam triage
- Gmail OAuth using the `gmail.readonly` scope
- Scans up to 50 messages from `in:inbox newer_than:14d` by default
- Adds findings scoring 30+ or classified as advertising/spam to the dashboard
- Stores only a short email preview, not the full message body
- Gmail messages are never modified, moved, sent, or deleted
- Synthetic demo data and a local propose/approve workflow

Risk scores are heuristic indicators, not calibrated probabilities. A low score does not prove an email is safe. Do not rely on this MVP as your only security control.

## 1. Install

Python 3.11+ is recommended. From this folder in PowerShell:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

## 2. Configure Google Gmail API (one-time)

1. Open the Google Cloud Console: https://console.cloud.google.com/
2. Create/select a project and enable **Gmail API**.
3. Configure the OAuth consent screen. If the app is in Testing mode, add your Google account as a test user.
4. Create an OAuth Client ID of type **Web application**.
5. Add this exact authorized redirect URI: `http://127.0.0.1:8765/gmail/oauth2callback`
6. Download the client JSON and place it in this project folder as `credentials.json`.
7. Keep `credentials.json` and the generated `token.json` private. They are excluded by `.gitignore`; never upload or commit them.

The connector requests only `https://www.googleapis.com/auth/gmail.readonly`. It does not request permission to send, delete, or modify messages. Google may require OAuth app verification for broader distribution; this is intended for local development/demo use.

Optional environment variables:

```powershell
$env:SCAMSHIELD_GMAIL_CLIENT_SECRETS="./credentials.json"
$env:SCAMSHIELD_GMAIL_TOKEN="./token.json"
$env:SCAMSHIELD_GMAIL_REDIRECT_URI="http://127.0.0.1:8765/gmail/oauth2callback"
```

## 3. Run

```powershell
python -m scamshield
```

Open http://127.0.0.1:8765, click **Connect Gmail**, sign in and approve read-only access, then click **Scan Gmail**. Findings with a score of at least 30 or classified as advertising/spam appear on the dashboard. Each scan checks at most 50 messages from the last 14 days in the inbox; the scan query and limit can be adjusted in `scamshield/gmail_connector.py`.

To load synthetic examples, run this in a separate terminal after installing dependencies:

```powershell
python -m scamshield seed-demo
```

## Disconnect Gmail

Stop the app and delete `token.json`. You can also revoke ScamShield's access from your Google Account's third-party connections settings. Do not share the token file.

## Project structure

- `scamshield/gmail_connector.py` — OAuth, Gmail read-only API calls, MIME decoding and finding import
- `scamshield/detection.py` — heuristic risk scoring
- `scamshield/app.py` — dashboard routes, Gmail connect/callback/scan endpoints
- `scamshield/models.py` — local database models
- `scamshield/services.py` — local review/action workflow
- `tests/` — unit tests

## Limitations

Detection is rule-based, not a trained model. It can miss scams or flag legitimate mail. Only suspicious/high-signal emails are imported; ordinary messages are skipped. Gmail scanning is read-only. The browser extension, Windows notification bridge, WhatsApp and Telegram integrations remain scaffolds/not implemented.
