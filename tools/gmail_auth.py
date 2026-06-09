"""
Gmail OAuth — sign in WITHOUT a password (same 'guest pass' idea as Outlook).

How it works:
  - You sign in once on Google's own consent page (a browser opens). The app
    never sees your password.
  - Google gives back a TOKEN scoped to gmail.modify (read + move-to-Trash only —
    it cannot send mail or change your account).
  - We store that token in the macOS Keychain (encrypted), NOT in a text file.
  - Future scans refresh it silently. Revoke anytime at myaccount.google.com/permissions.

Setup (one time):
  1. Create a free OAuth client in Google Cloud Console (Desktop app) — see README.
  2. Download it as  gmail_credentials.json  in the project folder.
  3. Run  `python setup_gmail.py`  once to sign in.
"""
import os, json

SCOPES = ["https://www.googleapis.com/auth/gmail.modify"]   # read + trash, NOT send
CREDENTIALS_FILE = os.getenv("GMAIL_CREDENTIALS", "gmail_credentials.json")

KEYCHAIN_SERVICE = "CyberOfficer-Gmail"
KEYCHAIN_ACCOUNT = "google-token"


def _load_token():
    import keyring
    from google.oauth2.credentials import Credentials
    try:
        blob = keyring.get_password(KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT)
        if blob:
            return Credentials.from_authorized_user_info(json.loads(blob), SCOPES)
    except Exception:
        pass
    return None


def _save_token(creds):
    import keyring
    try:
        keyring.set_password(KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT, creds.to_json())
    except Exception:
        pass


def get_credentials(interactive: bool = False):
    """Return valid Google credentials, refreshing silently or signing in if asked."""
    from google.auth.transport.requests import Request
    creds = _load_token()

    if creds and creds.valid:
        return creds
    if creds and creds.expired and creds.refresh_token:      # silent refresh
        try:
            creds.refresh(Request())
            _save_token(creds)
            return creds
        except Exception:
            creds = None

    if interactive:                                          # first-time browser sign-in
        from google_auth_oauthlib.flow import InstalledAppFlow
        if not os.path.exists(CREDENTIALS_FILE):
            print(f"\n❌  Missing {CREDENTIALS_FILE} — download your OAuth client from Google Cloud Console first.\n")
            return None
        flow = InstalledAppFlow.from_client_secrets_file(CREDENTIALS_FILE, SCOPES)
        print("\n📧  A browser will open — sign in to Gmail and click Allow.\n")
        creds = flow.run_local_server(port=0)               # opens browser, waits for consent
        _save_token(creds)
        return creds
    return None


def get_service(interactive: bool = False):
    """Build the Gmail API client, or None if not signed in."""
    creds = get_credentials(interactive=interactive)
    if not creds:
        return None
    from googleapiclient.discovery import build
    return build("gmail", "v1", credentials=creds, cache_discovery=False)


def is_connected() -> bool:
    try:
        return get_credentials(interactive=False) is not None
    except Exception:
        return False


def sign_out() -> dict:
    import keyring
    try:
        keyring.delete_password(KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT)
    except Exception:
        pass
    return {"ok": True, "message": "Local Gmail token cleared."}
