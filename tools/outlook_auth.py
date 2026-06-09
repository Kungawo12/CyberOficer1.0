"""
Outlook / Microsoft 365 OAuth — sign in WITHOUT a password.

How it works (the 'guest pass' model):
  - You sign in once on Microsoft's own page (device-flow). The app never sees
    your password.
  - Microsoft gives back a TOKEN scoped to Mail.ReadWrite (read + delete only).
  - We store that token in the macOS Keychain (encrypted), NOT in a text file.
  - Future scans refresh the token silently — no re-login, no password, ever.
  - You can revoke access anytime at https://account.microsoft.com → Privacy → Apps.

Setup: run `python setup_outlook.py` once to do the first sign-in.
Requires AZURE_CLIENT_ID in .env (from a free Azure app registration — see README).
"""
import os

# "common" lets BOTH personal Outlook.com and work/school Microsoft 365 sign in.
AUTHORITY = "https://login.microsoftonline.com/common"
SCOPES    = ["Mail.ReadWrite"]          # read inbox + delete an approved email
GRAPH     = "https://graph.microsoft.com/v1.0"

# Where the encrypted token lives in the Keychain.
KEYCHAIN_SERVICE = "CyberOfficer-Outlook"
KEYCHAIN_ACCOUNT = "msal-token-cache"


def _load_cache():
    """Read the encrypted token cache from the macOS Keychain."""
    import msal, keyring
    cache = msal.SerializableTokenCache()
    try:
        blob = keyring.get_password(KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT)
        if blob:
            cache.deserialize(blob)
    except Exception:
        pass
    return cache


def _save_cache(cache):
    """Write the token cache back to the Keychain only if it changed."""
    import keyring
    if cache.has_state_changed:
        try:
            keyring.set_password(KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT, cache.serialize())
        except Exception:
            pass


def get_access_token(interactive: bool = False) -> dict:
    """
    Return a valid Microsoft Graph access token.
      - interactive=False (normal scans): refresh silently from the cached pass.
      - interactive=True  (first setup):  show a code for the user to sign in.
    Never stores or sees the password.
    """
    client_id = os.getenv("AZURE_CLIENT_ID", "").strip()
    if not client_id:
        return {"ok": False, "error": "Set AZURE_CLIENT_ID in .env (free Azure app registration)."}

    import msal
    cache = _load_cache()
    app = msal.PublicClientApplication(client_id, authority=AUTHORITY, token_cache=cache)

    result = None
    accounts = app.get_accounts()
    if accounts:                                   # already signed in before → silent refresh
        result = app.acquire_token_silent(SCOPES, account=accounts[0])

    if not result and interactive:                 # first time → device-flow sign-in
        flow = app.initiate_device_flow(scopes=SCOPES)
        if "user_code" not in flow:
            return {"ok": False, "error": "Could not start sign-in. Check AZURE_CLIENT_ID."}
        print("\n" + "=" * 60)
        print("📧  SIGN IN TO OUTLOOK (one time):")
        print("   " + flow["message"])
        print("=" * 60 + "\n")
        try:
            import state
            state.log("Outlook sign-in needed: " + flow["message"], "action", "email-agent")
        except Exception:
            pass
        result = app.acquire_token_by_device_flow(flow)   # waits until you finish on the website

    _save_cache(cache)

    if result and "access_token" in result:
        return {"ok": True, "token": result["access_token"]}
    if not interactive:
        return {"ok": False, "error": "Outlook not signed in yet — run `python setup_outlook.py` once."}
    return {"ok": False, "error": (result or {}).get("error_description", "Sign-in failed.")}


def is_connected() -> bool:
    """True if we have a usable token without any interaction."""
    return get_access_token(interactive=False).get("ok", False)


def sign_out() -> dict:
    """Forget the token (revoke locally). Full revoke is at account.microsoft.com."""
    import keyring
    try:
        keyring.delete_password(KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT)
    except Exception:
        pass
    return {"ok": True, "message": "Local Outlook token cleared."}
