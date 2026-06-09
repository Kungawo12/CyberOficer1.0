#!/usr/bin/env python3
"""
One-time Outlook / Microsoft 365 sign-in (OAuth — no password stored).

Run once:   python setup_outlook.py
You'll get a code + a link. Open the link, enter the code, sign in on Microsoft's
own page, and click Accept. The token is saved in your macOS Keychain (encrypted).
After this, CyberOfficer scans Outlook silently — no password, ever.

First you need a free Azure app registration to get AZURE_CLIENT_ID (see README).
"""
from dotenv import load_dotenv
load_dotenv()

from tools.outlook_auth import get_access_token, is_connected

if is_connected():
    print("✅  Outlook is already connected. Nothing to do.")
else:
    print("Connecting Outlook…")
    res = get_access_token(interactive=True)
    if res.get("ok"):
        print("\n✅  Outlook connected! CyberOfficer can now scan it (and delete on your approval).")
    else:
        print(f"\n❌  {res.get('error')}")
        print("   Make sure AZURE_CLIENT_ID is set in .env (from your Azure app registration).")
