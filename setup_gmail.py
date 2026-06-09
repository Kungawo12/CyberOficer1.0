#!/usr/bin/env python3
"""
One-time Gmail sign-in (OAuth — no password stored).

Run once:   python setup_gmail.py
A browser opens — sign in to Gmail and click Allow. The token is saved in your
macOS Keychain (encrypted). After this, CyberOfficer scans Gmail silently — no
password, ever. It can read mail and move spam to Trash on your approval; it
CANNOT send mail or change your account (scope: gmail.modify only).

First you need a free OAuth client from Google Cloud Console, saved as
gmail_credentials.json in this folder (see README).
"""
from dotenv import load_dotenv
load_dotenv()

from tools.gmail_auth import get_credentials, is_connected

if is_connected():
    print("✅  Gmail is already connected. Nothing to do.")
else:
    print("Connecting Gmail… a browser window will open.")
    creds = get_credentials(interactive=True)
    if creds:
        print("\n✅  Gmail connected! CyberOfficer can now scan it (and trash spam on your approval).")
    else:
        print("\n❌  Could not connect. Make sure gmail_credentials.json is in this folder.")
