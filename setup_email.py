#!/usr/bin/env python3
"""
Store your email credentials ENCRYPTED in the macOS Keychain — not in plaintext .env.

Run once:   python setup_email.py
Your password is saved in the OS's hardware-encrypted Keychain, never in a file.
After this, delete IMAP_EMAIL/IMAP_PASSWORD from .env — CyberOfficer reads them
from the Keychain automatically.

(For the most secure option with NO stored password at all, use OAuth instead:
 python setup_gmail.py  /  python setup_outlook.py)
"""
from getpass import getpass


def main():
    from tools.secrets import set_secret
    print("\n🔐  Store email credentials in the macOS Keychain (encrypted, zero-access).")
    print("    Nothing is written to any file.\n")

    email = input("    Email address: ").strip()
    print("\n    For Gmail use a 16-char App Password (myaccount.google.com/apppasswords),")
    print("    NOT your normal password.")
    host  = input("    IMAP host [auto-detect, press Enter to skip]: ").strip()
    pw    = getpass("    App password (hidden as you type): ").replace(" ", "").strip()

    if not email or not pw:
        print("\n❌  Email and password are required.")
        return
    set_secret("IMAP_EMAIL", email)
    set_secret("IMAP_PASSWORD", pw)
    set_secret("SCAN_EMAIL", email)        # also fixes the digital-footprint identity
    if host:
        set_secret("IMAP_HOST", host)
    print("\n✅  Saved to the encrypted Keychain.")
    print("    Now REMOVE these lines from .env (they're no longer needed):")
    print("       IMAP_EMAIL=...   IMAP_PASSWORD=...")
    print("    CyberOfficer will read them from the Keychain. Restart the app.\n")


if __name__ == "__main__":
    main()
