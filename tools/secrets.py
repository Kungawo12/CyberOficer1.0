"""
Secrets — store credentials ENCRYPTED in the macOS Keychain, never in plaintext .env.

This is Proton's "zero-access" idea applied to your own credentials: the password is
encrypted by the OS (hardware-backed), tied to your login, and never sits readable in
a file. Even if someone copies your project folder, there's no password to find.

Run `python setup_email.py` once to store your email + app password here, then delete
them from .env. CyberOfficer reads them from the Keychain automatically.
"""
import os
import keyring

SERVICE = "CyberOfficer-Secrets"


def set_secret(key: str, value: str):
    keyring.set_password(SERVICE, key, value)


def get_secret(key: str, env_fallback: bool = True) -> str:
    """Read a secret from the Keychain; fall back to .env only if allowed (migration aid)."""
    try:
        v = keyring.get_password(SERVICE, key)
        if v:
            return v
    except Exception:
        pass
    return os.getenv(key, "") if env_fallback else ""


def has_secret(key: str) -> bool:
    try:
        return keyring.get_password(SERVICE, key) is not None
    except Exception:
        return False


def delete_secret(key: str):
    try:
        keyring.delete_password(SERVICE, key)
    except Exception:
        pass
