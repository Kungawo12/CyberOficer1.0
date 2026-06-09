"""
Vault — encryption at rest (Proton's "zero-access" idea, built ourselves).

Everything sensitive CyberOfficer stores on disk gets encrypted with AES
(via Fernet), using a key kept in the macOS Keychain — never in a file. So if
someone steals your laptop or copies the data/ folder, it's unreadable gibberish.
Bonus: an encrypted quarantined virus can't even run.

Key handling:
  - First run: generate a random AES key, store it in the Keychain.
  - After:     read the key from the Keychain. The key never touches the disk.
"""
from pathlib import Path
from cryptography.fernet import Fernet
import keyring

KEYCHAIN_SERVICE = "CyberOfficer-Vault"
KEYCHAIN_ACCOUNT = "data-encryption-key"


def _get_key() -> bytes:
    """Fetch the AES key from the Keychain, creating it on first use."""
    k = keyring.get_password(KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT)
    if not k:
        k = Fernet.generate_key().decode()
        keyring.set_password(KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT, k)
    return k.encode()


def _fernet() -> Fernet:
    return Fernet(_get_key())


# ── raw bytes / text ────────────────────────────────────────────────────────
def encrypt_bytes(data: bytes) -> bytes:
    return _fernet().encrypt(data)

def decrypt_bytes(token: bytes) -> bytes:
    return _fernet().decrypt(token)

def write_encrypted(path, text: str) -> str:
    """Write text to a file, encrypted (e.g. a report, a memory record)."""
    Path(path).write_bytes(encrypt_bytes(text.encode()))
    return str(path)

def read_encrypted(path) -> str:
    """Read and decrypt a file written by write_encrypted()."""
    return decrypt_bytes(Path(path).read_bytes()).decode()


# ── whole files (e.g. quarantined malware) ──────────────────────────────────
def encrypt_file(src, dst=None, remove_original: bool = True) -> str:
    """
    Encrypt a file in place → writes <src>.enc. Optionally removes the plaintext.
    Used by quarantine: an encrypted virus is neutralised (can't execute).
    """
    src = Path(src)
    dst = Path(dst) if dst else src.with_suffix(src.suffix + ".enc")
    dst.write_bytes(encrypt_bytes(src.read_bytes()))
    if remove_original and src.exists() and src.resolve() != dst.resolve():
        src.unlink()
    return str(dst)

def decrypt_file(src, dst) -> str:
    """Decrypt a .enc file back to a real file (used when restoring from quarantine)."""
    Path(dst).write_bytes(decrypt_bytes(Path(src).read_bytes()))
    return str(dst)
