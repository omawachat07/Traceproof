"""Secure password hashing and verification using memory-hard scrypt.

Complies with NIST SP 800-63B and OWASP recommendations:
- High-work-factor memory-hard derivation (scrypt).
- Cryptographically unpredictable 16-byte random salt per password.
- Timing-attack-resistant constant-time digest comparison.
- Never logs or stores plaintext passwords.
"""

import hashlib
import secrets
from typing import Tuple


DEFAULT_SCRYPT_N = 16384  # CPU/memory cost
DEFAULT_SCRYPT_R = 8      # Block size
DEFAULT_SCRYPT_P = 1      # Parallelization
SALT_BYTES = 16
KEY_BYTES = 64


def hash_password(
    plaintext: str,
    n: int = DEFAULT_SCRYPT_N,
    r: int = DEFAULT_SCRYPT_R,
    p: int = DEFAULT_SCRYPT_P,
) -> str:
    """Hash plaintext password with a unique cryptographic salt using scrypt."""
    if not isinstance(plaintext, str) or not plaintext:
        raise ValueError("Password cannot be empty.")

    salt = secrets.token_bytes(SALT_BYTES)
    derived = hashlib.scrypt(
        plaintext.encode("utf-8"),
        salt=salt,
        n=n,
        r=r,
        p=p,
        maxmem=0,
        dklen=KEY_BYTES,
    )
    return f"scrypt${n}${r}${p}${salt.hex()}${derived.hex()}"


def verify_password(plaintext: str, stored_hash: str) -> bool:
    """Verify candidate plaintext against stored scrypt hash using constant-time comparison."""
    if not isinstance(plaintext, str) or not isinstance(stored_hash, str):
        return False

    parts = stored_hash.split("$")
    if len(parts) != 6 or parts[0] != "scrypt":
        return False

    try:
        n = int(parts[1])
        r = int(parts[2])
        p = int(parts[3])
        salt = bytes.fromhex(parts[4])
        expected_dk = bytes.fromhex(parts[5])
    except (ValueError, IndexError):
        return False

    if len(salt) < 16 or len(expected_dk) < 32:
        return False

    try:
        candidate_dk = hashlib.scrypt(
            plaintext.encode("utf-8"),
            salt=salt,
            n=n,
            r=r,
            p=p,
            maxmem=0,
            dklen=len(expected_dk),
        )
        return secrets.compare_digest(candidate_dk, expected_dk)
    except Exception:
        return False
