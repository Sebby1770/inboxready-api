"""Password hashing and opaque token helpers.

Passwords use scrypt (memory-hard, in the standard library). Session IDs, API
keys, and one-time email tokens are random 256-bit values; only their SHA-256
digests are stored, so a database leak does not hand out working credentials.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets

_SCRYPT_N = 2**15
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_DKLEN = 32
_SCRYPT_MAXMEM = 64 * 1024 * 1024

PASSWORD_MIN = 10
PASSWORD_MAX = 256


class PasswordPolicyError(ValueError):
    pass


def validate_password(password: str, *, email: str = "") -> None:
    if len(password) < PASSWORD_MIN:
        raise PasswordPolicyError(f"Use at least {PASSWORD_MIN} characters.")
    if len(password) > PASSWORD_MAX:
        raise PasswordPolicyError(f"Use at most {PASSWORD_MAX} characters.")
    if not password.strip():
        raise PasswordPolicyError("The password cannot be only spaces.")
    if email and password.strip().lower() == email.strip().lower():
        raise PasswordPolicyError("The password cannot be your email address.")
    if len(set(password)) < 4:
        raise PasswordPolicyError("That password is too repetitive.")


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _unb64(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        dklen=_SCRYPT_DKLEN,
        maxmem=_SCRYPT_MAXMEM,
    )
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${_b64(salt)}${_b64(digest)}"


def verify_password(password: str, encoded: str | None) -> bool:
    if not encoded:
        return False
    try:
        algorithm, n, r, p, salt, expected = encoded.split("$")
        if algorithm != "scrypt":
            return False
        digest = hashlib.scrypt(
            password.encode("utf-8"),
            salt=_unb64(salt),
            n=int(n),
            r=int(r),
            p=int(p),
            dklen=len(_unb64(expected)),
            maxmem=_SCRYPT_MAXMEM,
        )
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(digest, _unb64(expected))


#: Burned on unknown-email logins so response timing does not reveal which
#: addresses have accounts.
DUMMY_PASSWORD_HASH = hash_password(secrets.token_urlsafe(16))


def new_token() -> str:
    return secrets.token_urlsafe(32)


def token_digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


API_KEY_PREFIX = "ir_live_"


def new_api_key() -> tuple[str, str, str]:
    """Return (raw key, stored digest, display prefix)."""
    raw = API_KEY_PREFIX + secrets.token_urlsafe(32)
    return raw, token_digest(raw), raw[: len(API_KEY_PREFIX) + 6]


def looks_like_account_key(value: str) -> bool:
    return value.startswith(API_KEY_PREFIX)
