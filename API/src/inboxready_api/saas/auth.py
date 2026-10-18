"""Browser sessions, CSRF, and sign-in throttling.

Sessions are server-side rows keyed by the SHA-256 of a random cookie value,
so signing out (or changing a password) revokes them instantly. The cookie is
HttpOnly, SameSite=Lax, and Secure in production.

CSRF uses two layers:

* signed-in forms carry the per-session token stored with the session row;
* anonymous forms (sign-up, sign-in, reset) use a double-submit cookie.

Both are backed by an Origin/Referer same-origin check on every unsafe request.
"""

from __future__ import annotations

import hmac
import secrets
from urllib.parse import urlsplit

from fastapi import HTTPException, Request, Response

from inboxready_api.saas import store
from inboxready_api.security import SlidingWindowRateLimiter, resolve_client_ip
from inboxready_api.settings import get_settings

SESSION_COOKIE = "ir_session"
ANON_CSRF_COOKIE = "ir_csrf"

_UNSET = object()

login_ip_limiter = SlidingWindowRateLimiter(max_buckets=20_000)
login_email_limiter = SlidingWindowRateLimiter(max_buckets=20_000)
signup_ip_limiter = SlidingWindowRateLimiter(max_buckets=20_000)
email_send_limiter = SlidingWindowRateLimiter(max_buckets=20_000)
action_limiter = SlidingWindowRateLimiter(max_buckets=20_000)


class CsrfError(HTTPException):
    def __init__(self) -> None:
        super().__init__(status_code=403, detail="This form has expired. Reload the page and try again.")


def current_session(request: Request) -> store.Session | None:
    cached = getattr(request.state, "ir_session", _UNSET)
    if cached is not _UNSET:
        return cached  # type: ignore[return-value]
    raw = request.cookies.get(SESSION_COOKIE, "")
    session = store.load_session(raw) if raw else None
    request.state.ir_session = session
    return session


def current_account(request: Request) -> store.Account | None:
    session = current_session(request)
    return session.account if session else None


def start_session(request: Request, response: Response, account: store.Account) -> None:
    settings = get_settings()
    old = request.cookies.get(SESSION_COOKIE)
    if old:
        store.destroy_session(old)
    raw, _csrf = store.create_session(account.id, max_age_days=settings.session_max_age_days)
    response.set_cookie(
        SESSION_COOKIE,
        raw,
        max_age=settings.session_max_age_days * 86_400,
        httponly=True,
        secure=settings.secure_cookies,
        samesite="lax",
        path="/",
    )
    request.state.ir_session = _UNSET


def end_session(request: Request, response: Response) -> None:
    raw = request.cookies.get(SESSION_COOKIE)
    if raw:
        store.destroy_session(raw)
    response.delete_cookie(SESSION_COOKIE, path="/")


# --- CSRF -----------------------------------------------------------------


def anon_csrf_token(request: Request) -> str:
    """The double-submit token for anonymous forms (set on the response by the caller)."""
    existing = request.cookies.get(ANON_CSRF_COOKIE, "")
    if 20 <= len(existing) <= 128:
        return existing
    token = getattr(request.state, "ir_new_anon_csrf", None)
    if not token:
        token = secrets.token_urlsafe(24)
        request.state.ir_new_anon_csrf = token
    return token


def persist_anon_csrf(request: Request, response: Response) -> None:
    token = getattr(request.state, "ir_new_anon_csrf", None)
    if token:
        response.set_cookie(
            ANON_CSRF_COOKIE,
            token,
            max_age=86_400,
            httponly=True,
            secure=get_settings().secure_cookies,
            samesite="lax",
            path="/",
        )


def csrf_token_for(request: Request) -> str:
    session = current_session(request)
    if session is not None:
        return session.csrf_token
    return anon_csrf_token(request)


def _same_origin(request: Request) -> bool:
    source = request.headers.get("origin") or request.headers.get("referer")
    if not source or source == "null":
        # Older clients omit both; the token check still applies.
        return source != "null"
    parsed = urlsplit(source)
    expected_host = request.headers.get("host", request.url.netloc)
    allowed = {expected_host}
    configured = get_settings().site_base_url
    if configured:
        allowed.add(urlsplit(configured).netloc)
    return parsed.netloc in allowed


def verify_csrf(request: Request, submitted: str | None) -> None:
    if not _same_origin(request):
        raise CsrfError()
    submitted = submitted or ""
    # Either token proves the form was rendered for this browser: the session
    # token by its server-side row, the anonymous one by an HttpOnly,
    # SameSite cookie no other site can read. Accepting both keeps a sign-in
    # form valid if the visitor signed in from another tab meanwhile.
    candidates = []
    session = current_session(request)
    if session is not None:
        candidates.append(session.csrf_token)
    anonymous = request.cookies.get(ANON_CSRF_COOKIE, "")
    if anonymous:
        candidates.append(anonymous)
    if not submitted or not any(hmac.compare_digest(submitted, item) for item in candidates):
        raise CsrfError()


# --- throttling -------------------------------------------------------------


def client_ip(request: Request) -> str:
    return resolve_client_ip(request)


def throttle(limiter: SlidingWindowRateLimiter, key: str, limit: int, window: float) -> bool:
    """True when the action is allowed."""
    return limiter.check(key, limit, window).allowed


def safe_next(value: str | None, default: str = "/dashboard") -> str:
    """Only allow same-site relative redirect targets."""
    if not value or not value.startswith("/") or value.startswith("//") or "\\" in value:
        return default
    if any(ord(ch) < 32 for ch in value):
        return default
    return value[:300]


def is_admin(account: store.Account | None) -> bool:
    if account is None:
        return False
    return account.email.lower() in get_settings().parsed_admin_emails
