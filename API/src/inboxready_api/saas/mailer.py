"""Outbound email for account flows and monitoring alerts.

Backends:

* ``smtp`` — any SMTP relay (Postmark, Amazon SES, Resend, Mailgun, …).
* ``console`` — logs the message; the default, so local development never
  sends real mail by accident.
* ``memory`` — appends to :data:`OUTBOX`; used by the test suite.

Sending never raises into a request: failures are logged and reported as
``False`` so a flaky relay cannot break sign-up or a scheduled check.
"""

from __future__ import annotations

import logging
import smtplib
import ssl
import threading
from dataclasses import dataclass
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

from inboxready_api.settings import get_settings

logger = logging.getLogger("inboxready_api.mail")


@dataclass(frozen=True)
class OutgoingEmail:
    to: str
    subject: str
    text: str
    html: str | None = None


OUTBOX: list[OutgoingEmail] = []
_outbox_lock = threading.Lock()


def send_email(to: str, subject: str, text: str, html: str | None = None) -> bool:
    settings = get_settings()
    message = OutgoingEmail(to=to, subject=subject, text=text, html=html)
    backend = settings.mail_backend.strip().lower()
    if backend == "memory":
        with _outbox_lock:
            OUTBOX.append(message)
        return True
    if backend == "smtp":
        return _send_smtp(message)
    logger.info("email (console backend) to=%s subject=%s\n%s", to, subject, text)
    return True


def _send_smtp(message: OutgoingEmail) -> bool:
    settings = get_settings()
    if not settings.smtp_host:
        logger.error("mail_backend=smtp but INBOXREADY_SMTP_HOST is not set; email dropped")
        return False
    email = EmailMessage()
    email["From"] = settings.mail_from
    email["To"] = message.to
    email["Subject"] = message.subject
    email["Date"] = formatdate(localtime=False)
    email["Message-ID"] = make_msgid(domain=_from_domain(settings.mail_from))
    email.set_content(message.text)
    if message.html:
        email.add_alternative(message.html, subtype="html")
    try:
        with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=15) as client:
            if settings.smtp_use_tls:
                client.starttls(context=ssl.create_default_context())
            if settings.smtp_username:
                client.login(settings.smtp_username, settings.smtp_password)
            client.send_message(email)
        return True
    except (OSError, smtplib.SMTPException):
        logger.exception("SMTP delivery failed to=%s subject=%s", message.to, message.subject)
        return False


def _from_domain(value: str) -> str:
    address = value.rsplit("<", 1)[-1].rstrip(">").strip()
    return address.split("@", 1)[-1] if "@" in address else "inboxready.dev"


def clear_outbox() -> None:
    with _outbox_lock:
        OUTBOX.clear()
