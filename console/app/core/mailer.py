"""Outgoing email over SMTP (docs/CONTRACT.md "Email").

``send_email`` never raises: a failed send is logged, so an email outage cannot break sign-up,
password reset or alerting. With ``SMTP_HOST`` empty the message is only logged (dev/tests).
"""

import logging
import smtplib
from email.message import EmailMessage

from app.core.config import get_settings

log = logging.getLogger("cybertron.mail")

# Tests read this to assert what would have been sent (only filled when SMTP_HOST is empty).
OUTBOX: list[EmailMessage] = []


def send_email(to: str, subject: str, text: str) -> bool:
    s = get_settings()
    msg = EmailMessage()
    msg["From"] = s.smtp_from
    msg["To"] = to
    msg["Subject"] = subject
    msg.set_content(text)
    if not s.smtp_host:
        OUTBOX.append(msg)
        log.info("email (not sent, SMTP_HOST empty) to=%s subject=%s", to, subject)
        return False
    try:
        with smtplib.SMTP(s.smtp_host, s.smtp_port, timeout=10) as smtp:
            if s.smtp_starttls:
                smtp.starttls()
            if s.smtp_user:
                smtp.login(s.smtp_user, s.smtp_password)
            smtp.send_message(msg)
        return True
    except (OSError, smtplib.SMTPException):
        log.exception("email send failed to=%s subject=%s", to, subject)
        return False
