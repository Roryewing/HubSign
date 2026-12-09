"""Email: SendGrid's API when HUBSIGN_SENDGRID_API_KEY is set, otherwise SMTP. Without either nothing is sent;
signing links are also in the API response. Best effort: a failed send is logged, never raised into a signing."""

from __future__ import annotations

import base64
import html as _html
import logging
import smtplib
import threading
from email.message import EmailMessage

import httpx

from .config import Settings

log = logging.getLogger("hubsign.mail")


def _from(s: Settings) -> str:
    return s.mail_from or s.smtp_from


def configured(s: Settings) -> bool:
    if s.mail_relay_url:
        return bool(s.mail_relay_secret)
    return bool(_from(s) and (s.sendgrid_api_key or s.smtp_host))


def _deliver(
    s: Settings, to: str, subject: str, text: str, html: str | None, reply_to: dict | None, from_name: str | None,
    attachments: list[dict] | None = None,
) -> None:  # fmt: skip
    """attachments: [{"filename", "content" (PDF bytes)}]"""
    b64 = [(a["filename"], base64.b64encode(a["content"]).decode()) for a in attachments or []]
    sender = {"email": _from(s), "name": from_name or s.mail_from_name}
    try:
        if s.mail_relay_url:
            # the relay owns the sender address and the provider credentials; we only say what to send, and to whom
            r = httpx.post(
                s.mail_relay_url,
                json={
                    "to": to,
                    "subject": subject,
                    "text": text,
                    "html": html,
                    "reply_to": reply_to,
                    "from_name": from_name or s.mail_from_name,
                    **({"attachments": [{"filename": n, "content_base64": c} for n, c in b64]} if b64 else {}),
                },
                headers={"X-Relay-Secret": s.mail_relay_secret},
                timeout=60 if b64 else 20,
            )
            if r.status_code >= 300:
                log.error("mail relay refused mail to %s: %s %s", to, r.status_code, r.text[:200])
            return
        if s.sendgrid_api_key:
            body = {
                "personalizations": [{"to": [{"email": to}]}],
                "from": sender,
                "subject": subject,
                "content": [
                    {"type": "text/plain", "value": text},
                    *([{"type": "text/html", "value": html}] if html else []),
                ],
            }
            if b64:
                body["attachments"] = [
                    {"content": c, "filename": n, "type": "application/pdf", "disposition": "attachment"}
                    for n, c in b64
                ]
            if reply_to:
                body["reply_to"] = {k: v for k, v in reply_to.items() if k in ("email", "name") and v}
            r = httpx.post(
                "https://api.sendgrid.com/v3/mail/send",
                json=body,
                headers={"Authorization": f"Bearer {s.sendgrid_api_key}"},
                timeout=15,
            )
            if r.status_code >= 300:
                log.error("sendgrid refused mail to %s: %s %s", to, r.status_code, r.text[:200])
            return
        m = EmailMessage()
        m["Subject"], m["From"], m["To"] = subject, f"{sender['name']} <{sender['email']}>", to
        if reply_to and reply_to.get("email"):
            m["Reply-To"] = reply_to["email"]
        m.set_content(text)
        if html:
            m.add_alternative(html, subtype="html")
        for a in attachments or []:
            m.add_attachment(a["content"], maintype="application", subtype="pdf", filename=a["filename"])
        with smtplib.SMTP(s.smtp_host, s.smtp_port, timeout=15) as c:
            c.starttls()
            if s.smtp_user:
                c.login(s.smtp_user, s.smtp_password)
            c.send_message(m)
    except Exception:
        log.exception("could not send mail to %s", to)


def send(s: Settings, to: str, subject: str, text: str, *, html: str | None = None, reply_to: dict | None = None,
         from_name: str | None = None, attachments: list[dict] | None = None, background: bool = True) -> None:  # fmt: skip
    if not configured(s):
        return
    args = (s, to, subject, text, html, reply_to, from_name, attachments)
    if background:
        threading.Thread(target=_deliver, args=args, daemon=True).start()
    else:
        _deliver(*args)


# The email's look: navy header with the logo, gold rule, blue button (the ServiceHub site's own colours; no purple).
NAVY, BLUE, GOLD = "#121D3B", "#185FA5", "#C9A84C"


def signing_html(
    *, sender: str, name: str, headline: str, message: str, link: str, button: str, alt: str = "", contact: str = "",
    logo: str = "",
) -> str:  # fmt: skip
    e = _html.escape
    muted = "font-size:12px;line-height:1.5;color:#6b7280"
    brand = (
        f'<img src="{e(logo)}" alt="HJV Engineering" height="30" style="display:block;height:30px;width:auto;border:0">'
        if logo
        else '<span style="font-size:18px;font-weight:700;color:#ffffff">HubSign</span>'
    )
    msg = (
        f'<p style="margin:0 0 20px;padding:12px 16px;background:#f4f6f9;border-left:3px solid {GOLD};'
        f'white-space:pre-wrap;font-size:14px;line-height:1.55;color:#1f2937">{e(message.strip())}</p>'
        if message.strip()
        else ""
    )
    paper = (
        '<p style="margin:24px 0 10px;text-align:center;font-size:12px;font-weight:700;color:#6b7280;letter-spacing:2px">&mdash; OR &mdash;</p>'
        f'<p style="margin:0 0 20px;padding:12px 16px;border:1px solid #e5e7eb;border-radius:6px;font-size:14px;line-height:1.55">{e(alt)}</p>'
        if alt
        else ""
    )
    return (
        '<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1"></head>'
        "<body style=\"margin:0;padding:0;background:#f4f6f9;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Arial,sans-serif\">"
        '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#f4f6f9">'
        '<tr><td align="center" style="padding:32px 12px">'
        '<table role="presentation" width="600" cellpadding="0" cellspacing="0" '
        'style="width:600px;max-width:100%;background:#ffffff;border:1px solid #e5e7eb;border-radius:8px;overflow:hidden">'
        f'<tr><td style="background:{NAVY};border-bottom:3px solid {GOLD};padding:22px 32px">{brand}</td></tr>'
        '<tr><td style="padding:28px 32px 8px;color:#1f2937">'
        f'<p style="margin:0 0 6px;font-size:13px;color:#6b7280">{e(sender)} sent you a document to sign</p>'
        f'<h1 style="margin:0 0 20px;font-size:21px;line-height:1.3;font-weight:700;color:{NAVY}">{e(headline)}</h1>'
        f'<p style="margin:0 0 16px;font-size:15px">Hi {e(name)},</p>{msg}'
        f'<p style="margin:0 0 24px"><a href="{e(link)}" style="display:inline-block;background:{BLUE};color:#ffffff;'
        f'padding:13px 28px;border-radius:6px;text-decoration:none;font-size:15px;font-weight:700">{e(button)}</a></p>'
        f'<p style="margin:0 0 16px;{muted}">If the button does not work, paste this link into your browser:<br>'
        f'<a href="{e(link)}" style="color:{BLUE};word-break:break-all">{e(link)}</a></p>'
        + paper
        + (f'<p style="margin:0 0 16px;font-size:13px;color:#1f2937">{e(contact)}</p>' if contact else "")
        + "</td></tr>"
        f'<tr><td style="padding:16px 32px;border-top:1px solid #e5e7eb;background:#f9fafb;text-align:center;{muted}">'
        "Do not forward this email: the link is personal to you.</td></tr>"
        "</table></td></tr></table></body></html>"
    )
