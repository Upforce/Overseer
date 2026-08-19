"""
Email threat alerts via SMTP.

Ported from overseer_engine.py's module-level send_threat_email(), with the
Gmail account + app password that used to be hardcoded now read from settings.
A no-op (status="skipped") when SMTP isn't configured, so this never blocks
`--simulate` or `--train-only` out of the box.
"""
from __future__ import annotations

import html
import smtplib
import ssl
import time
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText

from overseer.config import get_settings

_last_sent: dict[str, float] = {}


def send_threat_email(
    *, family: str, src: str, score: float, soar_actions: list[str],
    detail: str = "", xai_top: str = "",
) -> dict:
    settings = get_settings()
    if not settings.email_enabled:
        return {"status": "skipped", "reason": "SMTP not configured"}

    now = time.time()
    if now - _last_sent.get(family, 0) < settings.email_cooldown_seconds:
        return {"status": "skipped", "reason": "cooldown"}
    _last_sent[family] = now

    ts = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())
    subject = f"[OVERSEER ALERT] {family} Detected — Score {score:.3f}"
    body = _render_html(ts, family, score, src, soar_actions, detail, xai_top)

    msg = MIMEMultipart("alternative")
    msg["Subject"] = subject
    msg["From"] = settings.smtp_sender
    msg["To"] = settings.smtp_receiver
    msg.attach(MIMEText(body, "html"))

    context = ssl.create_default_context()
    try:
        try:
            with smtplib.SMTP_SSL(settings.smtp_host, 465, context=context) as server:
                server.login(settings.smtp_sender, settings.smtp_sender_password)
                server.sendmail(settings.smtp_sender, settings.smtp_receiver, msg.as_string())
        except Exception:
            with smtplib.SMTP(settings.smtp_host, settings.smtp_port) as server:
                server.ehlo()
                server.starttls(context=context)
                server.ehlo()
                server.login(settings.smtp_sender, settings.smtp_sender_password)
                server.sendmail(settings.smtp_sender, settings.smtp_receiver, msg.as_string())
        return {"status": "sent", "to": settings.smtp_receiver, "subject": subject}
    except Exception as exc:
        return {"status": "failed", "error": str(exc)[:120]}


def _render_html(ts: str, family: str, score: float, src: str,
                  soar_actions: list[str], detail: str, xai_top: str) -> str:
    family, src, xai_top = html.escape(family), html.escape(src), html.escape(xai_top)
    detail = html.escape(detail)
    detail_row = (
        f'<tr><td style="color:#557080;padding:4px 0;">Detail</td>'
        f'<td style="color:#c8dff0;">{detail}</td></tr>' if detail else ""
    )
    soar_text = html.escape(", ".join(soar_actions) if soar_actions else "None")
    return f"""
    <html><body style="font-family:monospace;background:#060a0f;color:#c8dff0;padding:20px;">
    <div style="border:1px solid #1a2e45;border-radius:8px;padding:20px;max-width:600px;">
        <h2 style="color:#ff3b3b;margin:0 0 16px;">OVERSEER THREAT ALERT</h2>
        <table style="width:100%;border-collapse:collapse;">
            <tr><td style="color:#557080;padding:4px 0;width:140px;">Timestamp</td>
                <td style="color:#c8dff0;">{ts}</td></tr>
            <tr><td style="color:#557080;padding:4px 0;">Attack Family</td>
                <td style="color:#ff3b3b;font-weight:bold;">{family}</td></tr>
            <tr><td style="color:#557080;padding:4px 0;">Threat Score</td>
                <td style="color:#ffb800;">{score:.4f}</td></tr>
            <tr><td style="color:#557080;padding:4px 0;">Source IP</td>
                <td style="color:#c8dff0;">{src}</td></tr>
            <tr><td style="color:#557080;padding:4px 0;">SOAR Actions</td>
                <td style="color:#00e676;">{soar_text}</td></tr>
            <tr><td style="color:#557080;padding:4px 0;">Top Indicator</td>
                <td style="color:#00d4ff;">{xai_top}</td></tr>
            {detail_row}
        </table>
        <hr style="border-color:#1a2e45;margin:16px 0;">
        <p style="color:#557080;font-size:11px;margin:0;">
            OverSeer AI-Powered Threat Detection Platform<br>
            Automated response has been initiated. Check the dashboard for full details.
        </p>
    </div>
    </body></html>
    """
