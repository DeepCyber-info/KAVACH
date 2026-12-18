"""
alert.py - SENDS GMAIL ALERTS
=============================

WHAT THIS FILE DOES
    Sends one email through Gmail. It is used by:
      - the live guard ("Someone is trying to hack this machine"),
      - change alerts ("A new port opened since the last scan"),
      - the agent receiver ("An agent stopped reporting").

HOW SENDING AN EMAIL WORKS (SMTP)
    SMTP is the language computers use to send email.
    1. Connect to Gmail's mail server, smtp.gmail.com, on port 587.
    2. Say STARTTLS: from now on the connection is ENCRYPTED.
    3. Log in with the Gmail address and an App Password.
    4. Hand over the message. Gmail delivers it.

WHY PORT 587 AND NOT 465?
    Both are encrypted. The university network blocks port 465 (we tested it),
    and 587 works, so KAVACH uses 587.

WHAT IS AN APP PASSWORD?
    A 16-letter password Google makes for ONE app. It needs 2-Step Verification,
    it is not your real Gmail password, and you can cancel it any time.
"""

import smtplib                       # Python's built-in email sender (SMTP)
import ssl                           # encryption (TLS) settings
from email.message import EmailMessage   # a ready-made "email" object

import config   # Gmail address, App Password, who receives the alert
import screen   # coloured messages


def email_is_set_up():
    """True only if all three Gmail settings in config.py are filled in."""
    # bool(...) turns the result into True/False. An empty "" counts as False,
    # so if any setting is empty, the answer is False.
    return bool(config.GMAIL_ADDRESS and config.GMAIL_APP_PASSWORD and config.ALERT_TO)


def send_email(subject, body):
    """Send one email through Gmail. Returns True if it was sent."""
    # If Gmail is not set up, do not crash: show a warning and carry on.
    # The alert is still printed on the screen by the caller.
    if not email_is_set_up():
        screen.warn("Email is not set up in config.py, so the alert is shown here only.")
        return False

    # Build the email: subject line, sender, receiver and the text.
    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = config.GMAIL_ADDRESS
    message["To"] = config.ALERT_TO
    # The body text, with "- KAVACH" added at the end as a signature.
    message.set_content(body + "\n\n- KAVACH")

    try:
        # Port 587 + STARTTLS: the connection switches to encryption before the
        # password is sent. (Many networks, like universities, block port 465.)
        # "with ... as gmail" closes the connection automatically at the end.
        # timeout=20: give up after 20 seconds if Gmail does not answer.
        with smtplib.SMTP("smtp.gmail.com", 587, timeout=20) as gmail:
            # Switch on encryption. create_default_context() also checks that
            # the server really is Gmail (its certificate), not a fake server.
            gmail.starttls(context=ssl.create_default_context())
            # Log in. Google shows App Passwords in groups of 4 with spaces,
            # so .replace(" ", "") removes the spaces first.
            gmail.login(config.GMAIL_ADDRESS, config.GMAIL_APP_PASSWORD.replace(" ", ""))
            # Send it.
            gmail.send_message(message)
        screen.good(f"Email alert sent to {config.ALERT_TO}")
        return True
    except Exception as error:
        # Any problem (no internet, wrong App Password, blocked port...):
        # show the reason, but never let email problems stop KAVACH.
        screen.bad(f"Could not send the email: {error}")
        return False
