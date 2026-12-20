import smtplib #to send email 
import ssl #to secure the email connection
from email.message import EmailMessage

# . = this folder
from . import config 
from . import screen 


def email_is_set_up():
    """True only if all three Gmail settings in config.py are filled in."""
    return bool(config.GMAIL_ADDRESS and config.GMAIL_APP_PASSWORD and config.ALERT_TO)


def send_email(subject, body):
    """Send one email through Gmail. Returns True if it was sent."""
    if not email_is_set_up():
        screen.warn("Email is not set up in config.py, so the alert is shown here only.")
        return False

    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = config.GMAIL_ADDRESS
    message["To"] = config.ALERT_TO
    message.set_content(body + "\n\n- KAVACH")

    try:
        with smtplib.SMTP("smtp.gmail.com", 587, timeout=20) as gmail:
            gmail.starttls(context=ssl.create_default_context()) #SECURE THE EMAIL CONNECTION
            gmail.login(config.GMAIL_ADDRESS, config.GMAIL_APP_PASSWORD.replace(" ", "")) #LOGIN TO GMAIL USING THE EMAIL ADDRESS AND APP PASSWORD FROM CONFIG.PY
            gmail.send_message(message) 
        screen.good(f"Email alert sent to {config.ALERT_TO}")
        return True
    except Exception as error:
        screen.bad(f"Could not send the email: {error}")
        return False
