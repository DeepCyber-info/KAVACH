import hashlib
import hmac
import json
import time

# . = this folder
from . import config

MAX_AGE_SECONDS = 300


def make_seal(body):
    """Make the seal (a 64-character code) for the message bytes 'body'."""
    return hmac.new(config.AGENT_KEY.encode(), body, hashlib.sha256).hexdigest()


def pack(kind, sender_ip, data):
    """Turn a message into bytes plus its seal."""
    body = json.dumps({"kind": kind, "from": sender_ip, "time": time.time(), "data": data}).encode()
    return body, make_seal(body)


def unpack(body, seal, sender_ip):
    """Check the seal, the sender and the age.
    Returns (message, problem). problem is None when the message is genuine."""
    # constant-time compare, so the seal cannot be guessed by timing
    if not hmac.compare_digest(make_seal(body), seal or ""):
        return None, "wrong seal"
    try:
        message = json.loads(body)
    except ValueError:
        return None, "wrong seal"
    if message.get("from") != sender_ip:
        return None, "wrong sender"
    age = time.time() - message.get("time", 0)
    # abs(): a clock that is ahead is rejected too
    if abs(age) > MAX_AGE_SECONDS:
        return None, f"clock {round(age / 60)} min wrong"
    return message, None
