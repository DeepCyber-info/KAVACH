"""
seal.py - SIGNS THE MESSAGES BETWEEN KAVACH AGENTS AND KAVACH MAIN
==================================================================

WHAT THIS FILE DOES
    Every message gets a "seal" made from the message and a secret key
    (config.AGENT_KEY) that only KAVACH Main and the agents know. This is called an
    HMAC. The key itself is never sent. KAVACH Main checks every seal:
      - wrong seal            -> someone faked or changed the message -> rejected
      - message too old (5 min) -> someone recorded and replayed it, or the PC's
                                  clock is wrong                         -> rejected

WHAT IS AN HMAC, IN SIMPLE WORDS?
    Think of a wax seal that only your office can make. The seal is a short
    code made by mixing the message with the secret key through SHA-256
    (a hash: a one-way "blender" that always gives the same code for the same input).
    - Change even one letter of the message -> the code is completely different.
    - Without the key, nobody can make the right code.
    So a correct seal proves: (1) the message comes from someone with the key,
    and (2) nobody changed it on the way.

    IMPORTANT: the seal proves a message is GENUINE. It does NOT hide it.
    The message itself is not encrypted (that would need TLS: future work).

THREE CHECKS KAVACH MAIN DOES
    1. wrong seal   -> fake or changed message
    2. wrong sender -> a PC pretending to be another PC
    3. too old      -> a replay (an old message sent again), or a wrong clock

WHO USES THIS FILE
    agent.py uses pack() to send. receiver.py uses unpack() to check.
"""

import hashlib   # hash functions such as SHA-256
import hmac      # the HMAC seal itself
import json      # turns Python data into text (and back)
import time      # the current time, in seconds

import config    # for config.AGENT_KEY

# A message older than 300 seconds (5 minutes) is refused.
# Short enough to stop most replays, long enough for small clock differences.
MAX_AGE_SECONDS = 300


def make_seal(body):
    """Make the seal (a 64-character code) for the message bytes 'body'."""
    # .encode() turns the text key into bytes, because HMAC works on bytes.
    # hmac.new(key, message, hashlib.sha256) mixes key + message with SHA-256.
    # .hexdigest() gives the result as readable text (0-9 and a-f).
    return hmac.new(config.AGENT_KEY.encode(), body, hashlib.sha256).hexdigest()


def pack(kind, sender_ip, data):
    """Turn a message into bytes plus its seal."""
    # Every message has 4 parts:
    #   kind : "scan", "attack" or "heartbeat"
    #   from : the sender's IP address
    #   time : when it was made (seconds since 1970, as Python counts time)
    #   data : the real content (the scan results, or the attack details)
    # json.dumps turns the dictionary into text; .encode() turns the text into bytes.
    body = json.dumps({"kind": kind, "from": sender_ip, "time": time.time(), "data": data}).encode()
    # Send back BOTH the message and its seal.
    return body, make_seal(body)


def unpack(body, seal, sender_ip):
    """Check the seal, the sender and the age.
    Returns (message, problem). problem is None when the message is genuine."""
    # CHECK 1: make our own seal for this message and compare it with the one sent.
    # hmac.compare_digest compares in "constant time": it always takes the same
    # time, so an attacker cannot guess the seal letter by letter by timing us.
    # (seal or "") means: if no seal was sent at all, compare with empty text.
    if not hmac.compare_digest(make_seal(body), seal or ""):
        return None, "wrong seal"           # faked or changed message
    try:
        # Turn the text back into a Python dictionary.
        message = json.loads(body)
    except ValueError:
        # Not valid JSON: treat it like a fake message.
        return None, "wrong seal"
    # CHECK 2: the "from" written inside must be the real address it came from.
    if message.get("from") != sender_ip:
        return None, "wrong sender"         # pretends to come from another machine
    # CHECK 3: how old is the message? (now minus the time written inside)
    age = time.time() - message.get("time", 0)
    # abs() ignores the minus sign, so a clock that is AHEAD also fails.
    if abs(age) > MAX_AGE_SECONDS:
        # round(age / 60) turns seconds into minutes for the warning text.
        return None, f"clock {round(age / 60)} min wrong"   # a PC's clock is wrong (or a replay)
    # All three checks passed: the message is genuine.
    return message, None
