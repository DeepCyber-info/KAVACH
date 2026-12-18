"""
agent.py - KAVACH AGENT: TALKING TO KAVACH MAIN
===============================================

WHAT THIS FILE DOES
    The agent runs on each employee PC (sudo python3 main.py agent).
    It scans, fixes and guards its OWN PC, and sends everything to KAVACH Main:
      - "scan"      : its ports, problems, fixes and score
      - "attack"    : every attack it catches and blocks
      - "heartbeat" : "I am still alive", every 30 seconds
    If the heartbeats stop, KAVACH Main knows the agent was switched off or attacked.

HOW A MESSAGE TRAVELS
    1. seal.pack() turns the message into bytes and makes its HMAC seal.
    2. The agent sends it to KAVACH Main as a web POST to port 9091,
       with the seal in a header called "X-KAVACH-Seal".
    3. KAVACH Main checks the seal (receiver.py) and answers 200 if it is genuine.

WHO USES THIS FILE
    main.py (agent mode) calls start_heartbeat().
    guard.py calls send_to_main() for every attack (through forward_to_main).
"""

import http.client   # a simple way to send a web request
import threading     # run the heartbeat in the background
import time          # to wait 30 seconds between heartbeats

import config   # MAIN_IP and RECEIVER_PORT
import screen   # coloured messages
import seal     # makes the HMAC seal


def send_to_main(kind, my_ip, data):
    """Send one sealed message to KAVACH Main. Returns True if Main accepted it."""
    # Make the message bytes and the seal.
    body, message_seal = seal.pack(kind, my_ip, data)
    try:
        # Send FROM this PC's own address, so Main can check who sent it.
        # source_address=(my_ip, 0): use this PC's IP; 0 = any free port.
        # timeout=5: give up after 5 seconds if Main does not answer.
        connection = http.client.HTTPConnection(config.MAIN_IP, config.RECEIVER_PORT,
                                                timeout=5, source_address=(my_ip, 0))
        # A POST request to /report, carrying the message and the seal.
        connection.request("POST", "/report", body=body,
                           headers={"Content-Type": "application/json", "X-KAVACH-Seal": message_seal})
        # Status 200 means "accepted". Anything else means "refused".
        accepted = connection.getresponse().status == 200
        connection.close()
    except OSError:
        # Could not connect at all (Main is off, wrong IP, network problem).
        accepted = False
    # Only warn about failed ATTACK messages; a failed heartbeat is retried
    # 30 seconds later anyway, so we do not fill the screen with warnings.
    if not accepted and kind == "attack":
        screen.warn(f"Could not reach KAVACH Main at {config.MAIN_IP}:{config.RECEIVER_PORT} "
                    "(is it running, and is AGENT_KEY the same on both?)")
    return accepted


# How often the agent says "I am alive".
# KAVACH Main marks an agent OFFLINE after 90 seconds = 3 missed heartbeats.
HEARTBEAT_SECONDS = 30


def start_heartbeat(my_ip, machine):
    """Every 30 seconds: send the scan results until Main has them, then 'I am alive'.
    (So it does not matter if the agent starts before KAVACH Main.)"""
    # A function inside a function. It runs forever in the background.
    def beat():
        scan_delivered = False
        while True:                  # loop forever
            if not scan_delivered:
                # Keep trying to send the scan until Main accepts it.
                scan_delivered = send_to_main("scan", my_ip, machine)
                if scan_delivered:
                    screen.good("Scan results sent to KAVACH Main")
            else:
                # After that, just say "I am alive" (empty data {}).
                send_to_main("heartbeat", my_ip, {})
            # Wait 30 seconds, then go round the loop again.
            time.sleep(HEARTBEAT_SECONDS)
    # Start beat() in a background thread. daemon=True: it stops when KAVACH stops.
    threading.Thread(target=beat, daemon=True).start()
