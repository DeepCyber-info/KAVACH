"""
honeypot.py - TRAP PORTS (fake services)
========================================

WHAT THIS FILE DOES
    Opens fake services, like a fake Telnet login, on ports this machine does not
    really use. No real user ever needs them, so anyone who connects must be an
    attacker looking around. KAVACH writes down what they typed and blocks them.

    (The port scan detector in guard.py catches fast scans; the traps also catch
    slow, careful attackers who connect to just one or two ports.)

THE TRAPS (from config.TRAP_PORTS)
    port 23   : fake Telnet  (shows a fake Ubuntu login prompt)
    port 3389 : fake Remote Desktop (RDP)
    port 5900 : fake VNC (remote screen)

WORDS TO KNOW
    honeypot : a trap that looks like a real service. Because nobody honest has a
               reason to touch it, it gives very few false alarms.
    low-interaction honeypot : it only greets and listens; there is nothing
               behind it to hack. (This is what KAVACH uses.)
    bind / listen / accept : how a program opens a port and waits for visitors.

WHO USES THIS FILE
    main.py calls start() in Step 5.
"""

import socket      # open the trap ports
import threading   # each trap, and each visitor, gets its own worker

import config    # TRAP_PORTS
import fixer     # port_is_closed()
import guard     # TRUSTED list and handle_attack()
import screen    # coloured messages
import windows   # IS_WINDOWS and allow_port()

# What each fake service says first, so it looks real.
# b"..." means bytes; \r\n is a new line in network protocols.
FAKE_GREETINGS = {
    "Telnet": b"\r\nUbuntu 22.04.4 LTS\r\nserver login: ",   # looks like a real Linux login
    "VNC": b"RFB 003.008\n",                                  # the real first message of a VNC server
    "Remote Desktop": b"",                                    # RDP waits for the visitor to speak
}


def visitor(connection, ip, port, name):
    """Someone connected to a trap: greet them, note what they type, block them."""
    # Is the visitor trusted (this machine itself, or KAVACH Main on an agent)?
    if ip in guard.TRUSTED:
        # KAVACH's own scans get an honest answer, so they don't report the trap as a real service.
        # checker.py skips any banner that starts with "KAVACH-TRAP".
        try:
            connection.sendall(b"KAVACH-TRAP (fake " + name.encode() + b" service)\r\n")
        except OSError:
            pass
        connection.close()
        return
    typed = ""
    try:
        # Send the fake greeting, so the service looks real.
        connection.sendall(FAKE_GREETINGS.get(name, b""))
        # Wait at most 5 seconds for the attacker to type something.
        connection.settimeout(5)
        # Read up to 200 bytes of what they typed (for example a username).
        typed = connection.recv(200).decode(errors="ignore").strip()
    except OSError:
        pass
    connection.close()

    # Write a short description of what happened.
    detail = f"Connected to the fake {name} service on port {port}."
    if typed:
        # !r shows the text in quotes, so hidden characters are visible. [:60] = first 60 characters.
        detail += f" They typed: {typed[:60]!r}"
    # Report it as an attack: guard.py blocks the IP, saves it and sends the email.
    guard.handle_attack(ip, "Honeypot trap touched", detail)


def wait_for_visitors(server, port, name):
    """Wait forever for visitors on one trap port."""
    while True:
        # accept() waits until someone connects, then gives us the connection
        # and the visitor's (ip, port). We only need the ip, so the port is "_".
        connection, (ip, _) = server.accept()
        # Deal with each visitor in its own worker, so the trap is free for the next one.
        threading.Thread(target=visitor, args=(connection, ip, port, name), daemon=True).start()


def start():
    """Open every trap port in config.TRAP_PORTS. Returns the ports that opened."""
    opened = []
    # .items() gives each (port, name) pair, e.g. (23, "Telnet").
    for port, name in config.TRAP_PORTS.items():
        if fixer.port_is_closed(port):
            continue                     # KAVACH closed this port earlier, so a trap there is useless
        try:
            # SOCK_STREAM = a TCP socket.
            server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            if not windows.IS_WINDOWS:
                # SO_REUSEADDR lets Linux reuse the port straight away after a restart.
                # (On Windows this option would let two programs share a port, so it is left off.)
                server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            # bind = take this port. 0.0.0.0 = on every network card, so attackers can reach it.
            server.bind(("0.0.0.0", port))
            if windows.IS_WINDOWS:
                windows.allow_port(port)     # let attackers reach the trap through Windows Firewall
            # listen = start waiting for visitors (up to 20 can queue up).
            server.listen(20)
        except OSError:
            # The port is already used by a REAL service, so we cannot put a trap there.
            screen.warn(f"Trap port {port} ({name}) is already in use by a real service, so it was skipped.")
            continue
        # Each trap waits for visitors in its own background worker.
        threading.Thread(target=wait_for_visitors, args=(server, port, name), daemon=True).start()
        opened.append(f"{port} (fake {name})")
    # e.g. ["23 (fake Telnet)", "3389 (fake Remote Desktop)", "5900 (fake VNC)"]
    return opened
