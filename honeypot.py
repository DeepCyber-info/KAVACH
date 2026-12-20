import socket
import threading

# . = this folder
from . import config
from . import fixer
from . import guard
from . import screen
from . import windows

FAKE_GREETINGS = {
    "Telnet": b"\r\nUbuntu 22.04.4 LTS\r\nserver login: ",
    "VNC": b"RFB 003.008\n",
    "Remote Desktop": b"",
}


def visitor(connection, ip, port, name):
    """Someone connected to a trap: greet them, note what they type, block them."""
    if ip in guard.TRUSTED:
        try:
            connection.sendall(b"KAVACH-TRAP (fake " + name.encode() + b" service)\r\n")
        except OSError:
            pass
        connection.close()
        return
    typed = ""
    try:
        connection.sendall(FAKE_GREETINGS.get(name, b""))
        connection.settimeout(5)
        typed = connection.recv(200).decode(errors="ignore").strip()
    except OSError:
        pass
    connection.close()

    detail = f"Connected to the fake {name} service on port {port}."
    if typed:
        detail += f" They typed: {typed[:60]!r}"
    guard.handle_attack(ip, "Honeypot trap touched", detail)


def wait_for_visitors(server, port, name):
    """Wait forever for visitors on one trap port."""
    while True:
        connection, (ip, _) = server.accept()
        threading.Thread(target=visitor, args=(connection, ip, port, name), daemon=True).start()


def start():
    """Open every trap port in config.TRAP_PORTS. Returns the ports that opened."""
    opened = []
    for port, name in config.TRAP_PORTS.items():
        if fixer.port_is_closed(port):
            continue
        try:
            server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            if not windows.IS_WINDOWS:
                server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            server.bind(("0.0.0.0", port))
            if windows.IS_WINDOWS:
                windows.allow_port(port)
            server.listen(20)
        except OSError:
            screen.warn(f"Trap port {port} ({name}) is already in use by a real service, so it was skipped.")
            continue
        threading.Thread(target=wait_for_visitors, args=(server, port, name), daemon=True).start()
        opened.append(f"{port} (fake {name})")
    return opened
