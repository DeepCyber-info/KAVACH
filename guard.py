import socket
import sys
import threading
import time
from datetime import datetime
from urllib.parse import unquote_plus

# . = this folder
from . import alert
from . import config
from . import fixer
from . import report
from . import screen
from . import windows


TRUSTED = set(config.TRUSTED_IPS)
blocked = {}
failed_logins = {}
seen = {}
# re-entrant: locked functions call each other
lock = threading.RLock()

ATTACK_PATTERNS = {
    "SQL injection": ["' or ", "'or'", "or 1=1", "' --", "'--", "union select", "drop table", "sleep("],
    "Cross-site scripting (XSS)": ["<script", "javascript:", "onerror=", "onload=", "<iframe"],
    "Path traversal": ["../", "..\\", "/etc/passwd", "c:\\windows"],
    "Command injection": ["; ls", "; cat ", "&& ", "| nc ", "$(", "/bin/sh", "/bin/bash"],
}

HACKING_TOOLS = ["sqlmap", "nikto", "nmap", "gobuster", "dirbuster", "wpscan", "hydra", "masscan", "nuclei"]

FIN, SYN, RST, PSH, ACK, URG = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20


def trust_ip(ip):
    """Add an IP to the trusted list (it will never be blocked)."""
    TRUSTED.add(ip)


def scan_style(flags, window):
    """Guess the kind of scan from one packet's flags and window size."""
    if flags == 0:
        return "NULL scan (looks like nmap -sN)"
    if flags == FIN:
        return "FIN scan (looks like nmap -sF)"
    if flags == FIN | PSH | URG:
        return "XMAS scan (looks like nmap -sX)"
    if flags & SYN and window in (1024, 2048, 3072, 4096):
        return "Half-open SYN scan (looks like nmap -sS)"
    if flags & SYN:
        return "Full connections (browser, nmap -sT or another tool)"
    return "Unusual packets"


def fingerprint(ip, user_agent=""):
    """Guess the attacker's system from the TTL of its packets, and its tool
    from its User-Agent or the shape of its scan packets."""
    info = seen.get(ip, {})
    ttl = info.get("ttl")
    if ttl is None:
        system = "unknown (the Windows Firewall log has no TTL)" if windows.IS_WINDOWS else "unknown"
    elif ttl <= 64:
        system = f"Linux / Unix / macOS (TTL {ttl})"
    elif ttl <= 128:
        system = f"Windows (TTL {ttl})"
    else:
        system = f"Network device (TTL {ttl})"

    agent = user_agent.lower()
    tool = next((t for t in HACKING_TOOLS + ["curl", "python", "wget"] if t in agent), None)
    if tool:
        how = f"tool: {tool} (named in its User-Agent)"
    elif user_agent:
        how = f"web browser: {user_agent[:60]}"
    elif info.get("scan_style"):
        how = info["scan_style"]
    else:
        how = "tool unknown"
    return f"System: {system}. Method: {how}."


knocks = {}


def note_knock(source_ip, port, flags, window, when):
    """One packet knocked on one port. If the same IP knocked on many different
    ports within SCAN_SECONDS, it is a port scan."""
    if source_ip in TRUSTED or source_ip in blocked:
        return
    # ACK and RST belong to normal conversations, not new knocks
    if flags & (ACK | RST):
        return

    with lock:
        seen.setdefault(source_ip, {})["scan_style"] = scan_style(flags, window)
        recent = [(t, p) for (t, p) in knocks.get(source_ip, []) if when - t < config.SCAN_SECONDS]
        recent.append((when, port))
        knocks[source_ip] = recent

        ports = sorted({p for (t, p) in recent})
        if len(ports) >= config.SCAN_PORT_LIMIT:
            shown = ", ".join(str(p) for p in ports[:15])
            handle_attack(source_ip, "Port scan",
                          f"Knocked on {len(ports)} different ports in {config.SCAN_SECONDS} seconds ({shown})")
            knocks.pop(source_ip, None)


def read_tcp_packet(packet):
    """Read one raw TCP packet (as bytes) and count it as a knock.
    Used by the raw socket watchers on both Linux and Windows."""
    ip_header_length = (packet[0] & 0x0F) * 4
    ttl = packet[8]
    source_ip = socket.inet_ntoa(packet[12:16])
    tcp = packet[ip_header_length:]
    if len(tcp) < 16:
        return
    port = int.from_bytes(tcp[2:4], "big")
    flags = tcp[13]
    window = int.from_bytes(tcp[14:16], "big")

    if source_ip not in TRUSTED:
        seen.setdefault(source_ip, {})["ttl"] = ttl
    note_knock(source_ip, port, flags, window, time.time())


def watch_port_scans_linux():
    """Linux: read a copy of every TCP packet that arrives."""
    try:
        sniffer = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
    except PermissionError:
        screen.bad("Port scan detector needs sudo. Run: sudo python3 main.py")
        return

    while True:
        read_tcp_packet(sniffer.recv(65535))


def watch_raw_packets_windows():
    """Windows: a raw socket in "receive all" mode gets a copy of every packet,
    the same idea as on Linux. It sees a knock the moment it arrives, before
    Windows Firewall drops it, and it also gives us the TTL and window size."""
    import scanner
    my_ip = scanner.find_my_ip()
    try:
        windows.allow_sniffer(sys.executable)
        sniffer = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
        sniffer.bind((my_ip, 0))
        sniffer.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
        sniffer.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
    except (OSError, AttributeError, ValueError) as error:
        screen.warn(f"The raw packet watcher could not start ({error}). Using the Windows Firewall log only.")
        return

    while True:
        packet = sniffer.recv(65535)
        if len(packet) < 20 or packet[9] != 6:
            continue
        if socket.inet_ntoa(packet[16:20]) != my_ip:
            continue
        read_tcp_packet(packet)


def watch_port_scans_windows():
    """Windows: two watchers, so a scan is still caught if one of them sees nothing.
      1. the raw packet watcher (above), in its own background worker
      2. Windows Firewall's log of dropped packets (below), as a backup"""
    threading.Thread(target=watch_raw_packets_windows, daemon=True).start()
    watch_firewall_log_windows()


def watch_firewall_log_windows():
    """Windows: read Windows Firewall's log. Every knock on a closed port is dropped and logged."""
    letters = {"F": FIN, "S": SYN, "R": RST, "P": PSH, "A": ACK, "U": URG}
    try:
        for packet in windows.dropped_packets():
            flags = sum(letters.get(letter, 0) for letter in packet.get("tcpflags", ""))
            window = int(packet["tcpwin"]) if packet.get("tcpwin", "-").isdigit() else 0
            when = time.mktime(time.strptime(packet["date"] + " " + packet["time"], "%Y-%m-%d %H:%M:%S"))
            note_knock(packet["src-ip"], int(packet["dst-port"]), flags, window, when)
    except (OSError, KeyError, ValueError) as error:
        screen.bad(f"Could not read the Windows Firewall log, so port scans are not watched: {error}")


def watch_port_scans():
    """Pick the right port scan watcher for this operating system."""
    if windows.IS_WINDOWS:
        watch_port_scans_windows()
    else:
        watch_port_scans_linux()


def check_web_request(ip, path, form_text, user_agent):
    """Called by the website for every request.
    Returns True if the request is an attack (or the IP is already blocked)."""
    if ip in TRUSTED:
        return False
    if ip in blocked:
        return True

    text = unquote_plus(path + " " + form_text).lower()
    for attack_type, patterns in ATTACK_PATTERNS.items():
        for pattern in patterns:
            if pattern in text:
                handle_attack(ip, attack_type,
                              f"Request contained \"{pattern.strip()}\": {unquote_plus(path)[:120]} {unquote_plus(form_text)[:120]}",
                              user_agent)
                return True

    for tool in HACKING_TOOLS:
        if tool in user_agent.lower():
            handle_attack(ip, "Hacking tool", f"Request came from the tool '{tool}'", user_agent)
            return True
    return False


def failed_login(ip, user_agent=""):
    """Called after every wrong login. Returns True if this IP is now blocked."""
    if ip in TRUSTED:
        return False
    now = time.time()
    with lock:
        times = [t for t in failed_logins.get(ip, []) if now - t < 60] + [now]
        failed_logins[ip] = times
    if len(times) >= config.LOGIN_FAIL_LIMIT:
        handle_attack(ip, "Password guessing (brute force)", f"{len(times)} wrong logins in 60 seconds", user_agent)
        return True
    return False


forward_to_main = None
ROLE = "KAVACH Main"


def handle_attack(ip, attack_type, detail, user_agent=""):
    """Fingerprint and block the attacker, then announce the attack."""
    with lock:
        if ip in blocked:
            return
        until = time.time() + config.BLOCK_MINUTES * 60
        blocked[ip] = until
        firewall_ok = fixer.block_ip(ip)
        until_text = datetime.fromtimestamp(until).strftime("%H:%M")
        attack = {
            "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "ip": ip,
            "type": attack_type,
            "detail": detail,
            "fingerprint": fingerprint(ip, user_agent),
            "action": f"Blocked for {config.BLOCK_MINUTES} min (until {until_text})" if firewall_ok
                      else "Blocked by the website only (firewall command failed)",
            "seen_by": ROLE,
        }
    record_attack(attack)


def record_attack(attack):
    """Save, show and send one attack: caught here, or sent in by an agent."""
    with lock:
        attacks = report.load_json("attacks.json", [])
        attacks.append(attack)
        report.save_json("attacks.json", attacks)

        screen.alarm(f"{attack['type']} from {attack['ip']} (caught by {attack['seen_by']})")
        screen.info(attack["detail"])
        screen.info(attack["fingerprint"])
        screen.info(attack["action"])

        if forward_to_main:
            forward_to_main(attack)
        else:
            alert.send_email(
                f"KAVACH ALERT: Someone is trying to hack {attack['seen_by']} ({attack['type']})",
                "Someone is trying to hack a machine protected by KAVACH.\n\n"
                f"Time:         {attack['time']}\n"
                f"Caught by:    {attack['seen_by']}\n"
                f"Attacker IP:  {attack['ip']}\n"
                f"Attack type:  {attack['type']}\n"
                f"Details:      {attack['detail']}\n"
                f"Attacker:     {attack['fingerprint']}\n"
                f"Action taken: {attack['action']}")
        report.make_report()


def unblock(ip, reason):
    """Let a blocked IP back in."""
    with lock:
        if ip not in blocked:
            return
        del blocked[ip]
        failed_logins.pop(ip, None)
        seen.get(ip, {}).pop("scan_style", None)
        fixer.unblock_ip(ip)

        attacks = report.load_json("attacks.json", [])
        for attack in reversed(attacks):
            if attack["ip"] == ip:
                attack["action"] += f" - unblocked at {datetime.now().strftime('%H:%M')} ({reason})"
                break
        report.save_json("attacks.json", attacks)
        screen.good(f"Unblocked {ip} ({reason})")
        report.make_report()


def auto_unblock():
    """Every 5 seconds, let in anyone whose block time is over."""
    while True:
        time.sleep(5)
        for ip, until in list(blocked.items()):
            if time.time() >= until:
                unblock(ip, "block time over")


def blocked_list():
    """[(ip, minutes left)] for the dashboard."""
    return [(ip, max(0, round((until - time.time()) / 60, 1))) for ip, until in list(blocked.items())]


def start():
    """Start the port scan detector and the auto-unblock timer in the background.
    (The website and password checks run inside the website itself.)"""
    threading.Thread(target=watch_port_scans, daemon=True).start()
    threading.Thread(target=auto_unblock, daemon=True).start()
