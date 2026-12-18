"""
guard.py - STEP 5: LIVE GUARD (the security layer)
==================================================

WHAT THIS FILE DOES
    While KAVACH is running, it watches for live attacks:
      1. Port scans        - one computer knocks on many different ports very quickly
      2. Website attacks   - SQL injection, XSS, path traversal, command injection,
                             or a known hacking tool (sqlmap, nikto, nmap ...)
      3. Password guessing - too many wrong logins in a short time
      4. Honeypot traps    - someone touches a fake service (see honeypot.py)

    When it catches an attack it:
      guesses who the attacker is (fingerprint)  ->  blocks them for BLOCK_MINUTES  ->
      saves it  ->  emails you  ->  updates the report.
    After BLOCK_MINUTES the attacker is let back in automatically.

THE RULES (numbers come from config.py)
    port scan         : 10 different ports in 5 seconds from one IP
    password guessing : 5 wrong logins in 60 seconds from one IP
    website attack    : the request contains a known attack pattern, or the
                        User-Agent names a hacking tool (signature-based detection)
    honeypot          : any connection to a trap port

WORDS TO KNOW
    raw socket : a special socket that receives a COPY of every packet as raw bytes.
    TCP flags  : small on/off switches in every TCP packet:
                 SYN = "let's start", ACK = "got it", FIN = "finished",
                 RST = "reset/stop", PSH = "push data now", URG = "urgent".
    TTL        : "time to live", a number in every packet. Linux starts at 64,
                 Windows at 128, so it gives a rough guess of the sender's system.
    window size: how much data the sender says it can receive. nmap's SYN scan
                 uses small, fixed sizes like 1024, which normal computers do not.
    lock       : stops two workers changing the same data at the same moment.

WHO USES THIS FILE
    main.py (start, trust), website.py (check_web_request, failed_login),
    honeypot.py and receiver.py (handle_attack, announce), dashboard.py (unblock).
"""

import socket                         # the raw socket for watching packets
import sys                            # sys.executable = where python.exe is (Windows firewall rule)
import threading                      # background workers and the lock
import time                           # current time, waiting
from datetime import datetime         # readable dates and times
from urllib.parse import unquote_plus  # turns %27 back into ' (decodes web text)

import alert    # sends the Gmail alert
import config   # all the numbers (limits, block time, trusted IPs)
import fixer    # block_ip() and unblock_ip()
import report   # saves attacks.json and rebuilds the report
import screen   # coloured messages
import windows  # Windows versions (firewall log)

# ---------------- The guard's memory ----------------
# These are shared by many workers at once (website, packet watcher, honeypots...).

TRUSTED = set(config.TRUSTED_IPS)   # never blocked (main.py adds this machine's own IP)
blocked = {}                        # IP -> the time it will be unblocked
failed_logins = {}                  # IP -> times of its wrong logins
seen = {}                           # IP -> what we noticed in its packets (for the fingerprint)
# RLock = a "re-entrant" lock: the same worker may take it again while it already
# holds it (needed because one locked function can call another locked function).
lock = threading.RLock()            # stops two attacks being handled at the same moment

# Words that show up in website attacks.
# (All lower case, because the request is made lower case before checking.)
ATTACK_PATTERNS = {
    # SQL injection: tricks that change a database command.  ' --  is the one in our demo.
    "SQL injection": ["' or ", "'or'", "or 1=1", "' --", "'--", "union select", "drop table", "sleep("],
    # XSS: getting the page to run a script.
    "Cross-site scripting (XSS)": ["<script", "javascript:", "onerror=", "onload=", "<iframe"],
    # Path traversal: "../" climbs up out of the website's folder to read system files.
    "Path traversal": ["../", "..\\", "/etc/passwd", "c:\\windows"],
    # Command injection: trying to run system commands through the website.
    "Command injection": ["; ls", "; cat ", "&& ", "| nc ", "$(", "/bin/sh", "/bin/bash"],
}

# Hacking tools that name themselves in the "User-Agent" of their requests.
HACKING_TOOLS = ["sqlmap", "nikto", "nmap", "gobuster", "dirbuster", "wpscan", "hydra", "masscan", "nuclei"]

# TCP flags: small switches inside every TCP packet.
# Each flag is one bit; 0x01, 0x02 ... are those bits written in hexadecimal.
FIN, SYN, RST, PSH, ACK, URG = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20


def trust(ip):
    """Add an IP to the trusted list (it will never be blocked)."""
    TRUSTED.add(ip)


# ---------------- Attacker fingerprint (only watching, never touching) ----------------

def scan_style(flags, window):
    """Guess the kind of scan from one packet's flags and window size."""
    # No flags at all: a NULL scan.
    if flags == 0:
        return "NULL scan (looks like nmap -sN)"
    # Only FIN: a FIN scan.
    if flags == FIN:
        return "FIN scan (looks like nmap -sF)"
    # FIN + PSH + URG together ("lit up like a Christmas tree"): an XMAS scan.
    if flags == FIN | PSH | URG:
        return "XMAS scan (looks like nmap -sX)"
    # SYN with a small fixed window: nmap's own crafted SYN packets.
    # "flags & SYN" means "the SYN switch is ON" (& checks one bit).
    if flags & SYN and window in (1024, 2048, 3072, 4096):
        return "Half-open SYN scan (looks like nmap -sS)"
    # SYN with a normal window: real connections made by the operating system.
    if flags & SYN:
        return "Full connections (browser, nmap -sT or another tool)"
    return "Unusual packets"


def fingerprint(ip, user_agent=""):
    """Guess the attacker's system from the TTL of its packets, and its tool
    from its User-Agent or the shape of its scan packets."""
    # What did we notice about this IP's packets? ({} if nothing yet.)
    info = seen.get(ip, {})
    ttl = info.get("ttl")
    # Each system starts its packets with its own TTL number: Linux 64, Windows 128.
    # (Every router on the way takes 1 off, so we use "<= 64" and "<= 128".)
    if ttl is None:
        system = "unknown (the Windows Firewall log has no TTL)" if windows.IS_WINDOWS else "unknown"
    elif ttl <= 64:
        system = f"Linux / Unix / macOS (TTL {ttl})"
    elif ttl <= 128:
        system = f"Windows (TTL {ttl})"
    else:
        system = f"Network device (TTL {ttl})"

    # Now guess the TOOL. First look for a tool name in the User-Agent.
    agent = user_agent.lower()
    # next(...) gives the FIRST tool name found in the User-Agent, or None if none.
    tool = next((t for t in HACKING_TOOLS + ["curl", "python", "wget"] if t in agent), None)
    if tool:
        how = f"tool: {tool} (named in its User-Agent)"
    elif user_agent:
        # A User-Agent with no tool name: probably a normal web browser.
        how = f"web browser: {user_agent[:60]}"
    elif info.get("scan_style"):
        # No User-Agent (not a web request): use the scan style from the packets.
        how = info["scan_style"]
    else:
        how = "tool unknown"
    # e.g. "System: Linux / Unix / macOS (TTL 64). Method: Half-open SYN scan (looks like nmap -sS)."
    return f"System: {system}. Method: {how}."


# ---------------- 1. Port scan detector ----------------

knocks = {}   # IP -> list of (time, port)


def note_knock(source_ip, port, flags, window, when):
    """One packet knocked on one port. If the same IP knocked on many different
    ports within SCAN_SECONDS, it is a port scan."""
    # Never count trusted machines, and ignore IPs that are already blocked.
    if source_ip in TRUSTED or source_ip in blocked:
        return
    # "flags & (ACK | RST)" is true if the ACK or the RST switch is on.
    if flags & (ACK | RST):
        return              # ACK = part of a normal conversation; RST = closing one. Not new knocks.

    # The lock: on Windows two watchers count knocks at the same time.
    with lock:
        # Remember the scan style for the fingerprint.
        seen.setdefault(source_ip, {})["scan_style"] = scan_style(flags, window)
        # Keep only this IP's knocks from the last 5 seconds (forget older ones).
        recent = [(t, p) for (t, p) in knocks.get(source_ip, []) if when - t < config.SCAN_SECONDS]
        # Add this new knock.
        recent.append((when, port))
        knocks[source_ip] = recent

        # {p for ...} is a SET, so the same port counted twice is only one port.
        ports = sorted({p for (t, p) in recent})
        # 10 or more DIFFERENT ports in 5 seconds = a port scan.
        if len(ports) >= config.SCAN_PORT_LIMIT:
            # Show at most the first 15 ports in the alert.
            shown = ", ".join(str(p) for p in ports[:15])
            handle_attack(source_ip, "Port scan",
                          f"Knocked on {len(ports)} different ports in {config.SCAN_SECONDS} seconds ({shown})")
            # Forget this IP's knocks (it is blocked now anyway).
            knocks.pop(source_ip, None)


def read_tcp_packet(packet):
    """Read one raw TCP packet (as bytes) and count it as a knock.
    Used by the raw socket watchers on both Linux and Windows."""
    # The packet is just bytes. We read each part by its POSITION:
    #   byte 0 (low 4 bits) x 4 = length of the IP header
    #   byte 8                  = TTL
    #   bytes 12 to 15          = the sender's IP address
    #   then the TCP part: bytes 2-3 = destination port,
    #   byte 13 = the flags, bytes 14-15 = the window size.
    ip_header_length = (packet[0] & 0x0F) * 4           # the IP header is 20+ bytes
    ttl = packet[8]                                      # "time to live" number
    source_ip = socket.inet_ntoa(packet[12:16])          # who sent the packet
    tcp = packet[ip_header_length:]                      # everything after the IP header
    if len(tcp) < 16:
        return                                           # too short to be a real TCP packet
    port = int.from_bytes(tcp[2:4], "big")               # which door they knocked on
    flags = tcp[13]                                      # the TCP flags byte
    window = int.from_bytes(tcp[14:16], "big")           # the TCP window size

    if source_ip not in TRUSTED:
        seen.setdefault(source_ip, {})["ttl"] = ttl      # remember for the fingerprint
    note_knock(source_ip, port, flags, window, time.time())


def watch_port_scans_linux():
    """Linux: read a copy of every TCP packet that arrives."""
    try:
        # A "raw" socket gets a copy of every TCP packet that reaches this machine.
        # It needs root (sudo), which is why KAVACH must run with sudo.
        sniffer = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
    except PermissionError:
        screen.bad("Port scan detector needs sudo. Run: sudo python3 main.py")
        return

    while True:
        # Wait for the next packet (up to 65,535 bytes, the biggest possible).
        read_tcp_packet(sniffer.recv(65535))


def watch_raw_packets_windows():
    """Windows: a raw socket in "receive all" mode gets a copy of every packet,
    the same idea as on Linux. It sees a knock the moment it arrives, before
    Windows Firewall drops it, and it also gives us the TTL and window size."""
    import scanner                        # imported here, only when this runs
    my_ip = scanner.find_my_ip()
    try:
        # Let Python receive incoming packets through Windows Firewall (rule KAVACH-sniffer).
        windows.allow_sniffer(sys.executable)
        # SOCK_RAW + IPPROTO_IP = a raw socket for every kind of IP packet.
        sniffer = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
        # On Windows a raw socket must be tied to this PC's own network card.
        sniffer.bind((my_ip, 0))
        # Give us the IP header too (we need the TTL and the sender's address).
        sniffer.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
        # SIO_RCVALL = "receive all": copy EVERY packet on this card to us. Needs admin.
        sniffer.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
    except (OSError, AttributeError, ValueError) as error:
        screen.warn(f"The raw packet watcher could not start ({error}). Using the Windows Firewall log only.")
        return

    while True:
        packet = sniffer.recv(65535)
        # This socket sees ALL packets, so keep only TCP packets coming IN to this PC.
        # Byte 9 = the protocol (6 means TCP). Bytes 16 to 19 = who the packet is for.
        if len(packet) < 20 or packet[9] != 6:
            continue
        if socket.inet_ntoa(packet[16:20]) != my_ip:
            continue                       # a packet this PC is sending out: not a knock
        read_tcp_packet(packet)


def watch_port_scans_windows():
    """Windows: two watchers, so a scan is still caught if one of them sees nothing.
      1. the raw packet watcher (above), in its own background worker
      2. Windows Firewall's log of dropped packets (below), as a backup"""
    threading.Thread(target=watch_raw_packets_windows, daemon=True).start()
    watch_firewall_log_windows()


def watch_firewall_log_windows():
    """Windows: read Windows Firewall's log. Every knock on a closed port is dropped and logged."""
    # The log writes flags as letters, e.g. "S" for SYN. This turns letters into flag bits.
    letters = {"F": FIN, "S": SYN, "R": RST, "P": PSH, "A": ACK, "U": URG}
    try:
        # windows.dropped_packets() hands us one dropped packet at a time, forever.
        for packet in windows.dropped_packets():
            # e.g. "S" -> SYN. sum() adds up the bits of every letter.
            flags = sum(letters.get(letter, 0) for letter in packet.get("tcpflags", ""))
            # The window size, if the log has a number for it (else 0).
            window = int(packet["tcpwin"]) if packet.get("tcpwin", "-").isdigit() else 0
            # Use the time written in the log, so a slow log still counts correctly.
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


# ---------------- 2. Website attack detector ----------------

def check_web_request(ip, path, form_text, user_agent):
    """Called by the website for every request.
    Returns True if the request is an attack (or the IP is already blocked)."""
    # Trusted machines (like KAVACH's own tests) are always allowed.
    if ip in TRUSTED:
        return False
    # Already blocked: refuse straight away.
    if ip in blocked:
        return True

    # Join the address and the form text, decode tricks like %27 -> ' and
    # "+" -> space, and make everything lower case, so "UNION SELECT" is also caught.
    text = unquote_plus(path + " " + form_text).lower()      # decode tricks like %27 -> '
    # Look for every pattern of every attack type.
    for attack_type, patterns in ATTACK_PATTERNS.items():
        for pattern in patterns:
            if pattern in text:
                handle_attack(ip, attack_type,
                              f"Request contained \"{pattern.strip()}\": {unquote_plus(path)[:120]} {unquote_plus(form_text)[:120]}",
                              user_agent)
                return True

    # No attack words: is the request coming from a known hacking tool?
    for tool in HACKING_TOOLS:
        if tool in user_agent.lower():
            handle_attack(ip, "Hacking tool", f"Request came from the tool '{tool}'", user_agent)
            return True
    # A normal request.
    return False


# ---------------- 3. Password guessing detector ----------------

def failed_login(ip, user_agent=""):
    """Called after every wrong login. Returns True if this IP is now blocked."""
    if ip in TRUSTED:
        return False
    now = time.time()
    with lock:
        # Keep this IP's wrong logins from the last 60 seconds, and add this one.
        times = [t for t in failed_logins.get(ip, []) if now - t < 60] + [now]
        failed_logins[ip] = times
    # 5 or more wrong logins in 60 seconds = password guessing.
    if len(times) >= config.LOGIN_FAIL_LIMIT:
        handle_attack(ip, "Password guessing (brute force)", f"{len(times)} wrong logins in 60 seconds", user_agent)
        return True
    return False


# ---------------- What happens when an attack is caught ----------------

forward_to_main = None              # agent mode sets this: sends each attack to KAVACH Main
ROLE = "KAVACH Main"                # agent mode changes this to "this PC (KAVACH Agent)"


def handle_attack(ip, attack_type, detail, user_agent=""):
    """Fingerprint and block the attacker, then announce the attack."""
    with lock:
        # Already blocked: do nothing (no double alerts for the same attacker).
        if ip in blocked:
            return
        # When does the block end? now + BLOCK_MINUTES x 60 seconds.
        until = time.time() + config.BLOCK_MINUTES * 60
        blocked[ip] = until
        # Block the IP in the firewall (iptables on Linux, Windows Firewall on Windows).
        firewall_ok = fixer.block_ip(ip)
        # The end time as readable text, e.g. "14:35".
        until_text = datetime.fromtimestamp(until).strftime("%H:%M")
        # One attack record (a dictionary). It is saved, shown and emailed.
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
    announce(attack)


def announce(attack):
    """Save, show and send one attack: caught here, or sent in by an agent."""
    with lock:
        # 1. Save it: add it to results/attacks.json.
        attacks = report.load_json("attacks.json", [])
        attacks.append(attack)
        report.save_json("attacks.json", attacks)

        # 2. Show it: the big red alarm and the details.
        screen.alarm(f"{attack['type']} from {attack['ip']} (caught by {attack['seen_by']})")
        screen.info(attack["detail"])
        screen.info(attack["fingerprint"])
        screen.info(attack["action"])

        # 3. Send it.
        if forward_to_main:
            # On an AGENT: send the attack to KAVACH Main, which does the emailing.
            forward_to_main(attack)        # agent: KAVACH Main does the emailing
        else:
            # On KAVACH MAIN: send the Gmail alert.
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
        # 4. Rebuild the report, so it is always up to date.
        report.make_report()


def unblock(ip, reason):
    """Let a blocked IP back in."""
    with lock:
        if ip not in blocked:
            return
        # Forget the block, its wrong logins and its scan style.
        del blocked[ip]
        failed_logins.pop(ip, None)
        seen.get(ip, {}).pop("scan_style", None)
        # Remove the firewall rule.
        fixer.unblock_ip(ip)

        # Write the unblock time into that attacker's last attack record.
        attacks = report.load_json("attacks.json", [])
        # reversed() starts from the newest record; "break" stops at the first match.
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
        # list(...) makes a copy, because unblock() changes "blocked" while we loop.
        for ip, until in list(blocked.items()):
            if time.time() >= until:
                unblock(ip, "block time over")


def blocked_list():
    """[(ip, minutes left)] for the dashboard."""
    # Minutes left = (end time - now) / 60, rounded to 1 decimal, never below 0.
    return [(ip, max(0, round((until - time.time()) / 60, 1))) for ip, until in list(blocked.items())]


def start():
    """Start the port scan detector and the auto-unblock timer in the background.
    (The website and password checks run inside the website itself.)"""
    threading.Thread(target=watch_port_scans, daemon=True).start()
    threading.Thread(target=auto_unblock, daemon=True).start()
