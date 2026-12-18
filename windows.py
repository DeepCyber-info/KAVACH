"""
windows.py - THE WINDOWS VERSIONS OF THE LINUX-ONLY PARTS
=========================================================

WHAT THIS FILE DOES
    Almost all of KAVACH works the same on Linux and Windows. Only these parts differ:

      job                           Linux (Kali)          Windows
      ----------------------------  --------------------  ---------------------------------
      check for admin rights        sudo / root           "Run as administrator"
      close ports, block attackers  iptables              Windows Firewall (netsh)
      catch port scans              raw socket            raw socket ("receive all" mode),
                                                          plus Windows Firewall's log as a backup
      ping                          ping -c 1 -W 1        ping -n 1 -w 1000

    Every Windows Firewall rule KAVACH adds starts with "KAVACH-", so "undo" can
    find and remove all of them in one go.

WORDS TO KNOW
    netsh      : the Windows command for network settings, including the firewall
                 ("netsh advfirewall firewall add rule ..." adds a firewall rule).
    PowerShell : the more powerful Windows command line.
    pfirewall.log : the file where Windows Firewall writes every packet it drops.
    loopback exemption : Windows never firewalls a PC's connections to ITSELF.
                 (That is why main.py checks the rule exists instead of re-scanning.)

WHO USES THIS FILE
    fixer.py, guard.py, network.py, honeypot.py and main.py, only when
    IS_WINDOWS is True. On Kali these functions are never used.
"""

import ctypes      # lets Python call built-in Windows functions (for the admin check)
import os          # operating-system information and file paths
import subprocess  # run Windows commands (netsh, powershell, ping)
import time        # waiting

# True when KAVACH is running on Windows ("nt"), False on Linux.
IS_WINDOWS = (os.name == "nt")

# Where Windows Firewall writes its log of dropped (blocked) packets.
# %SystemRoot% is normally C:\Windows, so the full path is usually
# C:\Windows\System32\LogFiles\Firewall\pfirewall.log
FIREWALL_LOG = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"),
                            "System32", "LogFiles", "Firewall", "pfirewall.log")

# The columns of that log, used until the log tells us its own "#Fields:" line.
# (src-ip = who sent it, dst-port = which port, tcpflags = SYN/FIN..., tcpwin = window size)
DEFAULT_FIELDS = ["date", "time", "action", "protocol", "src-ip", "dst-ip", "src-port", "dst-port",
                  "size", "tcpflags", "tcpsyn", "tcpack", "tcpwin", "icmptype", "icmpcode", "info", "path"]


def run(command):
    """Run one Windows command. Returns (worked, output)."""
    # errors="ignore" skips characters Python cannot read in the command's output.
    result = subprocess.run(command, capture_output=True, text=True, errors="ignore")
    # Two answers: did it work (return code 0), and what did it print.
    return result.returncode == 0, result.stdout


# ---------------- Admin rights ----------------

def is_admin():
    """True if KAVACH was started with "Run as administrator"."""
    try:
        # IsUserAnAdmin is a built-in Windows function. It returns 1 for an admin.
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        # ctypes.windll does not exist on Linux, so we just answer False.
        return False


# ---------------- Windows Firewall ----------------

def setup_firewall():
    """Check Windows Firewall is on, and switch on its log of dropped packets."""
    # Clicking inside KAVACH's window must never freeze it.
    turn_off_click_pause()
    # Ask Windows whether the firewall is ON or OFF for the current network type.
    worked, output = run(["netsh", "advfirewall", "show", "currentprofile", "state"])
    if " OFF" in output.upper():
        # KAVACH can only block attackers if Windows Firewall is switched on.
        print("  [!]  Windows Firewall is OFF. Turn it on in Windows Security, or KAVACH cannot block anything.")
    # Every run starts clean: remove attacker blocks left over from an earlier run.
    # (Find every rule named KAVACH-block-..., and remove it.)
    run(["powershell", "-NoProfile", "-Command",
         "Get-NetFirewallRule -DisplayName 'KAVACH-block-*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule"])
    # Switch ON the log of dropped packets: this is how we see port scans on Windows.
    run(["netsh", "advfirewall", "set", "allprofiles", "logging", "droppedconnections", "enable"])
    # Make the log as big as Windows allows (32,767 KB), so it fills up less often.
    run(["netsh", "advfirewall", "set", "allprofiles", "logging", "maxfilesize", "32767"])
    return worked


def rule_exists(name):
    """True if a Windows Firewall rule with this name exists."""
    # "show rule" works only if the rule exists. The output (_) is not needed.
    worked, _ = run(["netsh", "advfirewall", "firewall", "show", "rule", f"name={name}"])
    return worked


def add_rule(name, *settings):
    """Add one incoming ("dir=in") Windows Firewall rule, unless it already exists."""
    # *settings collects any extra words, like "action=block", "protocol=TCP".
    if rule_exists(name):
        return True        # never add the same rule twice
    worked, _ = run(["netsh", "advfirewall", "firewall", "add", "rule", f"name={name}", "dir=in"] + list(settings))
    return worked


def close_port(port):
    """Block other computers from reaching this port (rule KAVACH-close-port-N)."""
    # Windows never firewalls a PC's connections to itself, so the PC can still use the port.
    return add_rule(f"KAVACH-close-port-{port}", "action=block", "protocol=TCP", f"localport={port}")


def port_is_closed(port):
    """True if KAVACH already added a rule closing this port."""
    return rule_exists(f"KAVACH-close-port-{port}")


def allow_sniffer(program):
    """Let the raw packet watcher (python.exe) receive incoming packets (rule KAVACH-sniffer).
    Without this, Windows Firewall can hide incoming packets from it.
    It only lets packets IN to Python; closed ports stay closed."""
    return add_rule("KAVACH-sniffer", "action=allow", f"program={program}", "enable=yes")


def turn_off_click_pause():
    """Stop Windows pausing KAVACH when someone clicks inside its black window.
    (A click puts the window in "Select" mode, and Windows then freezes every
    message KAVACH tries to show, until you press Esc.)"""
    try:
        kernel32 = ctypes.windll.kernel32
        window_input = kernel32.GetStdHandle(-10)      # -10 = this window's keyboard and mouse input
        mode = ctypes.c_uint32()
        if kernel32.GetConsoleMode(window_input, ctypes.byref(mode)):
            # 0x0040 = "Quick Edit" (click to select): switch it OFF.
            # 0x0080 = needed so Windows accepts the change.
            kernel32.SetConsoleMode(window_input, (mode.value & ~0x0040) | 0x0080)
    except (AttributeError, OSError):
        pass                                           # not a normal window: nothing to change


def allow_port(port):
    """Let other computers reach a honeypot trap (Windows Firewall blocks them otherwise)."""
    return add_rule(f"KAVACH-honeypot-{port}", "action=allow", "protocol=TCP", f"localport={port}")


def block_ip(ip):
    """Block everything coming from one attacker's IP (rule KAVACH-block-IP)."""
    # Windows Firewall: a "block" rule always wins over an "allow" rule.
    return add_rule(f"KAVACH-block-{ip}", "action=block", f"remoteip={ip}")


def unblock_ip(ip):
    """Delete the block rule for one IP (its block time is over)."""
    worked, _ = run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name=KAVACH-block-{ip}"])
    return worked


def undo_all():
    """Remove every rule whose name starts with KAVACH-, and switch the drop log back off."""
    # One PowerShell command finds ALL rules named KAVACH-... and removes them.
    run(["powershell", "-NoProfile", "-Command",
         "Get-NetFirewallRule -DisplayName 'KAVACH-*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule"])
    run(["netsh", "advfirewall", "set", "allprofiles", "logging", "droppedconnections", "disable"])


# ---------------- Ping ----------------

def ping(ip):
    """Ping once on Windows. True only if a real reply came back."""
    # -n 1 = one ping, -w 1000 = wait 1000 milliseconds (1 second).
    worked, output = run(["ping", "-n", "1", "-w", "1000", ip])
    # A real reply contains "TTL=". Windows ping can report success even when
    # it only got "Destination host unreachable", so we check for TTL= too.
    return worked and "TTL=" in output.upper()      # Windows ping can "succeed" without a real reply


# ---------------- Reading the firewall log (for catching port scans) ----------------

def dropped_packets():
    """Yield every new packet that Windows Firewall drops, as a dict of its columns.
    A port scan hits many closed ports, and Windows Firewall drops and logs each knock."""
    # "yield" makes this a GENERATOR: it hands out one packet at a time, forever,
    # to guard.py, which counts the knocks (like the raw socket on Linux).

    # Wait until the log file exists (Windows creates it when something is dropped).
    while not os.path.exists(FIREWALL_LOG):
        time.sleep(2)                                # the log appears once something is dropped
    fields = DEFAULT_FIELDS
    log = open(FIREWALL_LOG, encoding="utf-8", errors="ignore")
    # Read through the OLD lines once, only to learn the column names.
    # (Old packets are not counted: we only want what happens from now on.)
    for line in log:                                 # read the old part only to find the column names
        if line.startswith("#Fields:"):
            fields = line.split()[1:]

    # Now behave like "tail -f": keep reading new lines as Windows adds them.
    while True:
        line = log.readline()
        if not line:
            # Nothing new yet: wait half a second.
            time.sleep(0.5)
            # If the file is now SMALLER than where we are reading, Windows
            # started a fresh log: open it again from the beginning.
            if os.path.getsize(FIREWALL_LOG) < log.tell():      # the log was full and started again
                log.close()
                log = open(FIREWALL_LOG, encoding="utf-8", errors="ignore")
            continue
        # A new "#Fields:" line: remember the new column names.
        if line.startswith("#Fields:"):
            fields = line.split()[1:]
            continue
        # Skip other comment lines and empty lines.
        if line.startswith("#") or not line.strip():
            continue
        # Pair each column name with its value, e.g. {"src-ip": "192.168.2.14", "dst-port": "445", ...}
        packet = dict(zip(fields, line.split()))
        # We only want TCP packets coming IN that Windows DROPPED (blocked).
        if packet.get("action") == "DROP" and packet.get("protocol") == "TCP" and packet.get("path") == "RECEIVE":
            yield packet
