import ctypes
import os
import subprocess
import time

IS_WINDOWS = (os.name == "nt")

FIREWALL_LOG = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"),
                            "System32", "LogFiles", "Firewall", "pfirewall.log")

DEFAULT_FIELDS = ["date", "time", "action", "protocol", "src-ip", "dst-ip", "src-port", "dst-port",
                  "size", "tcpflags", "tcpsyn", "tcpack", "tcpwin", "icmptype", "icmpcode", "info", "path"]


def run_command(command):
    """Run one Windows command. Returns (worked, output)."""
    result = subprocess.run(command, capture_output=True, text=True, errors="ignore")
    return result.returncode == 0, result.stdout


def is_admin():
    """True if KAVACH was started with "Run as administrator"."""
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


def setup_firewall():
    """Check Windows Firewall is on, and switch on its log of dropped packets."""
    turn_off_click_pause()
    worked, output = run_command(["netsh", "advfirewall", "show", "currentprofile", "state"])
    if " OFF" in output.upper():
        print("  [!]  Windows Firewall is OFF. Turn it on in Windows Security, or KAVACH cannot block anything.")
    run_command(["powershell", "-NoProfile", "-Command",
         "Get-NetFirewallRule -DisplayName 'KAVACH-block-*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule"])
    run_command(["netsh", "advfirewall", "set", "allprofiles", "logging", "droppedconnections", "enable"])
    run_command(["netsh", "advfirewall", "set", "allprofiles", "logging", "maxfilesize", "32767"])
    return worked


def rule_exists(name):
    """True if a Windows Firewall rule with this name exists."""
    worked, _ = run_command(["netsh", "advfirewall", "firewall", "show", "rule", f"name={name}"])
    return worked


def add_rule(name, *settings):
    """Add one incoming ("dir=in") Windows Firewall rule, unless it already exists."""
    if rule_exists(name):
        return True
    worked, _ = run_command(["netsh", "advfirewall", "firewall", "add", "rule", f"name={name}", "dir=in"] + list(settings))
    return worked


def close_port(port):
    """Block other computers from reaching this port (rule KAVACH-close-port-N)."""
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
        window_input = kernel32.GetStdHandle(-10)
        mode = ctypes.c_uint32()
        if kernel32.GetConsoleMode(window_input, ctypes.byref(mode)):
            kernel32.SetConsoleMode(window_input, (mode.value & ~0x0040) | 0x0080)
    except (AttributeError, OSError):
        pass


def allow_port(port):
    """Let other computers reach a honeypot trap (Windows Firewall blocks them otherwise)."""
    return add_rule(f"KAVACH-honeypot-{port}", "action=allow", "protocol=TCP", f"localport={port}")


def block_ip(ip):
    """Block everything coming from one attacker's IP (rule KAVACH-block-IP)."""
    return add_rule(f"KAVACH-block-{ip}", "action=block", f"remoteip={ip}")


def unblock_ip(ip):
    """Delete the block rule for one IP (its block time is over)."""
    worked, _ = run_command(["netsh", "advfirewall", "firewall", "delete", "rule", f"name=KAVACH-block-{ip}"])
    return worked


def undo_all():
    """Remove every rule whose name starts with KAVACH-, and switch the drop log back off."""
    run_command(["powershell", "-NoProfile", "-Command",
         "Get-NetFirewallRule -DisplayName 'KAVACH-*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule"])
    run_command(["netsh", "advfirewall", "set", "allprofiles", "logging", "droppedconnections", "disable"])


def ping(ip):
    """Ping once on Windows. True only if a real reply came back."""
    worked, output = run_command(["ping", "-n", "1", "-w", "1000", ip])
    return worked and "TTL=" in output.upper()


def dropped_packets():
    """Yield every new packet that Windows Firewall drops, as a dict of its columns.
    A port scan hits many closed ports, and Windows Firewall drops and logs each knock."""

    while not os.path.exists(FIREWALL_LOG):
        time.sleep(2)
    fields = DEFAULT_FIELDS
    log = open(FIREWALL_LOG, encoding="utf-8", errors="ignore")
    for line in log:
        if line.startswith("#Fields:"):
            fields = line.split()[1:]

    while True:
        line = log.readline()
        if not line:
            time.sleep(0.5)
            if os.path.getsize(FIREWALL_LOG) < log.tell():
                log.close()
                log = open(FIREWALL_LOG, encoding="utf-8", errors="ignore")
            continue
        if line.startswith("#Fields:"):
            fields = line.split()[1:]
            continue
        if line.startswith("#") or not line.strip():
            continue
        packet = dict(zip(fields, line.split()))
        if packet.get("action") == "DROP" and packet.get("protocol") == "TCP" and packet.get("path") == "RECEIVE":
            yield packet
