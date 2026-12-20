import json
import os
import shutil
import subprocess

# . = this folder
from . import config
from . import screen
from . import windows

CHAIN = "KAVACH"

WEBSITE_SETTINGS_FILE = os.path.join(config.BASE_FOLDER, "website_settings.json")
WEBSITE_START_SETTINGS = {
    "safe_login": False,
    "safe_search": False,
    "security_headers": False,
    "hide_version": False,
}


def run_command(command):
    """Run one Linux command. Returns True if it worked."""
    result = subprocess.run(command, capture_output=True, text=True)
    return result.returncode == 0


def setup_firewall():
    """Create the KAVACH rule list and put it first in the line for incoming traffic."""
    if windows.IS_WINDOWS:
        return windows.setup_firewall()
    if shutil.which("iptables") is None:
        screen.bad("iptables is not installed. Install it with: sudo apt install iptables")
        return False
    run_command(["iptables", "-N", CHAIN])
    run_command(["iptables", "-F", CHAIN])
    if not run_command(["iptables", "-C", "INPUT", "-j", CHAIN]):
        # position 1, so KAVACH's rules are checked first
        run_command(["iptables", "-I", "INPUT", "1", "-j", CHAIN])
    return True


def close_port(port):
    """Block this port for every other computer. This machine itself (127.0.0.1) can still use it."""
    if windows.IS_WINDOWS:
        return windows.close_port(port)
    rule = ["-p", "tcp", "--dport", str(port), "!", "-s", "127.0.0.1", "-j", "DROP"]
    if run_command(["iptables", "-C", CHAIN] + rule):
        return True
    return run_command(["iptables", "-A", CHAIN] + rule)


def port_is_closed(port):
    """True if KAVACH has already closed this port."""
    if windows.IS_WINDOWS:
        return windows.port_is_closed(port)
    rule = ["-p", "tcp", "--dport", str(port), "!", "-s", "127.0.0.1", "-j", "DROP"]
    return run_command(["iptables", "-C", CHAIN] + rule)


def block_ip(ip):
    """Block every packet from one IP address (used when an attack is caught)."""
    if windows.IS_WINDOWS:
        return windows.block_ip(ip)
    rule = ["-s", ip, "-j", "DROP"]
    if run_command(["iptables", "-C", CHAIN] + rule):
        return True
    return run_command(["iptables", "-I", CHAIN, "1"] + rule)


def unblock_ip(ip):
    """Remove the block on one IP address (used when its block time is over)."""
    if windows.IS_WINDOWS:
        return windows.unblock_ip(ip)
    return run_command(["iptables", "-D", CHAIN, "-s", ip, "-j", "DROP"])


def load_website_settings():
    """Read the demo website's security settings from its file."""
    try:
        with open(WEBSITE_SETTINGS_FILE, encoding="utf-8") as file:
            return {**WEBSITE_START_SETTINGS, **json.load(file)}
    except (OSError, ValueError):
        return dict(WEBSITE_START_SETTINGS)


def save_website_settings(settings):
    """Save the four website settings to website_settings.json."""
    temporary = WEBSITE_SETTINGS_FILE + ".tmp"
    with open(temporary, "w", encoding="utf-8") as file:
        json.dump(settings, file, indent=2)
    os.replace(temporary, WEBSITE_SETTINGS_FILE)


def change_website_setting(name, value):
    """Change ONE setting, for example ("safe_login", True)."""
    settings = load_website_settings()
    settings[name] = value
    save_website_settings(settings)


def fix_all(problems):
    """Fix every problem that can be fixed automatically.
    Writes what was done into each problem as 'action'."""
    for problem in problems:
        title = f"Port {problem['port']} - {problem['name']}"

        if problem["fix_type"] == "close_port":
            if close_port(problem["fix_value"]):
                problem["action"] = f"Closed port {problem['fix_value']} with a firewall rule"
                screen.good(f"{title}: {problem['action']}")
            else:
                problem["action"] = "Tried to close the port, but the firewall command failed"
                screen.bad(f"{title}: {problem['action']}")

        elif problem["fix_type"] == "website_setting":
            change_website_setting(problem["fix_value"], True)
            problem["action"] = f"Turned on the website setting '{problem['fix_value']}'"
            screen.good(f"{title}: {problem['action']}")

        else:
            problem["action"] = "Needs a person to fix it"
            screen.warn(f"{title}: needs a person -> {problem['how_to_fix']}")


def undo_all():
    """Remove every KAVACH firewall rule and put the demo website back to its unsafe start."""
    if windows.IS_WINDOWS:
        windows.undo_all()
    else:
        run_command(["iptables", "-D", "INPUT", "-j", CHAIN])
        run_command(["iptables", "-F", CHAIN])
        run_command(["iptables", "-X", CHAIN])
    screen.good("Removed all KAVACH firewall rules (closed ports and blocked IPs).")

    save_website_settings(WEBSITE_START_SETTINGS)
    screen.good("Demo website is back to its unsafe start settings.")

    if os.path.isdir(config.RESULTS_FOLDER):
        shutil.rmtree(config.RESULTS_FOLDER)
    screen.good("Old results and report deleted. You can run the demo again.")
    screen.info("(baseline.json is kept, so the next scan can still show what changed.)")
