"""
fixer.py - STEP 3: FIX VULNERABILITIES (automatically)
======================================================

WHAT THIS FILE DOES
    Two kinds of automatic fix:
      1. close_port      -> a firewall rule stops other computers reaching that port
      2. website_setting -> switch on a security setting in the demo website

    It also blocks attackers for the live guard (block_ip).

    On Linux, every firewall rule KAVACH adds goes into its own list (an iptables
    "chain") called KAVACH. That keeps KAVACH's rules apart from everything else, so
    "sudo python3 main.py undo" can remove all of them in one go.
    On Windows, the same jobs are done with Windows Firewall (see windows.py).

FIREWALL WORDS (iptables, the Linux firewall)
    chain   : a list of firewall rules, checked from top to bottom.
    INPUT   : the built-in chain for packets coming INTO this machine.
    -N / -F / -X : create a chain / empty a chain / delete a chain
    -C      : check whether a rule already exists
    -I ... 1: insert a rule at the TOP;  -A: add at the bottom;  -D: delete
    -p tcp --dport 21 : "TCP packets going to port 21"
    -s IP   : "packets coming from this IP"  (! -s IP = NOT from this IP)
    -j DROP : throw the packet away silently. The sender gets no answer,
              so nmap shows the port as "filtered".

IMPORTANT
    iptables rules live in memory: a reboot removes them.
"""

import json        # read/write the website settings file
import os          # file paths
import shutil      # find programs, delete folders
import subprocess  # run Linux commands like iptables

import config    # BASE_FOLDER, RESULTS_FOLDER
import screen    # coloured messages
import windows   # the Windows versions of these jobs

# The name of KAVACH's own firewall chain.
CHAIN = "KAVACH"

# The demo website starts with all its security settings OFF, on purpose,
# so the tool has something to find and fix.
WEBSITE_SETTINGS_FILE = os.path.join(config.BASE_FOLDER, "website_settings.json")
WEBSITE_START_SETTINGS = {
    "safe_login": False,        # False = login open to SQL injection
    "safe_search": False,       # False = search open to XSS
    "security_headers": False,  # False = no security headers
    "hide_version": False,      # False = shows the server's software version
}


# ---------------- Firewall ----------------

def run(command):
    """Run one Linux command. Returns True if it worked."""
    # command is a list, for example ["iptables", "-N", "KAVACH"].
    # capture_output=True keeps the command's text off the screen.
    result = subprocess.run(command, capture_output=True, text=True)
    # Return code 0 means success.
    return result.returncode == 0


def setup_firewall():
    """Create the KAVACH rule list and put it first in the line for incoming traffic."""
    # On Windows, windows.py does this job instead.
    if windows.IS_WINDOWS:
        return windows.setup_firewall()
    # shutil.which finds a program; None means iptables is not installed.
    if shutil.which("iptables") is None:
        screen.bad("iptables is not installed. Install it with: sudo apt install iptables")
        return False
    run(["iptables", "-N", CHAIN])                  # create the list (fine if it already exists)
    run(["iptables", "-F", CHAIN])                  # every run starts clean: old blocks are removed
    # Is there already a rule in INPUT that sends packets to our chain?
    # If not, insert one at position 1 (the TOP), so KAVACH's rules are checked first.
    if not run(["iptables", "-C", "INPUT", "-j", CHAIN]):
        run(["iptables", "-I", "INPUT", "1", "-j", CHAIN])
    return True


def close_port(port):
    """Block this port for every other computer. This machine itself (127.0.0.1) can still use it."""
    if windows.IS_WINDOWS:
        return windows.close_port(port)
    # The rule reads: "TCP packets to this port, NOT from 127.0.0.1 -> DROP".
    # So other computers cannot reach it, but programs on this machine still can.
    rule = ["-p", "tcp", "--dport", str(port), "!", "-s", "127.0.0.1", "-j", "DROP"]
    # -C checks first, so the same rule is never added twice.
    if run(["iptables", "-C", CHAIN] + rule):      # already closed
        return True
    # -A adds the rule at the end of the KAVACH chain.
    return run(["iptables", "-A", CHAIN] + rule)


def port_is_closed(port):
    """True if KAVACH has already closed this port."""
    if windows.IS_WINDOWS:
        return windows.port_is_closed(port)
    # Same rule as close_port; -C only checks whether it exists.
    rule = ["-p", "tcp", "--dport", str(port), "!", "-s", "127.0.0.1", "-j", "DROP"]
    return run(["iptables", "-C", CHAIN] + rule)


def block_ip(ip):
    """Block every packet from one IP address (used when an attack is caught)."""
    if windows.IS_WINDOWS:
        return windows.block_ip(ip)
    # "Packets from this IP -> DROP".
    rule = ["-s", ip, "-j", "DROP"]
    if run(["iptables", "-C", CHAIN] + rule):
        return True
    # -I CHAIN 1 puts the block at the TOP of the chain, so it is checked first.
    return run(["iptables", "-I", CHAIN, "1"] + rule)


def unblock_ip(ip):
    """Remove the block on one IP address (used when its block time is over)."""
    if windows.IS_WINDOWS:
        return windows.unblock_ip(ip)
    # -D deletes the same rule that block_ip added.
    return run(["iptables", "-D", CHAIN, "-s", ip, "-j", "DROP"])


# ---------------- Demo website settings ----------------

def load_website_settings():
    """Read the demo website's security settings from its file."""
    try:
        with open(WEBSITE_SETTINGS_FILE, encoding="utf-8") as file:
            # {**A, **B} joins two dictionaries; values in B win.
            # So any setting missing from the file falls back to the start value.
            return {**WEBSITE_START_SETTINGS, **json.load(file)}
    except (OSError, ValueError):
        # No file yet (or a broken file): use the start settings (all OFF).
        return dict(WEBSITE_START_SETTINGS)


def save_website_settings(settings):
    """Save the four website settings to website_settings.json."""
    # Write to a temporary file first, then swap it in, so the website
    # never reads a half-written file.
    # (This is called an "atomic" save: the swap happens in one step.)
    temporary = WEBSITE_SETTINGS_FILE + ".tmp"
    with open(temporary, "w", encoding="utf-8") as file:
        json.dump(settings, file, indent=2)
    os.replace(temporary, WEBSITE_SETTINGS_FILE)


def change_website_setting(name, value):
    """Change ONE setting, for example ("safe_login", True)."""
    settings = load_website_settings()
    settings[name] = value
    save_website_settings(settings)


# ---------------- Fix everything ----------------

def fix_all(problems):
    """Fix every problem that can be fixed automatically.
    Writes what was done into each problem as 'action'."""
    for problem in problems:
        # A short title for the screen, e.g. "Port 445 - SMB (Windows file sharing) is open".
        title = f"Port {problem['port']} - {problem['name']}"

        # Fix type 1: close the port with a firewall rule.
        if problem["fix_type"] == "close_port":
            if close_port(problem["fix_value"]):
                problem["action"] = f"Closed port {problem['fix_value']} with a firewall rule"
                screen.good(f"{title}: {problem['action']}")
            else:
                problem["action"] = "Tried to close the port, but the firewall command failed"
                screen.bad(f"{title}: {problem['action']}")

        # Fix type 2: switch ON a safety setting of the demo website.
        elif problem["fix_type"] == "website_setting":
            change_website_setting(problem["fix_value"], True)
            problem["action"] = f"Turned on the website setting '{problem['fix_value']}'"
            screen.good(f"{title}: {problem['action']}")

        # Fix type 3 ("manual"): KAVACH must not change it, a person must.
        # Examples: SSH, "no HTTPS", or a problem on another machine.
        else:
            problem["action"] = "Needs a person to fix it"
            screen.warn(f"{title}: needs a person -> {problem['how_to_fix']}")


# ---------------- Undo (reset the demo) ----------------

def undo_all():
    """Remove every KAVACH firewall rule and put the demo website back to its unsafe start."""
    if windows.IS_WINDOWS:
        windows.undo_all()
    else:
        # 1. Unhook the KAVACH chain from INPUT,
        # 2. empty it, 3. delete it.
        run(["iptables", "-D", "INPUT", "-j", CHAIN])
        run(["iptables", "-F", CHAIN])
        run(["iptables", "-X", CHAIN])
    screen.good("Removed all KAVACH firewall rules (closed ports and blocked IPs).")

    # Put the demo website back to all settings OFF (weak again, for the next demo).
    save_website_settings(WEBSITE_START_SETTINGS)
    screen.good("Demo website is back to its unsafe start settings.")

    # Delete the results folder (old report and .json files).
    if os.path.isdir(config.RESULTS_FOLDER):
        shutil.rmtree(config.RESULTS_FOLDER)
    screen.good("Old results and report deleted. You can run the demo again.")
    screen.info("(baseline.json is kept, so the next scan can still show what changed.)")
