"""
main.py - KAVACH  (START HERE)
==============================

HOW TO RUN
    Run on Kali:
        sudo python3 main.py         -> KAVACH Main: run all 5 steps, then guard live
        sudo python3 main.py agent   -> KAVACH Agent: protect this PC and report to KAVACH Main
        sudo python3 main.py undo    -> remove all fixes and blocks (reset the demo)
    Run on Windows (agent only):
        double-click "Start KAVACH Agent.bat"   (and "Undo KAVACH.bat" to reset)

The 5 steps and their files:
    1. FIND MACHINES AND SCAN PORTS   network.py, scanner.py, changes.py
    2. FIND VULNERABILITIES + SCORE   checker.py
    3. FIX THEM, THEN CHECK AGAIN     fixer.py
    4. REPORT                         report.py
    5. LIVE GUARD                     guard.py, honeypot.py, dashboard.py, alert.py
                                      (+ website.py, the demo website it protects)
    Main and agents talk through:     receiver.py (Main), agent.py (agent), seal.py (both)
    Windows versions of Linux parts:  windows.py

WHAT THIS FILE DOES
    It is the front door. It checks for admin rights, picks the mode
    (main, agent or undo), and calls the other files in the right order.

WHY SUDO (ADMIN RIGHTS)?
    Changing the firewall and reading raw network packets both need admin rights.

HOW TO READ THIS FILE
    Start at the bottom: main() runs first. It calls run_main() or run_agent().
    Those call the step functions in the middle of the file.
"""

import ipaddress              # check that a typed IP address is valid
import json                   # save/load agent_settings.json
import os                     # file paths, and the Linux root check
import sys                    # the words typed after "python3" (sys.argv), and exit
import time                   # waiting
from datetime import datetime  # the date and time for the report

# Our own files (each one is explained at its top):
import agent
import changes
import checker
import config
import dashboard
import fixer
import guard
import honeypot
import network
import receiver
import report
import scanner
import screen
import website
import windows


def now():
    """The current date and time as text, e.g. "2026-12-15 10:30:05"."""
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def show_score(label, score):
    """Print a score in colour: green for A/B, yellow for C/D, red for F."""
    # score is (number, grade), e.g. (40, "D"). score[1] is the grade letter.
    # "in" with text checks if the letter is in it: "D" in "CD" is True.
    colour = screen.GREEN if score[1] in "AB" else (screen.YELLOW if score[1] in "CD" else screen.RED)
    screen.info(f"{label}: {colour}{screen.BOLD}{score[0]}/100 (grade {score[1]}){screen.END}")


# ---------------- The steps (used by both Main and Agent) ----------------

def scan_machines(targets, my_ip):
    """STEP 1: scan every target and return one entry per machine."""
    machines = []
    for ip in targets:
        who = "this machine" if ip == my_ip else "another machine"
        print(f"\n  {screen.BOLD}{ip} ({who}){screen.END} - checking {len(config.PORTS)} ports ...")
        # Knock on all 1,047 ports and look behind the open ones (scanner.py).
        open_ports = scanner.scan(ip)
        # Print one line per open port.
        for item in open_ports:
            site = item["website"]
            # If it is a website, show its address and server; otherwise show the banner.
            what = f"WEBSITE {site['url']}  (server: {site['server'] or 'hidden'})" if site else item["banner"][:60]
            # :<6 and :<12 pad the text to 6 and 12 characters, so the columns line up.
            screen.info(f"Port {item['port']:<6} {item['service']:<12} {what}")
        screen.good(f"{len(open_ports)} open port(s)")
        # Save this machine as a dictionary. More details are added in steps 2 and 3.
        machines.append({"ip": ip, "is_this_machine": ip == my_ip, "open_ports": open_ports})
    return machines


def find_and_score(machines, my_ip):
    """STEP 2: find the problems on each machine and give it a score."""
    for m in machines:
        print(f"\n  {screen.BOLD}{m['ip']}{screen.END}")
        # Run all the rules and proof tests (checker.py).
        m["problems"] = checker.find_vulnerabilities(m["ip"], m["open_ports"], my_ip)
        # Print each problem in its risk colour, with its evidence in [brackets].
        for p in m["problems"]:
            screen.risk(p["risk"], f"Port {p['port']} - {p['name']}  [{p['evidence']}]")
        if not m["problems"]:
            screen.good("No problems found")
        # The score BEFORE fixing.
        m["score_before"] = checker.security_score(m["problems"])
        show_score("Security score", m["score_before"])


def fix_and_check(machines, my_ip):
    """STEP 3: fix this machine, scan it again to prove the fixes worked, score it again."""
    for m in machines:
        # Another machine: KAVACH cannot change its firewall, so it only reports.
        if not m["is_this_machine"]:
            for p in m["problems"]:
                p["action"] = "Not this machine: written in the report for its owner to fix"
                p["status"] = "Owner must fix"
            m["score_after"] = m["score_before"]
            continue    # go on to the next machine

        print(f"\n  {screen.BOLD}{m['ip']} (this machine): fixing automatically{screen.END}")
        # 1. Fix everything that can be fixed (fixer.py).
        fixer.fix_all(m["problems"])
        screen.info("")
        screen.info("Scanning this machine again to check the fixes really worked ...")
        # 2. Scan this machine AGAIN and look for problems AGAIN.
        #    "remaining" = the problems that are still there after fixing.
        remaining = checker.find_vulnerabilities(m["ip"], scanner.scan(m["ip"]), my_ip)
        if windows.IS_WINDOWS:
            # Windows never firewalls a PC's connections to itself, so this second scan
            # still sees the closed ports. For those, check the firewall rule is active instead.
            remaining = [p for p in remaining
                         if not (p["fix_type"] == "close_port" and fixer.port_is_closed(p["port"]))]
        # A set of the ids of the problems still found (fast to look up).
        still_there = {p["id"] for p in remaining}
        # 3. Give every original problem a status.
        for p in m["problems"]:
            if p["fix_type"] == "manual":
                # KAVACH did not fix it on purpose (e.g. SSH, no HTTPS).
                p["status"] = "Still there - needs a person"
            elif p["id"] in still_there:
                # The fix was tried, but the second scan still found it.
                p["status"] = "NOT fixed - still found"
                screen.bad(f"Port {p['port']} - {p['name']}: still found after the fix")
            else:
                # The second scan did not find it: the fix is PROVEN.
                p["status"] = "Fixed - checked again, gone"
                screen.good(f"Port {p['port']} - {p['name']}: fixed and checked")
        # 4. The score AFTER fixing, worked out from the problems that remain.
        m["score_after"] = checker.security_score(remaining)
        show_score("Security score before", m["score_before"])
        show_score("Security score after ", m["score_after"])


def wait_until_stopped(path):
    """Keep KAVACH running (the guard works in the background) until Ctrl+C."""
    screen.info("Press Ctrl+C to stop.")
    try:
        # Do nothing, forever, one second at a time. The background workers keep guarding.
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        # Ctrl+C makes Python raise "KeyboardInterrupt". We catch it and finish nicely.
        report.make_report()
        print()
        screen.good(f"Stopped. Final report: {path}")
        screen.info("Firewall rules stay on. To remove them: sudo python3 main.py undo")


# ---------------- KAVACH Main ----------------

def run_main():
    """KAVACH Main: all 5 steps for the whole network, then guard live."""
    print(f"\n{screen.BOLD}KAVACH MAIN - Scan, Find, Fix, Report and Guard{screen.END}")

    # Get ready: find our IP, trust it, set up the firewall chain, start the demo website.
    my_ip = scanner.find_my_ip()
    guard.trust(my_ip)                          # never block ourselves
    fixer.setup_firewall()
    try:
        website.start(config.WEBSITE_PORT)
        screen.info(f"Demo website running at http://{my_ip}:{config.WEBSITE_PORT}")
    except OSError:
        # Usually means another copy of KAVACH is already running.
        screen.bad(f"Port {config.WEBSITE_PORT} is already in use, so the demo website could not start.")
    # Give the website half a second to start before we scan it.
    time.sleep(0.5)
    started = now()

    screen.step(1, "FIND MACHINES AND SCAN PORTS")
    if config.SCAN_NETWORK:
        # Find every machine that is switched on in our /24 network.
        screen.info(f"Looking for machines on {network.network_of(my_ip)} ...")
        targets = network.find_machines(my_ip)
        screen.good(f"{len(targets)} machine(s) found: {', '.join(targets)}")
    else:
        # Only one target: ourselves ("auto") or the IP written in config.TARGET.
        targets = [my_ip if config.TARGET == "auto" else config.TARGET]
    machines = scan_machines(targets, my_ip)
    print(f"\n  {screen.BOLD}Comparing with the last scan ...{screen.END}")
    # Build {ip: [open port numbers]} for every machine, and compare it with
    # the last scan (changes.py). This is the change-alert idea from ASHVA.
    what_changed = changes.compare_with_last_scan({m["ip"]: [p["port"] for p in m["open_ports"]] for m in machines})

    screen.step(2, "FIND VULNERABILITIES")
    find_and_score(machines, my_ip)

    screen.step(3, "FIX VULNERABILITIES")
    fix_and_check(machines, my_ip)

    screen.step(4, "REPORT")
    # Save everything in results/scan.json, then build results/report.html.
    report.save_json("scan.json", {"started": started, "finished": now(), "my_ip": my_ip,
                                   "machines": machines, "changes": what_changed})
    path = report.make_report()
    screen.good(f"Report saved: {path}")

    screen.step(5, "LIVE GUARD")
    # Each of these starts in its own background worker, so they all run at once.
    guard.start()                   # port scan detector + auto-unblock timer
    screen.good("Watching for port scans, website attacks and password guessing.")
    traps = honeypot.start()        # the fake Telnet / RDP / VNC traps
    if traps:
        screen.good("Honeypot traps open on ports: " + ", ".join(traps))
    try:
        dashboard.start()           # the live page on 127.0.0.1:9090
        screen.good(f"Live dashboard: open http://127.0.0.1:{config.DASHBOARD_PORT} in Firefox on this machine")
    except OSError:
        screen.bad(f"Port {config.DASHBOARD_PORT} is in use, so the dashboard could not start.")
    try:
        receiver.start()            # the mailbox for agents, on port 9091
        screen.good(f"Listening for KAVACH Agents on port {config.RECEIVER_PORT}")
    except OSError:
        screen.bad(f"Port {config.RECEIVER_PORT} is in use, so agents cannot report.")
    screen.info(f"Attackers are blocked for {config.BLOCK_MINUTES} minutes, then let back in.")
    screen.info(f"Attack it from another computer, e.g. open http://{my_ip}:{config.WEBSITE_PORT}")
    wait_until_stopped(path)


# ---------------- KAVACH Agent ----------------

# The file where an agent remembers KAVACH Main's IP address.
AGENT_SETTINGS = os.path.join(config.BASE_FOLDER, "agent_settings.json")


def get_main_ip():
    """The first time an agent starts, ask for KAVACH Main's IP address and remember it."""
    # 1. Already saved? Use it.
    try:
        with open(AGENT_SETTINGS, encoding="utf-8") as file:
            return json.load(file)["main_ip"]
    except (OSError, ValueError, KeyError):
        pass
    # 2. Written in config.py? Use that.
    if config.MAIN_IP:
        return config.MAIN_IP
    # 3. Otherwise ask the person, until they type a real IP address.
    print("\n  First time setup")
    while True:
        answer = input("  Type the IP address of KAVACH Main (KAVACH Main shows it when it starts): ").strip()
        try:
            # ip_address() raises ValueError if the text is not a valid IP address.
            ipaddress.ip_address(answer)
            break       # valid: leave the loop
        except ValueError:
            print("  That is not an IP address. Example: 192.168.2.3")
    # Save it for next time.
    with open(AGENT_SETTINGS, "w", encoding="utf-8") as file:
        json.dump({"main_ip": answer}, file)
    print("  Saved. (To change it later, delete the file agent_settings.json)")
    return answer


def run_agent():
    """KAVACH Agent: the same steps for this PC only, reporting to KAVACH Main."""
    config.MAIN_IP = get_main_ip()
    my_ip = scanner.find_my_ip()
    print(f"\n{screen.BOLD}KAVACH AGENT on {my_ip} - reporting to KAVACH Main at {config.MAIN_IP}{screen.END}")

    guard.trust(my_ip)                          # never block ourselves
    guard.trust(config.MAIN_IP)                 # KAVACH Main's scans are allowed
    fixer.setup_firewall()
    started = now()

    # Steps 1 to 4 for THIS PC only (a list with just one IP: [my_ip]).
    screen.step(1, "SCAN THIS PC")
    machines = scan_machines([my_ip], my_ip)

    screen.step(2, "FIND VULNERABILITIES")
    find_and_score(machines, my_ip)

    screen.step(3, "FIX VULNERABILITIES")
    fix_and_check(machines, my_ip)

    screen.step(4, "REPORT (here and to KAVACH Main)")
    report.save_json("scan.json", {"started": started, "finished": now(), "my_ip": my_ip,
                                   "machines": machines, "changes": []})
    path = report.make_report()
    screen.good(f"Report saved here: {path}")

    screen.step(5, "LIVE GUARD")
    # These two lines change how guard.py behaves, WITHOUT changing guard.py:
    #   - attacks are labelled "caught by this PC (KAVACH Agent)",
    #   - every attack is SENT to KAVACH Main (which emails it), instead of emailed here.
    guard.ROLE = "this PC (KAVACH Agent)"
    guard.forward_to_main = lambda attack: agent.send_to_main("attack", my_ip, attack)
    guard.start()
    screen.good("Watching for port scans. Every attack is blocked here and sent to KAVACH Main.")
    traps = honeypot.start()
    if traps:
        screen.good("Honeypot traps open on ports: " + ", ".join(traps))
    # Send our scan to Main, then "I am alive" every 30 seconds (agent.py).
    # machines[0] is this PC's results (the only machine in the list).
    agent.start_heartbeat(my_ip, machines[0])
    screen.good("Sending the results, then 'I am alive' every 30 seconds, to KAVACH Main.")
    wait_until_stopped(path)


def is_admin():
    """True if KAVACH has admin rights (root on Linux, administrator on Windows)."""
    if windows.IS_WINDOWS:
        return windows.is_admin()
    # On Linux, the root user always has user id 0.
    return os.geteuid() == 0


def main():
    """The very first function that runs."""
    # Changing the firewall and watching packets needs admin rights.
    if not is_admin():
        if windows.IS_WINDOWS:
            print("Please start KAVACH by double-clicking 'Start KAVACH Agent.bat' (it asks for admin rights).")
        else:
            print("Please run with sudo:  sudo python3 main.py")
        # Stop the program. Exit code 1 means "stopped because of a problem".
        sys.exit(1)

    # sys.argv is the list of words typed: ["main.py", "agent"].
    # sys.argv[1] is the mode. If nothing was typed after main.py, use "main".
    mode = sys.argv[1] if len(sys.argv) > 1 else "main"
    if windows.IS_WINDOWS and mode not in ("agent", "undo"):
        print("On Windows, KAVACH runs as an agent. KAVACH Main runs on Kali Linux.")
        sys.exit(1)
    if mode == "undo":
        fixer.undo_all()
    elif mode == "agent":
        run_agent()
    else:
        run_main()


# This is true only when this file is started directly (python3 main.py),
# not when another file imports it. So main() runs only when you start KAVACH.
if __name__ == "__main__":
    main()
