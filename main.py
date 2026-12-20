import ipaddress
import json
import os
import sys
import time
from datetime import datetime

from kavach import agent
from kavach import changes
from kavach import checker
from kavach import config
from kavach import dashboard
from kavach import fixer
from kavach import guard
from kavach import honeypot
from kavach import network
from kavach import receiver
from kavach import report
from kavach import scanner
from kavach import screen
from kavach import website
from kavach import windows


def timestamp():
    """The current date and time as text, e.g. "2026-12-15 10:30:05"."""
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def show_score(label, score):
    """Print a score in colour: green for A/B, yellow for C/D, red for F."""
    colour = screen.GREEN if score[1] in "AB" else (screen.YELLOW if score[1] in "CD" else screen.RED)
    screen.info(f"{label}: {colour}{screen.BOLD}{score[0]}/100 (grade {score[1]}){screen.END}")


def scan_machines(targets, my_ip):
    """STEP 1: scan every target and return one entry per machine."""
    machines = []
    for ip in targets:
        who = "this machine" if ip == my_ip else "another machine"
        print(f"\n  {screen.BOLD}{ip} ({who}){screen.END} - checking {len(config.PORTS)} ports ...")
        open_ports = scanner.scan(ip)
        for item in open_ports:
            site = item["website"]
            what = f"WEBSITE {site['url']}  (server: {site['server'] or 'hidden'})" if site else item["banner"][:60]
            screen.info(f"Port {item['port']:<6} {item['service']:<12} {what}")
        screen.good(f"{len(open_ports)} open port(s)")
        machines.append({"ip": ip, "is_this_machine": ip == my_ip, "open_ports": open_ports})
    return machines


def find_and_score(machines, my_ip):
    """STEP 2: find the problems on each machine and give it a score."""
    for m in machines:
        print(f"\n  {screen.BOLD}{m['ip']}{screen.END}")
        m["problems"] = checker.find_vulnerabilities(m["ip"], m["open_ports"], my_ip)
        for p in m["problems"]:
            screen.risk(p["risk"], f"Port {p['port']} - {p['name']}  [{p['evidence']}]")
        if not m["problems"]:
            screen.good("No problems found")
        m["score_before"] = checker.security_score(m["problems"])
        show_score("Security score", m["score_before"])


def fix_and_check(machines, my_ip):
    """STEP 3: fix this machine, scan it again to prove the fixes worked, score it again."""
    for m in machines:
        if not m["is_this_machine"]:
            for p in m["problems"]:
                p["action"] = "Not this machine: written in the report for its owner to fix"
                p["status"] = "Owner must fix"
            m["score_after"] = m["score_before"]
            continue

        print(f"\n  {screen.BOLD}{m['ip']} (this machine): fixing automatically{screen.END}")
        fixer.fix_all(m["problems"])
        screen.info("")
        screen.info("Scanning this machine again to check the fixes really worked ...")
        remaining = checker.find_vulnerabilities(m["ip"], scanner.scan(m["ip"]), my_ip)
        if windows.IS_WINDOWS:
            # Windows never firewalls a PC's own connections, so check the rule instead
            remaining = [p for p in remaining
                         if not (p["fix_type"] == "close_port" and fixer.port_is_closed(p["port"]))]
        still_there = {p["id"] for p in remaining}
        for p in m["problems"]:
            if p["fix_type"] == "manual":
                p["status"] = "Still there - needs a person"
            elif p["id"] in still_there:
                p["status"] = "NOT fixed - still found"
                screen.bad(f"Port {p['port']} - {p['name']}: still found after the fix")
            else:
                p["status"] = "Fixed - checked again, gone"
                screen.good(f"Port {p['port']} - {p['name']}: fixed and checked")
        m["score_after"] = checker.security_score(remaining)
        show_score("Security score before", m["score_before"])
        show_score("Security score after ", m["score_after"])


def wait_until_stopped(path):
    """Keep KAVACH running (the guard works in the background) until Ctrl+C."""
    screen.info("Press Ctrl+C to stop.")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        report.make_report()
        print()
        screen.good(f"Stopped. Final report: {path}")
        screen.info("Firewall rules stay on. To remove them: sudo python3 main.py undo")


def run_main():
    """KAVACH Main: all 5 steps for the whole network, then guard live."""
    print(f"\n{screen.BOLD}KAVACH MAIN - Scan, Find, Fix, Report and Guard{screen.END}")

    my_ip = scanner.find_my_ip()
    guard.trust_ip(my_ip)
    fixer.setup_firewall()
    try:
        website.start(config.WEBSITE_PORT)
        screen.info(f"Demo website running at http://{my_ip}:{config.WEBSITE_PORT}")
    except OSError:
        screen.bad(f"Port {config.WEBSITE_PORT} is already in use, so the demo website could not start.")
    time.sleep(0.5)
    started = timestamp()

    screen.step(1, "FIND MACHINES AND SCAN PORTS")
    if config.SCAN_NETWORK:
        screen.info(f"Looking for machines on {network.network_of(my_ip)} ...")
        targets = network.find_machines(my_ip)
        screen.good(f"{len(targets)} machine(s) found: {', '.join(targets)}")
    else:
        targets = [my_ip if config.TARGET == "auto" else config.TARGET]
    machines = scan_machines(targets, my_ip)
    print(f"\n  {screen.BOLD}Comparing with the last scan ...{screen.END}")
    what_changed = changes.compare_with_last_scan({m["ip"]: [p["port"] for p in m["open_ports"]] for m in machines})

    screen.step(2, "FIND VULNERABILITIES")
    find_and_score(machines, my_ip)

    screen.step(3, "FIX VULNERABILITIES")
    fix_and_check(machines, my_ip)

    screen.step(4, "REPORT")
    report.save_json("scan.json", {"started": started, "finished": timestamp(), "my_ip": my_ip,
                                   "machines": machines, "changes": what_changed})
    path = report.make_report()
    screen.good(f"Report saved: {path}")

    screen.step(5, "LIVE GUARD")
    guard.start()
    screen.good("Watching for port scans, website attacks and password guessing.")
    traps = honeypot.start()
    if traps:
        screen.good("Honeypot traps open on ports: " + ", ".join(traps))
    try:
        dashboard.start()
        screen.good(f"Live dashboard: open http://127.0.0.1:{config.DASHBOARD_PORT} in Firefox on this machine")
    except OSError:
        screen.bad(f"Port {config.DASHBOARD_PORT} is in use, so the dashboard could not start.")
    try:
        receiver.start()
        screen.good(f"Listening for KAVACH Agents on port {config.RECEIVER_PORT}")
    except OSError:
        screen.bad(f"Port {config.RECEIVER_PORT} is in use, so agents cannot report.")
    screen.info(f"Attackers are blocked for {config.BLOCK_MINUTES} minutes, then let back in.")
    screen.info(f"Attack it from another computer, e.g. open http://{my_ip}:{config.WEBSITE_PORT}")
    wait_until_stopped(path)


AGENT_SETTINGS = os.path.join(config.BASE_FOLDER, "agent_settings.json")


def get_main_ip():
    """The first time an agent starts, ask for KAVACH Main's IP address and remember it."""
    try:
        with open(AGENT_SETTINGS, encoding="utf-8") as file:
            return json.load(file)["main_ip"]
    except (OSError, ValueError, KeyError):
        pass
    if config.MAIN_IP:
        return config.MAIN_IP
    print("\n  First time setup")
    while True:
        answer = input("  Type the IP address of KAVACH Main (KAVACH Main shows it when it starts): ").strip()
        try:
            ipaddress.ip_address(answer)
            break
        except ValueError:
            print("  That is not an IP address. Example: 192.168.2.3")
    with open(AGENT_SETTINGS, "w", encoding="utf-8") as file:
        json.dump({"main_ip": answer}, file)
    print("  Saved. (To change it later, delete the file agent_settings.json)")
    return answer


def run_agent():
    """KAVACH Agent: the same steps for this PC only, reporting to KAVACH Main."""
    config.MAIN_IP = get_main_ip()
    my_ip = scanner.find_my_ip()
    print(f"\n{screen.BOLD}KAVACH AGENT on {my_ip} - reporting to KAVACH Main at {config.MAIN_IP}{screen.END}")

    guard.trust_ip(my_ip)
    guard.trust_ip(config.MAIN_IP)
    fixer.setup_firewall()
    started = timestamp()

    screen.step(1, "SCAN THIS PC")
    machines = scan_machines([my_ip], my_ip)

    screen.step(2, "FIND VULNERABILITIES")
    find_and_score(machines, my_ip)

    screen.step(3, "FIX VULNERABILITIES")
    fix_and_check(machines, my_ip)

    screen.step(4, "REPORT (here and to KAVACH Main)")
    report.save_json("scan.json", {"started": started, "finished": timestamp(), "my_ip": my_ip,
                                   "machines": machines, "changes": []})
    path = report.make_report()
    screen.good(f"Report saved here: {path}")

    screen.step(5, "LIVE GUARD")
    guard.ROLE = "this PC (KAVACH Agent)"
    guard.forward_to_main = lambda attack: agent.send_to_main("attack", my_ip, attack)
    guard.start()
    screen.good("Watching for port scans. Every attack is blocked here and sent to KAVACH Main.")
    traps = honeypot.start()
    if traps:
        screen.good("Honeypot traps open on ports: " + ", ".join(traps))
    agent.start_heartbeat(my_ip, machines[0])
    screen.good("Sending the results, then 'I am alive' every 30 seconds, to KAVACH Main.")
    wait_until_stopped(path)


def is_admin():
    """True if KAVACH has admin rights (root on Linux, administrator on Windows)."""
    if windows.IS_WINDOWS:
        return windows.is_admin()
    return os.geteuid() == 0


def main():
    """The very first function that runs."""
    if not is_admin():
        if windows.IS_WINDOWS:
            print("Please start KAVACH by double-clicking 'Start KAVACH Agent.bat' (it asks for admin rights).")
        else:
            print("Please run with sudo:  sudo python3 main.py")
        sys.exit(1)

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


if __name__ == "__main__":
    main()
