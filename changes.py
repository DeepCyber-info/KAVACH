"""
changes.py - CHANGE ALERTS (the idea from ASHVA)
================================================

WHAT THIS FILE DOES
    Remembers which machines and ports were open in the last scan (baseline.json).
    Every new scan is compared with it. Something NEW, like a new machine or a
    newly opened port, can mean someone installed a service or a backdoor appeared,
    so KAVACH emails you about it.

EXAMPLE
    Last scan: 192.168.2.16 had ports [22]
    This scan: 192.168.2.16 has ports [22, 3306]
    -> "NEW open port on 192.168.2.16: port 3306"  (and an email is sent)

WORDS TO KNOW
    baseline : the saved "normal" picture of the network to compare against.
    set      : a group of values with no repeats. set(A) - set(B) gives
               everything in A that is not in B (called "set difference").

WHO USES THIS FILE
    main.py calls compare_with_last_scan() at the end of Step 1.
"""

import json   # to save and load the baseline file
import os     # to build the file path

import alert   # to send the email
import config  # for BASE_FOLDER
import screen  # coloured messages

# The baseline is saved next to the code (not inside "results"),
# so "undo" does not delete it and the next scan can still compare.
BASELINE_FILE = os.path.join(config.BASE_FOLDER, "baseline.json")


def compare_with_last_scan(now):
    """now = {ip: [open ports]}. Returns a list of changes (empty on the first scan).
    Then saves this scan as the new baseline for next time."""
    # Try to load the last scan. If the file does not exist yet (first run)
    # or is broken, "last" is None.
    try:
        with open(BASELINE_FILE, encoding="utf-8") as file:
            last = json.load(file)
    except (OSError, ValueError):
        last = None

    # The list of changes we find. Each change is one line of text.
    changes = []
    if last is None:
        screen.info("First scan: this scan is now the baseline to compare against next time.")
    else:
        # Look at every machine found NOW.
        for ip, ports in now.items():
            # A machine that was not there last time.
            if ip not in last:
                # ports or 'none' : if the list is empty, write "none".
                changes.append(f"NEW machine on the network: {ip} (open ports: {ports or 'none'})")
                continue   # go on to the next machine
            # Ports open now that were NOT open last time.
            for port in sorted(set(ports) - set(last[ip])):
                changes.append(f"NEW open port on {ip}: port {port}")
            # Ports open last time that are NOT open now.
            for port in sorted(set(last[ip]) - set(ports)):
                changes.append(f"Port closed on {ip}: port {port}")
        # Machines that were there last time but are missing now.
        for ip in last:
            if ip not in now:
                changes.append(f"Machine gone: {ip} was not found this time")

    # Save this scan as the new baseline (indent=2 makes the file easy to read).
    with open(BASELINE_FILE, "w", encoding="utf-8") as file:
        json.dump(now, file, indent=2)

    # Print every change: NEW things as yellow warnings, others as normal lines.
    # (screen.warn if ... else screen.info) picks which function to call.
    for change in changes:
        (screen.warn if change.startswith("NEW") else screen.info)(change)
    if last is not None and not changes:
        screen.good("Nothing changed since the last scan.")

    # Email only about NEW things, because those are the risky ones.
    # (A closed port is good news, so it is only shown on screen.)
    new_things = [c for c in changes if c.startswith("NEW")]
    if new_things:
        # "\n- ".join(...) puts each change on its own line with a dash in front.
        alert.send_email("KAVACH: something new appeared on your network",
                         "These things are new since the last scan:\n\n- " + "\n- ".join(new_things))
    return changes
