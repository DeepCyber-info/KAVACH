import json 
import os # to handle file paths and directories

# . = this folder
from . import alert
from . import config
from . import screen

BASELINE_FILE = os.path.join(config.BASE_FOLDER, "baseline.json") #PATH TO THE BASELINE FILE


def compare_with_last_scan(now):
    """now = {ip: [open ports]}. Returns a list of changes (empty on the first scan).
    Then saves this scan as the new baseline for next time."""
    try:
        with open(BASELINE_FILE, encoding="utf-8") as file:
            last = json.load(file) #cONVERT THE JSON DATA FROM THE BASELINE FILE INTO A PYTHON DICTIONARY
    except (OSError, ValueError):
        last = None

    changes = []
    if last is None:
        screen.info("First scan: this scan is now the baseline to compare against next time.")
    else:
        for ip, ports in now.items():
            if ip not in last:
                changes.append(f"NEW machine on the network: {ip} (open ports: {ports or 'none'})")
                continue
            for port in sorted(set(ports) - set(last[ip])): #FIND NEWLY OPENED PORTS
                changes.append(f"NEW open port on {ip}: port {port}") #ADD THE CHANGE TO THE LIST
            for port in sorted(set(last[ip]) - set(ports)): #FIND CLOSED PORTS
                changes.append(f"Port closed on {ip}: port {port}") #ADD THE CHANGE TO THE LIST
        for ip in last: #CHECK FOR MACHINES THAT WERE PRESENT IN THE LAST SCAN BUT NOT IN THE CURRENT SCAN
            if ip not in now: #
                changes.append(f"Machine gone: {ip} was not found this time")

    with open(BASELINE_FILE, "w", encoding="utf-8") as file:
        json.dump(now, file, indent=2)  #write in proper format as we can easily read it later

    for change in changes: #warn new machine or new port, info for closed port or gone machine
        (screen.warn if change.startswith("NEW") else screen.info)(change) 
    if last is not None and not changes: 
        screen.good("Nothing changed since the last scan.")

    new_things = [c for c in changes if c.startswith("NEW")]
    if new_things:
        alert.send_email("KAVACH: something new appeared on your network",
                         "These things are new since the last scan:\n\n- " + "\n- ".join(new_things))
    return changes
