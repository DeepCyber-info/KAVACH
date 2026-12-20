import html
import json
import os

# . = this folder
from . import config


def save_json(name, data):
    os.makedirs(config.RESULTS_FOLDER, exist_ok=True)
    with open(os.path.join(config.RESULTS_FOLDER, name), "w", encoding="utf-8") as file:
        json.dump(data, file, indent=2)


def load_json(name, default):
    try:
        with open(os.path.join(config.RESULTS_FOLDER, name), encoding="utf-8") as file:
            return json.load(file)
    except (OSError, ValueError):
        return default


def e(text):
    """Make text safe to put inside the HTML page."""
    return html.escape(str(text))


STYLE = """<style>
body{font-family:Arial,sans-serif;margin:32px auto;max-width:1050px;padding:0 16px;color:#1d1d1f}
h1{margin-bottom:4px} .sub{color:#666;margin-top:0} h3{margin-bottom:6px}
.cards{display:flex;gap:12px;flex-wrap:wrap;margin:20px 0}
.card{border:1px solid #ddd;border-radius:8px;padding:12px 16px;min-width:120px}
.card b{font-size:26px;display:block}
table{border-collapse:collapse;width:100%;margin:8px 0 24px}
th,td{border:1px solid #ddd;padding:7px;text-align:left;vertical-align:top;font-size:13px}
th{background:#f3f3f5} small{color:#555}
.risk{padding:2px 8px;border-radius:10px;color:#fff;font-size:12px;font-weight:bold}
.High{background:#c62828} .Medium{background:#e08a00} .Low{background:#1e6fd9}
.ok{color:#0a7d32;font-weight:bold} .bad{color:#c62828;font-weight:bold} .todo{color:#e08a00;font-weight:bold}
.grade{font-size:22px;font-weight:bold} .live{background:#c62828;color:#fff;padding:3px 10px;border-radius:10px;font-size:14px}
.machine{border:1px solid #ddd;border-radius:8px;padding:4px 16px 8px;margin-bottom:20px}
</style>"""


def grade_colour(grade):
    """The colour for a grade: green for A, lighter green B, orange C/D, red F."""
    return {"A": "#0a7d32", "B": "#5a9e1b", "C": "#e08a00", "D": "#e05a00"}.get(grade, "#c62828")


def machine_section(m):
    """The open ports and problems of one machine."""
    if m.get("is_agent"):
        who = "PC protected by a KAVACH Agent"
    elif m["is_this_machine"]:
        who = "this machine (KAVACH Main)"
    else:
        who = "another machine on the network (owner must fix)"
    before, after = m["score_before"], m["score_after"]

    port_rows = ""
    for item in m["open_ports"]:
        site = item.get("website")
        what = f"Website: {site['url']} (server: {site['server'] or 'hidden'})" if site else item.get("banner", "")
        port_rows += f"<tr><td>{item['port']}</td><td>{e(item['service'])}</td><td>{e(what)}</td></tr>"
    if not port_rows:
        port_rows = "<tr><td colspan='3'>No open ports found.</td></tr>"

    problem_rows = ""
    for p in m["problems"]:
        status = p.get("status", "")
        status_class = "ok" if status.startswith("Fixed") else ("todo" if p["fix_type"] == "manual" else "bad")
        problem_rows += (
            f"<tr><td><span class='risk {p['risk']}'>{p['risk']}</span></td><td>{p['port']}</td>"
            f"<td><b>{e(p['name'])}</b><br><small>{e(p['why'])}</small></td>"
            f"<td>{e(p['evidence'])}</td>"
            f"<td>{e(p.get('action', ''))}<br><small>How to fix for good: {e(p['how_to_fix'])}</small></td>"
            f"<td class='{status_class}'>{e(status)}</td></tr>")
    if not problem_rows:
        problem_rows = "<tr><td colspan='6'>No problems found.</td></tr>"

    return f"""<div class="machine">
<h3>{e(m['ip'])} &nbsp;<small>{who}</small></h3>
<p>Security score: <span class="grade" style="color:{grade_colour(before[1])}">{before[0]}/100 ({before[1]})</span>
 before fixing &nbsp;&rarr;&nbsp;
<span class="grade" style="color:{grade_colour(after[1])}">{after[0]}/100 ({after[1]})</span> after fixing</p>
<table><tr><th>Port</th><th>Service</th><th>What answered</th></tr>{port_rows}</table>
<table><tr><th>Risk</th><th>Port</th><th>Problem</th><th>How we know</th><th>What KAVACH did</th><th>Checked again</th></tr>
{problem_rows}</table></div>"""


def build_html(live=False, blocked=None):
    """Build the whole page. live=True adds auto-refresh and the 'blocked now' list (dashboard)."""
    scan = load_json("scan.json", {})
    attacks = load_json("attacks.json", [])
    agents = load_json("agents.json", {})
    machines = list(scan.get("machines", []))
    for ip, info in agents.items():
        if "machine" in info:
            agent_machine = dict(info["machine"], ip=ip, is_this_machine=False, is_agent=True)
            machines = [m for m in machines if m["ip"] != ip] + [agent_machine]
    changes = scan.get("changes", [])
    problems = [p for m in machines for p in m["problems"]]

    fixed = sum(p.get("status", "").startswith("Fixed") for p in problems)
    counts = {level: sum(p["risk"] == level for p in problems) for level in ("High", "Medium", "Low")}

    score_rows = ""
    for m in machines:
        b, a = m["score_before"], m["score_after"]
        if m.get("is_agent"):
            who = "PC with KAVACH Agent"
        elif m["is_this_machine"]:
            who = "KAVACH Main (this machine)"
        else:
            who = "other machine (owner must fix)"
        score_rows += (f"<tr><td>{e(m['ip'])}</td><td>{who}</td><td>{len(m['open_ports'])}</td><td>{len(m['problems'])}</td>"
                       f"<td style='color:{grade_colour(b[1])}'><b>{b[0]}/100 ({b[1]})</b></td>"
                       f"<td style='color:{grade_colour(a[1])}'><b>{a[0]}/100 ({a[1]})</b></td></tr>")

    change_items = "".join(f"<li class='{'bad' if c.startswith('NEW') else ''}'>{e(c)}</li>" for c in changes)
    if not change_items:
        change_items = "<li>No changes (or this was the first scan).</li>"

    attack_rows = ""
    for a in reversed(attacks):
        attack_rows += (f"<tr><td>{e(a['time'])}</td><td>{e(a.get('seen_by', 'KAVACH Main'))}</td>"
                        f"<td>{e(a['ip'])}</td><td><b>{e(a['type'])}</b></td>"
                        f"<td><small>{e(a['detail'])}</small></td><td><small>{e(a.get('fingerprint', ''))}</small></td>"
                        f"<td class='ok'>{e(a['action'])}</td></tr>")
    if not attack_rows:
        attack_rows = "<tr><td colspan='7'>No attacks caught yet.</td></tr>"

    blocked_part = ""
    if live:
        rows = "".join(
            f"<tr><td>{e(ip)}</td><td>{minutes} min left</td><td><form method='POST' action='/unblock'>"
            f"<input type='hidden' name='ip' value='{e(ip)}'><button>Unblock</button></form></td></tr>"
            for ip, minutes in (blocked or []))
        rows = rows or "<tr><td colspan='3'>Nobody is blocked right now.</td></tr>"
        blocked_part = f"<h2>Blocked right now</h2><table><tr><th>IP</th><th>Time left</th><th></th></tr>{rows}</table>"

    agents_part = ""
    if agents:
        rows = ""
        for ip, info in agents.items():
            status = "<span class='ok'>Online</span>" if info.get("online") else "<span class='bad'>OFFLINE</span>"
            score = ""
            if "machine" in info:
                b, a = info["machine"]["score_before"], info["machine"]["score_after"]
                score = f"{b[0]} &rarr; {a[0]}/100"
            rows += f"<tr><td>{e(ip)}</td><td>{status}</td><td>{e(info.get('last_seen_text', '-'))}</td><td>{score}</td></tr>"
        agents_part = (f"<h2>KAVACH Agents</h2><table><tr><th>PC</th><th>Status</th><th>Last message</th>"
                       f"<th>Score before &rarr; after</th></tr>{rows}</table>")

    refresh = '<meta http-equiv="refresh" content="3">' if live else ""
    title = "KAVACH Live Dashboard <span class='live'>LIVE</span>" if live else "KAVACH Security Report"
    machine_parts = "".join(machine_section(m) for m in machines)

    return f"""<!DOCTYPE html>
<html><head><meta charset="utf-8">{refresh}<title>KAVACH</title>{STYLE}</head><body>
<h1>{title}</h1>
<p class="sub">Scan started: {e(scan.get('started', '-'))} &nbsp;|&nbsp; Scan finished: {e(scan.get('finished', '-'))}</p>

<div class="cards">
  <div class="card"><b>{len(machines)}</b>Machines scanned</div>
  <div class="card"><b>{len(problems)}</b>Problems found</div>
  <div class="card"><b style="color:#c62828">{counts['High']}</b>High risk</div>
  <div class="card"><b style="color:#e08a00">{counts['Medium']}</b>Medium risk</div>
  <div class="card"><b style="color:#1e6fd9">{counts['Low']}</b>Low risk</div>
  <div class="card"><b style="color:#0a7d32">{fixed}</b>Fixed automatically</div>
  <div class="card"><b style="color:#c62828">{len(attacks)}</b>Attacks caught</div>
</div>
{blocked_part}
{agents_part}
<h2>1. Live attacks caught (Step 5)</h2>
<table><tr><th>Time</th><th>Caught by</th><th>Attacker IP</th><th>Attack</th><th>Details</th><th>Who is the attacker</th><th>Action</th></tr>{attack_rows}</table>

<h2>2. Security score (Steps 2 and 3)</h2>
<table><tr><th>Machine</th><th>Type</th><th>Open ports</th><th>Problems</th><th>Score before</th><th>Score after</th></tr>{score_rows}</table>

<h2>3. Changes since the last scan</h2>
<ul>{change_items}</ul>

<h2>4. Every machine: open ports and problems (Steps 1, 2 and 3)</h2>
<p>After fixing, KAVACH scanned again to check that each fix really worked.</p>
{machine_parts}

<p><small>Only scan machines you own or have written permission to test.
Firewall rules added by KAVACH are removed by a reboot or by: sudo python3 main.py undo</small></p>
</body></html>"""


def make_report():
    """Build the page and save it as results/report.html. Returns the file's path."""
    os.makedirs(config.RESULTS_FOLDER, exist_ok=True)
    path = os.path.join(config.RESULTS_FOLDER, "report.html")
    with open(path, "w", encoding="utf-8") as file:
        file.write(build_html())
    return path
