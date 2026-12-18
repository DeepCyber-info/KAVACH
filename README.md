# KAVACH

KAVACH ("armour") is a simple Python security tool for Kali.
Nmap, Nessus and OpenVAS only **find** problems. KAVACH **finds, fixes, proves the fix and guards live**.

| Step | What it does | Files |
|---|---|---|
| 1. Find machines and scan ports | Finds every machine on the network, scans its ports, and compares with the last scan (change alerts) | `network.py`, `scanner.py`, `changes.py` |
| 2. Find vulnerabilities + score | Rules, proof checks (SQL injection, XSS, anonymous FTP, Redis with no password) and a score out of 100 | `checker.py` |
| 3. Fix | Fixes this machine automatically, then scans again to prove each fix worked (score before and after) | `fixer.py` |
| 4. Report | `results/report.html` | `report.py` |
| 5. Live guard | Catches port scans, website attacks, password guessing and honeypot visitors, fingerprints the attacker, blocks them for 30 minutes and emails you. Live dashboard at http://127.0.0.1:9090 | `guard.py`, `honeypot.py`, `dashboard.py`, `alert.py` |

| Main + Agents | Each employee PC (Linux or Windows) runs a KAVACH Agent that scans, fixes and guards that PC and sends everything to KAVACH Main. Messages are sealed with a secret key (HMAC). Main raises an alert if an agent goes quiet. | `agent.py`, `receiver.py`, `seal.py` |

Other files:
- `main.py` runs everything (start here)
- `website.py` is the demo website. It has security holes on purpose.
- `config.py` holds all the settings
- `screen.py` prints coloured text
- `windows.py` holds the Windows versions of the Linux-only parts
- `Start KAVACH Agent.bat` and `Undo KAVACH.bat` are the double-click files for Windows

It uses only Python's built-in modules, so there is nothing to install.

## Run it (on the defender Kali)

```
cd KAVACH
sudo python3 main.py
```
- Report: `results/report.html`
- Live dashboard: open `http://127.0.0.1:9090` in Firefox on the same Kali
- Stop: `Ctrl+C`
- Reset the demo (removes firewall rules, unblocks everyone): `sudo python3 main.py undo`

## Run an agent on a Windows 10/11 PC

1. Install Python from python.org and tick **"Add python.exe to PATH"** on the first screen.
2. Copy the same KAVACH folder to the PC.
3. Double-click **Start KAVACH Agent.bat**, then click **Yes** when Windows asks for admin rights.
4. The first time, type KAVACH Main's IP address. The agent remembers it.
5. If Windows asks "Allow access?" for Python, click **Allow**.

To reset: double-click **Undo KAVACH.bat**.
On Windows, KAVACH uses Windows Firewall (`netsh`) and reads Windows Firewall's log to catch port scans (see `windows.py`).

## Run an agent on a Linux PC

1. Copy the same KAVACH folder to the PC.
2. Run: `sudo python3 main.py agent` and type KAVACH Main's IP the first time.

`AGENT_KEY` in `config.py` must be the same on Main and every agent.

## Show live attacks (from Kali-Attacker)

- **Port scan:** `nmap DEFENDER-IP` (caught as a scan that looks like `nmap -sS`)
- **Honeypot:** `nc DEFENDER-IP 23`, then type any username
- **SQL injection:** open `http://DEFENDER-IP:8080/login` in the browser and type `admin' --` as the username
- **XSS:** search for `<script>alert(1)</script>`
- **Password guessing:** enter a wrong password 5 times

Only scan networks you own or have permission to test.
