# KAVACH

KAVACH is a (kali/windows) python package which does a little more than scan. Having identified a set of vulnerabilities using, e.g. nmap, it will attempt to mitigate these, re-scan and determine the improvement in the vulnerability 'score'. It will then continue to monitor the environment in real-time for security-related events (such as port scans etc) and attempted 'exploits' (e.g. Password guessing).

## How it works

1. **Network scanning** (`network.py`, `scanner.py` and `changes.py`) will identify hosts and the changes in their port(s) over time.
2. **Vulnerability checking** will apply a range of rules (e.g. To identify SQL injection attacks, unencrypted redis etc.) and assign a score (out of 100) to the environment in `checker.py`.
3. **Mitigation** of identified issues is performed in `fixer.py` and again the environment is re-scanned to verify that the changes have taken effect.
4. **Report:** a final report is generated in `results/report.html` by `report.py`.
5. **Guard:** the guard side runs in `guard.py` and related files to catch attacks then blocks for thirty minutes and emails while the dashboard shows at that local address. A dashboard is also available (on the local machine!) to view this information.
6. **Agents:** 'Agent' modules will run on each of the machines in the environment and report back to the 'main' module (using hmac signed communications) so the main module is aware if an agent becomes unresponsive.

## Layout

All code is written in standard python and requires no additional packages. `main.py` is the entry point, and all the other code files sit next to it in this one folder (including a sample 'vulnerable' site in `website.py`, configuration in `config.py` and screen output in `screen.py`). The relevant test code and writeup are in separate folders (`tests` and `docs`).

```
main.py     entry point
*.py        scanner, checker, fixer, guard, agent, demo site, config (all in this folder)
tests/      test code
docs/       writeup
```

## Running it

On your (defender) kali box run as sudo and then either view the html report or the (firefox) dashboard. To return the environment to its original state run undo which will remove the firewall changes.

```
sudo python3 main.py
sudo python3 main.py undo
```

- Report: `results/report.html`
- Dashboard: `http://127.0.0.1:9090`

## Running an agent

On windows the agent(s) require that python is installed and in the path, and that you run the bat file once as admin, passing the 'main' ip address. On linux you simply run the main file in 'agent' mode (having copied the appropriate folder to the target machine).

```
sudo python3 main.py agent
```

You will need to ensure that the key in your configuration matches across all machines or the communications will fail.

## Notes

Several of the attacks listed above will be picked up (nmap scans, repeated bad logins etc) and the honeypot on 23 is effectively neutralized. Probably the most significant feature is the real-time monitoring but you may well overlook the benefit of the automatic mitigation in simply viewing the reports.

## Trying the attacks (from the attacker machine)

- **Port scan:** `nmap DEFENDER-IP`
- **Honeypot:** `nc DEFENDER-IP 23`, then type any username
- **SQL injection:** open `http://DEFENDER-IP:8080/login` and type `admin' --` as the username
- **XSS:** search for `<script>alert(1)</script>`
- **Password guessing:** enter a wrong password 5 times

Only scan networks you own or have permission to test.
