import ftplib
import socket
import urllib.parse

# . = this folder
from . import config
from . import scanner

RISKY_PORTS = {
    21: ("FTP", "High", "FTP sends usernames and passwords as plain text, so anyone on the network can read them."),
    23: ("Telnet", "High", "Telnet sends everything, including passwords, as plain text."),
    111: ("RPCbind", "Medium", "It tells attackers which other services are running."),
    139: ("NetBIOS (old Windows sharing)", "High", "Old Windows file sharing that attackers often target."),
    445: ("SMB (Windows file sharing)", "High", "Often attacked, for example by EternalBlue / WannaCry."),
    512: ("rexec", "High", "Old remote command service with no encryption."),
    513: ("rlogin", "High", "Old remote login with no encryption."),
    514: ("rsh", "High", "Old remote shell with no encryption."),
    1099: ("Java RMI", "High", "Java RMI can let attackers load and run their own code."),
    1433: ("Microsoft SQL Server", "Medium", "A database should not be reachable from the whole network."),
    1521: ("Oracle database", "Medium", "A database should not be reachable from the whole network."),
    1524: ("Port 1524 (ingreslock)", "High", "This port is well known for backdoor shells on hacked machines."),
    2049: ("NFS (shared folders)", "Medium", "Shared folders may be readable by anyone on the network."),
    2121: ("FTP (second port)", "High", "FTP sends usernames and passwords as plain text."),
    3306: ("MySQL database", "Medium", "A database should not be reachable from the whole network."),
    3389: ("Remote Desktop (RDP)", "Medium", "Attackers try to guess passwords on it."),
    3632: ("distcc", "High", "An old distcc service lets anyone on the network run commands (CVE-2004-2687)."),
    5432: ("PostgreSQL database", "Medium", "A database should not be reachable from the whole network."),
    5900: ("VNC remote screen", "High", "Remote control of the screen, often with a weak or no password."),
    6000: ("X11 display", "Medium", "Others on the network may be able to see or control the screen."),
    6379: ("Redis", "High", "Often has no password, so anyone can read or change its data."),
    6667: ("IRC chat server", "Medium", "Old IRC servers have known holes (one version has a backdoor)."),
    8787: ("Ruby DRb", "High", "Ruby DRb can let anyone on the network run code."),
    9200: ("Elasticsearch", "High", "Often has no password, so anyone can read its data."),
    27017: ("MongoDB", "High", "Often has no password, so anyone can read its data."),
}

KNOWN_BAD_VERSIONS = {
    "vsFTPd 2.3.4": ("CVE-2011-2523", "High", "This version has a hidden backdoor that gives attackers a root shell."),
    "Unreal3.2.8.1": ("CVE-2010-2075", "High", "This UnrealIRCd version has a hidden backdoor."),
    "Apache/2.4.49": ("CVE-2021-41773", "High", "Attackers can read files outside the website and may run commands."),
    "Apache/2.4.50": ("CVE-2021-42013", "High", "Attackers can read files outside the website and may run commands."),
    "Microsoft-IIS/6.0": ("CVE-2017-7269", "High", "A buffer overflow lets attackers run their own code on the server."),
    "SSH-1.": ("Old SSH version 1", "High", "SSH version 1 has known weaknesses."),
    "Apache/2.2.": ("Apache 2.2 is out of date", "Medium", "Apache 2.2 stopped getting security updates in 2017."),
    "OpenSSH_4.": ("Very old OpenSSH 4", "Medium", "OpenSSH 4 is from around 2007 and has known holes."),
    "PHP/5.": ("PHP 5 is out of date", "Medium", "PHP 5 no longer gets security updates."),
}

SECURITY_HEADERS = ["X-Frame-Options", "X-Content-Type-Options", "Content-Security-Policy"]


def new_problem(port, name, risk, why, evidence, fix_type, fix_value, how_to_fix):
    """Put one problem's details together in one place."""
    return {
        "id": f"{port}:{name}",
        "port": port,
        "name": name,
        "risk": risk,
        "why": why,
        "evidence": evidence,
        "fix_type": fix_type,
        "fix_value": fix_value,
        "how_to_fix": how_to_fix,
    }


def security_score(problems):
    """Start at 100 and take points away for each problem. Returns (score, grade)."""
    score = max(0, 100 - sum(config.SCORE_PENALTY[p["risk"]] for p in problems))
    if score >= 90:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 60:
        grade = "C"
    elif score >= 40:
        grade = "D"
    else:
        grade = "F"
    return score, grade


def fetch_page(url, form=None):
    """Download a page (or send a form). Returns the page text, or None if it failed."""
    try:
        data = urllib.parse.urlencode(form).encode() if form else None
        with scanner.open_url(url, data=data, timeout=5) as page:
            return page.read().decode(errors="ignore")
    except Exception:
        return None


def test_sql_injection(base_url):
    """Try to log in as admin WITHOUT the password, using an SQL trick.
    If it works, the login form is open to SQL injection."""
    login_page = fetch_page(base_url + "login")
    if not login_page or 'name="username"' not in login_page or 'name="password"' not in login_page:
        return False
    normal = fetch_page(base_url + "login", {"username": "kavach_test_user", "password": "wrong"})
    trick = fetch_page(base_url + "login", {"username": "admin' --", "password": "wrong"})
    return bool(trick and normal and "welcome" in trick.lower() and "welcome" not in normal.lower())


def test_xss(base_url):
    """Send a harmless script to the search page. If the page shows it back
    exactly as we sent it, a real attacker could run code in visitors' browsers."""
    test_script = "<script>alert('KAVACH')</script>"
    page = fetch_page(base_url + "search?q=" + urllib.parse.quote(test_script))
    return bool(page and test_script in page)


def test_anonymous_ftp(ip, port):
    """Try to log in to FTP as 'anonymous', which needs no password."""
    try:
        ftp = ftplib.FTP()
        ftp.connect(ip, port, timeout=5)
        ftp.login("anonymous", "kavach@test.local")
        ftp.quit()
        return True
    except Exception:
        return False


def test_redis_no_password(ip, port):
    """Send Redis the harmless command PING. If it answers PONG, it has no password."""
    try:
        with socket.create_connection((ip, port), timeout=3) as s:
            s.sendall(b"PING\r\n")
            return s.recv(100).startswith(b"+PONG")
    except OSError:
        return False


def check_website(port, site, is_our_website):
    """Run all the website checks on one website."""
    problems = []
    base_url = site["url"]

    def fix_or_manual(setting):
        """Which fix to use for a website problem."""
        return ("website_setting", setting) if is_our_website else ("manual", None)

    if base_url.startswith("http://"):
        problems.append(new_problem(
            port, "No HTTPS (no encryption)", "Medium",
            "Anything typed into the website, like passwords, travels as plain text.",
            "Seen in reply", "manual", None,
            "Turn on HTTPS with a certificate (for example a free one from Let's Encrypt)."))

    if test_sql_injection(base_url):
        fix_type, fix_value = fix_or_manual("safe_login")
        problems.append(new_problem(
            port, "SQL injection in login form", "High",
            "We logged in as admin without the password by typing  admin' --  as the username.",
            "Confirmed by test", fix_type, fix_value,
            "Use parameterised queries, so user input is never run as SQL."))

    if test_xss(base_url):
        fix_type, fix_value = fix_or_manual("safe_search")
        problems.append(new_problem(
            port, "Cross-site scripting (XSS) in search", "High",
            "The search page shows our test script back without cleaning it, so attackers could run code in visitors' browsers.",
            "Confirmed by test", fix_type, fix_value,
            "Escape (clean) user input before showing it on the page."))

    server = site["server"]
    if any(character.isdigit() for character in server):
        fix_type, fix_value = fix_or_manual("hide_version")
        problems.append(new_problem(
            port, "Server version is shown", "Low",
            f"The website says it is '{server}'. This tells attackers exactly which software to attack.",
            "Seen in reply", fix_type, fix_value,
            "Hide the version in the web server settings (for example 'ServerTokens Prod' in Apache)."))

    missing = [h for h in SECURITY_HEADERS if h.lower() not in site["headers"]]
    if missing:
        fix_type, fix_value = fix_or_manual("security_headers")
        problems.append(new_problem(
            port, "Missing security headers", "Low",
            "Missing: " + ", ".join(missing) + ". These headers protect visitors from tricks like clickjacking and XSS.",
            "Seen in reply", fix_type, fix_value, "Add these headers in the web server settings."))

    if "Index of /" in site["body"] or "Directory listing for" in site["body"]:
        problems.append(new_problem(
            port, "Directory listing is on", "Medium",
            "Anyone can see the list of all files on the website.",
            "Seen in reply", "manual", None, "Turn off directory listing in the web server settings."))

    return problems


def find_vulnerabilities(target_ip, open_ports, my_ip):
    """Check every open port against the rules. Returns a list of problems."""
    problems = []
    is_this_machine = (target_ip == my_ip)
    close_or_manual = "close_port" if is_this_machine else "manual"

    for item in open_ports:
        port = item["port"]
        site = item["website"]
        banner = item["banner"]

        if banner.startswith("KAVACH-TRAP"):
            continue
        if site:
            is_our_website = is_this_machine and port == config.WEBSITE_PORT
            problems += check_website(port, site, is_our_website)
        elif port in RISKY_PORTS:
            name, risk, why = RISKY_PORTS[port]
            problems.append(new_problem(
                port, f"{name} is open", risk, why, "Port is open", close_or_manual, port,
                f"Stop the {name} service if you don't need it, or block port {port} in the firewall."))
        elif port == 22:
            problems.append(new_problem(
                port, "SSH remote login is open", "Low",
                "SSH is safe only with strong passwords or keys. Attackers often try to guess SSH passwords.",
                "Port is open", "manual", None, "Use SSH keys, turn off root login, and use strong passwords."))
        else:
            problems.append(new_problem(
                port, f"Open port ({item['service']})", "Low",
                f"Port {port} is open. Every open port is a way in, so it should only be open if it is needed.",
                "Port is open", "manual", None, "Check what is using this port and close it if you don't need it."))

        if "ftp" in banner.lower() or port in (21, 2121):
            if test_anonymous_ftp(target_ip, port):
                problems.append(new_problem(
                    port, "Anonymous FTP login works", "High",
                    "We logged in to FTP as 'anonymous' with no password, so anyone can.",
                    "Confirmed by test", close_or_manual, port, "Turn off anonymous login in the FTP settings."))
        if port == 6379 and test_redis_no_password(target_ip, port):
            problems.append(new_problem(
                port, "Redis has no password", "High",
                "Redis answered our PING without asking for a password, so anyone can read or change its data.",
                "Confirmed by test", close_or_manual, port, "Set a password with 'requirepass' in the Redis settings."))
        if "root@" in banner and banner.rstrip().endswith("#"):
            problems.append(new_problem(
                port, "Open root shell with no password", "High",
                f"This port gives a root command prompt to anyone who connects ('{banner[:40]}').",
                "Confirmed by test", close_or_manual, port, "Find and remove the backdoor; rebuild the machine if needed."))

        text = banner
        if site:
            text += " " + site["server"] + " " + site["headers"].get("x-powered-by", "")
        for version, (hole, risk, why) in KNOWN_BAD_VERSIONS.items():
            if version.lower() in text.lower():
                fix_type = close_or_manual if not site and port != 22 else "manual"
                problems.append(new_problem(
                    port, f"Known vulnerable version: {version} ({hole})", risk, why,
                    "Version in banner", fix_type, port,
                    f"Update {version.split('/')[0].split('_')[0].strip()} to the latest version."))

    order = {"High": 0, "Medium": 1, "Low": 2}
    problems.sort(key=lambda p: (order[p["risk"]], p["port"]))
    return problems
