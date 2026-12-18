"""
checker.py - STEP 2: FIND VULNERABILITIES (and give each machine a security score)
==================================================================================

WHAT THIS FILE DOES
    Looks at what the scan found and uses simple rules to decide what is dangerous.
    Where it can, it also PROVES the problem with a safe test instead of guessing:
      - website: tries SQL injection and XSS
      - FTP:     tries to log in as "anonymous" with no password
      - Redis:   asks it a question without a password
    None of these tests guess passwords or change anything on the target.

    Every problem gets:
      evidence  -> how we know: "Confirmed by test", "Seen in reply", "Version in banner" or "Port is open"
      fix type  -> close_port      : the fixer closes the port with a firewall rule
                   website_setting : the fixer switches on a security setting in the demo website
                   manual          : a person has to fix it; the report says how

THE THREE RULES
    RULE 1: risky services (25 ports: 16 High, 9 Medium)
    RULE 2: famous bad software versions (9, five of them with CVE numbers)
    RULE 3: website safety headers (3 headers)

THE SCORE
    Start at 100. High = -20, Medium = -10, Low = -5. Never below 0.
    A = 90 or more, B = 75+, C = 60+, D = 40+, F = below 40.

WORDS TO KNOW
    CVE  : a public ID number for a known security hole, e.g. CVE-2011-2523.
    SQL injection : typing database code into a form so the website runs it.
    XSS (cross-site scripting) : getting a website to show an attacker's script,
                    which then runs in other visitors' browsers.

WHO USES THIS FILE
    main.py calls find_vulnerabilities() and security_score() in Steps 2 and 3.
"""

import ftplib         # Python's built-in FTP client (for the anonymous login test)
import socket         # network connections (for the Redis test)
import urllib.parse   # builds web form data and safe web addresses

import config    # SCORE_PENALTY and WEBSITE_PORT
import scanner   # open_url() to visit web pages

# RULE 1: services that are risky to leave open to the network.
#   port: (service name, risk, why it is dangerous)
# This is a dictionary: the port number is the key, and the value is a
# group of three things in brackets (called a "tuple").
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

# RULE 2: software versions with famous security holes (found in the banner or headers).
#   text to look for: (name of the hole, risk, why it is dangerous)
# Example: if a banner says "220 (vsFTPd 2.3.4)", the text "vsFTPd 2.3.4" is found.
# Weak point to admit: some Linux systems fix holes without changing the
# version number ("backporting"), which can give a false alarm.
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

# RULE 3: headers a website should send to protect its visitors.
#   X-Frame-Options         : stops other sites showing this page inside theirs (clickjacking)
#   X-Content-Type-Options  : stops the browser guessing file types
#   Content-Security-Policy : limits which scripts the page may run (helps against XSS)
SECURITY_HEADERS = ["X-Frame-Options", "X-Content-Type-Options", "Content-Security-Policy"]


def new_problem(port, name, risk, why, evidence, fix_type, fix_value, how_to_fix):
    """Put one problem's details together in one place."""
    # Every problem in KAVACH is one dictionary with these same names.
    return {
        "id": f"{port}:{name}",   # a unique id, used later to check if the problem is gone
        "port": port,             # which port
        "name": name,             # short title, e.g. "FTP is open"
        "risk": risk,             # "High", "Medium" or "Low"
        "why": why,               # why it is dangerous, in plain words
        "evidence": evidence,     # how we know
        "fix_type": fix_type,     # "close_port", "website_setting" or "manual"
        "fix_value": fix_value,   # the port to close, or the setting to switch on
        "how_to_fix": how_to_fix,  # advice for a person
    }


def security_score(problems):
    """Start at 100 and take points away for each problem. Returns (score, grade)."""
    # For every problem, look up its penalty (20, 10 or 5) and add them all up.
    # max(0, ...) stops the score going below 0.
    # Example: 2 High + 1 Medium + 2 Low = 40 + 10 + 10 = 60 off -> 100 - 60 = 40.
    score = max(0, 100 - sum(config.SCORE_PENALTY[p["risk"]] for p in problems))
    # Turn the score into a grade letter. Python checks these from top to bottom
    # and uses the FIRST one that is true.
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
    # Give back two answers at once, e.g. (40, "D").
    return score, grade


# ---------------- Proof checks (safe tests) ----------------

def fetch(url, form=None):
    """Download a page (or send a form). Returns the page text, or None if it failed."""
    try:
        # If there is a form, turn {"username": "x"} into "username=x" bytes (a POST).
        # If there is no form, data is None (a normal page visit, a GET).
        data = urllib.parse.urlencode(form).encode() if form else None
        with scanner.open_url(url, data=data, timeout=5) as page:
            return page.read().decode(errors="ignore")
    except Exception:
        return None


def test_sql_injection(base_url):
    """Try to log in as admin WITHOUT the password, using an SQL trick.
    If it works, the login form is open to SQL injection."""
    # First check there really is a login form with username and password boxes.
    login_page = fetch(base_url + "login")
    if not login_page or 'name="username"' not in login_page or 'name="password"' not in login_page:
        return False      # no login form here
    # 1. A NORMAL wrong login (a made-up user, wrong password).
    normal = fetch(base_url + "login", {"username": "kavach_test_user", "password": "wrong"})
    # 2. The TRICK: username  admin' --  . In unsafe code, the ' closes the text
    #    and -- turns the rest of the SQL (the password check) into a comment.
    trick = fetch(base_url + "login", {"username": "admin' --", "password": "wrong"})
    # The trick worked if it says "welcome" but a normal wrong login does not.
    # (Comparing with the normal login avoids a false alarm on a page that
    #  always says "welcome".)
    return bool(trick and normal and "welcome" in trick.lower() and "welcome" not in normal.lower())


def test_xss(base_url):
    """Send a harmless script to the search page. If the page shows it back
    exactly as we sent it, a real attacker could run code in visitors' browsers."""
    test_script = "<script>alert('KAVACH')</script>"
    # urllib.parse.quote makes the script safe to put inside a web address.
    page = fetch(base_url + "search?q=" + urllib.parse.quote(test_script))
    # Vulnerable if the page contains our script unchanged (not cleaned/escaped).
    return bool(page and test_script in page)


def test_anonymous_ftp(ip, port):
    """Try to log in to FTP as 'anonymous', which needs no password."""
    try:
        ftp = ftplib.FTP()
        ftp.connect(ip, port, timeout=5)
        # "anonymous" is a special FTP user; by tradition the "password" is any email.
        ftp.login("anonymous", "kavach@test.local")
        ftp.quit()
        return True     # the login worked: anyone can log in
    except Exception:
        return False    # refused (good) or no FTP at all


def test_redis_no_password(ip, port):
    """Send Redis the harmless command PING. If it answers PONG, it has no password."""
    try:
        with socket.create_connection((ip, port), timeout=3) as s:
            s.sendall(b"PING\r\n")
            # Redis without a password answers "+PONG". With a password it answers an error.
            return s.recv(100).startswith(b"+PONG")
    except OSError:
        return False


# ---------------- Website checks ----------------

def check_website(port, site, is_our_website):
    """Run all the website checks on one website."""
    problems = []
    base_url = site["url"]          # e.g. "http://192.168.2.3:8080/"

    def fix_or_manual(setting):
        """Which fix to use for a website problem."""
        # The tool can only change settings on its own demo website.
        # For any other website, a person must fix it ("manual").
        return ("website_setting", setting) if is_our_website else ("manual", None)

    # 1. No encryption (HTTP instead of HTTPS)
    if base_url.startswith("http://"):
        problems.append(new_problem(
            port, "No HTTPS (no encryption)", "Medium",
            "Anything typed into the website, like passwords, travels as plain text.",
            "Seen in reply", "manual", None,
            "Turn on HTTPS with a certificate (for example a free one from Let's Encrypt)."))

    # 2. SQL injection in the login form
    if test_sql_injection(base_url):
        fix_type, fix_value = fix_or_manual("safe_login")
        problems.append(new_problem(
            port, "SQL injection in login form", "High",
            "We logged in as admin without the password by typing  admin' --  as the username.",
            "Confirmed by test", fix_type, fix_value,
            "Use parameterised queries, so user input is never run as SQL."))

    # 3. XSS in the search page
    if test_xss(base_url):
        fix_type, fix_value = fix_or_manual("safe_search")
        problems.append(new_problem(
            port, "Cross-site scripting (XSS) in search", "High",
            "The search page shows our test script back without cleaning it, so attackers could run code in visitors' browsers.",
            "Confirmed by test", fix_type, fix_value,
            "Escape (clean) user input before showing it on the page."))

    # 4. The server tells everyone its exact software version
    # If the "Server" header contains any digit (like "Apache/2.4.49"), a version is shown.
    server = site["server"]
    if any(character.isdigit() for character in server):
        fix_type, fix_value = fix_or_manual("hide_version")
        problems.append(new_problem(
            port, "Server version is shown", "Low",
            f"The website says it is '{server}'. This tells attackers exactly which software to attack.",
            "Seen in reply", fix_type, fix_value,
            "Hide the version in the web server settings (for example 'ServerTokens Prod' in Apache)."))

    # 5. Missing security headers
    # Make a list of the RULE 3 headers that are NOT in the website's headers.
    missing = [h for h in SECURITY_HEADERS if h.lower() not in site["headers"]]
    if missing:
        fix_type, fix_value = fix_or_manual("security_headers")
        problems.append(new_problem(
            port, "Missing security headers", "Low",
            "Missing: " + ", ".join(missing) + ". These headers protect visitors from tricks like clickjacking and XSS.",
            "Seen in reply", fix_type, fix_value, "Add these headers in the web server settings."))

    # 6. Directory listing (anyone can see the list of all files)
    # These are the words web servers show on an automatic file list page.
    if "Index of /" in site["body"] or "Directory listing for" in site["body"]:
        problems.append(new_problem(
            port, "Directory listing is on", "Medium",
            "Anyone can see the list of all files on the website.",
            "Seen in reply", "manual", None, "Turn off directory listing in the web server settings."))

    return problems


# ---------------- Check one machine ----------------

def find_vulnerabilities(target_ip, open_ports, my_ip):
    """Check every open port against the rules. Returns a list of problems."""
    problems = []
    # Are we checking the machine KAVACH is running on?
    is_this_machine = (target_ip == my_ip)
    # The firewall fix only works on this machine. Other machines' owners must fix them.
    close_or_manual = "close_port" if is_this_machine else "manual"

    # Go through every open port the scanner found.
    for item in open_ports:
        port = item["port"]
        site = item["website"]      # website details, or None
        banner = item["banner"]     # what the service said first

        if banner.startswith("KAVACH-TRAP"):
            continue        # one of KAVACH's own honeypot traps, not a real service
        if site:
            # It is a website: run the website checks.
            # It is OUR demo website only if it is on this machine AND on port 8080.
            is_our_website = is_this_machine and port == config.WEBSITE_PORT
            # "+=" adds all the website problems to our list.
            problems += check_website(port, site, is_our_website)
        elif port in RISKY_PORTS:
            # RULE 1: a risky service. Take its name, risk and reason from the table.
            name, risk, why = RISKY_PORTS[port]
            problems.append(new_problem(
                port, f"{name} is open", risk, why, "Port is open", close_or_manual, port,
                f"Stop the {name} service if you don't need it, or block port {port} in the firewall."))
        elif port == 22:
            # Not closed automatically, so the admin is never locked out.
            problems.append(new_problem(
                port, "SSH remote login is open", "Low",
                "SSH is safe only with strong passwords or keys. Attackers often try to guess SSH passwords.",
                "Port is open", "manual", None, "Use SSH keys, turn off root login, and use strong passwords."))
        else:
            # Any other open port is a small (Low) risk: every open port is a way in.
            problems.append(new_problem(
                port, f"Open port ({item['service']})", "Low",
                f"Port {port} is open. Every open port is a way in, so it should only be open if it is needed.",
                "Port is open", "manual", None, "Check what is using this port and close it if you don't need it."))

        # PROOF CHECKS: confirm the problem with a safe test.
        # FTP: if the banner mentions FTP, or it is a normal FTP port, try anonymous login.
        if "ftp" in banner.lower() or port in (21, 2121):
            if test_anonymous_ftp(target_ip, port):
                problems.append(new_problem(
                    port, "Anonymous FTP login works", "High",
                    "We logged in to FTP as 'anonymous' with no password, so anyone can.",
                    "Confirmed by test", close_or_manual, port, "Turn off anonymous login in the FTP settings."))
        # Redis: port 6379, try PING without a password.
        if port == 6379 and test_redis_no_password(target_ip, port):
            problems.append(new_problem(
                port, "Redis has no password", "High",
                "Redis answered our PING without asking for a password, so anyone can read or change its data.",
                "Confirmed by test", close_or_manual, port, "Set a password with 'requirepass' in the Redis settings."))
        # Root shell: a banner like "root@metasploitable:/#" means anyone gets a root prompt.
        if "root@" in banner and banner.rstrip().endswith("#"):
            problems.append(new_problem(
                port, "Open root shell with no password", "High",
                f"This port gives a root command prompt to anyone who connects ('{banner[:40]}').",
                "Confirmed by test", close_or_manual, port, "Find and remove the backdoor; rebuild the machine if needed."))

        # RULE 2: look for famous bad versions in the banner and website headers.
        text = banner
        if site:
            # For websites, also look in the Server and X-Powered-By headers.
            text += " " + site["server"] + " " + site["headers"].get("x-powered-by", "")
        for version, (hole, risk, why) in KNOWN_BAD_VERSIONS.items():
            # .lower() on both sides so capital letters do not matter.
            if version.lower() in text.lower():
                # Never close SSH (the admin would be locked out) or a website automatically.
                fix_type = close_or_manual if not site and port != 22 else "manual"
                problems.append(new_problem(
                    port, f"Known vulnerable version: {version} ({hole})", risk, why,
                    "Version in banner", fix_type, port,
                    # Make a short software name for the advice, e.g. "Apache/2.4.49" -> "Apache".
                    f"Update {version.split('/')[0].split('_')[0].strip()} to the latest version."))

    # Most dangerous first.
    # Sort by risk (High=0 first), then by port number.
    order = {"High": 0, "Medium": 1, "Low": 2}
    problems.sort(key=lambda p: (order[p["risk"]], p["port"]))
    return problems
