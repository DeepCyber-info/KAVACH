"""
config.py - ALL SETTINGS FOR KAVACH
===================================

WHAT THIS FILE DOES
    It keeps every setting (every number and every name) in ONE place.
    The other files never have numbers written inside them. They read them
    from here, for example config.TIMEOUT or config.BLOCK_MINUTES.

WHY THIS IS USEFUL
    - To change how KAVACH behaves, you change only this file.
    - In the viva, every number can be explained from one page.

HOW TO CHANGE A SETTING
    Change the value after the "=" sign, save the file, then start KAVACH again.
    Numbers are written plainly (2, not 02). Text goes inside quotes ("...").

WORDS TO KNOW
    IP address : the address of a computer on a network, like 192.168.2.3
    port       : a numbered "door" on a computer where a service listens
                 (22 = SSH, 80 = web, 445 = Windows file sharing ...)
    list [...] : several values in order, like [1, 2, 3]
    dictionary {...} : names with values, like {"High": 20}
"""

# "import" lets us use a ready-made Python module. "os" helps with folders and files.
import os

# __file__ is the full path of THIS file, for example /home/kali/KAVACH/config.py.
# os.path.abspath makes it a full path, and os.path.dirname cuts off the file name,
# so BASE_FOLDER becomes /home/kali/KAVACH. This means KAVACH works wherever you copy it.
BASE_FOLDER = os.path.dirname(os.path.abspath(__file__))

# All results (report.html and the .json files) are saved in a "results" folder
# inside the KAVACH folder. os.path.join puts folder names together correctly
# on both Linux ("/") and Windows ("\").
RESULTS_FOLDER = os.path.join(BASE_FOLDER, "results")


# ---------------- STEP 1: FIND MACHINES AND SCAN PORTS ----------------

# True  = find every machine on your network and scan each one
# False = scan only TARGET
# Only scan networks you own or have permission to test.
# (Scanning other people's computers without permission is a crime
#  under the UK Computer Misuse Act 1990.)
SCAN_NETWORK = True

# Used when SCAN_NETWORK is False.
# "auto" means this machine's own network IP address (Kali scans itself).
TARGET = "auto"

# Machines on the network that should NOT be scanned, e.g. ["192.168.2.1"]
# (An empty list [] means: skip nothing.)
SKIP_IPS = []

# Which ports (doors) to check: 1 to 1024, plus common ones above 1024.
# range(1, 1025) gives 1, 2, 3 ... 1024 (Python stops BEFORE the last number).
# list(...) turns that range into a real list, and "+" adds 23 more ports:
#   1099 Java RMI, 1433 MS SQL, 1521 Oracle, 1524 Metasploitable backdoor,
#   2049 NFS, 2121 FTP, 3306 MySQL, 3389 Remote Desktop, 3632 distcc,
#   5432 PostgreSQL, 5900 VNC, 6000 X11, 6379 Redis, 6667 IRC,
#   8000/8009/8080/8180/8443/8888 web servers, 8787 Ruby DRb,
#   9200 Elasticsearch, 27017 MongoDB.
# Total: 1024 + 23 = 1,047 ports.
PORTS = list(range(1, 1025)) + [1099, 1433, 1521, 1524, 2049, 2121, 3306, 3389,
                                3632, 5432, 5900, 6000, 6379, 6667, 8000, 8009,
                                8080, 8180, 8443, 8787, 8888, 9200, 27017]

# How many seconds to wait for a port to answer.
# On a local network a real answer comes in a few milliseconds,
# so half a second is plenty. A port that does not answer in time
# counts as closed.
TIMEOUT = 0.5


# ---------------- STEP 2: SECURITY SCORE ----------------

# Every machine starts at 100. Each problem takes points away.
# Example: 2 High + 1 Medium = 20 + 20 + 10 = 50 points off -> score 50.
# This is a dictionary: the risk level is the name, the penalty is the value.
SCORE_PENALTY = {"High": 20, "Medium": 10, "Low": 5}


# ---------------- DEMO WEBSITE ----------------

# The port the demo website runs on. Open it at http://<kali-ip>:8080
WEBSITE_PORT = 8080


# ---------------- STEP 5: LIVE GUARD ----------------

# Port scan = one computer knocks on this many different ports...
SCAN_PORT_LIMIT = 10
# ...within this many seconds.
# A normal user connects to 1 or 2 ports. A scanner touches many ports
# very fast, so "10 different ports in 5 seconds" means "this is a scan".
SCAN_SECONDS = 5

# Password guessing = this many wrong logins within 60 seconds.
LOGIN_FAIL_LIMIT = 5

# How long an attacker stays blocked. Then they are let back in automatically.
# (Use a small number like 2 during a demo.)
# Write the number plainly: 2 is correct, 02 gives a Python error.
BLOCK_MINUTES = 30

# Honeypot trap ports: fake services that no real user ever needs.
# The number is the port, the text is the name of the fake service.
TRAP_PORTS = {23: "Telnet", 3389: "Remote Desktop", 5900: "VNC"}

# The live dashboard. Only this machine can open it: http://127.0.0.1:9090
# (127.0.0.1 always means "this same computer".)
DASHBOARD_PORT = 9090

# Computers that are never blocked. This machine's own IP is added
# automatically, so the tool never blocks itself.
# Tip: you can add your router here too, for example ["127.0.0.1", "192.168.2.1"].
TRUSTED_IPS = ["127.0.0.1"]


# ---------------- KAVACH MAIN AND AGENTS ----------------

# On each employee PC, run:  sudo python3 main.py agent
# (on Windows: double-click "Start KAVACH Agent.bat")
# MAIN_IP = the IP address of the machine running KAVACH Main.
# Leave it empty: the agent asks for it the first time and remembers it
# (it saves the answer in agent_settings.json).
MAIN_IP = ""

# The port KAVACH Main listens on for messages from agents.
RECEIVER_PORT = 9091

# A secret key used to seal (sign) messages. It must be the SAME on
# KAVACH Main and every agent. Change it to your own long secret.
# If one PC has a different key, KAVACH Main will treat its messages
# as fake and block that PC.
AGENT_KEY = "change-me-to-a-long-secret-kavach-key"


# ---------------- GMAIL ALERTS ----------------

# Use a Gmail "App Password" (16 letters), NOT your normal Gmail password.
# (Google account > Security > 2-Step Verification must be ON,
#  then "App passwords" lets you make one.)
# Keep this file private, because the App Password is written here.
# Never paste the App Password into a chat or show it on screen.
GMAIL_ADDRESS = ""        # example: "yourname@gmail.com"
GMAIL_APP_PASSWORD = ""   # example: "abcd efgh ijkl mnop"
ALERT_TO = ""             # who gets the alert (can be the same Gmail)
