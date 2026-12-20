import os

BASE_FOLDER = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

RESULTS_FOLDER = os.path.join(BASE_FOLDER, "results")


# Only scan networks you own or have permission to test.
SCAN_NETWORK = True

TARGET = "auto"

SKIP_IPS = []

PORTS = list(range(1, 1025)) + [1099, 1433, 1521, 1524, 2049, 2121, 3306, 3389,
                                3632, 5432, 5900, 6000, 6379, 6667, 8000, 8009,
                                8080, 8180, 8443, 8787, 8888, 9200, 27017]

TIMEOUT = 0.5


SCORE_PENALTY = {"High": 20, "Medium": 10, "Low": 5}


WEBSITE_PORT = 8080


SCAN_PORT_LIMIT = 10
SCAN_SECONDS = 5

LOGIN_FAIL_LIMIT = 5

BLOCK_MINUTES = 30

TRAP_PORTS = {23: "Telnet", 3389: "Remote Desktop", 5900: "VNC"}

DASHBOARD_PORT = 9090

TRUSTED_IPS = ["127.0.0.1"]


MAIN_IP = ""

RECEIVER_PORT = 9091

# Must be the same on KAVACH Main and every agent.
AGENT_KEY = "change-me-to-a-long-secret-kavach-key"


GMAIL_ADDRESS = ""
# Use a Gmail App Password, not your normal password, and keep this file private.
GMAIL_APP_PASSWORD = ""
ALERT_TO = ""
