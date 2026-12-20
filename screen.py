import os

if os.name == "nt":
    os.system("")

RED = "\033[91m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
BLUE = "\033[94m"
BOLD = "\033[1m"
END = "\033[0m"

RISK_COLOURS = {"High": RED, "Medium": YELLOW, "Low": BLUE}


def step(number, title):
    """Print a big blue headline, for example: ===== STEP 1: FIND MACHINES ====="""
    print(f"\n{BOLD}{BLUE}========== STEP {number}: {title} =========={END}")


def info(text):
    """Print a normal line, a little indented."""
    print(f"  {text}")


def good(text):
    """Print a green [OK] line: something worked."""
    print(f"  {GREEN}[OK]{END} {text}")


def warn(text):
    """Print a yellow [!] line: a warning, not an error."""
    print(f"  {YELLOW}[!]{END}  {text}")


def bad(text):
    """Print a red [X] line: something failed or is dangerous."""
    print(f"  {RED}[X]{END}  {text}")


def risk(level, text):
    """Print a problem with its risk level in its own colour, e.g. [HIGH] in red."""
    colour = RISK_COLOURS.get(level, "")
    print(f"  {colour}[{level.upper()}]{END} {text}")


def alarm(text):
    """Print a big red alert line: an attack has been caught."""
    print(f"\n{RED}{BOLD}  !!! ALERT: {text} !!!{END}")
