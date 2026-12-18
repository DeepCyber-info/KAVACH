"""
screen.py - PRINTS COLOURED MESSAGES
====================================

WHAT THIS FILE DOES
    It only makes the output easy to read during the demo:
    green [OK] for good news, yellow [!] for warnings, red [X] for problems,
    and a big red ALERT line when an attack is caught.

HOW COLOURS WORK IN A TERMINAL
    The terminal understands hidden "ANSI codes". When we print "\\033[91m",
    the terminal does not show it; it switches the text colour to red.
    "\\033[0m" switches back to normal. \\033 is the special "escape" character.

WHO USES THIS FILE
    Every other file: for example screen.good("Port closed") or screen.bad("...").
"""

# "os" lets us ask which operating system we are on.
import os

# os.name is "nt" on Windows and "posix" on Linux/macOS.
if os.name == "nt":
    # Running an empty command is a known trick: it switches on colour
    # codes in the Windows command window (cmd.exe). Linux needs nothing.
    os.system("")      # switches on colours in the Windows command window

# The colour codes. Each one is just a short piece of text.
RED = "\033[91m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
BLUE = "\033[94m"
BOLD = "\033[1m"
END = "\033[0m"        # back to normal colour

# Which colour to use for each risk level (a dictionary: name -> colour).
RISK_COLOURS = {"High": RED, "Medium": YELLOW, "Low": BLUE}


# "def" starts a function: a named set of steps we can use again and again.
def step(number, title):
    """Print a big blue headline, for example: ===== STEP 1: FIND MACHINES ====="""
    # f"..." is an "f-string": Python puts the values in {braces} into the text.
    # "\n" means "start a new line first", so there is a gap above the headline.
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
    # .get(level, "") looks up the colour; if the level is unknown, use no colour.
    colour = RISK_COLOURS.get(level, "")
    # level.upper() turns "High" into "HIGH".
    print(f"  {colour}[{level.upper()}]{END} {text}")


def alarm(text):
    """Print a big red alert line: an attack has been caught."""
    print(f"\n{RED}{BOLD}  !!! ALERT: {text} !!!{END}")
