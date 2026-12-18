"""
scanner.py - STEP 1: PORT SCAN
==============================

WHAT THIS FILE DOES
    Think of a computer as a building with 65,535 doors (ports).
    This file:
      1. knocks on each door to see which ones are open,
      2. listens to what each open door says (the "banner"),
      3. checks if a website is running behind the door.

WORDS TO KNOW
    socket     : one network connection made by a program.
    TCP        : the way most services talk. A connection starts with a
                 "three-way handshake": SYN -> SYN-ACK -> ACK.
    open port  : the handshake works; a service is listening.
    closed port: the machine answers "no" (a packet called RST).
    filtered   : no answer at all, usually because a firewall drops the knock.
    banner     : the first message a service sends, e.g. "SSH-2.0-OpenSSH_9.6".
                 It often tells us the software and its version.
    thread     : a small worker; many workers can knock on many doors at once.

THE TYPE OF SCAN
    This is a "TCP connect scan" (the same as nmap -sT): we do the full
    handshake with normal Python sockets. It needs no admin rights and works
    the same on Windows, but the target can notice and log it.

WHO USES THIS FILE
    main.py (scan), network.py (is_port_open), checker.py (open_url).
"""

import socket                  # network connections
import ssl                     # HTTPS (encrypted web) settings
import threading               # the lock used in service_name()
import urllib.error            # web error types (like "404 Not Found")
import urllib.request          # opens web pages
from concurrent.futures import ThreadPoolExecutor   # many workers at once

import config   # PORTS and TIMEOUT


def find_my_ip():
    """Find this machine's own network IP address (for example 10.0.2.15)."""
    try:
        # SOCK_DGRAM = a UDP socket. A UDP "connect" sends NOTHING; it only asks
        # the computer which network card it would use to reach 8.8.8.8.
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))   # nothing is sent; this only picks the network card
        # getsockname() gives (our IP, our port). [0] takes the IP part.
        ip = s.getsockname()[0]
        s.close()
        return ip
    except OSError:
        # No network at all: fall back to 127.0.0.1 ("this computer").
        return "127.0.0.1"


def is_port_open(ip, port):
    """Knock on one door. If the connection works, the door is open."""
    try:
        # create_connection does the full TCP handshake.
        # timeout=config.TIMEOUT: wait at most 0.5 seconds for an answer.
        # "with" closes the connection again straight away.
        with socket.create_connection((ip, port), timeout=config.TIMEOUT):
            return True
    except OSError:
        # Refused (closed) or no answer in time (filtered): not open.
        return False


def grab_banner(ip, port):
    """Connect and read the first thing the service says, e.g. 'SSH-2.0-OpenSSH_9.6'."""
    try:
        # Connect, waiting up to 2 seconds.
        s = socket.create_connection((ip, port), timeout=2)
        try:
            # Read up to 1024 bytes of whatever the service says first.
            data = s.recv(1024)              # many services say hello first (SSH, FTP)
        except socket.timeout:
            # Websites wait for us to speak first, so we ask for the page headers.
            # "HEAD / HTTP/1.0" asks only for the headers of the front page.
            # b"..." means bytes; \r\n is the line ending the web uses.
            s.sendall(b"HEAD / HTTP/1.0\r\nHost: scan\r\n\r\n")
            data = s.recv(1024)
        s.close()
        # Keep only readable letters, and squeeze the spaces, e.g. "220 (vsFTPd 2.3.4)".
        # decode turns bytes into text (errors="ignore" skips strange bytes);
        # any character that is not printable becomes a space.
        text = "".join(ch if ch.isprintable() else " " for ch in data.decode(errors="ignore"))
        # text.split() breaks on any spaces; " ".join puts one space between words.
        # [:100] keeps only the first 100 characters.
        return " ".join(text.split())[:100]
    except OSError:
        # Could not connect or read: no banner.
        return ""


# A lock is like a single key to a room: only the thread holding it can go in.
NAME_LOOKUP_LOCK = threading.Lock()


def service_name(port):
    """The usual name for this port number, e.g. 22 -> ssh."""
    # getservbyport is NOT safe when many threads use it at the same time:
    # in our testing, ports got each other's names. The lock lets only ONE
    # thread use it at a time. (A real bug we found and fixed.)
    with NAME_LOOKUP_LOCK:        # this lookup is not safe to run in many threads at once
        try:
            return socket.getservbyport(port, "tcp")
        except OSError:
            # The port has no well-known name.
            return "unknown"


def open_url(url, data=None, timeout=3):
    """Open a web page directly (never through a proxy).
    It also accepts self-made HTTPS certificates, which test websites often use."""
    # build_opener makes our own small "browser" with two special settings:
    browser = urllib.request.build_opener(
        # ProxyHandler({}) = use NO proxy. Without this, a proxy setting on Kali
        # sent our lab traffic the wrong way (another real bug we fixed).
        urllib.request.ProxyHandler({}),
        # Accept HTTPS certificates that are not signed by a known authority.
        # Lab websites use self-made certificates; this is fine for scanning our lab.
        urllib.request.HTTPSHandler(context=ssl._create_unverified_context()))
    # data=None means a normal page visit (GET); data=... means sending a form (POST).
    return browser.open(url, data=data, timeout=timeout)


def check_website(ip, port):
    """If a website is running on this port, download its front page.
    Returns the page details, or None if it is not a website."""
    # Try plain web (http) first, then encrypted web (https).
    for scheme in ("http", "https"):
        url = f"{scheme}://{ip}:{port}/"
        try:
            response = open_url(url)
        except urllib.error.HTTPError as error_page:
            response = error_page                # an error page still means a website is there
        except Exception:
            continue                             # not this kind of website; try the next
        # Make all header names lower case, so "Server" and "server" are the same.
        headers = {name.lower(): value for name, value in response.headers.items()}
        # Return a dictionary with everything checker.py needs.
        return {
            "url": url,
            "status": response.getcode(),                       # e.g. 200 or 404
            "server": headers.get("server", ""),                # e.g. "Apache/2.4.49"
            "headers": headers,                                 # all headers
            "body": response.read(5000).decode(errors="ignore"),  # first 5000 bytes of the page
        }
    # Neither http nor https worked: this port is not a website.
    return None


def describe_port(ip, port):
    """Find out what is behind one open door."""
    # One dictionary per open port. This is what the rest of KAVACH uses.
    return {
        "port": port,
        "service": service_name(port),     # e.g. "ssh"
        "banner": grab_banner(ip, port),   # e.g. "SSH-2.0-OpenSSH_9.6"
        "website": check_website(ip, port),  # page details, or None
    }


def scan(ip):
    """Run the whole scan on one IP address and return a list of open ports."""
    # Knock on 100 doors at the same time, so the scan is fast.
    # Each knock waits at most 0.5 s, so 1,047 ports take about 1047 / 100 x 0.5
    # = about 5 to 6 seconds, even on a machine that answers nothing.
    with ThreadPoolExecutor(max_workers=100) as workers:
        # For every port, the small "lambda" function returns (port, True/False).
        answers = list(workers.map(lambda port: (port, is_port_open(ip, port)), config.PORTS))
    # Keep only the port numbers that were open.
    open_list = [port for port, is_open in answers if is_open]

    # Look behind 20 open doors at the same time.
    with ThreadPoolExecutor(max_workers=20) as workers:
        # The result: a list with one dictionary per open port (see describe_port).
        return list(workers.map(lambda port: describe_port(ip, port), open_list))
