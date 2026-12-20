import socket
import ssl
import threading
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

# . = this folder
from . import config


def find_my_ip():
    """Find this machine's own network IP address (for example 10.0.2.15)."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except OSError:
        return "127.0.0.1"


def is_port_open(ip, port):
    """Knock on one door. If the connection works, the door is open."""
    try:
        with socket.create_connection((ip, port), timeout=config.TIMEOUT):
            return True
    except OSError:
        return False


def grab_banner(ip, port):
    """Connect and read the first thing the service says, e.g. 'SSH-2.0-OpenSSH_9.6'."""
    try:
        s = socket.create_connection((ip, port), timeout=2)
        try:
            data = s.recv(1024)
        except socket.timeout:
            s.sendall(b"HEAD / HTTP/1.0\r\nHost: scan\r\n\r\n")
            data = s.recv(1024)
        s.close()
        text = "".join(ch if ch.isprintable() else " " for ch in data.decode(errors="ignore"))
        return " ".join(text.split())[:100]
    except OSError:
        return ""


NAME_LOOKUP_LOCK = threading.Lock()


def service_name(port):
    """The usual name for this port number, e.g. 22 -> ssh."""
    with NAME_LOOKUP_LOCK:
        try:
            return socket.getservbyport(port, "tcp")
        except OSError:
            return "unknown"


def open_url(url, data=None, timeout=3):
    """Open a web page directly (never through a proxy).
    It also accepts self-made HTTPS certificates, which test websites often use."""
    browser = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=ssl._create_unverified_context()))
    return browser.open(url, data=data, timeout=timeout)


def check_website(ip, port):
    """If a website is running on this port, download its front page.
    Returns the page details, or None if it is not a website."""
    for scheme in ("http", "https"):
        url = f"{scheme}://{ip}:{port}/"
        try:
            response = open_url(url)
        except urllib.error.HTTPError as error_page:
            response = error_page
        except Exception:
            continue
        headers = {name.lower(): value for name, value in response.headers.items()}
        return {
            "url": url,
            "status": response.getcode(),
            "server": headers.get("server", ""),
            "headers": headers,
            "body": response.read(5000).decode(errors="ignore"),
        }
    return None


def describe_port(ip, port):
    """Find out what is behind one open door."""
    return {
        "port": port,
        "service": service_name(port),
        "banner": grab_banner(ip, port),
        "website": check_website(ip, port),
    }


def scan(ip):
    """Run the whole scan on one IP address and return a list of open ports."""
    with ThreadPoolExecutor(max_workers=100) as workers:
        answers = list(workers.map(lambda port: (port, is_port_open(ip, port)), config.PORTS))
    open_list = [port for port, is_open in answers if is_open]

    with ThreadPoolExecutor(max_workers=20) as workers:
        return list(workers.map(lambda port: describe_port(ip, port), open_list))
