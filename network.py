"""
network.py - FIND EVERY MACHINE ON THE NETWORK (part of Step 1)
===============================================================

WHAT THIS FILE DOES
    Knocks on every address in your network, for example 192.168.2.1 to 192.168.2.254.
    A machine counts as "alive" if it answers a ping, or if one of its common
    ports (22, 80, 445) is open, because some machines ignore pings.

WORDS TO KNOW
    /24     : a network where the first three numbers stay the same.
              192.168.2.0/24 means 192.168.2.1 up to 192.168.2.254 (254 addresses).
    ping    : a tiny "are you there?" message. A switched-on machine usually replies.
    thread  : a small worker. Many workers can check many addresses at the same time.

WHO USES THIS FILE
    main.py calls find_machines() at the start of Step 1.
"""

# ipaddress   : Python's tool for working with IP addresses and networks.
import ipaddress
# subprocess  : lets Python run a normal system command, like "ping".
import subprocess
# ThreadPoolExecutor : a group of workers (threads) that do jobs at the same time.
from concurrent.futures import ThreadPoolExecutor

# Our own files:
import config     # the settings (SKIP_IPS)
import scanner    # is_port_open(), used when ping gets no answer
import windows    # the Windows version of ping


def network_of(my_ip):
    """The network this machine is on. A normal home or lab network has
    254 addresses, so we use the first three numbers: 192.168.2.0/24"""
    # Example: my_ip = "192.168.2.3"  ->  "192.168.2.3/24"  ->  network 192.168.2.0/24.
    # strict=False allows us to give a machine's address instead of the network's
    # first address; Python works out the network for us.
    return ipaddress.ip_network(my_ip + "/24", strict=False)


def is_alive(ip):
    """Ping the address once. If there is no answer, try 3 common ports."""
    # "try" means: try these steps, and if a certain error happens, do not crash.
    try:
        if windows.IS_WINDOWS:
            # On Windows we use windows.ping(), because Windows ping is different.
            if windows.ping(ip):
                return True
        # On Linux: ping -c 1 = send ONE ping, -W 1 = wait at most ONE second.
        # capture_output=True hides ping's text from the screen.
        # returncode 0 means "a reply came back".
        elif subprocess.run(["ping", "-c", "1", "-W", "1", ip], capture_output=True).returncode == 0:
            return True
    except FileNotFoundError:
        pass                              # no ping command on this machine: use the ports only
    # No reply to ping. Windows Firewall (for example) blocks ping by default,
    # so we also knock on 3 common ports: 22 (SSH), 80 (web), 445 (Windows sharing).
    # any(...) is True if AT LEAST ONE of them is open.
    return any(scanner.is_port_open(ip, port) for port in (22, 80, 445))


def find_machines(my_ip):
    """Return the IP addresses of every machine that is switched on (this machine first)."""
    # .hosts() gives every usable address in the network (.1 to .254).
    # str(address) turns each one into normal text like "192.168.2.17".
    addresses = [str(address) for address in network_of(my_ip).hosts()]

    # 64 workers check 64 addresses at the same time, so 254 addresses take
    # only a few seconds instead of several minutes.
    with ThreadPoolExecutor(max_workers=64) as workers:      # check 64 addresses at once
        # workers.map runs the small function for every address.
        # "lambda ip: ..." is a tiny function with no name; it returns (ip, True/False).
        answers = list(workers.map(lambda ip: (ip, is_alive(ip)), addresses))

    # Keep only the machines that answered, but leave out:
    #   - this machine itself (we add it back at the front),
    #   - any address listed in config.SKIP_IPS.
    alive = [ip for ip, ok in answers if ok and ip != my_ip and ip not in config.SKIP_IPS]
    # This machine first, then the others.
    return [my_ip] + alive
