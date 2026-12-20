import ipaddress
import subprocess
from concurrent.futures import ThreadPoolExecutor

# . = this folder
from . import config
from . import scanner
from . import windows


def network_of(my_ip):
    """The network this machine is on. A normal home or lab network has
    254 addresses, so we use the first three numbers: 192.168.2.0/24"""
    return ipaddress.ip_network(my_ip + "/24", strict=False)


def is_alive(ip):
    """Ping the address once. If there is no answer, try 3 common ports."""
    try:
        if windows.IS_WINDOWS:
            if windows.ping(ip):
                return True
        elif subprocess.run(["ping", "-c", "1", "-W", "1", ip], capture_output=True).returncode == 0:
            return True
    except FileNotFoundError:
        pass
    return any(scanner.is_port_open(ip, port) for port in (22, 80, 445))


def find_machines(my_ip):
    """Return the IP addresses of every machine that is switched on (this machine first)."""
    addresses = [str(address) for address in network_of(my_ip).hosts()]

    with ThreadPoolExecutor(max_workers=64) as workers:
        answers = list(workers.map(lambda ip: (ip, is_alive(ip)), addresses))

    alive = [ip for ip, ok in answers if ok and ip != my_ip and ip not in config.SKIP_IPS]
    return [my_ip] + alive
