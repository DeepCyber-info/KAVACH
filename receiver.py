import threading
import time
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# . = this folder
from . import alert
from . import config
from . import guard
from . import report
from . import screen
from . import seal

lock = threading.Lock()
SILENT_SECONDS = 90
CHECK_EVERY = 15


def update_agent(ip, **changes):
    """Save what we know about one agent in results/agents.json."""
    with lock:
        agents = report.load_json("agents.json", {})
        agents.setdefault(ip, {"online": True}).update(changes)
        report.save_json("agents.json", agents)


class Receiver(BaseHTTPRequestHandler):
    """How KAVACH Main answers each message from an agent."""

    def log_message(self, *args):
        pass

    def reply(self, status):
        """Send a short answer: 200 = accepted, 403 = refused."""
        self.send_response(status)
        self.end_headers()

    def do_POST(self):
        """An agent sent a message."""
        ip = self.client_address[0]
        length = int(self.headers.get("Content-Length", 0) or 0)
        # cap the body at about 2 MB
        body = self.rfile.read(min(length, 2_000_000))
        message, problem = seal.unpack(body, self.headers.get("X-KAVACH-Seal"), ip)

        if problem and problem.startswith("clock"):
            self.reply(403)
            screen.warn(f"Agent {ip}: message refused because its {problem}. "
                        "Sync that PC's clock (Windows: Settings > Time > Sync now).")
            return
        if problem:
            self.reply(403)
            guard.handle_attack(ip, "Fake agent message",
                                f"A message to KAVACH Main was refused ({problem}).")
            return
        self.reply(200)

        kind, data = message["kind"], message["data"]
        now = datetime.now().strftime("%H:%M:%S")
        agents = report.load_json("agents.json", {})
        if agents.get(ip, {}).get("online") is False:
            screen.good(f"Agent {ip} is back online")
        update_agent(ip, last_seen=time.time(), last_seen_text=now, online=True)

        if kind == "scan":
            update_agent(ip, machine=data)
            before, after = data["score_before"], data["score_after"]
            screen.good(f"Agent {ip} reported its scan: score {before[0]} -> {after[0]}/100")
            report.make_report()
        elif kind == "attack":
            data["seen_by"] = f"Agent {ip}"
            guard.record_attack(data)


def watch_for_silent_agents():
    """Every 15 seconds: if an agent has been quiet for 90 seconds, raise the alarm once.
    (Heartbeats come every 30 seconds, so 90 seconds means 3 missed in a row.)"""
    while True:
        time.sleep(CHECK_EVERY)
        for ip, info in report.load_json("agents.json", {}).items():
            if info.get("online") and time.time() - info.get("last_seen", 0) > SILENT_SECONDS:
                update_agent(ip, online=False)
                screen.alarm(f"Agent {ip} stopped reporting")
                alert.send_email(f"KAVACH ALERT: the agent on {ip} stopped reporting",
                                 f"The KAVACH Agent on {ip} has not reported for 90 seconds.\n"
                                 "The PC may be switched off, disconnected, or an attacker may have stopped the agent.")
                report.make_report()


def start():
    """Start listening for agents (port 9091) and start the silent-agent watcher."""
    server = ThreadingHTTPServer(("0.0.0.0", config.RECEIVER_PORT), Receiver)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    threading.Thread(target=watch_for_silent_agents, daemon=True).start()
