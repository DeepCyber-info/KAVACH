"""
receiver.py - KAVACH MAIN: RECEIVING MESSAGES FROM THE AGENTS
=============================================================

WHAT THIS FILE DOES
    Listens on port 9091 for sealed messages from KAVACH Agents.
      - "scan"      -> saved, and shown in the report and dashboard for that PC
      - "attack"    -> shown, emailed and added to the report, like Main's own attacks
      - "heartbeat" -> updates "last seen"
    A message with a wrong seal is treated as an attack (someone is faking reports).
    If an agent goes quiet for 90 seconds, KAVACH Main sends an alert.

WHAT HAPPENS TO EACH MESSAGE
    1. Read it (at most 2,000,000 bytes, so nobody can flood Main with a giant message).
    2. seal.unpack() checks the seal, the sender and the age.
    3. Clock problem  -> the seal is genuine, so it is a real agent with a wrong clock:
                         refuse it and WARN, but do not block.
       Other problem  -> someone is faking reports: refuse it and BLOCK the sender.
       No problem     -> answer 200 (accepted), then use the message.

WHERE THE DATA IS SAVED
    results/agents.json : for each agent IP: online or not, last seen, its scan.

WHO USES THIS FILE
    main.py calls start() in Step 5 (KAVACH Main only).
"""

import threading                    # background workers and the lock
import time                         # current time, and waiting
from datetime import datetime       # readable time like "14:05:31"
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer   # a tiny built-in web server

import alert    # email when an agent goes silent
import config   # RECEIVER_PORT
import guard    # handle_attack() for fake messages, announce() for agents' attacks
import report   # save/load agents.json, rebuild the report
import screen   # coloured messages
import seal     # checks the HMAC seal

# Many agents can send at the same time; the lock makes them update
# agents.json one at a time, so no update is lost.
lock = threading.Lock()
SILENT_SECONDS = 90      # an agent this quiet is reported as offline
CHECK_EVERY = 15         # how often (seconds) we look for silent agents


def update_agent(ip, **changes):
    """Save what we know about one agent in results/agents.json."""
    # **changes collects named values, e.g. update_agent(ip, online=False)
    # gives changes = {"online": False}.
    with lock:
        agents = report.load_json("agents.json", {})
        # setdefault: if this IP is new, start it as {"online": True}.
        # .update(changes): then write the new values into it.
        agents.setdefault(ip, {"online": True}).update(changes)
        report.save_json("agents.json", agents)


class Receiver(BaseHTTPRequestHandler):
    """How KAVACH Main answers each message from an agent."""

    def log_message(self, *args):
        pass    # keep the screen quiet

    def answer(self, status):
        """Send a short answer: 200 = accepted, 403 = refused."""
        self.send_response(status)
        self.end_headers()

    def do_POST(self):
        """An agent sent a message."""
        # The REAL address the message came from (cannot be faked over a TCP connection).
        ip = self.client_address[0]
        length = int(self.headers.get("Content-Length", 0) or 0)
        # Read at most 2,000,000 bytes (about 2 MB). 2_000_000 is just 2000000 written clearly.
        body = self.rfile.read(min(length, 2_000_000))
        # Check the seal (sent in the "X-KAVACH-Seal" header), the sender and the age.
        message, problem = seal.unpack(body, self.headers.get("X-KAVACH-Seal"), ip)

        if problem and problem.startswith("clock"):
            # The seal is genuine, so this is a real agent whose clock is wrong: warn, don't block.
            # (We learned this in the lab: PC-1's clock was 10 minutes behind.)
            self.answer(403)
            screen.warn(f"Agent {ip}: message refused because its {problem}. "
                        "Sync that PC's clock (Windows: Settings > Time > Sync now).")
            return
        if problem:
            # Wrong seal or wrong sender: someone is faking reports. Treat it as an attack.
            self.answer(403)
            guard.handle_attack(ip, "Fake agent message",
                                f"A message to KAVACH Main was refused ({problem}).")
            return
        # The message is genuine.
        self.answer(200)

        # Take out the two parts we need.
        kind, data = message["kind"], message["data"]
        now = datetime.now().strftime("%H:%M:%S")     # e.g. "14:05:31"
        # If this agent was marked OFFLINE before, say it is back.
        agents = report.load_json("agents.json", {})
        if agents.get(ip, {}).get("online") is False:
            screen.good(f"Agent {ip} is back online")
        # Every genuine message (even a heartbeat) updates "last seen".
        update_agent(ip, last_seen=time.time(), last_seen_text=now, online=True)

        if kind == "scan":
            # Save the PC's own scan results, so the report shows them.
            update_agent(ip, machine=data)
            # score_before / score_after are (score, grade), e.g. (55, "D"); [0] is the score.
            before, after = data["score_before"], data["score_after"]
            screen.good(f"Agent {ip} reported its scan: score {before[0]} -> {after[0]}/100")
            report.make_report()
        elif kind == "attack":
            # Mark who caught it, then announce it like Main's own attacks
            # (save, print the alarm, send the email, rebuild the report).
            data["seen_by"] = f"Agent {ip}"
            guard.announce(data)


def watch_for_silent_agents():
    """Every 15 seconds: if an agent has been quiet for 90 seconds, raise the alarm once.
    (Heartbeats come every 30 seconds, so 90 seconds means 3 missed in a row.)"""
    while True:
        time.sleep(CHECK_EVERY)
        for ip, info in report.load_json("agents.json", {}).items():
            # Only agents that are still marked online, and quiet for over 90 seconds.
            # (So the alarm is raised ONCE, not every 15 seconds.)
            if info.get("online") and time.time() - info.get("last_seen", 0) > SILENT_SECONDS:
                update_agent(ip, online=False)
                screen.alarm(f"Agent {ip} stopped reporting")
                alert.send_email(f"KAVACH ALERT: the agent on {ip} stopped reporting",
                                 f"The KAVACH Agent on {ip} has not reported for 90 seconds.\n"
                                 "The PC may be switched off, disconnected, or an attacker may have stopped the agent.")
                report.make_report()


def start():
    """Start listening for agents (port 9091) and start the silent-agent watcher."""
    # 0.0.0.0 = listen on every network card, so the agents can reach it.
    server = ThreadingHTTPServer(("0.0.0.0", config.RECEIVER_PORT), Receiver)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    threading.Thread(target=watch_for_silent_agents, daemon=True).start()
