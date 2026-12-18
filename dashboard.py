"""
dashboard.py - LIVE ATTACK DASHBOARD
====================================

WHAT THIS FILE DOES
    A web page that only THIS machine can open: http://127.0.0.1:9090
    (It listens on 127.0.0.1 only, so attackers on the network can't see it.)
    It refreshes itself every 3 seconds and shows attacks as they happen,
    who is blocked and for how long, with an Unblock button.

HOW IT WORKS
    - When the browser asks for the page (a GET request), we build the same page
      as the report (report.build_html) with live=True, which adds the
      "Blocked right now" table and the 3-second auto-refresh.
    - When you click Unblock (a POST request to /unblock), we unblock that IP
      and send the browser back to the dashboard.

WORDS TO KNOW
    GET  : the browser asks to SEE a page.
    POST : the browser SENDS something (here: which IP to unblock).
    127.0.0.1 : "this same computer". Nobody else on the network can connect.

WEAK POINT TO ADMIT
    There is no login. It is safe from the network, but anyone sitting at the
    Main machine could open it. A login is future work.
"""

import threading                                              # run the web server in the background
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer  # a tiny built-in web server
from urllib.parse import parse_qs                             # reads form data like "ip=1.2.3.4"

import config   # DASHBOARD_PORT
import guard    # who is blocked, and the unblock() function
import report   # builds the HTML page


# A "class" is a blueprint. This one says how to answer each browser request.
class Dashboard(BaseHTTPRequestHandler):

    def log_message(self, *args):
        pass                                   # keep the screen quiet

    def do_GET(self):
        """The browser wants to see the dashboard page."""
        # Build the page. guard.blocked_list() gives [(ip, minutes left), ...].
        # .encode() turns the text into bytes so it can be sent over the network.
        page = report.build_html(live=True, blocked=guard.blocked_list()).encode()
        # 200 = "OK, here is the page".
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(page)))
        self.end_headers()
        # Send the page itself.
        self.wfile.write(page)

    def do_POST(self):
        """The Unblock button sends the IP address here."""
        # How many bytes the browser sent (0 if it did not say).
        length = int(self.headers.get("Content-Length", 0) or 0)
        # Read those bytes and turn "ip=192.168.2.14" into {"ip": ["192.168.2.14"]}.
        form = parse_qs(self.rfile.read(length).decode())
        # Take the first "ip" value, or "" if there is none.
        ip = form.get("ip", [""])[0]
        if self.path == "/unblock" and ip:
            guard.unblock(ip, "unblocked from the dashboard")
        # 303 = "go and look at another page": send the browser back to "/".
        self.send_response(303)                # go back to the dashboard
        self.send_header("Location", "/")
        self.end_headers()


def start():
    """Start the dashboard web server in the background."""
    # Listen on 127.0.0.1 ONLY (this machine), port 9090.
    # ThreadingHTTPServer can serve several requests at the same time.
    server = ThreadingHTTPServer(("127.0.0.1", config.DASHBOARD_PORT), Dashboard)
    # Run it in a background thread so KAVACH can keep doing other work.
    # daemon=True: this thread stops automatically when KAVACH stops.
    threading.Thread(target=server.serve_forever, daemon=True).start()
