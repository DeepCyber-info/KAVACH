import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

import config
import guard
import report


class Dashboard(BaseHTTPRequestHandler):

    def log_message(self, *args):
        pass

    def do_GET(self):
        """The browser wants to see the dashboard page."""
        page = report.build_html(live=True, blocked=guard.blocked_list()).encode()
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(page)))
            self.end_headers()
            self.wfile.write(page)
        except (BrokenPipeError, ConnectionResetError):
            pass  # the browser closed or refreshed the page before it was sent - not a problem

    def do_POST(self):
        """The Unblock button sends the IP address here."""
        length = int(self.headers.get("Content-Length", 0) or 0)
        form = parse_qs(self.rfile.read(length).decode())
        ip = form.get("ip", [""])[0]
        if self.path == "/unblock" and ip:
            guard.unblock(ip, "unblocked from the dashboard")
        self.send_response(303)
        self.send_header("Location", "/")
        self.end_headers()


def start():
    """Start the dashboard web server in the background."""
    server = ThreadingHTTPServer(("127.0.0.1", config.DASHBOARD_PORT), Dashboard)
    threading.Thread(target=server.serve_forever, daemon=True).start()
