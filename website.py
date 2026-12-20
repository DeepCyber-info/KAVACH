import html
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import fixer
import guard

DATABASE = sqlite3.connect(":memory:", check_same_thread=False)
DATABASE.execute("CREATE TABLE users (username TEXT, password TEXT)")
DATABASE.execute("INSERT INTO users VALUES ('admin', 'Sup3r-S3cret-2026')")
DATABASE.commit()
DATABASE_LOCK = threading.Lock()

STYLE = """<style>
body{font-family:Arial,sans-serif;max-width:640px;margin:40px auto;padding:0 16px;color:#222}
nav a{margin-right:14px} input{padding:6px;margin:4px 0} .box{border:1px solid #ccc;padding:16px;border-radius:6px}
.error{color:#b00020} .ok{color:#0a7d32}
</style>"""

MENU = '<nav><a href="/">Home</a><a href="/login">Login</a><a href="/search">Search</a></nav><hr>'


class DemoShop(BaseHTTPRequestHandler):

    def version_string(self):
        """The 'Server' name the website tells visitors."""
        if fixer.load_website_settings()["hide_version"]:
            return "WebServer"
        return super().version_string()

    def end_headers(self):
        """Called just before every page is sent: add the safety headers if switched on."""
        if fixer.load_website_settings()["security_headers"]:
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'")
        super().end_headers()

    def log_message(self, *args):
        pass

    def send_page(self, title, content, status=200):
        """Build a full web page around 'content' and send it. status 200 = OK."""
        page = f"<!DOCTYPE html><html><head><title>{title}</title>{STYLE}</head><body>{MENU}{content}</body></html>"
        data = page.encode()
        try:
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            pass  # the visitor left before the page was sent (e.g. a scanner or a refresh) - not a problem

    def security_layer(self, form_text=""):
        """KAVACH's security layer. Returns True if this request was an attack (now blocked)."""
        attacker = guard.check_web_request(
            self.client_address[0], self.path, form_text, self.headers.get("User-Agent", ""))
        if attacker:
            self.send_page("Blocked", "<h1 class='error'>Blocked by KAVACH</h1>"
                           "<p>An attack was detected and your IP address has been blocked.</p>", 403)
        return attacker

    def login_page(self, message=""):
        """Show the login form (with an optional message above it)."""
        self.send_page("Login", f"""<h1>Login</h1>{message}
        <form class="box" method="POST" action="/login">
          Username<br><input name="username"><br>
          Password<br><input name="password" type="password"><br>
          <button type="submit">Log in</button>
        </form>""")

    def do_GET(self):
        """A browser asks for a page."""
        if self.security_layer():
            return
        url = urlparse(self.path)

        if url.path == "/":
            self.send_page("Demo Shop", "<h1>Welcome to Demo Shop</h1>"
                           "<p>A small practice website protected by KAVACH.</p>")
        elif url.path == "/login":
            self.login_page()
        elif url.path == "/search":
            words = parse_qs(url.query).get("q", [""])[0]
            if fixer.load_website_settings()["safe_search"]:
                shown = html.escape(words)
            else:
                shown = words
            result = f"<p>You searched for: {shown}</p><p>No products found.</p>" if words else ""
            self.send_page("Search", f"""<h1>Search</h1>
            <form class="box" method="GET" action="/search">
              <input name="q" placeholder="Search products"> <button type="submit">Search</button>
            </form>{result}""")
        else:
            self.send_page("Not found", "<h1>Page not found</h1>", 404)

    def do_POST(self):
        """A browser sends a form (only the login form exists)."""
        length = int(self.headers.get("Content-Length", 0) or 0)
        form_text = self.rfile.read(length).decode(errors="ignore")
        if self.security_layer(form_text):
            return
        if urlparse(self.path).path != "/login":
            self.send_page("Not found", "<h1>Page not found</h1>", 404)
            return

        form = parse_qs(form_text)
        username = form.get("username", [""])[0]
        password = form.get("password", [""])[0]

        with DATABASE_LOCK:
            try:
                if fixer.load_website_settings()["safe_login"]:
                    user = DATABASE.execute(
                        "SELECT username FROM users WHERE username = ? AND password = ?",
                        (username, password)).fetchone()
                else:
                    # UNSAFE on purpose: input is pasted into the SQL, so  admin' --  skips the password check
                    query = ("SELECT username FROM users WHERE username = '" + username +
                             "' AND password = '" + password + "'")
                    user = DATABASE.execute(query).fetchone()
            except sqlite3.Error:
                user = None

        if user:
            self.send_page("Welcome", f"<h1 class='ok'>Welcome, {html.escape(user[0])}!</h1>"
                           "<p>You are logged in.</p>")
        elif guard.failed_login(self.client_address[0], self.headers.get("User-Agent", "")):
            self.send_page("Blocked", "<h1 class='error'>Blocked by KAVACH</h1>"
                           "<p>Too many wrong passwords. Your IP address has been blocked.</p>", 403)
        else:
            self.login_page("<p class='error'>Wrong username or password.</p>")


def start(port):
    """Start the website in the background, on all network cards."""
    server = ThreadingHTTPServer(("0.0.0.0", port), DemoShop)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server
