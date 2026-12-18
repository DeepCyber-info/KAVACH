"""
website.py - THE DEMO WEBSITE ("Demo Shop")
===========================================

WHAT THIS FILE DOES
    A tiny website with a home page, a login page and a search page.
    It starts with security holes ON PURPOSE, so the tool has something to find and fix:

      hole                         fixed by the setting
      ---------------------------  --------------------
      login open to SQL injection  safe_login
      search open to XSS           safe_search
      no security headers          security_headers
      shows its software version   hide_version

    Every request from another computer also passes through KAVACH's security
    layer first (guard.check_web_request), which blocks live attacks.

TWO LAYERS OF DEFENCE ("defence in depth")
    1. The FIX: fixer.py switches the four settings ON, so the code itself is safe.
    2. The SHIELD: every request is checked by guard.py; attack words get the
       visitor's IP blocked, even if a new weakness appeared.

WORDS TO KNOW
    SQL injection : the attacker types database code into a form, and unsafe code
                    runs it. Typing  admin' --  logs in as admin with no password.
    parameterised query : the safe way: user input is sent separately as DATA,
                    so it can never become SQL code.
    XSS : the page shows the attacker's <script> exactly as typed, so it runs in
          visitors' browsers. html.escape() turns < and > into harmless text.
    GET / POST : GET = the browser asks for a page; POST = it sends a form.

NOTE
    This website is for the LAB ONLY. Never run the weak version on a real server.
"""

import html          # html.escape() makes text safe to show in a web page
import sqlite3       # a small built-in database
import threading     # run the website in the background; the database lock
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer   # a tiny built-in web server
from urllib.parse import parse_qs, urlparse   # read web addresses and form data

import fixer   # load_website_settings(): which of the 4 safety switches are ON
import guard   # check_web_request() and failed_login(): the live shield

# A small database in memory with one user.
# ":memory:" = the database lives only in memory; it disappears when KAVACH stops.
# check_same_thread=False lets the website's many workers (threads) use it.
DATABASE = sqlite3.connect(":memory:", check_same_thread=False)
DATABASE.execute("CREATE TABLE users (username TEXT, password TEXT)")
DATABASE.execute("INSERT INTO users VALUES ('admin', 'Sup3r-S3cret-2026')")
DATABASE.commit()
# Only one visitor at a time may use the database (two at once could clash).
DATABASE_LOCK = threading.Lock()

# The look of the pages (CSS). This is just text that goes into every page.
STYLE = """<style>
body{font-family:Arial,sans-serif;max-width:640px;margin:40px auto;padding:0 16px;color:#222}
nav a{margin-right:14px} input{padding:6px;margin:4px 0} .box{border:1px solid #ccc;padding:16px;border-radius:6px}
.error{color:#b00020} .ok{color:#0a7d32}
</style>"""

# The menu at the top of every page.
MENU = '<nav><a href="/">Home</a><a href="/login">Login</a><a href="/search">Search</a></nav><hr>'


# A "class" is a blueprint. BaseHTTPRequestHandler already knows how to talk
# HTTP; we only write what each page should do.
class DemoShop(BaseHTTPRequestHandler):

    # ----- Settings that the fixer can switch on -----

    def version_string(self):
        """The 'Server' name the website tells visitors."""
        if fixer.load_website_settings()["hide_version"]:
            return "WebServer"                     # SAFE: no version number
        # super() means "use the normal version from BaseHTTPRequestHandler".
        return super().version_string()            # UNSAFE: e.g. "BaseHTTP/0.6 Python/3.11.9"

    def end_headers(self):
        """Called just before every page is sent: add the safety headers if switched on."""
        if fixer.load_website_settings()["security_headers"]:
            # DENY = no other website may show this page inside a frame (stops clickjacking).
            self.send_header("X-Frame-Options", "DENY")
            # nosniff = the browser must not guess file types.
            self.send_header("X-Content-Type-Options", "nosniff")
            # Only scripts from this same site may run (helps stop XSS).
            self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'")
        super().end_headers()

    def log_message(self, *args):
        pass                                       # keep the screen quiet

    # ----- Helpers -----

    def send_page(self, title, content, status=200):
        """Build a full web page around 'content' and send it. status 200 = OK."""
        page = f"<!DOCTYPE html><html><head><title>{title}</title>{STYLE}</head><body>{MENU}{content}</body></html>"
        data = page.encode()                       # text -> bytes
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def security_layer(self, form_text=""):
        """KAVACH's security layer. Returns True if this request was an attack (now blocked)."""
        # Give the guard: the visitor's IP, the page address, any form text,
        # and the User-Agent (the name of their browser or tool).
        attacker = guard.check_web_request(
            self.client_address[0], self.path, form_text, self.headers.get("User-Agent", ""))
        if attacker:
            # 403 = "Forbidden". The visitor sees "Blocked by KAVACH".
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

    # ----- Pages -----

    def do_GET(self):
        """A browser asks for a page."""
        # Every request goes through the shield first. If it was an attack, stop here.
        if self.security_layer():
            return
        # Split the address into parts, e.g. "/search?q=shoes" -> path "/search", query "q=shoes".
        url = urlparse(self.path)

        if url.path == "/":
            # The home page.
            self.send_page("Demo Shop", "<h1>Welcome to Demo Shop</h1>"
                           "<p>A small practice website protected by KAVACH.</p>")
        elif url.path == "/login":
            self.login_page()
        elif url.path == "/search":
            # What did they search for? parse_qs turns "q=shoes" into {"q": ["shoes"]}.
            words = parse_qs(url.query).get("q", [""])[0]
            if fixer.load_website_settings()["safe_search"]:
                shown = html.escape(words)         # SAFE: <script> becomes harmless text
            else:
                shown = words                      # UNSAFE (on purpose): shown exactly as typed
            # Only show a result line if they actually searched for something.
            result = f"<p>You searched for: {shown}</p><p>No products found.</p>" if words else ""
            self.send_page("Search", f"""<h1>Search</h1>
            <form class="box" method="GET" action="/search">
              <input name="q" placeholder="Search products"> <button type="submit">Search</button>
            </form>{result}""")
        else:
            # Any other address: 404 = "Not Found".
            self.send_page("Not found", "<h1>Page not found</h1>", 404)

    def do_POST(self):
        """A browser sends a form (only the login form exists)."""
        # Read the form: first how many bytes, then the bytes themselves.
        length = int(self.headers.get("Content-Length", 0) or 0)
        form_text = self.rfile.read(length).decode(errors="ignore")
        # The shield also checks the form text (this is where  admin' --  is caught).
        if self.security_layer(form_text):
            return
        if urlparse(self.path).path != "/login":
            self.send_page("Not found", "<h1>Page not found</h1>", 404)
            return

        # Turn "username=admin&password=x" into a dictionary and take the two values.
        form = parse_qs(form_text)
        username = form.get("username", [""])[0]
        password = form.get("password", [""])[0]

        with DATABASE_LOCK:
            try:
                if fixer.load_website_settings()["safe_login"]:
                    # SAFE: the ? marks make the database treat the input only as data.
                    user = DATABASE.execute(
                        "SELECT username FROM users WHERE username = ? AND password = ?",
                        (username, password)).fetchone()
                else:
                    # UNSAFE (on purpose): the input is pasted straight into the SQL command.
                    # Typing  admin' --  as the username turns the password check into a comment.
                    # The command becomes:
                    #   SELECT username FROM users WHERE username = 'admin' --' AND password = '...'
                    # Everything after -- is ignored, so the password is never checked.
                    query = ("SELECT username FROM users WHERE username = '" + username +
                             "' AND password = '" + password + "'")
                    user = DATABASE.execute(query).fetchone()
            except sqlite3.Error:
                # Broken SQL (for example a stray quote): treat it as a failed login.
                user = None

        if user:
            # Logged in. user[0] is the username; escape it so it is safe to show.
            self.send_page("Welcome", f"<h1 class='ok'>Welcome, {html.escape(user[0])}!</h1>"
                           "<p>You are logged in.</p>")
        # Wrong login: tell the guard. On the 5th wrong login in 60 seconds it blocks the IP.
        elif guard.failed_login(self.client_address[0], self.headers.get("User-Agent", "")):
            self.send_page("Blocked", "<h1 class='error'>Blocked by KAVACH</h1>"
                           "<p>Too many wrong passwords. Your IP address has been blocked.</p>", 403)
        else:
            self.login_page("<p class='error'>Wrong username or password.</p>")


def start(port):
    """Start the website in the background, on all network cards."""
    # "0.0.0.0" = listen on every network card, so other machines can reach it.
    server = ThreadingHTTPServer(("0.0.0.0", port), DemoShop)
    # A background thread, so KAVACH can carry on with the next steps.
    # daemon=True: it stops when KAVACH stops.
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server
