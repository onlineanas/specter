"""A deliberately vulnerable web server for testing GhostRecon offline.

It has real SQL injection, cross-site scripting and command injection, so it only
ever listens on 127.0.0.1. Stop it when you are done.

    python3 tests/mock_target.py [http_port] [https_port] [drupal|joomla]
"""
import http.server
import shutil
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import threading
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

HOME = """<!DOCTYPE html><html><head><title>Mock shop</title>
<meta name=generator content="MockCMS 4.2.1">
<link rel=stylesheet href=/wp-content/themes/mock/style.css>
<script src=/static/jquery-1.12.4.min.js></script><script src=/static/app.js?ver=2.3.0></script>
<script src=https://cdn.example.net/npm/bootstrap@4.5.0/dist/js/bootstrap.min.js></script>
</head><body><!-- ShopTheme v3.1.7 -->
<a href="/login">Log in</a> <a href="/item?id=1">Item</a> <a href="/search?q=shoes">Search</a>
<a href="/ping?host=127.0.0.1">Ping</a>
<a href="http://outside.example.net/">Partner</a>
<form action=/search><input name=q></form></body></html>"""


CMS_PAGES = {
    "drupal": {"/": '<meta name="Generator" content="Drupal 7 (http://drupal.org)"><script>jQuery.extend(Drupal.settings,'
                    '{"basePath":"/"});</script><link href=/sites/all/themes/mock/style.css>',
               "/CHANGELOG.txt": "Drupal 7.57, 2018-02-21\n-----------------------\n",
               "/sites/all/modules/": 403, "/sites/all/modules/views/": 403, "/misc/drupal.js": "var Drupal = {};"},
    "joomla": {"/": '<meta name="generator" content="Joomla! - Open Source Content Management">'
                    '<script src=/media/jui/js/jquery.min.js></script><a href=/index.php?option=com_users>Users</a>',
               "/administrator/manifests/files/joomla.xml": "<extension><version>3.4.4</version></extension>",
               "/administrator/": "<title>Mock - Administration</title>", "/robots.txt": "Disallow: /administrator/"},
}


class Handler(http.server.BaseHTTPRequestHandler):
    server_version, sys_version = "Apache/2.4.25", ""
    protocol_version = "HTTP/1.1"
    timeout = 15        # close idle connections, like a real server
    cms = ""

    def log_message(self, *args):
        pass

    def reply(self, body, status=200):
        data = body.encode("utf-8", "replace")
        self.send_response(status)
        path = urlsplit(self.path).path
        kind = {"js": "text/javascript", "json": "application/json"}.get(path.rsplit(".", 1)[-1], "text/html")
        self.send_header("Content-Type", f"{kind}; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        if self.path == "/":
            self.send_header("Set-Cookie", "PHPSESSID=mock123; path=/")
            self.send_header("Set-Cookie", "csrftoken=mock456; path=/; Secure; SameSite=Lax")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def do_GET(self):
        length = int(self.headers.get("Content-Length") or 0)
        posted = self.rfile.read(length).decode("utf-8", "replace")
        parts = urlsplit(self.path)
        values = {k: v[-1] for k, v in parse_qs(parts.query + "&" + posted, keep_blank_values=True).items()}
        page = CMS_PAGES.get(self.cms, {}).get(parts.path)
        if page:
            self.reply("Forbidden", page) if isinstance(page, int) else self.reply(page)
        elif self.cms:
            self.reply("<h1>Not Found</h1>", 404)
        elif parts.path == "/":
            self.reply(HOME)
        elif parts.path == "/static/":
            self.reply('<title>Index of /static</title><h1>Index of /static</h1><a href="../">Parent</a>'
                       '<a href="app.js">app.js</a>')
        elif parts.path == "/login":
            self.reply("<title>login</title><h1>login page</h1><form method=post action=/login><input name=user>"
                       "<input name=password type=password></form>"
                       "<form method=post action=/contact><input name=csrf_token type=hidden value=1></form>")
        elif parts.path in ("/admin", "/backup", "/config.php"):
            self.reply(f"<title>{parts.path[1:]}</title><h1>{parts.path[1:]} page</h1>")
        elif parts.path == "/static/jquery-1.12.4.min.js":
            self.reply("/*! jQuery v1.12.4 | (c) jQuery Foundation */\nvar jq={jquery:\"1.12.4\"};")
        elif parts.path == "/static/app.js":
            made_up = "AKIA" + "Z7QHMXV2LPWDKRNT"          # in two parts, so nobody mistakes it for a real leak
            self.reply("/*!\n * lodash 4.17.15\n * Licensed MIT, see version 2.0 of the terms\n */\n"
                       f"var a=1, awsKey='{made_up}';")
        elif parts.path == "/package.json":
            self.reply('{"name": "mock-shop", "version": "2.3.0", "dependencies": {"express": "^4.16.0"}}')
        elif parts.path == "/search":
            extra = f"<p>Debug: {values['debug']}</p>" if "debug" in values else ""
            self.reply(f"<title>Search</title><h1>Results for {values.get('q', '')}</h1>{extra}")
        elif parts.path == "/item":
            self.item(values.get("id", "1"))
        elif parts.path == "/ping":
            result = subprocess.run(f"echo checking {values.get('host', '')}", shell=True, capture_output=True,
                                    text=True, errors="replace", timeout=30)
            self.reply(f"<title>Ping</title><pre>{result.stdout}</pre>")
        else:
            self.reply("<h1>Not Found</h1>", 404)

    do_POST = do_HEAD = do_GET

    def do_OPTIONS(self):
        self.send_response(200)
        self.send_header("Allow", "GET, HEAD, POST, PUT, TRACE")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_TRACE(self):
        self.reply(f"{self.requestline}\r\n{self.headers}")

    def item(self, value):
        db = sqlite3.connect(":memory:")
        db.execute("create table items (id integer, name text)")
        db.executemany("insert into items values (?, ?)", [(1, "Red shoes"), (2, "Blue shoes")])
        try:
            rows = db.execute(f"select name from items where id = {value}").fetchall()
            self.reply("<title>Item</title>" + "".join(f"<p>{row[0]}</p>" for row in rows))
        except sqlite3.Error as error:
            self.reply(f"<title>Item</title><p>SQLite error: {error}</p>", 500)
        finally:
            db.close()


def start(http_port=0, https_port=0, cms=""):
    """Start both servers in the background. Returns (http server, https server).

    cms can be "drupal" or "joomla", to serve just enough of one for the scanners to recognise it.
    """
    handler = type("Handler", (Handler,), {"cms": cms})
    plain = http.server.ThreadingHTTPServer(("127.0.0.1", http_port), handler)
    secure = http.server.ThreadingHTTPServer(("127.0.0.1", https_port), handler)
    folder = Path(tempfile.mkdtemp())
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=localhost",
                    "-keyout", folder / "key.pem", "-out", folder / "cert.pem"], check=True, capture_output=True)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(folder / "cert.pem", folder / "key.pem")
    shutil.rmtree(folder)
    # Handshake in the worker thread, so a slow client cannot block everyone else.
    secure.socket = context.wrap_socket(secure.socket, server_side=True, do_handshake_on_connect=False)
    for server in (plain, secure):
        server.daemon_threads = True
        server.handle_error = lambda *args: None
        threading.Thread(target=server.serve_forever, daemon=True).start()
    return plain, secure


if __name__ == "__main__":
    ports = [int(p) for p in sys.argv[1:3]] + [8180, 8543][len(sys.argv[1:3]):]
    start(*ports, *sys.argv[3:4])
    print(f"Mock target: http://127.0.0.1:{ports[0]} and https://127.0.0.1:{ports[1]}. Ctrl-C stops it.", flush=True)
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        pass
