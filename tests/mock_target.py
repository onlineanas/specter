"""A deliberately vulnerable web server for testing Specter offline.

It has real SQL injection, cross-site scripting and command injection, so it only
ever listens on 127.0.0.1. Stop it when you are done.

    python3 tests/mock_target.py [http_port] [https_port]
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
<link rel=stylesheet href=/wp-content/themes/mock/style.css></head><body>
<a href="/item?id=1">Item</a> <a href="/search?q=shoes">Search</a> <a href="/ping?host=127.0.0.1">Ping</a>
<a href="http://outside.example.net/">Partner</a>
<form action=/search><input name=q></form></body></html>"""


class Handler(http.server.BaseHTTPRequestHandler):
    server_version, sys_version = "Apache/2.4.25", ""
    protocol_version = "HTTP/1.1"
    timeout = 15        # close idle connections, like a real server

    def log_message(self, *args):
        pass

    def reply(self, body, status=200):
        data = body.encode("utf-8", "replace")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def do_GET(self):
        length = int(self.headers.get("Content-Length") or 0)
        posted = self.rfile.read(length).decode("utf-8", "replace")
        parts = urlsplit(self.path)
        values = {k: v[-1] for k, v in parse_qs(parts.query + "&" + posted, keep_blank_values=True).items()}
        if parts.path == "/":
            self.reply(HOME)
        elif parts.path in ("/admin", "/backup", "/config.php", "/login"):
            self.reply(f"<title>{parts.path[1:]}</title><h1>{parts.path[1:]} page</h1>")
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


def start(http_port=0, https_port=0):
    """Start both servers in the background. Returns (http server, https server)."""
    plain = http.server.ThreadingHTTPServer(("127.0.0.1", http_port), Handler)
    secure = http.server.ThreadingHTTPServer(("127.0.0.1", https_port), Handler)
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
    ports = [int(p) for p in sys.argv[1:3]] + [8180, 8543][len(sys.argv) - 1:]
    start(*ports)
    print(f"Mock target: http://127.0.0.1:{ports[0]} and https://127.0.0.1:{ports[1]}. Ctrl-C stops it.", flush=True)
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        pass
