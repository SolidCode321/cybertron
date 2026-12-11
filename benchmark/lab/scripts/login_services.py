"""Login services for the CyberTron lab (stdlib only): Telnet, IMAP and an HTTP basic-auth admin page.

  login_services.py [--telnet PORTS] [--imap PORTS] [--http-basic PORTS] --users U:P[,U:P...]
                    [--fail-delay S]
Used by the test_v2 scenarios: the victim runs it as an "IP camera / home server" (Telnet :23,
IMAP :143, web admin :8081) that the attacker brute-forces, and the pretend-internet `isp` host
runs it as the household's mail provider (IMAP :143/:993, plaintext) for the benign phone.
Only the listed user:password pairs log in. No shell, no mail store: canned replies only.
Only ever reachable inside the lab networks (internal, no gateway). Logs one line per login.
"""

import argparse
import base64
import shlex
import socket
import socketserver
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ACCOUNTS: dict[str, str] = {}
FAIL_DELAY = 1.0
BODY = (b"From: newsletter@shop.example\r\nSubject: Your weekly deals\r\n\r\n" + b"x" * 3000 + b"\r\n")


def ports(s: str) -> list[tuple[str, int]]:
    out = []
    for p in s.split(","):
        p = p.strip()
        if p:
            host, _, port = p.rpartition(":")
            out.append((host or "0.0.0.0", int(port)))
    return out


def ok(user: str, password: str) -> bool:
    return ACCOUNTS.get(user) == password


def log(proto: str, addr, user: str, good: bool) -> None:
    print(f"{proto} {addr[0]} user={user!r} {'OK' if good else 'FAIL'}", flush=True)


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class LineHandler(socketserver.BaseRequestHandler):
    def setup(self):
        self.request.settimeout(60)
        self.buf = b""

    def send(self, s: str) -> None:
        self.request.sendall(s.encode())

    def readline(self) -> str | None:
        while True:
            for sep in (b"\r\n", b"\n", b"\r\x00", b"\r"):
                i = self.buf.find(sep)
                if i >= 0:
                    line, self.buf = self.buf[:i], self.buf[i + len(sep):]
                    return strip_iac(line).decode("latin-1").strip("\x00")
            try:
                part = self.request.recv(4096)
            except OSError:
                return None
            if not part:
                return None
            self.buf += part


def strip_iac(b: bytes) -> bytes:
    """Drop Telnet IAC negotiation (IAC cmd [opt]) from a line."""
    out, i = bytearray(), 0
    while i < len(b):
        if b[i] == 255 and i + 1 < len(b):
            i += 3 if 251 <= b[i + 1] <= 254 else 2
            continue
        out.append(b[i])
        i += 1
    return bytes(out)


class Telnet(LineHandler):
    """busybox-telnetd-like login: 3 tries per connection, 'Login incorrect' on failure."""

    def handle(self):
        self.send("\r\nlab-ipcam login: ")
        for _ in range(3):
            user = self.readline()
            while user == "":
                user = self.readline()
            if user is None:
                return
            self.send("Password: ")
            pw = self.readline()
            if pw is None:
                return
            good = ok(user, pw)
            log("telnet", self.client_address, user, good)
            if good:
                self.send("\r\n\r\nBusyBox v1.36.1 built-in shell (ash)\r\n\r\n~ # ")
                self.readline()
                return
            time.sleep(FAIL_DELAY)
            self.send("\r\nLogin incorrect\r\nlab-ipcam login: ")


class Imap(LineHandler):
    def handle(self):
        self.send("* OK [CAPABILITY IMAP4rev1 LITERAL+ AUTH=PLAIN] Lab IMAP ready.\r\n")
        authed = False
        while True:
            line = self.readline()
            if line is None:
                return
            parts = line.split(" ", 2)
            if len(parts) < 2:
                self.send("* BAD Error in IMAP command\r\n")
                continue
            tag, cmd, rest = parts[0], parts[1].upper(), (parts[2] if len(parts) > 2 else "")
            if cmd == "CAPABILITY":
                self.send(f"* CAPABILITY IMAP4rev1 LITERAL+ AUTH=PLAIN IDLE\r\n{tag} OK Capability completed.\r\n")
            elif cmd == "LOGIN":
                try:
                    user, pw = (shlex.split(rest) + ["", ""])[:2]
                except ValueError:
                    user, pw = rest, ""
                authed = ok(user, pw)
                log("imap", self.client_address, user, authed)
                if authed:
                    self.send(f"{tag} OK [CAPABILITY IMAP4rev1 IDLE] Logged in\r\n")
                else:
                    time.sleep(FAIL_DELAY)
                    self.send(f"{tag} NO [AUTHENTICATIONFAILED] Authentication failed.\r\n")
            elif cmd in ("SELECT", "EXAMINE") and authed:
                self.send(f"* FLAGS (\\Seen \\Answered)\r\n* 42 EXISTS\r\n* 0 RECENT\r\n"
                          f"* OK [UIDVALIDITY 1700000000] UIDs valid\r\n{tag} OK [READ-WRITE] Select completed.\r\n")
            elif cmd == "STATUS" and authed:
                self.send(f"* STATUS INBOX (MESSAGES 42 UNSEEN 2)\r\n{tag} OK Status completed.\r\n")
            elif cmd in ("FETCH", "UID") and authed:
                if "BODY" in rest.upper() or "RFC822" in rest.upper():
                    self.request.sendall(f"* 41 FETCH (BODY[] {{{len(BODY)}}}\r\n".encode() + BODY + b")\r\n")
                else:
                    self.send("* 41 FETCH (FLAGS (\\Seen) RFC822.SIZE 3070)\r\n")
                self.send(f"{tag} OK Fetch completed.\r\n")
            elif cmd == "NOOP":
                self.send(f"{tag} OK NOOP completed.\r\n")
            elif cmd == "LOGOUT":
                self.send(f"* BYE Logging out\r\n{tag} OK Logout completed.\r\n")
                return
            else:
                self.send(f"{tag} BAD Error in IMAP command {cmd}\r\n")


class Basic(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def do_GET(self):  # noqa: N802
        auth = self.headers.get("Authorization", "")
        user = pw = ""
        if auth.startswith("Basic "):
            try:
                user, _, pw = base64.b64decode(auth[6:]).decode("latin-1").partition(":")
            except ValueError:
                pass
        good = bool(auth) and ok(user, pw)
        if auth:
            log("http-basic", self.client_address, user, good)
        if good:
            body = b"<html><body><h1>IPCam admin</h1><p>Stream: online</p></body></html>"
            self.send_response(200)
        else:
            if auth:
                time.sleep(FAIL_DELAY / 2)
            body = b"<html><body>401 Unauthorized</body></html>"
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Basic realm="IPCam"')
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_HEAD = do_GET  # noqa: N815

    def log_message(self, fmt, *args):
        pass


def main() -> None:
    global FAIL_DELAY
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--telnet", default="")
    p.add_argument("--imap", default="")
    p.add_argument("--http-basic", default="")
    p.add_argument("--users", required=True, help="user:password[,user:password...]")
    p.add_argument("--fail-delay", type=float, default=1.0)
    a = p.parse_args()
    FAIL_DELAY = a.fail_delay
    for pair in a.users.split(","):
        u, _, pw = pair.partition(":")
        ACCOUNTS[u] = pw
    servers = [Server(hp, Telnet) for hp in ports(a.telnet)]
    servers += [Server(hp, Imap) for hp in ports(a.imap)]
    servers += [ThreadingHTTPServer(hp, Basic) for hp in ports(a.http_basic)]
    for s in servers:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    print(f"login_services up: telnet={a.telnet} imap={a.imap} http-basic={a.http_basic}", flush=True)
    threading.Event().wait()


if __name__ == "__main__":
    socket.setdefaulttimeout(60)
    main()
