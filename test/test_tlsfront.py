#!/usr/bin/env python3
"""Run tlsfront against a fake KX II web server (TLS 1.0, RSA key exchange, AES-CBC).

usage: test_tlsfront.py COMMAND...   e.g. test_tlsfront.py qemu-ppc-static dist/tlsfront-ppc
"""
import concurrent.futures
import http.server
import os
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import warnings

warnings.simplefilter("ignore", DeprecationWarning)
CMD = sys.argv[1:] or sys.exit(__doc__)
# Starts with NULs and holds every byte value, like the device's GIFs but worse
BINARY = b"\0\0" + bytes(range(256)) * 400
PAGE = b"<html>" + b"login page " * 4000 + b"</html>"


def lan_address():
    """tlsfront refuses a loopback backend, so find this machine's own address (sends nothing)."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect(("192.0.2.1", 9))
        return s.getsockname()[0]


class Device(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, code, headers, body):
        self.send_response(code)
        for k, v in headers.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/":
            host = self.headers["Host"].split(":")[0]
            self.reply(302, {"Location": f"https://{host}:443/auth.asp"}, b"moved")
        elif self.path == "/auth.asp":  # like the device: no Content-Length, ends at close
            self.reply(200, {"Content-Type": "text/html"}, PAGE)
        elif self.path == "/logo.gif":
            self.reply(200, {"Content-Length": str(len(BINARY))}, BINARY)
        else:
            self.reply(404, {}, b"nope")

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        self.reply(200, {"Content-Length": str(len(body))}, body)


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 64
    context = None

    def finish_request(self, request, address):
        with self.context.wrap_socket(request, server_side=True) as tls:
            super().finish_request(tls, address)

    def handle_error(self, request, address):
        print("backend:", repr(sys.exc_info()[1]), file=sys.stderr)


def start_backend(address, tmp):
    key, cert = os.path.join(tmp, "k.pem"), os.path.join(tmp, "c.pem")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=old",
                    "-keyout", key, "-out", cert], check=True, capture_output=True)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1
    ctx.set_ciphers("AES256-SHA:@SECLEVEL=0" if ssl.OPENSSL_VERSION.startswith("OpenSSL") else "AES256-SHA")
    ctx.load_cert_chain(cert, key)
    server = Server((address, 0), Device)
    server.context = ctx
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server.server_address[1]


def request(port, raw):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection(("127.0.0.1", port), 60) as s, ctx.wrap_socket(s) as t:
        t.sendall(raw)
        out = b""
        while chunk := t.recv(65536):
            out += chunk
        head, _, body = out.partition(b"\r\n\r\n")
        return t.version(), head.decode("latin1"), body


def get(port, path, extra=""):
    return request(port, f"GET {path} HTTP/1.1\r\nHost: localhost:{port}\r\n{extra}\r\n".encode())


def main():
    address = lan_address()
    for bad in ("127.0.0.1", "127.1.2.3", "0.0.0.0"):
        r = subprocess.run([*CMD, "0", bad, "443", "-", address, "kx2"], capture_output=True, text=True, timeout=60)
        assert r.returncode == 2 and "refusing loopback" in r.stderr, (bad, r)
    print("ok  refuses a loopback backend")

    with tempfile.TemporaryDirectory() as tmp:
        backend = start_backend(address, tmp)
        with socket.create_server(("127.0.0.1", 0)) as s:
            port = s.getsockname()[1]
        proxy = subprocess.Popen([*CMD, str(port), address, str(backend), "-", address, "kx2.example"],
                                 stdout=subprocess.PIPE, text=True)
        try:
            lines = [proxy.stdout.readline(), proxy.stdout.readline()]
            assert re.match(r"cert SHA256 ([0-9A-F]{2}:){31}[0-9A-F]{2}$", lines[0].strip()), lines
            assert lines[1].startswith(f"listening on {port}"), lines

            version, head, _ = get(port, "/")
            assert version == ("TLSv1.3" if ssl.HAS_TLSv1_3 else "TLSv1.2"), version
            assert "Location: /auth.asp\r\n" in head + "\r\n", head
            print(f"ok  {version}, redirect made relative")

            assert get(port, "/auth.asp")[2] == PAGE
            assert get(port, "/logo.gif")[2] == BINARY
            assert " 404 " in get(port, "/missing")[1]
            print("ok  text and binary bodies intact")

            form = b"a=1&b=" + b"x" * 50000
            post = b"POST /x HTTP/1.1\r\nHost: h\r\nContent-Length: %d\r\n\r\n" % len(form)
            assert request(port, post + form)[2] == form
            print("ok  POST")

            assert "502" in get(port, "/", "Transfer-Encoding: chunked\r\n")[1]
            assert "502" in get(port, "/", "Content-Length: 1\r\nContent-Length: 2\r\n")[1]
            print("ok  ambiguous requests refused")

            with concurrent.futures.ThreadPoolExecutor(30) as pool:
                bodies = list(pool.map(lambda _: get(port, "/logo.gif")[2], range(90)))
            assert all(b == BINARY for b in bodies), [len(b) for b in bodies]
            print("ok  90 requests, 30 at a time")

            pem = ssl.get_server_certificate(("127.0.0.1", port))
            text = subprocess.run(["openssl", "x509", "-noout", "-text"], input=pem, capture_output=True, text=True).stdout
            assert "DNS:kx2.example" in text and f"IP Address:{address}" in text, text
            print("ok  certificate names")

            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
            ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_1
            if ssl.OPENSSL_VERSION.startswith("OpenSSL"):
                ctx.set_ciphers("ALL:@SECLEVEL=0")
            try:
                with socket.create_connection(("127.0.0.1", port), 30) as s, ctx.wrap_socket(s):
                    raise AssertionError("TLS 1.1 accepted")
            except (ssl.SSLError, ConnectionError):
                print("ok  TLS 1.1 refused")
            time.sleep(0.5)
            assert proxy.poll() is None, "proxy died"
        finally:
            proxy.terminate()
            proxy.wait(10)
    print("all passed")


main()
