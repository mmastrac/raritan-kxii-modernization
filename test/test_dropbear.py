#!/usr/bin/env python3
"""Run our dropbear and log in with the system OpenSSH client. Needs root, like the KX II.

usage: sudo test_dropbear.py COMMAND...   e.g. test_dropbear.py qemu-ppc dist/dropbearmulti-ppc
"""
import concurrent.futures
import os
import re
import shutil
import socket
import subprocess
import sys
import time

CMD = sys.argv[1:] or sys.exit(__doc__)
CMD[-1] = os.path.abspath(CMD[-1])
if os.geteuid():
    sys.exit("run as root")
BLOB = bytes(range(256)) * 2048

# The built-in default directory, where dropbear also looks for scp
PREFIX = "/tmp/dropbear-modern"
# authorized_keys can't sit under this machine's world-writable /tmp (the KX II's /tmp isn't)
WORK = "/root/dropbear-test"


def run(*args, **kw):
    return subprocess.run(args, capture_output=True, timeout=120, **kw)


def wait_for(port, proc):
    for _ in range(100):
        assert proc.poll() is None, proc.stdout.read()
        try:
            socket.create_connection(("127.0.0.1", port), 1).close()
            return
        except OSError:
            time.sleep(0.1)
    raise AssertionError("server didn't start")


def main():
    for d in (PREFIX, WORK):
        if os.path.lexists(d):
            sys.exit(f"{d} already exists")
    server = None
    try:
        os.makedirs(WORK + "/keys", 0o700)
        os.makedirs(PREFIX + "/bin", 0o755)
        shutil.copy(CMD[-1], PREFIX + "/bin/scp")
        for name in ("good", "bad"):
            assert run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", f"{WORK}/{name}").returncode == 0
        shutil.copy(WORK + "/good.pub", WORK + "/keys/authorized_keys")
        os.chmod(WORK + "/keys/authorized_keys", 0o600)

        r = run(*CMD, "dropbearkey", "-t", "ed25519", "-f", WORK + "/host")
        assert r.returncode == 0, r
        pub = re.search(rb"^ssh-ed25519 \S+", r.stdout, re.M).group().decode()
        print("ok  host key generated")

        with socket.create_server(("127.0.0.1", 0)) as s:
            port = s.getsockname()[1]
        with open(WORK + "/known_hosts", "w") as f:
            f.write(f"[127.0.0.1]:{port} {pub}\n")
        server = subprocess.Popen([*CMD, "dropbear", "-F", "-p", f"127.0.0.1:{port}", "-r", WORK + "/host",
                                   "-D", WORK + "/keys", "-P", WORK + "/pid"],
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        wait_for(port, server)

        def opts(key):
            return ["-F", "/dev/null", "-i", f"{WORK}/{key}", "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
                    "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={WORK}/known_hosts"]

        def ssh(*cmd, key="good", flags=(), **kw):
            return run("ssh", *opts(key), "-p", str(port), *flags, "root@127.0.0.1", *cmd, **kw)

        r = ssh("echo hello; exit 7", flags=["-v"])
        assert (r.returncode, r.stdout) == (7, b"hello\n"), r
        kex = re.search(rb"kex: algorithm: (\S+)", r.stderr).group(1).decode()
        assert kex.startswith(("mlkem768x25519", "sntrup761x25519")), kex
        print(f"ok  key login with default client settings ({kex})")

        r = ssh("true", key="bad", flags=["-v"])
        assert r.returncode == 255 and b"Permission denied (publickey)." in r.stderr, r
        print("ok  unknown key refused, password login not offered")

        r = ssh("cat", input=BLOB)
        assert r.stdout == BLOB, len(r.stdout)
        print("ok  binary-clean pipe")

        # Keep stdin open: end-of-input hangs up the terminal straight away
        shell = subprocess.Popen(["ssh", *opts("good"), "-p", str(port), "-tt", "root@127.0.0.1"],
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        shell.stdin.write(b"tty; exit 5\n")
        shell.stdin.flush()
        out = shell.stdout.read()
        assert shell.wait(60) == 5 and b"/dev/pts/" in out, (shell.returncode, out)
        print("ok  interactive terminal")

        with open(WORK + "/blob", "wb") as f:
            f.write(BLOB)
        for a, b in ((f"{WORK}/blob", f"root@127.0.0.1:{WORK}/up"), (f"root@127.0.0.1:{WORK}/up", f"{WORK}/down")):
            r = run("scp", "-O", *opts("good"), "-P", str(port), a, b)
            assert r.returncode == 0, r
        with open(WORK + "/down", "rb") as f:
            assert f.read() == BLOB
        print("ok  scp both ways")

        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            out = list(pool.map(lambda i: ssh(f"echo {i}").stdout, range(12)))
        assert out == [b"%d\n" % i for i in range(12)], out
        print("ok  12 logins, 4 at a time")

        for name in "inetd-ssh.sh", "login.sh":
            shutil.copy(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../tools", name), WORK)
        with open(WORK + "/log", "w") as f:
            f.write("x" * 70000)
        shutil.copy(CMD[-1], WORK + "/dropbearmulti")
        os.rename(WORK + "/host", WORK + "/ed25519_host_key")
        with socket.create_server(("127.0.0.1", 0)) as inetd:
            p = inetd.getsockname()[1]
            with open(WORK + "/known_hosts", "a") as f:
                f.write(f"[127.0.0.1]:{p} {pub}\n")
            client = subprocess.Popen(["ssh", *opts("good"), "-p", str(p), "root@127.0.0.1", "echo inetd; exit 4"],
                                      stdout=subprocess.PIPE)
            conn, _ = inetd.accept()
            with conn:
                child = subprocess.Popen([WORK + "/inetd-ssh.sh"], stdin=conn, stdout=conn, stderr=conn,
                                         env={**os.environ, "RUNNER": " ".join(CMD[:-1]), "DROPBEAR_LOG": WORK + "/log"})
            assert client.communicate(timeout=60)[0] == b"inetd\n" and client.returncode == 4, client.returncode
            child.wait(30)
        with open(WORK + "/log") as f:
            log = f.read()
        assert "Pubkey auth succeeded" in log and "xxx" not in log and os.path.exists(WORK + "/log.old")
        print("ok  inetd launcher")

        assert server.poll() is None, "server died"
        assert sorted(os.listdir(PREFIX)) == ["bin"], os.listdir(PREFIX)
    finally:
        if server:
            server.terminate()
            log = server.communicate(timeout=10)[0].decode(errors="replace")
            if sys.exc_info()[0]:
                print("--- server log\n" + log)
        for d in (PREFIX, WORK):
            shutil.rmtree(d, ignore_errors=True)
    print("all passed")


main()
