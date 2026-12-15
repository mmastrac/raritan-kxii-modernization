#!/usr/bin/env python3
"""Serve one file to the KX II's BusyBox telnet client, which is the only way to pull files.

On the KX II:  telnet HOST PORT | gunzip > /tmp/tlsfront
"""
import gzip
import socket
import sys

if len(sys.argv) != 3:
    sys.exit(f"usage: {sys.argv[0]} FILE PORT")
with open(sys.argv[1], "rb") as f:
    # telnet treats 0xFF as a command byte, so double it
    data = gzip.compress(f.read(), 9).replace(b"\xff", b"\xff\xff")
with socket.create_server(("0.0.0.0", int(sys.argv[2]))) as server:
    print(f"serving {sys.argv[1]} on port {sys.argv[2]}; ctrl-c to stop", flush=True)
    while True:
        conn, peer = server.accept()
        print("connection from", peer[0], flush=True)
        with conn:
            try:
                conn.sendall(data)
                conn.shutdown(socket.SHUT_WR)
                conn.settimeout(10)
                while conn.recv(4096):
                    pass
            except OSError as e:
                print("error:", e, flush=True)
