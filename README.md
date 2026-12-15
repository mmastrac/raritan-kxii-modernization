# raritan-kxii-modernization

Modern TLS for the Raritan Dominion KX II, a KVM-over-IP switch whose own web server only speaks TLS 1.0.

`tlsfront` is a small proxy that runs on the KX II. It accepts TLS 1.3 (or 1.2) on a port you choose and passes requests to the stock web server. It is one static binary, built with current OpenSSL, and it runs from `/tmp`, so a reboot removes it.

Tested on a KX2-432 with firmware 2.7.0.5. This is an unofficial project, not affiliated with Raritan or Legrand.

## Build

You need zig (see `versions.env` for the version), perl, make and curl. Linux and macOS both work.

```sh
./build.sh           # dist/tlsfront-ppc
```

To test on your own machine:

```sh
./build.sh native
python3 test/test_tlsfront.py dist/tlsfront-native
```

The tests use your machine's LAN address. On a VPN they can stall or fail, so disconnect first.

CI builds the PowerPC binary and runs the same tests on it under QEMU. Each run attaches the binary as an artifact, and pushing a `v*` tag publishes a release.

## Install

You need a root shell on the KX II. Its BusyBox has no `wget`, `curl` or `nc`, but its `telnet` client can fetch a file.

On your computer:

```sh
python3 tools/serve.py dist/tlsfront-ppc 9000
```

On the KX II, replacing the addresses and name with yours:

```sh
cd /tmp
telnet YOUR_COMPUTER_IP 9000 | gunzip > tlsfront
md5sum tlsfront      # compare with your copy
chmod 700 tlsfront
./tlsfront 8443 KXII_LAN_IP 443 /tmp/tlsfront.log KXII_LAN_IP kvm.example.com
cat /tmp/tlsfront.log
```

Then open `https://KXII_LAN_IP:8443`. The certificate is self-signed and regenerated on each start, so compare its SHA-256 fingerprint with the one in the log before accepting it.

To stop it, `kill` the pid it printed.

## Things to know

- **Use the LAN IP as the backend, never 127.0.0.1.** The KX II treats loopback connections as its Local Console Port and serves them a different login page. `tlsfront` refuses to start with a loopback backend.
- **The KX II sees its own address as the client.** Its logs and any IP-based access rules won't see the real one.
- **Only web pages are covered.** The KVM viewer uses its own connections.
- **The stock ports stay open.** This adds a port; it doesn't turn off TLS 1.0 on 443.

## Hardware notes

| | |
|---|---|
| CPU | PowerPC 405GPr, 400 MHz, 32-bit big-endian, no FPU |
| Memory | 104 MB |
| Kernel | Linux 2.6.23.1 |
| C library | uClibc 0.9.29 (not used; the binary is static musl) |

Measured with OpenSSL 4.1.1:

| Operation | Speed |
|---|---|
| ECDSA P-256 sign | 26/s |
| X25519 | 96/s |
| RSA-2048 sign | 6/s |
| ChaCha20-Poly1305 | 12 MB/s |
| AES-128-GCM | 3 MB/s |

This is why `tlsfront` uses a P-256 key and prefers ChaCha20.

Each connection gets its own process. An earlier threaded version crashed on the device under concurrent load, and the cause wasn't found.

## License

MIT. Release binaries include OpenSSL (Apache-2.0) and musl (MIT).
