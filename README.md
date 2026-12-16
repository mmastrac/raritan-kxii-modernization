# raritan-kxii-modernization

Modern TLS and SSH for the Raritan Dominion KX II, a KVM-over-IP switch whose own web server only speaks TLS 1.0 and whose SSH server dates from 2014.

`tlsfront` is a small proxy that runs on the KX II. It accepts TLS 1.3 (or 1.2) on a port you choose and passes requests to the stock web server. It is one static binary, built with current OpenSSL.

`dropbearmulti` is a current [dropbear](https://matt.ucc.asn.au/dropbear/dropbear.html) SSH server with scp, for a root shell beside the stock SSH server.

Both run from `/tmp`, which is RAM, so a reboot removes them. Neither changes the stock firmware. Dropbear can also be [installed to flash](#keep-dropbear-across-reboots).

Tested on a KX2-432 with firmware 2.7.0.5. This is an unofficial project, not affiliated with Raritan or Legrand.

## Build

You need zig (see `versions.env` for the version), perl, make and curl. Linux and macOS both work.

```sh
./build.sh           # dist/tlsfront-ppc
./build-dropbear.sh  # dist/dropbearmulti-ppc
```

To test on your own machine:

```sh
./build.sh native
python3 test/test_tlsfront.py dist/tlsfront-native
```

The tests use your machine's LAN address. On a VPN they can stall or fail, so disconnect first.

CI builds both PowerPC binaries and tests them under QEMU. Each run attaches them as an artifact, and pushing a `v*` tag publishes a release.

## Install tlsfront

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

## Run dropbear

Fetch `dist/dropbearmulti-ppc` the same way, then on the KX II:

```sh
mkdir -m 755 /tmp/dropbear-modern /tmp/dropbear-modern/bin
mkdir -m 700 /tmp/dropbear-modern/keys
cd /tmp/dropbear-modern
telnet YOUR_COMPUTER_IP 9000 | gunzip > bin/dropbearmulti
chmod 755 bin/dropbearmulti
ln -s dropbearmulti bin/scp
ln -s dropbearmulti bin/dropbearkey
echo 'YOUR_SSH_PUBLIC_KEY' > keys/authorized_keys
chmod 600 keys/authorized_keys
bin/dropbearkey -t ed25519 -f ed25519_host_key
bin/dropbearmulti dropbear -p KXII_LAN_IP:2222 -r $PWD/ed25519_host_key -D $PWD/keys 2> log
```

Check the fingerprint `dropbearkey` prints when you first connect:

```sh
ssh -p 2222 root@KXII_LAN_IP
scp -O -P 2222 file root@KXII_LAN_IP:/tmp/
```

- **Keys only.** Password login is compiled out, because the stock password file has many root-equivalent accounts.
- **Start it as `dropbearmulti`.** The stock firmware runs `killall -9 dropbear` when it restarts its own SSH server.
- **You log in as root.** Files you change outside `/tmp`, `/var` and `/dev` are on flash and survive a reboot.
- To stop it: `kill $(cat /tmp/dropbear-modern/pid); rm -r /tmp/dropbear-modern`

## Keep dropbear across reboots

This writes to flash. Keep another way in until you have seen it survive a reboot.

`tools/inetd-ssh.sh` lets the KX II's own inetd start dropbear for each connection. Put these in one directory on flash, such as `/flashdisk/oem/ssh`, owned by root and not writable by others:

- `dropbearmulti`, `inetd-ssh.sh` and `login.sh`, mode 755
- `ed25519_host_key`, mode 600
- `keys/authorized_keys`, mode 600, in a mode 700 directory

Then point an `/etc/inetd.conf` service at it, here port 24, and send inetd a HUP:

```
telnet-debug stream tcp nowait root /flashdisk/oem/ssh/inetd-ssh.sh /flashdisk/oem/ssh/inetd-ssh.sh
```

The stock firmware does not start inetd at boot, so something of yours has to.

A login without a command opens the stock menu, with a root shell added as an entry. `ssh HOST COMMAND`, scp and piped scripts skip the menu. The menu's `reset` entry reboots the KX II.

The log is `/tmp/dropbear-inetd.log`.

## Things to know about tlsfront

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

MIT. Binaries include OpenSSL (Apache-2.0), dropbear (MIT-style, see its LICENSE) and musl (MIT).
