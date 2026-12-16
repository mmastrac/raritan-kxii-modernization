#!/bin/sh
# Started by the KX II's inetd for each connection. Usage in inetd.conf:
#   telnet-debug stream tcp nowait root /PATH/inetd-ssh.sh /PATH/inetd-ssh.sh
# inetd points stderr at the network connection, where log lines would corrupt SSH,
# so the log goes to a file in RAM instead.
d=${0%/*}
log=${DROPBEAR_LOG:-/tmp/dropbear-inetd.log}
# The KX II has no wc; the size is the fifth field of ls -l
[ -f "$log" ] && set -- $(ls -l "$log") && [ "$5" -gt 65536 ] && mv -f "$log" "$log.old"
exec 2>> "$log"

# dropbear looks for scp here (see dropbear/localoptions.h); it is RAM, so empty after a boot
b=/tmp/dropbear-modern/bin
[ -e $b/scp ] || { mkdir -p $b; ln -s "$d/dropbearmulti" $b/scp; }

exec $RUNNER "$d/dropbearmulti" dropbear -i -r "$d/ed25519_host_key" -D "$d/keys" -c "$d/login.sh"
