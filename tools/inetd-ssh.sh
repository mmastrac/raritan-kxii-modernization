#!/bin/sh
# Started by the KX II's inetd for each connection. Usage in inetd.conf:
#   telnet-debug stream tcp nowait root /PATH/inetd-ssh.sh /PATH/inetd-ssh.sh
# inetd points stderr at the network connection, where log lines would corrupt SSH,
# so the log goes to a file in RAM instead.
d=${0%/*}
log=${DROPBEAR_LOG:-/tmp/dropbear-inetd.log}
[ "$(wc -c 2>/dev/null < "$log" || echo 0)" -gt 65536 ] && mv -f "$log" "$log.old"
exec 2>> "$log"
exec $RUNNER "$d/dropbearmulti" dropbear -i -r "$d/ed25519_host_key" -D "$d/keys"
