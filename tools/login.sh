#!/bin/sh
# Runs for every login that comes through inetd-ssh.sh.
# With a command (ssh HOST COMMAND, scp) it runs the command. Without one it opens the
# KX II's own menu, plus an entry for a root shell.

if [ -n "$SSH_ORIGINAL_COMMAND" ]; then
    c=$SSH_ORIGINAL_COMMAND
    unset SSH_ORIGINAL_COMMAND
    exec /bin/sh -c "$c"
fi

# The menu loops forever at end of input, so it is only for terminals
menu=/bin/menu.sh
[ -t 0 ] && [ -r $menu ] && grep -q '^do_loop$' $menu || exec /bin/sh

exec /bin/sh -c "$(sed '/^do_loop$/d' $menu)
add_entry shell /bin/sh 'root shell (exit returns to this menu)'
do_loop"
