#!/system/bin/sh
# KernelSU service.d hook: keep the malware-lab network jail applied (see lab-net.sh).
# Checks every 5 s that the jail rules exist and come first; reapplies them unless the
# jail was switched off on purpose (lab-net.sh off).
# LAB_NET_ONCE=1 runs one check/reapply pass and exits (used by tests).
D=${LAB_DIR:-/data/adb/anubee-lab}

# `reapply` takes the same lock as on/off and re-checks the off flag once it holds it
tick() {
    [ -e $D/off ] && return 0
    out=$(sh $D/lab-net.sh reapply 2>/dev/null) || {
        echo "$(date '+%F %T') reapply FAILED" >> $D/watchdog.log; return 0; }
    [ "$out" = reapplied ] && echo "$(date '+%F %T') reapplied" >> $D/watchdog.log
    return 0
}

# a lock file from before the reboot can only be stale (pid reuse would fool kill -0); setup sets
# LAB_NET_NO_RESET=1 when it starts the watchdog on a running phone, where a lock may be live
[ "$LAB_NET_NO_RESET" = 1 ] || rm -rf $D/lock
if [ "$LAB_NET_ONCE" = 1 ]; then
    tick
else
    (
        until iptables -w 10 -S OUTPUT >/dev/null 2>&1; do sleep 1; done
        while true; do
            tick
            sleep 5
        done
    ) &
fi
