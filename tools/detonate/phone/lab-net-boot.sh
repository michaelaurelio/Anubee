#!/system/bin/sh
# KernelSU service.d hook: keep the malware-lab network jail applied (see lab-net.sh).
# Checks every 5 s that the jail rules exist and come first; reapplies them unless the
# jail was switched off on purpose (lab-net.sh off).
# LAB_NET_ONCE=1 runs one check/reapply pass and exits (used by tests).
D=${LAB_DIR:-/data/adb/anubee-lab}

tick() {
    if [ ! -e $D/off ] && ! sh $D/lab-net.sh check; then
        if sh $D/lab-net.sh on >/dev/null 2>&1; then
            echo "$(date '+%F %T') reapplied" >> $D/watchdog.log
        else
            echo "$(date '+%F %T') reapply FAILED" >> $D/watchdog.log
        fi
    fi
}

if [ "$LAB_NET_ONCE" = 1 ]; then
    tick
else
    (
        until iptables -S OUTPUT >/dev/null 2>&1; do sleep 1; done
        while true; do
            tick
            sleep 5
        done
    ) &
fi
