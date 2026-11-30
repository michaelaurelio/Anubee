#!/system/bin/sh
# Malware-lab network jail for the phone (run as root). Usage: lab-net.sh on|off|status|check|reapply|probe
# Installed at /data/adb/anubee-lab/; the boot script lab-net-boot.sh keeps it applied.
# on:  every DNS/TCP packet leaving on Wi-Fi is redirected to the laptop's fake internet
#      (fakenet.py on $LAB); anything else leaving on ANY interface except loopback is
#      dropped (IPv6 included). Only on Wi-Fi are allowed: DHCP renew to broadcast/$LAB,
#      the fakenet ports on $LAB, and ICMPv6 neighbour/router discovery + MLDv2
#      (types 133/135/136/143, to fe80::/10 or ff02::/16 only) -- no other ICMPv6, so ping can't carry data out.
#      FORWARD is dropped outright. Fails closed: on any other Wi-Fi network nothing gets
#      out, because $LAB isn't there. `on` exits non-zero if iptables is missing or any
#      rule fails. on/off/reapply are serialised by a mkdir lock under $LAB_DIR.
# Known limit: AF_PACKET sockets (root / CAP_NET_RAW only) bypass netfilter entirely.
LAB=192.168.137.1
IF=wlan0
D=${LAB_DIR:-/data/adb/anubee-lab}
OFF_FLAG=$D/off      # present = jail deliberately switched off; the watchdog leaves it alone
LOCK=$D/lock
BOOT_ID_FILE=${LAB_BOOT_ID_FILE:-/proc/sys/kernel/random/boot_id}
IPT4="iptables -w 10"
IPT6="ip6tables -w 10"

# lab.conf holds LAB=<ip> and IF=<iface>; parsed, never sourced (this runs as root)
conf_get() { sed -n "s/^$1=//p" "$D/lab.conf" 2>/dev/null | tail -n 1 | tr -d "\"' \r"; }
if [ -r "$D/lab.conf" ]; then
    v=$(conf_get LAB); [ -n "$v" ] && LAB=$v
    v=$(conf_get IF); [ -n "$v" ] && IF=$v
fi

# strict dotted quad: 4 decimal octets, 0-255, no leading zeros, not 0.0.0.0
valid_ip() {
    case "$1" in ''|*[!0-9.]*|.*|*.|*..*|0.0.0.0) return 1 ;; esac
    oldifs=$IFS; IFS=.; set -- $1; IFS=$oldifs
    [ $# -eq 4 ] || return 1
    for o in "$@"; do
        case "$o" in 0?*) return 1 ;; esac
        [ ${#o} -le 3 ] && [ "$o" -le 255 ] || return 1
    done
}
valid_ip "$LAB" || { echo "lab-net: bad LAB '$LAB' in lab.conf" >&2; exit 1; }
case "$IF" in ''|*[!A-Za-z0-9_.-]*) echo "lab-net: bad IF '$IF' in lab.conf" >&2; exit 1 ;; esac

# --- serialisation -----------------------------------------------------------------
# mkdir lock holding the owner's boot id and pid. The lock lives under /data and survives a
# reboot, where a reused pid would look alive, so a lock from another boot is stale. A holder
# that is gone or from another boot is broken at once; a live holder is waited for up to
# $LAB_LOCK_WAIT seconds, then we give up (never run concurrently). A lock with no pid file
# (crashed between mkdir and write) is broken after the same timeout.
HAVE_LOCK=
# break_lock <pid-read-earlier>: move the lock aside, then delete it only if the pid inside
# still is the one we judged stale, so two waiters can't both break it (or break a new lock).
break_lock() {
    mv "$LOCK" "$LOCK.stale.$$" 2>/dev/null || return 0
    if [ "$(cat "$LOCK.stale.$$/pid" 2>/dev/null)" = "$1" ]; then rm -rf "$LOCK.stale.$$"
    else mv "$LOCK.stale.$$" "$LOCK" 2>/dev/null; fi
}
lock() {
    mkdir -p "$D" 2>/dev/null
    n=0; max=${LAB_LOCK_WAIT:-30}
    cur=$(cat "$BOOT_ID_FILE" 2>/dev/null)
    while ! mkdir "$LOCK" 2>/dev/null; do
        p=$(cat "$LOCK/pid" 2>/dev/null)
        bid=$(cat "$LOCK/boot" 2>/dev/null)
        if [ -n "$p" ] && { [ "$bid" != "$cur" ] || ! kill -0 "$p" 2>/dev/null; }; then
            break_lock "$p"; continue
        fi
        if [ "$n" -ge "$max" ]; then
            [ -z "$p" ] && { break_lock ""; continue; }
            echo "lab-net: lock $LOCK held by pid $p, giving up" >&2; return 1
        fi
        n=$((n + 1)); sleep 1
    done
    echo "$cur" > "$LOCK/boot"
    echo $$ > "$LOCK/pid"
    HAVE_LOCK=1
    trap unlock EXIT
}
unlock() { [ -n "$HAVE_LOCK" ] && rm -rf "$LOCK"; HAVE_LOCK=; }

# --- rule lists: the single source for `on` and `check` ----------------------------
# Written in the form iptables -S prints (-d x/32, -o before -p), then compared through norm().
rules_for() {
    case "$1" in
    ANUBEE_LAB_F)
        echo "-d 255.255.255.255/32 -o $IF -p udp -m udp --sport 68 --dport 67 -j RETURN"
        echo "-d $LAB/32 -o $IF -p udp -m udp --sport 68 --dport 67 -j RETURN"
        echo "-d $LAB/32 -o $IF -p udp -m udp --dport 5300 -j RETURN"
        echo "-d $LAB/32 -o $IF -p tcp -m multiport --dports 8080,8443 -j RETURN"
        echo "-p tcp -j REJECT --reject-with tcp-reset"
        echo "-j DROP" ;;
    ANUBEE_LAB_F6)
        for t in 133 135 136 143; do
            for d in fe80::/10 ff02::/16; do
                echo "-d $d -o $IF -p ipv6-icmp -m icmp6 --icmpv6-type $t -j RETURN"
            done
        done
        echo "-j DROP" ;;
    ANUBEE_LAB_FWD)
        echo "-j DROP" ;;
    ANUBEE_LAB)
        echo "-p udp -m udp --dport 53 -j DNAT --to-destination $LAB:5300"
        echo "-p tcp -m tcp --dport 443 -j DNAT --to-destination $LAB:8443"
        echo "-p tcp -j DNAT --to-destination $LAB:8080" ;;
    esac
}
# iptables adds -m udp/-m tcp/-m icmp6, /32, and may print ICMPv6 as 58; strip those on both sides
norm() {
    sed -e 's#/32##g' -e 's/ -m udp//' -e 's/ -m tcp//' -e 's/ -m icmp6//' \
        -e 's/ -p ipv6-icmp/ -p icmpv6/' -e 's/ -p 58/ -p icmpv6/'
}
expected_S() {
    echo "-N $1"
    rules_for "$1" | while IFS= read -r rule; do echo "-A $1 $rule"; done
}
chain_ok() { [ "$(expected_S "$2" | norm)" = "$($1 -S "$2" 2>/dev/null | norm)" ]; }

# --- building blocks ---------------------------------------------------------------
# run a rule command; on failure say so and make the caller stop (not named r: that is an alias in mksh, Android's sh)
run_rule() { "$@" || { echo "lab-net: FAILED: $*" >&2; return 1; }; }

# fill_chain <bin> <table> <chain>: (re)build the chain from rules_for.
# The filter chain is never empty while it is being rebuilt: a DROP guard sits first and
# is removed only after the new rules are in, so a re-run can't open a window.
fill_chain() {
    bin=$1; tbl=$2; ch=$3
    [ "$tbl" = filter ] && t= || t="-t $tbl"
    $bin $t -N $ch 2>/dev/null
    if [ "$tbl" = filter ]; then
        run_rule $bin -I $ch 1 -j DROP || return 1
        n=$($bin -S $ch | grep -c "^-A $ch ")
        while [ "$n" -gt 1 ]; do
            run_rule $bin -D $ch 2 || return 1
            n=$((n - 1))
        done
    else
        run_rule $bin $t -F $ch || return 1
    fi
    rules=$(rules_for $ch)
    while IFS= read -r rule; do
        [ -n "$rule" ] || continue
        run_rule $bin $t -A $ch $rule || return 1
    done <<RULES
$rules
RULES
    [ "$tbl" = filter ] && { run_rule $bin -D $ch 1 || return 1; }
    return 0
}

# jump <bin> <table> <parent> <chain> [match-args]: leave exactly one jump, as rule 1 of
# <parent>. Insert the new jump first, then delete the surplus copies (last first).
jump() {
    bin=$1; tbl=$2; parent=$3; ch=$4; shift 4
    [ "$tbl" = filter ] && t= || t="-t $tbl"
    m="$*"
    line="-A $parent${m:+ $m} -j $ch"
    run_rule $bin $t -I $parent 1 "$@" -j $ch || return 1
    while [ "$($bin $t -S $parent | grep -cxF -- "$line")" -gt 1 ]; do
        idx=$($bin $t -S $parent | grep -nxF -- "$line" | tail -n 1 | cut -d: -f1)
        run_rule $bin $t -D $parent $((idx - 1)) || return 1
    done
    return 0
}

off() {
    $IPT4 -t nat -D OUTPUT -o $IF -j ANUBEE_LAB 2>/dev/null
    $IPT4 -D OUTPUT ! -o lo -j ANUBEE_LAB_F 2>/dev/null
    $IPT6 -D OUTPUT ! -o lo -j ANUBEE_LAB_F6 2>/dev/null
    $IPT4 -D FORWARD -j ANUBEE_LAB_FWD 2>/dev/null
    $IPT6 -D FORWARD -j ANUBEE_LAB_FWD 2>/dev/null
    # also the jumps of the older Wi-Fi-only jail, if still installed
    $IPT4 -D OUTPUT -o $IF -j ANUBEE_LAB_F 2>/dev/null
    $IPT6 -D OUTPUT -o $IF -j ANUBEE_LAB_F6 2>/dev/null
    $IPT4 -t nat -F ANUBEE_LAB 2>/dev/null; $IPT4 -t nat -X ANUBEE_LAB 2>/dev/null
    $IPT4 -F ANUBEE_LAB_F 2>/dev/null; $IPT4 -X ANUBEE_LAB_F 2>/dev/null
    $IPT6 -F ANUBEE_LAB_F6 2>/dev/null; $IPT6 -X ANUBEE_LAB_F6 2>/dev/null
    $IPT4 -F ANUBEE_LAB_FWD 2>/dev/null; $IPT4 -X ANUBEE_LAB_FWD 2>/dev/null
    $IPT6 -F ANUBEE_LAB_FWD 2>/dev/null; $IPT6 -X ANUBEE_LAB_FWD 2>/dev/null
}

# Fail-closed order: filter chains, filter jumps (position 1), FORWARD drop, and only then the nat DNAT.
on() {
    command -v iptables >/dev/null 2>&1 && command -v ip6tables >/dev/null 2>&1 || {
        echo "lab-net: iptables/ip6tables not found" >&2; return 1; }

    fill_chain "$IPT4" filter ANUBEE_LAB_F || return 1
    fill_chain "$IPT6" filter ANUBEE_LAB_F6 || return 1
    jump "$IPT4" filter OUTPUT ANUBEE_LAB_F ! -o lo || return 1
    jump "$IPT6" filter OUTPUT ANUBEE_LAB_F6 ! -o lo || return 1

    fill_chain "$IPT4" filter ANUBEE_LAB_FWD || return 1
    fill_chain "$IPT6" filter ANUBEE_LAB_FWD || return 1
    jump "$IPT4" filter FORWARD ANUBEE_LAB_FWD || return 1
    jump "$IPT6" filter FORWARD ANUBEE_LAB_FWD || return 1

    fill_chain "$IPT4" nat ANUBEE_LAB || return 1
    jump "$IPT4" nat OUTPUT ANUBEE_LAB -o $IF || return 1

    # Network validation: Android probes an https URL too; point it at http so the
    # fake service's 204 marks the Wi-Fi as having internet (samples check this).
    # The jail is already up; a settings failure is a warning, not a leak.
    settings put global captive_portal_https_url http://connectivitycheck.gstatic.com/generate_204 ||
        echo "lab-net: warning: settings put captive_portal_https_url failed" >&2
    settings put global private_dns_mode off ||
        echo "lab-net: warning: settings put private_dns_mode failed" >&2
    return 0
}

# exit 0 when every jump is rule 1 of its parent chain and every filter chain holds exactly
# the rules `on` writes (a guard-only, emptied or tampered chain fails)
check() {
    [ "$($IPT4 -t nat -S OUTPUT | sed -n 2p)" = "-A OUTPUT -o $IF -j ANUBEE_LAB" ] &&
    [ "$($IPT4 -S OUTPUT | sed -n 2p)" = "-A OUTPUT ! -o lo -j ANUBEE_LAB_F" ] &&
    [ "$($IPT6 -S OUTPUT | sed -n 2p)" = "-A OUTPUT ! -o lo -j ANUBEE_LAB_F6" ] &&
    [ "$($IPT4 -S FORWARD | sed -n 2p)" = "-A FORWARD -j ANUBEE_LAB_FWD" ] &&
    [ "$($IPT6 -S FORWARD | sed -n 2p)" = "-A FORWARD -j ANUBEE_LAB_FWD" ] &&
    chain_ok "$IPT4" ANUBEE_LAB_F &&
    chain_ok "$IPT6" ANUBEE_LAB_F6 &&
    chain_ok "$IPT4" ANUBEE_LAB_FWD &&
    chain_ok "$IPT6" ANUBEE_LAB_FWD
}

# probe: prove the Wi-Fi itself leads nowhere (the second layer), by sending through the jail.
# Opens root-only holes to two public addresses (ICMP + TCP 443, v4 and v6; the nat hole keeps
# the probe from being redirected to fakenet), tries them, and closes the holes again.
# Exit 0: nothing answered. 3: something answered (the Wi-Fi has internet). 1: could not tell.
# Only uid 0 can use the holes, and they exist for a few seconds, under the lock.
PROBE4=1.1.1.1
PROBE6=2606:4700:4700::1111
H4="-m owner --uid-owner 0 -d $PROBE4"
H6="-m owner --uid-owner 0 -d $PROBE6"
holes_close() {
    $IPT4 -D OUTPUT $H4 -p icmp -j ACCEPT 2>/dev/null
    $IPT4 -D OUTPUT $H4 -p tcp --dport 443 -j ACCEPT 2>/dev/null
    $IPT4 -t nat -D OUTPUT $H4 -p tcp --dport 443 -j ACCEPT 2>/dev/null
    $IPT6 -D OUTPUT $H6 -p icmpv6 -j ACCEPT 2>/dev/null
    $IPT6 -D OUTPUT $H6 -p tcp --dport 443 -j ACCEPT 2>/dev/null
    return 0
}
probe() {
    check || { echo "lab-net: probe: the jail is not on" >&2; return 1; }
    trap 'holes_close; unlock' EXIT
    { run_rule $IPT4 -I OUTPUT 1 $H4 -p icmp -j ACCEPT &&
      run_rule $IPT4 -I OUTPUT 1 $H4 -p tcp --dport 443 -j ACCEPT &&
      run_rule $IPT4 -t nat -I OUTPUT 1 $H4 -p tcp --dport 443 -j ACCEPT &&
      run_rule $IPT6 -I OUTPUT 1 $H6 -p icmpv6 -j ACCEPT &&
      run_rule $IPT6 -I OUTPUT 1 $H6 -p tcp --dport 443 -j ACCEPT; } || {
        holes_close; echo "lab-net: probe: could not open the probe holes" >&2; return 1; }
    rc=0
    ping -c 2 -W 3 $PROBE4 >/dev/null 2>&1 && { echo "probe: $PROBE4 ping reachable"; rc=3; }
    nc -4 -n -z -w 3 $PROBE4 443 </dev/null >/dev/null 2>&1 && { echo "probe: $PROBE4 tcp/443 reachable"; rc=3; }
    ping6 -c 2 -W 3 $PROBE6 >/dev/null 2>&1 && { echo "probe: $PROBE6 ping reachable"; rc=3; }
    nc -6 -n -z -w 3 $PROBE6 443 </dev/null >/dev/null 2>&1 && { echo "probe: $PROBE6 tcp/443 reachable"; rc=3; }
    holes_close
    check || { echo "lab-net: probe: the jail did not come back exactly" >&2; return 1; }
    [ $rc = 0 ] && echo "probe: no uplink"
    return $rc
}

status() {
    $IPT4 -t nat -S OUTPUT | grep ANUBEE; $IPT4 -S OUTPUT | grep ANUBEE; $IPT6 -S OUTPUT | grep ANUBEE
    $IPT4 -S FORWARD | grep ANUBEE; $IPT6 -S FORWARD | grep ANUBEE
}

case "$1" in
    on) lock || exit 1
        rm -f $OFF_FLAG
        on || { echo "lab-net: on FAILED, jail not fully applied" >&2; exit 1; }
        status ;;
    check) lock || exit 1
           check ;;
    probe) lock || exit 1
           probe; exit $? ;;
    reapply) # watchdog entry: under the lock, re-check the off flag, then fix a broken jail
         lock || exit 1
         [ -e $OFF_FLAG ] && exit 0
         check && exit 0
         on >/dev/null 2>&1 && echo reapplied || exit 1 ;;
    off) lock || exit 1
         touch $OFF_FLAG   # flag first (under the lock), so the watchdog can't re-apply mid-teardown
         off
         settings delete global captive_portal_https_url
         settings delete global private_dns_mode ;;
    *) status ;;
esac
