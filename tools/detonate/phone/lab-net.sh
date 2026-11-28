#!/system/bin/sh
# Malware-lab network jail for the phone (run as root). Usage: lab-net.sh on|off|status|check
# Installed at /data/adb/anubee-lab/; the boot script lab-net-boot.sh keeps it applied.
# on:  every DNS/TCP packet leaving on Wi-Fi is redirected to the laptop's fake internet
#      (fakenet.py on $LAB); anything else leaving on ANY interface except loopback is
#      dropped (IPv6 included), with only DHCP renew / fakenet / ICMPv6 allowed on Wi-Fi.
#      Fails closed: on any other Wi-Fi network nothing gets out, because $LAB isn't there.
#      `on` exits non-zero if iptables is missing or any rule fails.
LAB=192.168.137.1
IF=wlan0
D=${LAB_DIR:-/data/adb/anubee-lab}
OFF_FLAG=$D/off      # present = jail deliberately switched off; the watchdog leaves it alone

# lab.conf holds LAB=<ip> and IF=<iface>; parsed, never sourced (this runs as root)
conf_get() { sed -n "s/^$1=//p" "$D/lab.conf" 2>/dev/null | tail -n 1 | tr -d "\"' \r"; }
if [ -r "$D/lab.conf" ]; then
    v=$(conf_get LAB); [ -n "$v" ] && LAB=$v
    v=$(conf_get IF); [ -n "$v" ] && IF=$v
fi
case "$LAB" in ''|*[!0-9.]*) echo "lab-net: bad LAB '$LAB' in lab.conf" >&2; exit 1 ;; esac
case "$IF" in ''|*[!A-Za-z0-9_.-]*) echo "lab-net: bad IF '$IF' in lab.conf" >&2; exit 1 ;; esac

JUMP_NAT="-A OUTPUT -o $IF -j ANUBEE_LAB"
JUMP_F="-A OUTPUT ! -o lo -j ANUBEE_LAB_F"
JUMP_F6="-A OUTPUT ! -o lo -j ANUBEE_LAB_F6"

# run a rule command; on failure say so and make the caller stop
r() { "$@" || { echo "lab-net: FAILED: $*" >&2; return 1; }; }

# fill_chain <bin> <table> <chain> <rule-args>...  (rules fed on stdin, one per line)
# The chain is never empty while it is being rebuilt: a DROP guard sits first and is
# removed only after the new rules are in, so a re-run can't open a window.
fill_chain() {
    bin=$1; tbl=$2; ch=$3
    [ "$tbl" = filter ] && t= || t="-t $tbl"
    $bin $t -N $ch 2>/dev/null
    if [ "$tbl" = filter ]; then
        r $bin -I $ch 1 -j DROP || return 1
        n=$($bin -S $ch | grep -c "^-A $ch ")
        while [ "$n" -gt 1 ]; do
            r $bin -D $ch 2 || return 1
            n=$((n - 1))
        done
    else
        r $bin $t -F $ch || return 1
    fi
    while IFS= read -r rule; do
        [ -n "$rule" ] || continue
        if [ "$tbl" = filter ]; then r $bin -A $ch $rule || return 1
        else r $bin $t -A $ch $rule || return 1; fi
    done
    [ "$tbl" = filter ] && { r $bin -D $ch 1 || return 1; }
    return 0
}

# jump <bin> <table> <chain> <match-args>: leave exactly one jump, as rule 1 of OUTPUT.
# Insert the new jump first, then delete the surplus copies (last first).
jump() {
    bin=$1; tbl=$2; ch=$3; shift 3
    [ "$tbl" = filter ] && t= || t="-t $tbl"
    line="-A OUTPUT $* -j $ch"
    r $bin $t -I OUTPUT 1 "$@" -j $ch || return 1
    while [ "$($bin $t -S OUTPUT | grep -cxF -- "$line")" -gt 1 ]; do
        idx=$($bin $t -S OUTPUT | grep -nxF -- "$line" | tail -n 1 | cut -d: -f1)
        r $bin $t -D OUTPUT $((idx - 1)) || return 1
    done
    return 0
}

off() {
    iptables -t nat -D OUTPUT -o $IF -j ANUBEE_LAB 2>/dev/null
    iptables -D OUTPUT ! -o lo -j ANUBEE_LAB_F 2>/dev/null
    ip6tables -D OUTPUT ! -o lo -j ANUBEE_LAB_F6 2>/dev/null
    # also the jumps of the older Wi-Fi-only jail, if still installed
    iptables -D OUTPUT -o $IF -j ANUBEE_LAB_F 2>/dev/null
    ip6tables -D OUTPUT -o $IF -j ANUBEE_LAB_F6 2>/dev/null
    iptables -t nat -F ANUBEE_LAB 2>/dev/null; iptables -t nat -X ANUBEE_LAB 2>/dev/null
    iptables -F ANUBEE_LAB_F 2>/dev/null; iptables -X ANUBEE_LAB_F 2>/dev/null
    ip6tables -F ANUBEE_LAB_F6 2>/dev/null; ip6tables -X ANUBEE_LAB_F6 2>/dev/null
}

# Fail-closed order: filter chains, filter jumps (position 1), and only then the nat DNAT.
on() {
    command -v iptables >/dev/null 2>&1 && command -v ip6tables >/dev/null 2>&1 || {
        echo "lab-net: iptables/ip6tables not found" >&2; return 1; }

    fill_chain iptables filter ANUBEE_LAB_F <<RULES || return 1
-o $IF -p udp --sport 68 --dport 67 -j RETURN
-o $IF -d $LAB -p udp --dport 5300 -j RETURN
-o $IF -d $LAB -p tcp -m multiport --dports 8080,8443 -j RETURN
-p tcp -j REJECT --reject-with tcp-reset
-j DROP
RULES
    fill_chain ip6tables filter ANUBEE_LAB_F6 <<RULES || return 1
-o $IF -p icmpv6 -j RETURN
-j DROP
RULES
    jump iptables filter ANUBEE_LAB_F ! -o lo || return 1
    jump ip6tables filter ANUBEE_LAB_F6 ! -o lo || return 1

    fill_chain iptables nat ANUBEE_LAB <<RULES || return 1
-p udp --dport 53 -j DNAT --to-destination $LAB:5300
-p tcp --dport 443 -j DNAT --to-destination $LAB:8443
-p tcp -j DNAT --to-destination $LAB:8080
RULES
    jump iptables nat ANUBEE_LAB -o $IF || return 1

    # Network validation: Android probes an https URL too; point it at http so the
    # fake service's 204 marks the Wi-Fi as having internet (samples check this).
    # The jail is already up; a settings failure is a warning, not a leak.
    settings put global captive_portal_https_url http://connectivitycheck.gstatic.com/generate_204 ||
        echo "lab-net: warning: settings put captive_portal_https_url failed" >&2
    settings put global private_dns_mode off ||
        echo "lab-net: warning: settings put private_dns_mode failed" >&2
    return 0
}

# exit 0 when all three jumps exist and each is the first rule of its OUTPUT chain,
# and no filter chain is left holding only the rebuild guard
check() {
    [ "$(iptables -t nat -S OUTPUT | sed -n 2p)" = "$JUMP_NAT" ] &&
    [ "$(iptables -S OUTPUT | sed -n 2p)" = "$JUMP_F" ] &&
    [ "$(ip6tables -S OUTPUT | sed -n 2p)" = "$JUMP_F6" ] &&
    [ "$(iptables -S ANUBEE_LAB_F | sed -n 2p)" != "-A ANUBEE_LAB_F -j DROP" ] &&
    [ "$(ip6tables -S ANUBEE_LAB_F6 | sed -n 2p)" != "-A ANUBEE_LAB_F6 -j DROP" ]
}

status() {
    iptables -t nat -S OUTPUT | grep ANUBEE; iptables -S OUTPUT | grep ANUBEE; ip6tables -S OUTPUT | grep ANUBEE
}

case "$1" in
    on) rm -f $OFF_FLAG
        on || { echo "lab-net: on FAILED, jail not fully applied" >&2; exit 1; }
        status ;;
    check) check ;;
    off) mkdir -p "$D"; touch $OFF_FLAG   # flag first, so the watchdog can't re-apply mid-teardown
         off
         settings delete global captive_portal_https_url
         settings delete global private_dns_mode ;;
    *) status ;;
esac
