#!/bin/sh
# BUG-01 end-to-end check on Linux (run as root, e.g. in WSL). No real nmap needed: a stand-in
# script plays nmap, so the fake device's STALE entry survives the scan — as on the box.
#
#   sudo sh tests/bug01_neigh.sh path/to/lanscan-web [label]
#
# A fake "known" device (in baseline.list, so it is in the device registry) is given a STALE
# neighbour entry on eth0 — exactly what a powered-off device leaves behind. After one scan the
# device must NOT be in current.list. 0.2.0 fails this (it trusted /proc/net/arp flag 0x2).
set -u
BIN=$(readlink -f "$1")
LABEL=${2:-$(basename "$BIN")}
IFACE=eth0
CIDR=$(ip -4 -o addr show "$IFACE" | awk '{print $4}' | head -1)
[ -n "$CIDR" ] || { echo "no IPv4 on $IFACE"; exit 2; }
NET=$(python3 -c "import ipaddress,sys;n=ipaddress.ip_interface(sys.argv[1]).network;print(n)" "$CIDR")
FAKE_IP=$(python3 -c "import ipaddress,sys;n=ipaddress.ip_network(sys.argv[1]);print(n.broadcast_address-5)" "$NET")
# the program accepts /22 – /30 only: monitor the /24 around the fake device
NET=$(python3 -c "import ipaddress,sys;print(ipaddress.ip_network(sys.argv[1]+'/24',strict=False))" "$FAKE_IP")
FAKE_MAC=02:11:22:33:44:55
D=$(mktemp -d /tmp/bug01.XXXX)
mkdir -p "$D/app" "$D/sec"
echo "$FAKE_IP $FAKE_MAC FakeVendor" > "$D/sec/baseline.list"
touch "$D/sec/LANSCAN_ACTIVE"
# stand-in for "nmap -sn -PR -oN FILE TARGET": reports one other live host and sends nothing,
# so (like nmap's raw ARP scan) it never refreshes the kernel neighbour table
OTHER_IP=$(python3 -c "import ipaddress,sys;n=ipaddress.ip_network(sys.argv[1]);print(n.broadcast_address-6)" "$NET")
cat > "$D/fake-nmap" <<NMAP
#!/bin/sh
[ "\$1" = "--version" ] && { echo "Nmap version 7.99 (stand-in)"; exit 0; }
out=""; prev=""
for a in "\$@"; do [ "\$prev" = "-oN" ] && out=\$a; prev=\$a; done
printf '# Nmap 7.99 scan (stand-in)\nNmap scan report for $OTHER_IP\nHost is up (0.001s latency).\nMAC Address: 02:AB:00:00:00:01 (Unknown)\n# Nmap done: 1 IP address (1 host up)\n' > "\$out"
NMAP
chmod 755 "$D/fake-nmap"
printf 'cidr=%s\nnmap_path=%s\n' "$NET" "$D/fake-nmap" > "$D/app/config.conf"
ip neigh replace "$FAKE_IP" lladdr "$FAKE_MAC" dev "$IFACE" nud stale
echo "[$LABEL] network $NET, fake device $FAKE_IP / $FAKE_MAC"
echo "[$LABEL] /proc/net/arp: $(grep "$FAKE_IP " /proc/net/arp | awk '{print "flags " $3}')   ip neigh: $(ip neigh show "$FAKE_IP" | awk '{print $NF}')"
"$BIN" --data "$D/app" --security-dir "$D/sec" --listen 127.0.0.1:18399 --first-scan-delay 1 >/dev/null 2>&1 &
PID=$!
i=0
# a raw scan file appears when the first scan has been processed
while [ $i -lt 120 ] && ! ls "$D/sec"/scan_*.txt >/dev/null 2>&1; do sleep 1; i=$((i + 1)); done
sleep 2
if ! ls "$D/sec"/scan_*.txt >/dev/null 2>&1; then
  kill $PID 2>/dev/null; ip neigh del "$FAKE_IP" dev "$IFACE" 2>/dev/null
  echo "[$LABEL] RESULT: no scan finished within 120 s"; tail -5 "$D/app/app.log"; rm -rf "$D"; exit 2
fi
kill $PID 2>/dev/null; wait $PID 2>/dev/null
ip neigh del "$FAKE_IP" dev "$IFACE" 2>/dev/null
echo "[$LABEL] scan mode: $(grep -oE '(scan|扫描) = [a-z]*' "$D/app/app.log" | head -1)"
if grep -qi "$FAKE_MAC" "$D/sec/current.list" 2>/dev/null; then
  echo "[$LABEL] RESULT: powered-off device reported ONLINE (bug present)"
  RC=1
else
  echo "[$LABEL] RESULT: powered-off device reported offline (correct)"
  RC=0
fi
echo "[$LABEL] current.list: $(tr '\n' ';' < "$D/sec/current.list" 2>/dev/null)"
[ -n "${KEEP:-}" ] && echo "[$LABEL] kept $D" || rm -rf "$D"
exit $RC
