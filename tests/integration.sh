#!/usr/bin/env bash
# /etc/os-release only exists on the target; checks are single-quoted strings that
# t() evals, so their variables expand late and look unused to shellcheck:
# shellcheck disable=SC1091,SC2016,SC2034,SC2119,SC2120
# End-to-end test against real iptables/ipset/ufw. Run as root on a
# disposable Debian/Ubuntu machine or container, e.g.:
#   docker run --rm --cap-add NET_ADMIN -v "$PWD:/src:ro" debian:12 bash /src/tests/integration.sh
set -euo pipefail
SRC="$(cd "$(dirname "$0")/.." && pwd)"
CONF=/etc/geowall/geowall.conf
APPLIED=/var/lib/geowall/applied.conf
pass=0
ok() { pass=$((pass + 1)); echo "  ok - $*"; }
fail() { echo "  FAIL - $*" >&2; exit 1; }
# t "description" 'shell condition': every check must pass, or the run fails.
# Output is captured before grep sees it (<<<), so grep -q stopping early
# can't break a pipe and fail a check that passed.
t() { if eval "$2"; then ok "$1"; else fail "$1"; fi; }
count() { grep -c -- "$1" || true; }

# netbase: /etc/protocols, which ipset needs to parse "tcp:443" (real servers have it;
# minimal images like debian:10 don't pull it in)
PKGS=(python3 ipset iptables ufw ca-certificates netbase)
apt_install() { apt-get update -qq && apt-get install -y -qq "${PKGS[@]}" >/dev/null; }
use_debian_archive() {
    # EOL Debian releases move from deb.debian.org to archive.debian.org.
    . /etc/os-release
    local sec="$VERSION_CODENAME-security"
    [ "$VERSION_CODENAME" = buster ] && sec="buster/updates"
    echo "# switching apt to archive.debian.org ($VERSION_CODENAME)"
    rm -f /etc/apt/sources.list.d/*.sources
    printf 'deb http://archive.debian.org/debian %s main\ndeb http://archive.debian.org/debian-security %s main\n' \
        "$VERSION_CODENAME" "$sec" >/etc/apt/sources.list
    echo 'Acquire::Check-Valid-Until "false";' >/etc/apt/apt.conf.d/99archive
}
if ! command -v ipset >/dev/null || ! command -v ufw >/dev/null; then
    export DEBIAN_FRONTEND=noninteractive
    apt_install 2>/dev/null || { grep -qi '^ID=debian' /etc/os-release && use_debian_archive && apt_install; }
fi
echo "# $(. /etc/os-release; echo "$PRETTY_NAME"), python $(python3 -V | cut -d' ' -f2)"

echo "# unit tests"
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s "$SRC/tests" -t "$SRC" 2>&1 | tail -3
echo "# iptables: $(iptables --version)"
iptables -A INPUT -p tcp --dport 2222 -j ACCEPT   # pre-existing user rule
baseline="$(iptables -S)"

echo "# install"
GEOWALL_SRC="$SRC" bash "$SRC/install.sh" >/dev/null
t "geowall on PATH" 'command -v geowall >/dev/null'
t "netfilter-persistent plugin installed" '[ -x /usr/share/netfilter-persistent/plugins.d/40-geowall ]'

write_conf() {
    mkdir -p /etc/geowall
    cat >"$CONF" <<EOF
[geowall]
mode = $1        ; a comment, as in the README
source = ${4:-dbip}
backend = $2
ipv6 = ${3:-no}
trusted = 203.0.113.7
countries = se, no
EOF
}
entries() { ipset list -t "$1" | awk '/Number of entries/ {print $4}'; }
# The first download of each source can fail on a bad network day: retry it.
retry_apply() {
    local i
    for i in 1 2 3; do
        geowall apply "$@" && [ "$(entries geowall4)" -gt 100 ] && return 0
        echo "# no data yet (download failed?); retrying in 15 s" >&2
        sleep 15
    done
    return 1
}

echo "# iptables backend, block mode"
write_conf block iptables
t "dry run shows hook" 'o="$(geowall apply --dry-run)" && grep -q "iptables -w -I INPUT 1 -j geowall-input" <<<"$o"'
t "dry run created no set" '! ipset list -n geowall4 >/dev/null 2>&1'
t "not active before the first apply" 'o="$(geowall status)" && grep -q "^active:   no" <<<"$o"'
retry_apply
n="$(entries geowall4)"
t "geowall4 has $n networks (DB-IP)" '[ "${n:-0}" -gt 100 ]'
t "DB-IP month cached with the data" 'grep -qE "^20[0-9]{2}-[0-9]{2}$" /var/lib/geowall/dbip/zones/month.txt'
t "apply records the applied config" 'grep -q "countries = no, se" "$APPLIED"'
t "hook first in INPUT" '[ "$(iptables -S INPUT | sed -n 2p)" = "-A INPUT -j geowall-input" ]'
t "existing rule preserved" 'iptables -S INPUT | grep -q -- "--dport 2222 -j ACCEPT"'
t "block rule present" 'iptables -S geowall-input | grep -q -- "--match-set geowall4 src -j DROP"'
rules_before="$(iptables -S geowall-input | wc -l)"
geowall apply >/dev/null
t "re-apply: single hook" '[ "$(iptables -S INPUT | count geowall-input)" = 1 ]'
t "re-apply: chain replaced, not appended" '[ "$(iptables -S geowall-input | wc -l)" = "$rules_before" ]'
t "trusted set populated" 'ipset test geowall-trust4 203.0.113.7 2>/dev/null'
t "country set has per-network counters" 'ipset list -t geowall4 | grep -q counters'
t "stats report" '[ -f /var/lib/geowall/stats.json ] && o="$(geowall stats)" && grep -q "Blocked since" <<<"$o"'
t "status shows blocked total" 'o="$(geowall status)" && grep -q "^blocked:" <<<"$o"'
t "stats save and reset" 'geowall stats --save && o="$(geowall stats --reset)" && grep -q reset <<<"$o"'
t "check explains a LAN address" 'o="$(geowall check 192.168.1.9)" && grep -q "allowed  local network" <<<"$o"'
t "check explains a trusted address" 'o="$(geowall check 203.0.113.7)" && grep -q "allowed  trusted" <<<"$o"'

echo "# whitelists"
printf '198.51.100.7\n' >/tmp/monitor.txt
printf '[whitelist]\nurl = file:///tmp/monitor.txt\nformat = text\n' >/etc/geowall/whitelists/monitor.conf
t "a new whitelist is listed as not active yet" 'o="$(geowall whitelists)" && grep -q "not active yet" <<<"$o"'
geowall update >/dev/null
t "  ... and the timer doesn't add it" '! ipset test geowall-trust4 198.51.100.7 2>/dev/null'
geowall apply >/dev/null
t "apply puts it in the trusted set" 'ipset test geowall-trust4 198.51.100.7 2>/dev/null'
t "check says whitelisted" 'o="$(geowall check 198.51.100.7)" && grep -q "allowed  whitelisted by monitor" <<<"$o"'
t "status lists it" 'o="$(geowall status)" && grep -q "^whitelists: monitor (1 address," <<<"$o"'
printf 'fe80::1%%eth0\nfe80::2%%lo add geowall-trust4 0.0.0.0-255.255.255.255\n' >/tmp/monitor.txt
geowall update >/dev/null 2>&1
t "a list of zone ids (injection) is refused, the cached copy stays" 'ipset test geowall-trust4 198.51.100.7 2>/dev/null && ! ipset test geowall-trust4 8.8.8.8 2>/dev/null'
t "  ... with a warning in status" 'o="$(geowall status)" && grep -q "whitelist monitor: refused" <<<"$o"'
printf '198.51.100.7\n' >/tmp/monitor.txt
geowall whitelists disable monitor >/dev/null
t "disable is saved in the config" 'grep -q "^disabled_whitelists = monitor" "$CONF"'
geowall apply >/dev/null
t "  ... and apply takes it out of the trusted set" '! ipset test geowall-trust4 198.51.100.7 2>/dev/null'
geowall whitelists enable monitor >/dev/null
geowall apply >/dev/null
t "enable and apply put it back" 'ipset test geowall-trust4 198.51.100.7 2>/dev/null'
rm /tmp/monitor.txt
geowall update >/dev/null 2>&1
t "a failed download keeps the cached copy" 'ipset test geowall-trust4 198.51.100.7 2>/dev/null'

echo "# whitelists limited to some ports"
net="$(ipset list geowall4 | awk '/^[0-9]/ && !n {print $1; n = 1}')"
addr="${net%/*}"  # in a selected country
printf '198.51.100.8\n%s\n2001:db8:8::/48\n' "$addr" >/tmp/web.txt
printf '[whitelist]\nurl = file:///tmp/web.txt\nformat = text\nports = 443/tcp, ping\n' >/etc/geowall/whitelists/web.conf
geowall apply >/dev/null
t "the port rule follows the trusted rule" 'iptables -S geowall-input | grep -A1 -- "--match-set geowall-trust4 src" | grep -q -- "--match-set geowall-ports4 src,dst -j RETURN"'
t "the list is in the port set, on its ports" 'ipset test geowall-ports4 198.51.100.8,tcp:443 2>/dev/null && ipset test geowall-ports4 198.51.100.8,icmp:8/0 2>/dev/null'
t "  ... not on other ports, nor in the trusted set" '! ipset test geowall-ports4 198.51.100.8,tcp:22 2>/dev/null && ! ipset test geowall-ports4 198.51.100.8,udp:443 2>/dev/null && ! ipset test geowall-trust4 198.51.100.8 2>/dev/null'
t "check: blocked, except on its ports" 'o="$(geowall check "$addr")" && grep -q BLOCKED <<<"$o" && grep -q "except on 443/tcp, ping: whitelisted by web" <<<"$o"'
t "status counts the port entries" 'o="$(geowall status)" && grep -q "(+4 by port)" <<<"$o"'

echo "# saved but not applied"
write_conf allow iptables
geowall update >/dev/null
t "the timer keeps the applied mode" 'iptables -S geowall-input | tail -1 | grep -q -- "--match-set geowall4 src -j DROP"'
t "status reports unapplied changes" 'o="$(geowall status)" && grep -q "not applied yet" <<<"$o"'

echo "# hooks after the filter table was replaced (netfilter-persistent)"
iptables -D INPUT -j geowall-input
iptables -F geowall-input
iptables -X geowall-input
geowall hooks
t "hooks re-creates the chain and hook" 'iptables -S INPUT | grep -q -- "-j geowall-input" && iptables -S geowall-input | grep -q DROP'

echo "# an apply that didn't finish keeps the hooks off"
python3 -c 'import json; p = "/var/lib/geowall/state.json"; s = json.load(open(p)); s["unsafe"] = "test"; json.dump(s, open(p, "w"))'
t "hooks refuses to re-hook" '! geowall hooks 2>/dev/null'
t "  ... and takes GeoWall out of INPUT" '! iptables -S INPUT | grep -q geowall-input'
t "status says so" 'o="$(geowall status)" && grep -q "^active:   unsure" <<<"$o"'
geowall update >/dev/null
t "a successful update clears it" 'iptables -S INPUT | grep -q geowall-input && geowall hooks'

echo "# allow mode + IPv6"
write_conf allow iptables yes ipdeny
t "ipdeny source" 'o="$(retry_apply --force)" && grep -q "source: ipdeny" <<<"$o"'
t "allow mode ends with DROP" 'iptables -S geowall-input | tail -1 | grep -q -- "-A geowall-input -j DROP"'
t "mode switch: one hook" '[ "$(iptables -S INPUT | count geowall-input)" = 1 ]'
if ip6tables -S INPUT >/dev/null 2>&1; then
    t "ip6tables hook" 'ip6tables -S INPUT | grep -q -- "-j geowall-input"'
    t "IPv6 neighbour discovery passes" 'ip6tables -S geowall-input | grep -q -- "--icmpv6-type 136 -m hl --hl-eq 255 -j RETURN"'
    t "IPv6 port set" 'ipset test geowall-ports6 2001:db8:8::1,tcp:443 2>/dev/null && ipset test geowall-ports6 2001:db8:8::1,icmpv6:128/0 2>/dev/null'
fi
rm /etc/geowall/whitelists/web.conf /tmp/web.txt

echo "# docker hook"
created_docker=no
iptables -S DOCKER-USER >/dev/null 2>&1 || { iptables -N DOCKER-USER; created_docker=yes; }
geowall hooks
t "DOCKER-USER hooked" 'iptables -S DOCKER-USER | grep -q -- "--ctstate DNAT -j geowall-fwd"'
t "  ... with the port rule" 'iptables -S geowall-fwd | grep -q -- "--match-set geowall-ports4 src,dst -j RETURN"'

echo "# check without data"
printf '[geowall]\nsource = ipdeny\ncountries = fj\n' >/tmp/fj.conf
set +e
out="$(HTTPS_PROXY=http://127.0.0.1:9 geowall -c /tmp/fj.conf check 1.1.1.1 2>&1)"
rc=$?
set -e
t "check says unknown when the data can't be downloaded" '[ $rc = 1 ] && grep -q "unknown  no ipdeny data for FJ" <<<"$out"'

echo "# restore (boot): the sets of the last apply or update, not the caches"
n1="$(entries geowall4)"
mv /var/lib/geowall/zones /tmp/zones.moved   # whatever an update left in the cache
ipset flush geowall4
geowall restore >/dev/null
n2="$(entries geowall4)"
t "restore reloaded the $n2 networks that were active" '[ "${n2:-0}" -gt 100 ] && [ "$n2" = "$n1" ]'
mv /tmp/zones.moved /var/lib/geowall/zones
t "status reports active hook" 'o="$(geowall status)" && grep -q "hook active" <<<"$o"'

echo "# remove"
geowall remove >/dev/null
t "DOCKER-USER unhooked" '! iptables -S DOCKER-USER | grep -q geowall'
[ "$created_docker" = yes ] && iptables -X DOCKER-USER
t "iptables back to baseline" '[ "$(iptables -S)" = "$baseline" ]'
t "sets destroyed" '! ipset list -n | grep -q geowall'
geowall update >/dev/null
geowall restore >/dev/null
t "remove sticks: the timer and boot don't re-apply" '[ "$(iptables -S)" = "$baseline" ] && [ ! -e "$APPLIED" ] && [ ! -e /var/lib/geowall/applied-whitelists.json ] && [ ! -e /var/lib/geowall/applied-sets.json ]'
iptables -N geowall-input && iptables -A geowall-input -j DROP && iptables -I INPUT 1 -j geowall-input
geowall hooks
t "hooks removes a hook restored by netfilter-persistent after remove" '[ "$(iptables -S)" = "$baseline" ]'
t "a broken config doesn't stop remove" 'echo "[geowall]
mode = sideways" >"$CONF" && geowall remove >/dev/null'

echo "# ufw backend"
ufw --force enable >/dev/null
write_conf block ufw yes
geowall apply >/dev/null
t "before.rules block written" 'grep -q "BEGIN GEOWALL" /etc/ufw/before.rules'
t "ufw-before-input hooked" 'iptables -S ufw-before-input | grep -q -- "-j geowall-input"'
t "  ... with the port rule" 'grep -q -- "--match-set geowall-ports4 src,dst -j RETURN" /etc/ufw/before.rules'
sed -i '/geowall-ports4 src,dst/d' /etc/ufw/before.rules && ufw reload >/dev/null  # an older block
geowall hooks
t "hooks updates an older block and reloads ufw" 'iptables -S geowall-input | grep -q -- "--match-set geowall-ports4 src,dst -j RETURN"'
ufw reload >/dev/null
t "hook survives ufw reload" 'iptables -S ufw-before-input | grep -q -- "-j geowall-input"'
t "no duplicate rules after reload" '[ "$(iptables -S geowall-input | count "match-set geowall4")" = 1 ]'
t "no iptables hook in ufw mode" '! iptables -S INPUT | grep -q -- "-j geowall-input"'

echo "# boot restore fails safe"
echo "bogus = 1" >>"$APPLIED"
t "restore with a damaged applied config exits non-zero" '! geowall restore 2>/dev/null'
t "  ... strips the ufw block" '! grep -q GEOWALL /etc/ufw/before.rules /etc/ufw/before6.rules'
t "  ... keeps the sets" 'ipset list -n geowall4 >/dev/null'
t "  ... and ufw still loads" 'ufw reload >/dev/null'
geowall apply >/dev/null
t "apply repairs it" 'grep -q "BEGIN GEOWALL" /etc/ufw/before.rules && geowall restore >/dev/null'

echo "# damaged ufw markers"
cp /etc/ufw/before.rules /tmp/before.rules.ok
sed -i '/^# END GEOWALL/d' /etc/ufw/before.rules
cp /etc/ufw/before.rules /tmp/before.rules.broken
set +e
out="$(geowall apply 2>&1)"
rc=$?
set -e
t "a lone BEGIN marker stops apply" '[ $rc = 1 ] && grep -q "without .# END GEOWALL." <<<"$out"'
t "  ... without truncating before.rules" 'cmp -s /etc/ufw/before.rules /tmp/before.rules.broken'
cp /tmp/before.rules.ok /etc/ufw/before.rules
geowall remove >/dev/null
t "ufw cleanup" '! grep -q GEOWALL /etc/ufw/before.rules && ! iptables -S ufw-before-input | grep -q geowall'
ufw --force disable >/dev/null

echo "# uninstall"
bash "$SRC/install.sh" --purge >/dev/null
t "purged" '[ ! -e /usr/local/bin/geowall ] && [ ! -d /opt/geowall ] && [ ! -e /usr/share/netfilter-persistent/plugins.d/40-geowall ]'

echo "PASS ($pass checks)"
