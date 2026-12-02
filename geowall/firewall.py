"""ipset + iptables/ufw plumbing.

GeoWall never edits existing rules. It owns:
  * ipsets  geowall4 / geowall6 (countries), geowall-trust4 / -trust6 and,
            for whitelists limited to some ports, geowall-ports4 / -ports6
  * chain   geowall-input  (hooked from INPUT, or from ufw-before-input via
            a marked block in /etc/ufw/before.rules / before6.rules)
  * chain   geowall-fwd    (hooked from DOCKER-USER for published ports)
"""

from __future__ import annotations

import difflib
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from typing import Dict, List, Optional, Sequence, TextIO

from .config import Config

FAMILIES = (4, 6)
CHAIN_IN = "geowall-input"
CHAIN_FWD = "geowall-fwd"
DOCKER_CHAIN = "DOCKER-USER"

IPT = {4: "iptables", 6: "ip6tables"}
IPT_RESTORE = {4: "iptables-restore", 6: "ip6tables-restore"}
IPSET_FAMILY = {4: "inet", 6: "inet6"}

UFW_CONF = "/etc/ufw/ufw.conf"
UFW_RULES = {4: "/etc/ufw/before.rules", 6: "/etc/ufw/before6.rules"}
UFW_INPUT = {4: "ufw-before-input", 6: "ufw6-before-input"}
BEGIN = "# BEGIN GEOWALL - managed by geowall, do not edit"
END = "# END GEOWALL"

# Sources that are never filtered: loopback, private ranges (RFC 1918, CGNAT,
# IPv6 ULA) and link-local. LAN hosts with global IPv6 addresses are not
# included. (Duplicate address detection, sent from ::, is let through by the
# neighbour discovery rules below; nothing else legitimately comes from ::.)
LOCAL_NETS = {
    4: ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
        "100.64.0.0/10", "169.254.0.0/16"],
    6: ["::1/128", "fe80::/10", "fc00::/7"],
}

# IPv6 neighbour discovery (router/neighbour solicitation and advertisement,
# redirect). conntrack doesn't track it, and a gateway may answer from its
# global address, so without this allow mode cuts the host off from IPv6.
# Hop limit 255 means the packet came from the local link.
NDP_TYPES = (133, 134, 135, 136, 137)

HOOK_INPUT = ["-j", CHAIN_IN]
HOOK_DOCKER = ["-m", "conntrack", "--ctstate", "DNAT", "-j", CHAIN_FWD]

DRY_RUN_STDIN_LINES = 15


class FirewallError(Exception):
    pass


def _join(args: Sequence[str]) -> str:
    return " ".join(shlex.quote(a) for a in args)  # shlex.join is 3.8+


def country_set(family: int) -> str:
    return "geowall%d" % family


def trust_set(family: int) -> str:
    return "geowall-trust%d" % family


def port_set(family: int) -> str:
    """hash:net,port: a source network and the port (or ping) it may reach."""
    return "geowall-ports%d" % family


def all_sets(family: int):
    """(name, ipset type, create options) of every set GeoWall owns."""
    return ((country_set(family), "hash:net", ["counters"]),
            (trust_set(family), "hash:net", []),
            (port_set(family), "hash:net,port", []))


# --------------------------------------------------------------------------
# Command runner (real or dry-run)
# --------------------------------------------------------------------------

class Runner:
    """Executes commands, or prints them in dry-run mode.

    Probes (read-only checks) always run for real so a dry run reflects the
    current state; they simply report False when they cannot run.
    """

    def __init__(self, dry_run: bool = False, out: TextIO = sys.stdout):
        self.dry_run = dry_run
        self.out = out

    def run(self, args: Sequence[str], input: Optional[str] = None,
            check: bool = True) -> Optional[subprocess.CompletedProcess]:
        if self.dry_run:
            self.out.write("+ %s\n" % _join(args))
            if input is not None:
                lines = input.splitlines()
                for ln in lines[:DRY_RUN_STDIN_LINES]:
                    self.out.write("    | %s\n" % ln)
                if len(lines) > DRY_RUN_STDIN_LINES:
                    self.out.write("    | ... (%d more lines)\n" % (len(lines) - DRY_RUN_STDIN_LINES))
            return None
        try:
            proc = subprocess.run(list(args), input=input, text=True, capture_output=True)
        except FileNotFoundError:
            raise FirewallError("command not found: %s" % args[0])
        if check and proc.returncode != 0:
            msg = (proc.stderr or proc.stdout).strip()
            raise FirewallError("%s failed: %s" % (_join(args[:4]), msg))
        return proc

    def probe(self, args: Sequence[str]) -> bool:
        return self.output(args) is not None

    def output(self, args: Sequence[str]) -> Optional[str]:
        try:
            proc = subprocess.run(list(args), text=True, capture_output=True)
        except (FileNotFoundError, PermissionError):
            return None
        return proc.stdout if proc.returncode == 0 else None

    def read_file(self, path: str) -> Optional[str]:
        """Contents, or None if the file doesn't exist (PermissionError raises)."""
        try:
            with open(path, encoding="utf-8") as fh:
                return fh.read()
        except FileNotFoundError:
            return None

    def write_file(self, path: str, content: str) -> None:
        old = self.read_file(path) or ""
        if self.dry_run:
            diff = difflib.unified_diff(old.splitlines(), content.splitlines(),
                                        path, path + " (new)", lineterm="")
            self.out.write("+ write %s\n" % path)
            for ln in diff:
                self.out.write("    %s\n" % ln)
            return
        backup = path + ".geowall.bak"
        if os.path.exists(path) and not os.path.exists(backup):
            shutil.copy2(path, backup)
        directory = os.path.dirname(path)
        fd, tmp = tempfile.mkstemp(prefix=".geowall.", dir=directory)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(content)
                fh.flush()
                os.fsync(fh.fileno())  # an empty before.rules after a power cut stops ufw
            if os.path.exists(path):
                st = os.stat(path)
                os.chmod(tmp, st.st_mode & 0o7777)
                os.chown(tmp, st.st_uid, st.st_gid)
            os.replace(tmp, path)
            dfd = os.open(directory, os.O_RDONLY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
        except BaseException:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise


# --------------------------------------------------------------------------
# Pure builders (unit tested)
# --------------------------------------------------------------------------

def maxelem_for(count: int) -> int:
    size = 65536
    while size < count * 1.25:
        size *= 2
    return size


# What may appear as an entry in an `ipset restore` script. Everything is
# validated long before this point; this is the last gate before the kernel.
_ENTRY_RE = re.compile(r"[0-9a-f.:]+/[0-9]{1,3}")
_PORT_ENTRY_RE = re.compile(r"[0-9a-f.:]+/[0-9]{1,3},(?:(?:tcp|udp):[0-9]{1,5}|icmp:8/0|icmpv6:128/0)")


def check_entries(entries: Sequence[str], ports: bool = False) -> None:
    pattern = _PORT_ENTRY_RE if ports else _ENTRY_RE
    for e in entries:
        if not pattern.fullmatch(e):
            raise FirewallError("refusing to load %r into an ipset: not a network%s"
                                % (e[:60], " and port" if ports else ""))


def ipset_swap_script(name: str, family: int, entries: Sequence[str],
                      counters: bool = False, ports: bool = False) -> str:
    """`ipset restore` input that fills a temp set and swaps it in atomically.
    The target set must already exist."""
    check_entries(entries, ports)
    tmp = name + "-tmp"
    lines = ["create %s %s family %s maxelem %d%s"
             % (tmp, "hash:net,port" if ports else "hash:net", IPSET_FAMILY[family],
                maxelem_for(len(entries)), " counters" if counters else "")]
    lines.extend("add %s %s -exist" % (tmp, e) for e in entries)
    lines.append("swap %s %s" % (tmp, name))
    lines.append("destroy %s" % tmp)
    return "\n".join(lines) + "\n"


def rule_lines(chain: str, family: int, cfg: Config, forward: bool = False) -> List[str]:
    """iptables-restore style rules for a GeoWall chain."""
    cs, ts = country_set(family), trust_set(family)
    action = "-j %s" % cfg.action
    log = '-m limit --limit 10/min -j LOG --log-prefix "[GEOWALL] "'
    rules = ["-A %s -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN" % chain]
    if not forward:
        rules.append("-A %s -i lo -j RETURN" % chain)
        if family == 6:
            rules.extend("-A %s -p ipv6-icmp -m icmp6 --icmpv6-type %d -m hl --hl-eq 255 -j RETURN"
                         % (chain, t) for t in NDP_TYPES)
    rules.extend("-A %s -s %s -j RETURN" % (chain, net) for net in LOCAL_NETS[family])
    rules.append("-A %s -m set --match-set %s src -j RETURN" % (chain, ts))
    # whitelists limited to some ports (for Docker: the container's port)
    rules.append("-A %s -m set --match-set %s src,dst -j RETURN" % (chain, port_set(family)))
    if cfg.mode == "block":
        if cfg.log:  # don't count the packet twice in the per-network stats
            rules.append("-A %s -m set --match-set %s src ! --update-counters %s"
                         % (chain, cs, log))
        rules.append("-A %s -m set --match-set %s src %s" % (chain, cs, action))
    else:
        rules.append("-A %s -m set --match-set %s src -j RETURN" % (chain, cs))
        if cfg.log:
            rules.append("-A %s %s" % (chain, log))
        rules.append("-A %s %s" % (chain, action))
    return rules


def parse_rule_counters(text: str) -> List[int]:
    """[packets, bytes] dropped/rejected, from `iptables -L CHAIN -v -n -x`."""
    total = [0, 0]
    for line in text.splitlines()[2:]:
        parts = line.split()
        if len(parts) > 2 and parts[2] in ("DROP", "REJECT"):
            total[0] += int(parts[0])
            total[1] += int(parts[1])
    return total


def parse_set_counters(text: str, family: int) -> Dict[str, List[int]]:
    """Non-zero {network: [packets, bytes]} from `ipset list` of a set
    created with the 'counters' option. Host entries get their /32 or /128."""
    full = "/32" if family == 4 else "/128"
    out = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 5 and parts[1] == "packets" and parts[3] == "bytes" and parts[2] != "0":
            net = parts[0] if "/" in parts[0] else parts[0] + full
            out[net] = [int(parts[2]), int(parts[4])]
    return out


def chain_restore(chain: str, rules: Sequence[str]) -> str:
    """iptables-restore --noflush payload; declaring the chain flushes it,
    so the chain is replaced atomically."""
    return "*filter\n:%s - [0:0]\n%s\nCOMMIT\n" % (chain, "\n".join(rules))


def ufw_block(family: int, rules: Sequence[str]) -> List[str]:
    return [BEGIN, ":%s - [0:0]" % CHAIN_IN,
            "-A %s -j %s" % (UFW_INPUT[family], CHAIN_IN)] + list(rules) + [END]


def strip_block(text: str) -> str:
    """Remove the GeoWall block. Unpaired markers raise instead of guessing,
    because dropping everything after a lone BEGIN would cut off COMMIT."""
    out, inside = [], False
    for n, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if s.startswith("# BEGIN GEOWALL"):
            if inside:
                raise FirewallError("line %d: '# BEGIN GEOWALL' without a matching "
                                    "'# END GEOWALL'; please fix the file by hand" % n)
            inside = True
            continue
        if s.startswith("# END GEOWALL"):
            if not inside:
                raise FirewallError("line %d: '# END GEOWALL' without '# BEGIN GEOWALL'; "
                                    "please fix the file by hand" % n)
            inside = False
            continue
        if not inside:
            out.append(line)
    if inside:
        raise FirewallError("'# BEGIN GEOWALL' without '# END GEOWALL'; please fix the file by hand")
    return "\n".join(out) + "\n"


def insert_block(text: str, block: Sequence[str]) -> str:
    """Place the block just before ufw's '# End required lines' marker (or
    after the *filter chain declarations) so it runs before ufw's rules."""
    lines = strip_block(text).splitlines()
    idx = next((i for i, ln in enumerate(lines) if ln.strip() == "# End required lines"), None)
    if idx is None:
        start = next((i for i, ln in enumerate(lines) if ln.strip() == "*filter"), None)
        if start is None:
            raise FirewallError("no *filter table found in ufw rules file")
        idx = start + 1
        while idx < len(lines) and lines[idx].startswith(":"):
            idx += 1
    return "\n".join(lines[:idx] + list(block) + lines[idx:]) + "\n"


def ufw_enabled(conf_path: str = UFW_CONF) -> bool:
    if not shutil.which("ufw"):
        return False
    try:
        with open(conf_path, encoding="utf-8") as fh:
            return bool(re.search(r"^\s*ENABLED\s*=\s*yes\b", fh.read(), re.M | re.I))
    except OSError:
        return False


def detect_backend(choice: str) -> str:
    if choice != "auto":
        return choice
    return "ufw" if ufw_enabled() else "iptables"


# --------------------------------------------------------------------------
# Firewall
# --------------------------------------------------------------------------

class Firewall:
    def __init__(self, runner: Runner, backend: str, families: Sequence[int]):
        self.r = runner
        self.backend = backend
        self.families = list(families)
        self.warnings: List[str] = []

    @classmethod
    def for_config(cls, cfg: Config, runner: Runner) -> "Firewall":
        families = [4]
        if cfg.ipv6:
            if runner.dry_run or runner.probe([IPT[6], "-w", "-S", "INPUT"]):
                families.append(6)
        fw = cls(runner, detect_backend(cfg.backend), families)
        if cfg.ipv6 and 6 not in families:
            fw.warnings.append("ip6tables is not usable; IPv6 will not be filtered")
        return fw

    # ---- ipsets ---------------------------------------------------------

    def set_exists(self, name: str) -> bool:
        return self.r.probe(["ipset", "list", "-n", name])

    def set_count(self, name: str) -> Optional[int]:
        out = self.r.output(["ipset", "list", "-t", name])
        if out is None:
            return None
        m = re.search(r"Number of entries:\s*(\d+)", out)
        return int(m.group(1)) if m else None

    def ensure_sets(self) -> None:
        """Create any missing set (empty). ufw refuses to load before.rules
        that reference a missing set, so this runs first at boot."""
        for f in FAMILIES:
            for name, kind, extra in all_sets(f):
                if not self.set_exists(name):
                    self.r.run(["ipset", "create", name, kind, "family",
                                IPSET_FAMILY[f], "maxelem", "65536"] + extra, check=(f == 4))

    def load_set(self, name: str, family: int, entries: Sequence[str],
                 counters: bool = False, ports: bool = False) -> None:
        self.r.run(["ipset", "destroy", name + "-tmp"], check=False)
        self.r.run(["ipset", "restore"],
                   input=ipset_swap_script(name, family, entries, counters, ports))

    def load_sets(self, entries: Dict[int, List[str]], trusted: Dict[int, List[str]],
                  ported: Optional[Dict[int, List[str]]] = None) -> None:
        self.ensure_sets()
        for f in self.families:
            self.load_set(trust_set(f), f, trusted.get(f, []))
            self.load_set(port_set(f), f, (ported or {}).get(f, []), ports=True)
            # per-network counters give the per-country block statistics
            self.load_set(country_set(f), f, entries.get(f, []), counters=True)

    def destroy_sets(self) -> None:
        for f in FAMILIES:
            for name, _, _ in all_sets(f):
                for n in (name + "-tmp", name):
                    if self.set_exists(n):
                        self.r.run(["ipset", "destroy", n], check=False)

    # ---- counters (statistics) ------------------------------------------

    def rule_counters(self) -> Dict[str, List[int]]:
        """Live dropped [packets, bytes] per chain: keys host4, host6, docker4, docker6."""
        out = {}
        for f in FAMILIES:
            for kind, chain in (("host", CHAIN_IN), ("docker", CHAIN_FWD)):
                text = self.r.output([IPT[f], "-w", "-L", chain, "-v", "-n", "-x"])
                if text:
                    out["%s%d" % (kind, f)] = parse_rule_counters(text)
        return out

    def set_counters(self, f: int) -> Dict[str, List[int]]:
        text = self.r.output(["ipset", "list", country_set(f)])
        return parse_set_counters(text, f) if text else {}

    def zero_counters(self, set_members: Dict[int, Sequence[str]]) -> None:
        """Zero the rule counters and the given country-set members' counters."""
        for f in FAMILIES:
            for chain in (CHAIN_IN, CHAIN_FWD):
                if self._chain_exists(f, chain):
                    self.r.run([IPT[f], "-w", "-Z", chain], check=False)
        for f, nets in set_members.items():
            if nets:
                check_entries(nets)
                name = country_set(f)
                script = "".join("add %s %s packets 0 bytes 0 -exist\n" % (name, n) for n in nets)
                self.r.run(["ipset", "restore"], input=script, check=False)

    # ---- iptables helpers -----------------------------------------------

    def _chain_exists(self, f: int, chain: str) -> bool:
        return self.r.probe([IPT[f], "-w", "-S", chain])

    def _load_chain(self, f: int, chain: str, rules: Sequence[str]) -> None:
        self.r.run([IPT_RESTORE[f], "-w", "--noflush"], input=chain_restore(chain, rules))

    def _hook(self, f: int, parent: str, spec: Sequence[str]) -> None:
        if not self.r.probe([IPT[f], "-w", "-C", parent] + list(spec)):
            self.r.run([IPT[f], "-w", "-I", parent, "1"] + list(spec))

    def _unhook(self, f: int, parent: str, spec: Sequence[str]) -> None:
        for _ in range(20):  # remove duplicates too
            if not self.r.probe([IPT[f], "-w", "-C", parent] + list(spec)):
                return
            self.r.run([IPT[f], "-w", "-D", parent] + list(spec), check=False)
            if self.r.dry_run:
                return

    def _drop_chain(self, f: int, chain: str) -> None:
        if self._chain_exists(f, chain):
            self.r.run([IPT[f], "-w", "-F", chain], check=False)
            self.r.run([IPT[f], "-w", "-X", chain], check=False)

    # ---- ufw helpers ----------------------------------------------------

    def _ufw_set_block(self, f: int, rules: Optional[Sequence[str]],
                       originals: Dict[str, str]) -> bool:
        """Write (rules) or remove (None) the GeoWall block; True if changed."""
        path = UFW_RULES[f]
        try:
            text = self.r.read_file(path)
        except PermissionError:
            if not self.r.dry_run:
                raise FirewallError("cannot read %s: permission denied (run as root)" % path)
            # Non-root preview: show the block instead of a diff.
            if rules is not None:
                self.r.out.write("+ write %s (unreadable without root; this block goes "
                                 "before '# End required lines'):\n" % path)
                for ln in ufw_block(f, rules):
                    self.r.out.write("    + %s\n" % ln)
            return rules is not None
        if text is None:
            if rules is not None:
                raise FirewallError("%s not found; is ufw installed?" % path)
            return False
        new = insert_block(text, ufw_block(f, rules)) if rules is not None else strip_block(text)
        if new == text or (rules is None and BEGIN not in text):
            return False
        originals[path] = text
        self.r.write_file(path, new)
        return True

    def _ufw_reload(self, originals: Dict[str, str], wrote: bool = True) -> None:
        if not ufw_enabled():
            if wrote:  # a block that was only removed needs no reload
                self.warnings.append("ufw is not enabled; rules take effect when it is")
            return
        proc = self.r.run(["ufw", "reload"], check=False)
        if proc is not None and proc.returncode != 0:
            for path, text in originals.items():
                self.r.write_file(path, text)
            self.r.run(["ufw", "reload"], check=False)
            raise FirewallError("ufw reload failed, previous rules restored: %s"
                                % (proc.stderr or proc.stdout).strip())

    # ---- public operations ----------------------------------------------

    def sync_rules(self, cfg: Config, enabled: bool = True, reload: bool = True) -> None:
        """Bring chains and hooks in line with the config.

        enabled=False removes the filtering hooks but keeps the sets; used
        when an allow-list would otherwise be empty.
        """
        originals: Dict[str, str] = {}
        ufw_changed = False
        for f in FAMILIES:
            active = enabled and f in self.families
            rules = rule_lines(CHAIN_IN, f, cfg) if active else None
            if self.backend == "ufw":
                self._unhook(f, "INPUT", HOOK_INPUT)
                ufw_changed |= self._ufw_set_block(f, rules, originals)
            else:
                ufw_changed |= self._ufw_set_block(f, None, originals)
                if rules is not None:
                    self._load_chain(f, CHAIN_IN, rules)
                    self._hook(f, "INPUT", HOOK_INPUT)
                else:
                    self._unhook(f, "INPUT", HOOK_INPUT)
            self._sync_docker(f, cfg, active)
        if ufw_changed and reload:
            self._ufw_reload(originals, wrote=self.backend == "ufw" and enabled)
        for f in FAMILIES:
            if not (enabled and f in self.families):
                # Now unreferenced; if ufw still holds a reference until its
                # next reload, -X fails harmlessly and the chain stays empty.
                self._drop_chain(f, CHAIN_IN)

    def _sync_docker(self, f: int, cfg: Config, active: bool) -> None:
        has_docker = self._chain_exists(f, DOCKER_CHAIN)
        want = active and cfg.docker != "no" and has_docker
        if want:
            self._load_chain(f, CHAIN_FWD, rule_lines(CHAIN_FWD, f, cfg, forward=True))
            self._hook(f, DOCKER_CHAIN, HOOK_DOCKER)
            return
        if active and cfg.docker == "yes" and f == 4:
            self.warnings.append("docker=yes but no DOCKER-USER chain exists (is Docker running?)")
        if has_docker:
            self._unhook(f, DOCKER_CHAIN, HOOK_DOCKER)
        self._drop_chain(f, CHAIN_FWD)

    def remove(self) -> None:
        """Remove every hook, chain and set GeoWall created."""
        originals: Dict[str, str] = {}
        ufw_changed = False
        for f in FAMILIES:
            ufw_changed |= self._ufw_set_block(f, None, originals)
            self._unhook(f, "INPUT", HOOK_INPUT)
            if self._chain_exists(f, DOCKER_CHAIN):
                self._unhook(f, DOCKER_CHAIN, HOOK_DOCKER)
        if ufw_changed:
            self._ufw_reload(originals, wrote=False)
        for f in FAMILIES:
            self._drop_chain(f, CHAIN_IN)
            self._drop_chain(f, CHAIN_FWD)
        self.destroy_sets()

    def status_lines(self) -> List[str]:
        out = ["backend:  %s" % self.backend]
        for f in FAMILIES:
            cnt = self.set_count(country_set(f))
            tr = self.set_count(trust_set(f))
            ports = self.set_count(port_set(f))
            if self.backend == "ufw":
                text = self.r.read_file(UFW_RULES[f]) or ""
                hooked = BEGIN in text and self.r.probe(
                    [IPT[f], "-w", "-C", UFW_INPUT[f]] + HOOK_INPUT)
                where = UFW_RULES[f] if hooked or BEGIN not in text else \
                    "%s, but not loaded: is ufw running?" % UFW_RULES[f]
            else:
                hooked = self.r.probe([IPT[f], "-w", "-C", "INPUT"] + HOOK_INPUT)
                where = "INPUT"
            docker = self._chain_exists(f, DOCKER_CHAIN) and \
                self.r.probe([IPT[f], "-w", "-C", DOCKER_CHAIN] + HOOK_DOCKER)
            out.append("IPv%d:     set %s, trusted %s%s, hook %s (%s)%s" % (
                f,
                "missing" if cnt is None else "{:,} networks".format(cnt),
                "missing" if tr is None else tr,
                " (+{:,} by port)".format(ports) if ports else "",
                "active" if hooked else "not installed",
                where,
                ", docker hooked" if docker else ""))
        return out
