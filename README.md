# GeoWall

Country-based allow and block lists for **ufw** or plain **iptables** on Debian and Ubuntu.

Pick countries in a terminal tree view grouped by continent, press `a`, and you're done. GeoWall
fetches the countries' IP ranges, loads them into the kernel as ipsets, filters your host and your
Docker containers' published ports, and keeps the lists up to date every day. Your own firewall rules
are never touched.

![GeoWall country selection: Europe allowed except Belarus and Russia](docs/tui.svg)

- **Two modes:** block the countries you choose, or allow only them.
- **Accurate data:** [DB-IP](https://db-ip.com) geolocation by default. It places VPN and cloud
  servers in the country where they actually are, which registration data such as
  [ipdeny.com](https://www.ipdeny.com) (also supported) often gets wrong.
- **Safe by design:**
  - Applying refuses to cut off a logged-in SSH user.
  - The daily update never applies data that would.
  - Anything that goes wrong leaves filtering off, never broken or inverted.
- **Whitelists:** keep uptime monitors, cron services, webhooks and search engines working, from the
  address lists those services publish, on just the ports they need. Ready-made for Googlebot,
  GitHub, Stripe, UptimeRobot and more.
- **Statistics** of what was blocked, by country, straight from the kernel's counters.
- **No dependencies** beyond Python 3.7+, ipset and iptables. One command to install, one to remove.

![Applying the rules and checking status](docs/cli.svg)

**Contents:** [Install](#install) · [Quick start](#quick-start) ·
[Don't lock yourself out](#dont-lock-yourself-out) · [Using GeoWall](#using-geowall) ·
[Modes](#modes) · [Data sources](#data-sources) · [Whitelists](#whitelists) ·
[Statistics](#statistics) · [Configuration](#configuration) · [How it works](#how-it-works) ·
[Troubleshooting](#troubleshooting) · [Uninstall](#uninstall) · [Development](#development)

## Install

```sh
curl -fsSL https://raw.githubusercontent.com/effectsoft-labs/geowall/main/install.sh | sudo bash
```

If you'd rather read the script before it runs as root:

```sh
curl -fsSLO https://raw.githubusercontent.com/effectsoft-labs/geowall/main/install.sh
less install.sh
sudo bash install.sh
```

The installer:
- installs `python3`, `ipset`, `iptables` and CA certificates if they are missing;
- puts GeoWall in `/opt/geowall` and links `/usr/local/bin/geowall`;
- enables the systemd units.

Nothing is filtered until you choose countries and apply them. Running the installer again upgrades
GeoWall and re-applies your active configuration.

| Option | |
| --- | --- |
| `... \| sudo GEOWALL_REF=v1.0.0 bash` | install a specific release instead of the latest code |
| `... \| sudo GEOWALL_REPO=owner/repo bash` | install from a fork |
| `sudo GEOWALL_SRC=/path/to/checkout bash install.sh` | install from a local copy |

**Supported:** Ubuntu 22.04, 24.04 and 26.04, and Debian 12 and 13. Ubuntu 20.04 and Debian 10 and 11
are past end of life; they still work and are tested, but only on a best-effort basis.

## Quick start

1. Run `sudo geowall`.
2. Choose the mode with `m`: **block** the countries you select, or **allow** only them.
3. Select countries with Space. A continent selects all its countries; deselect the exceptions.
4. **In allow mode**, press `t` and add the addresses you connect from (see the next section).
5. Press `a` to save and apply.

Check what is active with `sudo geowall status`, and test an address with `geowall check 1.2.3.4`.

## Don't lock yourself out

A firewall that filters by country can cut you off from your own server. GeoWall guards against the
usual ways that happens, but it can only know where you are connected from *now*.

**What GeoWall does for you:**
- **Before it applies anything,** it looks up the address of every logged-in SSH user (from
  systemd-logind, or `who` on a system without it). If any of them would be blocked, it refuses and
  changes nothing.
- **The daily update** does the same with new data. It keeps the current rules if the update would
  block a logged-in user, or if the new data has shrunk to less than half. A reboot brings back
  exactly the rules that were active, never the refused data.
- **Connections that are already open are never cut,** so the session you apply from stays up.
- **Never filtered:** loopback and private addresses (your LAN, see [Modes](#modes)).
- **Trusted addresses are never blocked,** in either mode. Neither are [whitelisted](#whitelists)
  ones, on the ports their list allows.

**What it can't protect you from:**
1. **Connecting from somewhere new.** You apply from home, which is allowed, and later connect from
   abroad, a mobile network or a VPN in a country that isn't. This is the main risk in allow mode.
   In block mode it only matters if you connect from a blocked country.
2. **Your address changing country.** A new dynamic IP, or the monthly geolocation data placing your
   provider's range elsewhere while you're not logged in.
3. **A session GeoWall can't see.** For example, you connect through a jump host or a VPN, so the
   server sees that machine's address. In allow mode GeoWall warns when it finds no SSH session at
   all.
4. **`--force`,** which skips the check.

**So, before you use allow mode:**
- **Add every address you connect from to `trusted`** (`t` in the tree view): a static home IP, an
  office range, the exit address of a VPN you control. Trusted addresses are never blocked, whatever
  country the data puts them in.
- **Keep a second way in:** the LAN or the console for a server at home, or your provider's web
  console (VNC, KVM, rescue mode) for a rented one.
- **If you travel,** block mode is the safer choice: it only cuts off the countries you name.

**Locked out anyway?** Get in through the LAN or the console and run `sudo geowall remove`. The rules
are gone at once, and they stay off through reboots and the daily update until you apply again.

## Using GeoWall

| Command | |
| --- | --- |
| `sudo geowall` | the tree view: choose countries, save and apply |
| `sudo geowall apply` | apply `/etc/geowall/geowall.conf` after editing it by hand. `--dry-run` shows every command and file change without making them; `--refresh` fetches new data now; `--force` skips the safety checks |
| `sudo geowall status` | what is active: mode, countries, set sizes, hooks, whitelists, last update, blocked total |
| `geowall check IP...` | would these addresses be blocked, and why. `--all` (ipdeny) also finds the country of unselected addresses |
| `sudo geowall stats` | how much has been blocked, by country. `-n 0` shows all countries, `--reset` starts again |
| `geowall list` | all countries by continent. `--selected` shows only yours |
| `geowall whitelists` | the whitelists and what each one contains. `sudo geowall whitelists enable\|disable NAME` switches one on or off |
| `sudo geowall remove` | remove all GeoWall rules and sets, until the next apply. The config is kept |

`geowall -c FILE COMMAND` uses another config file. `check`, `list` and `whitelists` work without
sudo.

### Saving and applying

Saving only writes the config. A change takes effect when you apply it, with `a` in the tree view or
`sudo geowall apply`, and that is when the safety checks run. That covers countries, mode, trusted
addresses and whitelists.

The daily update, the boot restore and the Docker re-hook only ever re-apply what you last applied.
They never pick up edits that weren't applied, and they do nothing after `remove`.
`sudo geowall status` tells you when the saved config differs from what is active.

### The tree view

| Key | Action |
| --- | --- |
| ↑ ↓ PgUp PgDn, `g` `G` | move; top, bottom |
| Space | select or deselect a country, or a whole continent |
| Enter, ← → | open or close a continent (Enter on a country selects it) |
| `/` | search (Esc clears) |
| `e` | open or close all continents |
| `c` | clear the selection |
| `m` | switch between **block** and **allow** mode |
| `d` | data source: DB-IP or ipdeny |
| `6` | IPv6 filtering on or off |
| `b` | backend: auto, ufw or iptables |
| `t` | trusted addresses (never blocked) |
| `w` | [whitelists](#whitelists): switch each one on or off |
| `s` | save (not active yet) |
| `a` | save and apply |
| `q` | quit (asks before throwing away unsaved changes) |

## Modes

- **block:** traffic *from* the selected countries is dropped. Everything else is let through to your
  own rules.
- **allow:** traffic is dropped *unless* it comes from a selected country, a trusted address or a
  whitelist (on that list's ports).

**Never filtered, in either mode:**
- connections that are already established, and replies to connections the server opened;
- loopback;
- private addresses: 10/8, 172.16/12, 192.168/16, 100.64/10 (CGNAT) and IPv6 fc00::/7;
- link-local addresses;
- IPv6 neighbour discovery.

LAN hosts with *public* IPv6 addresses are filtered like any other address. In allow mode, add your
IPv6 prefix to `trusted`.

Like any filter by address, GeoWall goes by the source a packet claims. A forged source, private or
from an allowed country, gets through. That only matters for services that act on single UDP packets:
a TCP connection needs replies, and those go to the forged address.

GeoWall filters what reaches the server (the `INPUT` chain) and what reaches Docker's published ports.
It never filters the server's own outgoing connections, or outgoing traffic from containers.

## Data sources

Which country is an address in? There are two kinds of answer, and they differ more than you might
expect.

| `source =` | What it records | Updates | |
| --- | --- | --- | --- |
| `dbip` (default) | where an address is actually **used** (geolocation) | one file a month, all countries | [DB-IP Lite](https://db-ip.com/db/download/ip-to-country-lite), CC BY 4.0 |
| `ipdeny` | where an address block is **registered** | one file per country, checked daily | [ipdeny.com](https://www.ipdeny.com) |

**Where they disagree:**
- For home and mobile connections the two usually agree.
- For VPNs, proxies and cloud servers they often don't, because those ranges are registered to the
  hosting company, wherever the server stands.
- We compared both against the published server list of one VPN provider: 539 servers in 50
  countries. DB-IP put 97% of them in the right country, ipdeny 34%. One "Japan" server is listed
  by ipdeny as Vanuatu.

`geowall check` shows what GeoWall makes of an address:

```
$ geowall check 1.0.1.9 192.168.1.20 194.127.166.2 8.8.8.8
mode: block, source: DB-IP, 3 countries selected

  1.0.1.9        BLOCKED  listed as CN China
  192.168.1.20   allowed  local network (192.168.0.0/16), never filtered
  194.127.166.2  BLOCKED  listed as JP Japan
  8.8.8.8        allowed  not in any selected country's list; DB-IP lists it as US United States
```

If a selected country's list can't be downloaded, `check` answers `unknown` rather than guess. With
ipdeny, `--all` downloads every country's list to find where an unselected address is listed.

**Two things to know about the data:**
- **IPv6 tunnels.** DB-IP files the 6to4 (2002::/16) and Teredo (2001::/32) ranges under one
  country, though their traffic can come from anywhere. GeoWall leaves them out, along with
  unallocated IPv6 space.
- **Memory.** DB-IP's precision costs kernel memory, because its lists have many more, smaller
  ranges:
  - All of Europe in allow mode is 552,000 networks and about 37 MB; ipdeny needs 85,000 networks
    and about 5 MB.
  - Blocking a handful of countries takes a few MB with either source.
  - On a very small machine, `source = ipdeny` is the lighter choice.

## Whitelists

Uptime monitors, cron services, webhooks and search engines connect from addresses their providers
publish. A whitelist lets those addresses through, in either mode, including on Docker's published
ports, and only on the ports you name.

Each list is a small file, `/etc/geowall/whitelists/<name>.conf`, that says where the list is, how to
read it and which ports it opens. The name may use lowercase letters, digits, `-` and `_`.

```ini
# /etc/geowall/whitelists/ohdear.conf
[whitelist]
url = https://ohdear.app/used-ips.json
select = [].ipv4, [].ipv6
ports = 80, 443, ping
```

| Key | |
| --- | --- |
| `url` | `https://...`, or `file:///path` for a local file. Plain `http` is refused: nobody on the way may change a list of addresses you trust |
| `format` | `json` (default), or `text`: one address or network per line, `#` starts a comment |
| `select` | for JSON: where in the document the addresses are (see below) |
| `ports` | where the addresses get through (see below). Without it, on every port |
| `ipv6_prefix` | prefix length for IPv6 entries written without one (default 128) |
| `max_ipv4` | the most IPv4 addresses the list may cover: a number, or a prefix like `/12` for a /12's worth (default `/16`, 65,536) |
| `max_ipv6` | the same for IPv6 (default `/48`) |

### Ready-made lists

These come with GeoWall, in `/opt/geowall/examples/whitelists/`:

| File | For | `ports` |
| --- | --- | --- |
| `aws-route53-health.conf` | Amazon Route 53 health checks | 80, 443 |
| `bingbot.conf` | Bing's search crawler | 80, 443 |
| `cloudflare.conf` | a site behind Cloudflare's proxy | 80, 443 |
| `easycron.conf` | EasyCron | 80, 443 |
| `github-hooks.conf` | GitHub webhooks | 80, 443 |
| `googlebot.conf` | Google's search crawler | 80, 443 |
| `ohdear.conf` | Oh Dear | 80, 443, ping |
| `pingdom.conf`, `pingdom-ipv6.conf` | Pingdom, which publishes IPv4 and IPv6 separately | 80, 443, ping |
| `stripe-webhooks.conf` | Stripe webhooks | 443 |
| `uptimerobot.conf` | UptimeRobot | 80, 443, ping |

Copy the ones you need, and check their `ports` against what you use, such as a health check or
webhook on another port:

```sh
sudo cp /opt/geowall/examples/whitelists/{ohdear,googlebot}.conf /etc/geowall/whitelists/
geowall whitelists      # what each list contains; the firewall isn't touched
sudo geowall apply      # make them active
```

`geowall whitelists` is also the way to get `select` right for a new list. It shows what was found,
without changing anything.

### Ports

`ports` limits where a list's addresses get through. Everything else they send is filtered by
country like any other traffic, so a search crawler reaches your website but not your SSH port.

| `ports =` | |
| --- | --- |
| `443` | TCP and UDP port 443, as in ufw |
| `443/tcp`, `53/udp` | one protocol only |
| `ping` | ICMP echo requests |

Up to 15, separated by commas. Without `ports`, the list's addresses get through on every port, like
trusted addresses; your own ufw or iptables rules still apply after GeoWall either way.

For Docker containers, the port is the one inside the container: `80` for one published with
`-p 8080:80`.

`geowall check` shows the exceptions:

```
$ geowall check 66.249.66.1
mode: block, source: DB-IP, 1 country selected

  66.249.66.1  BLOCKED  listed as US United States
               except on 80, 443: whitelisted by googlebot (66.249.66.0/27)
```

### Selecting the addresses

`select` takes one or more paths, separated by commas:
- A path is keys separated by dots.
- `[]` stands for every element of a list.
- `[key=value]` stands for the elements whose `key` is `value`, or is a list that contains it.
- A list of addresses is taken element by element.

| The list looks like | `select =` |
| --- | --- |
| `{"ipv4": ["198.27.83.222", ...], "ipv6": [...]}` (EasyCron) | `ipv4, ipv6` |
| `[{"ipv4": "45.32.146.84", "ipv6": "...", "location": "Paris"}, ...]` (Oh Dear) | `[].ipv4, [].ipv6` |
| `{"hooks": ["192.30.252.0/22", ...], "web": [...]}` ([GitHub](https://api.github.com/meta)) | `hooks` |
| `{"prefixes": [{"ipv4Prefix": "66.249.64.0/27"}, {"ipv6Prefix": "..."}]}` (Googlebot) | `prefixes[].ipv4Prefix, prefixes[].ipv6Prefix` |
| `{"prefixes": [{"ip_prefix": "15.177.0.0/18", "service": "ROUTE53_HEALTHCHECKS"}, ...]}` ([AWS](https://ip-ranges.amazonaws.com/ip-ranges.json)) | `prefixes[service=ROUTE53_HEALTHCHECKS].ip_prefix` |

A long `select` can continue on the next line, indented. If a provider has no stable URL for its
list, download it with your own script and point `url = file:///...` at the copy.

### What not to whitelist

- **Whole clouds.** Anyone can rent a server at AWS, Google Cloud or Azure in a minute, and GitHub
  Actions runs anyone's code. Whitelisting all of AWS, EC2, Google Cloud or GitHub's `actions`
  ranges would let anyone past GeoWall for a few cents. The size limits refuse such lists. Pick the
  service you need instead, like Route 53's health checks.
- **A CDN, unless your site is behind it.** Anyone can put Cloudflare in front of any server, and
  reach yours through it. If your site does use Cloudflare's proxy, its visitors arrive from
  Cloudflare's addresses: whitelist them on your site's ports only.

### Switching lists on and off

A new list is on. To switch one off, or on again, press `w` in the tree view, or:

```sh
sudo geowall whitelists disable easycron    # saved as disabled_whitelists in geowall.conf
sudo geowall whitelists enable easycron
```

Adding, switching or removing a list takes effect at the next apply, like any other change.

### Downloads and safety limits

The lists are downloaded at every apply and again every day. If a download fails, or a list looks
broken or tampered with, it is refused and the cached copy stays in use. That includes a list that:
- is empty, or contains `0.0.0.0/0`;
- has more than 10,000 entries, or is larger than 8 MB;
- covers more addresses than its `max_ipv4` or `max_ipv6`. Lists of a few servers fit the defaults;
  the examples that need more, such as GitHub's and Cloudflare's, raise them.

The lockout check counts a whitelisted address as safe only if its list has no `ports`, since it
can't tell which port an SSH session uses. Put addresses you log in from in `trusted`.

## Statistics

```
$ sudo geowall stats
Blocked since 2026-11-24 12:23 (6 days)
  host          48,213 packets     2.8 MB
  docker         1,920 packets   112.5 KB
  total         50,133 packets     2.9 MB

By country:
  CN  China                          21,604   43.1%     1.3 MB
  RU  Russia                         11,872   23.7%   695.6 KB
  ...
```

**Where the numbers come from:**
- The kernel's own counters on GeoWall's rules, and per network on the country sets. No logging is
  needed.
- The numbers count packets, not connections; one blocked connection attempt is usually 1–3
  packets.
- In allow mode only totals are available, because what is dropped there is in no country set.

**When they are saved** to `/var/lib/geowall/stats.json`:
- before GeoWall resets the counters: an update, an apply, or Docker restarting;
- at shutdown.

A `ufw reload` you run yourself resets the totals counted since the last save; the per-country
numbers survive it.

## Configuration

`/etc/geowall/geowall.conf` is written by the tree view, and can be edited by hand. Apply it
afterwards with `sudo geowall apply`.

```ini
[geowall]
mode = block            ; block | allow
source = dbip           ; dbip (where addresses are used) | ipdeny (where they are registered)
backend = auto          ; auto (ufw if enabled) | ufw | iptables
ipv6 = yes              ; no = IPv6 traffic is not filtered
action = DROP           ; DROP | REJECT
log = no                ; rate-limited kernel log with prefix [GEOWALL]
docker = auto           ; also filter Docker published ports (DOCKER-USER)
trusted = 203.0.113.7, 2001:db8::/32
countries = cn, ru
disabled_whitelists = easycron   ; whitelists that are switched off
```

| Key | Values | |
| --- | --- | --- |
| `mode` | `block`, `allow` | see [Modes](#modes) |
| `source` | `dbip`, `ipdeny` | see [Data sources](#data-sources) |
| `backend` | `auto`, `ufw`, `iptables` | `auto` uses ufw when it is enabled, plain iptables otherwise |
| `ipv6` | `yes`, `no` | `no` leaves IPv6 traffic unfiltered |
| `action` | `DROP`, `REJECT` | `REJECT` answers with an error instead of staying silent |
| `log` | `yes`, `no` | log blocked packets to the kernel log, prefix `[GEOWALL]`, at most 10 a minute |
| `docker` | `auto`, `yes`, `no` | filter Docker's published ports too (`auto`: when Docker is running) |
| `trusted` | addresses and networks | never blocked, in either mode |
| `countries` | ISO 3166 codes | the countries to block or allow |
| `disabled_whitelists` | whitelist names | whitelists that are switched off |

Lists are separated by commas. Comments start with `;` or `#`. Unknown keys and invalid values are
reported as errors, with the file name, so a typo never silently filters nothing.

## How it works

**Sets:**
- The selected countries go into two ipsets, `geowall4` and `geowall6`.
- Trusted addresses and whitelists without `ports` go into `geowall-trust4` and `geowall-trust6`.
- Whitelists with `ports` go into `geowall-ports4` and `geowall-ports6`, which hold each network
  together with a port.
- Every update fills a temporary set and swaps it in, so the firewall never sees a half-loaded list.
- Lookups are hash-based, so they stay fast with hundreds of thousands of networks.

**Rules:** they live in GeoWall's own chain, `geowall-input`, hooked in like this:
- **ufw:** a marked `# BEGIN GEOWALL … # END GEOWALL` block in `/etc/ufw/before.rules` and
  `before6.rules` jumps to the chain from `ufw-before-input`.
  - It survives `ufw reload` and runs before your ufw rules.
  - The original files are backed up once, as `*.geowall.bak`.
  - With `backend = auto`, disabling ufw also removes the hook. GeoWall then hooks into plain
    iptables at the next update or apply.
- **iptables:** a single `-j geowall-input` at the top of `INPUT`.
- **Docker:** published ports bypass `INPUT`. When the `DOCKER-USER` chain exists, the same filtering
  is applied there through `geowall-fwd`, for port-published (DNAT'd) connections only.

**systemd units:**

| Unit | |
| --- | --- |
| `geowall.service` | At boot, before ufw and netfilter-persistent start (ufw refuses rules that refer to a missing set), loads exactly the sets that were active: saved at the last apply or successful update, so data an update refused is never loaded. The sets are created first; if anything else fails, GeoWall removes its hooks, so filtering is off but ufw always starts. |
| `geowall-late.service` | Runs after ufw and netfilter-persistent, and re-creates GeoWall's chain and hooks, since netfilter-persistent replaces the whole filter table. At shutdown it saves the statistics. |
| netfilter-persistent plugin | `/usr/share/netfilter-persistent/plugins.d/40-geowall` does the same the moment netfilter-persistent has loaded your saved rules, before the network is up. |
| `geowall-docker.service` | Re-hooks `DOCKER-USER` whenever Docker starts. |
| `geowall-update.timer` | Refreshes the data daily. A failed download keeps the cached copy. New data that would block a logged-in SSH user, or that has shrunk by half, is not applied; the update then fails visibly in `systemctl status geowall-update`, and `sudo geowall apply` accepts the data once you've looked. |

The re-hooks never connect sets and rules that may not belong together. After an apply that didn't
finish, or a failed boot restore, they leave filtering off until the next successful apply or daily
update. When nothing is applied, they remove leftover hooks, for example ones netfilter-persistent
restored.

**Downloads:**
- Every download is https only, redirects included, and limited in size and time. Data far larger
  than any real list (more rows or networks, or a file that unpacks to more) is refused.
- **DB-IP:** one file of about 5 MB a month, split into per-country lists. On most days the update
  makes no request at all.
- **ipdeny:** one file per selected country.
  - `apply` and the tree view reuse files less than a day old; `apply --refresh` downloads them
    again.
  - An empty list, or one with less than half the networks of the cached copy, counts as a failed
    download.
  - Downloads follow ipdeny's [fair-use limits](https://www.ipdeny.com/usagelimits.php): at most 4
    connections, reused, and half a second between requests.
- **Whitelists:** downloaded at every apply and daily.

**Files:**

| Path | |
| --- | --- |
| `/etc/geowall/geowall.conf` | the configuration |
| `/etc/geowall/whitelists/*.conf` | whitelist definitions |
| `/var/lib/geowall/applied.conf`, `applied-whitelists.json` | what was last applied: the only config the timer, boot and re-hooks use |
| `/var/lib/geowall/applied-sets.json` | the sets that are active, as of the last apply or update: what the boot restore loads |
| `/var/lib/geowall/state.json`, `stats.json` | last run, warnings, statistics |
| `/var/lib/geowall/dbip/`, `zones/`, `whitelists/` | downloaded data |
| `~/.cache/geowall/` | data downloaded by commands run without sudo |
| `/opt/geowall`, `/usr/local/bin/geowall` | the program |
| `/usr/share/netfilter-persistent/plugins.d/40-geowall` | the netfilter-persistent plugin (installed even without netfilter-persistent, so it works if you add it later) |

## Troubleshooting

**I can't connect any more.**
See [Don't lock yourself out](#dont-lock-yourself-out). Get in through the LAN or a console and run
`sudo geowall remove`. Then add the address you connect from to `trusted` and apply again.

**Is this address blocked, and why?**
`geowall check 1.2.3.4` follows the same rules as the firewall. As root it also checks the live sets
and tells you if they differ from the config.

**`status` says `active: unsure`.**
An apply or update didn't finish, or the boot restore failed; the message says which. Until the next
successful apply or daily update, GeoWall keeps its hooks off rather than risk a wrong filter. Run
`sudo geowall apply` to turn filtering back on at once.

**The daily update failed.**
`journalctl -u geowall-update -n 20` shows why. A failed download is harmless: the cached copy stays
in use. If the update refused new data (it would block a logged-in user, or it shrank by half), the
current rules stay as they are. Check with `geowall check`, then run `sudo geowall apply` to accept.

**A monitor, webhook or search engine can't reach the server.**
Run `geowall check` on the address it connects from. If it is blocked, add a whitelist for the
service (see [Ready-made lists](#ready-made-lists)). If it is whitelisted but only on some ports,
check that `ports` includes the one it uses.

**A VPN or cloud server isn't blocked.**
Compare the sources with `geowall check ADDRESS`. Registration data (ipdeny) often places such
servers in the hosting company's country; DB-IP is usually right. See [Data sources](#data-sources).

**I use netfilter-persistent (`iptables-persistent`).**
That works. If you save your rules (`netfilter-persistent save`) while GeoWall is active, the saved
copy includes GeoWall's chain as it was then. GeoWall's plugin replaces it with the current rules as
soon as netfilter-persistent has loaded them, at boot and on `netfilter-persistent reload`. After
`geowall remove`, save your rules again, so they still load once GeoWall is uninstalled. `remove`
reminds you.

**I disabled ufw.**
With `backend = auto`, GeoWall's hook went with it until the next update or apply, which hooks into
plain iptables instead. Run `sudo geowall apply` to do that at once.

**Will GeoWall change my ufw rules?**
No. It only adds and removes its own marked block in `before.rules` and `before6.rules`, and keeps a
backup of the original files.

## Uninstall

```sh
curl -fsSL https://raw.githubusercontent.com/effectsoft-labs/geowall/main/install.sh | sudo bash -s -- --uninstall
#   ... --purge   also deletes /etc/geowall, /var/lib/geowall and the ufw backups
```

The uninstaller first removes all GeoWall rules and sets. If that fails, it stops and leaves
everything in place, so nothing is left half-removed.

## Development

```sh
python3 -m unittest discover -s tests -t .          # unit tests, no root needed
docker run --rm --cap-add NET_ADMIN -v "$PWD:/src:ro" ubuntu:24.04 \
    bash /src/tests/integration.sh                     # end to end on real iptables, ipset and ufw
sudo GEOWALL_SRC=$PWD bash install.sh                  # install from this checkout
tools/screenshots.sh                                   # regenerate docs/*.svg (needs Docker)
```

**CI** runs on every push:
- shellcheck and pyflakes;
- the unit tests on Python 3.7;
- the integration test on every supported release.

## License

MIT, see [LICENSE](LICENSE).

[IP Geolocation by DB-IP](https://db-ip.com), licensed under
[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). ipdeny data © ipdeny.com, see their
[terms](https://www.ipdeny.com/usagelimits.php).
