#!/usr/bin/env bash
# Security audit first; Bash 4+ on Linux. No automatic remediation.
set -u
umask 077
export LC_ALL=C
MODE=menu; ROUTER=; OUT=${HOME:-/tmp}/security-audit-reports; LIMIT=60
# sudo often changes HOME to /root; use private mktemp reports in /var/tmp.
if [[ $EUID == 0 && ${SUDO_UID:-} =~ ^[0-9]+$ ]]; then OUT=/var/tmp; fi
usage(){ echo 'Usage: bash audit.sh [--quick|--full|--router HOST] [--output DIR] [--timeout SECONDS]'; }
while (($#)); do
 case "$1" in
 --quick|--full) MODE=${1#--}; shift;;
 --router) [[ $# -ge 2 ]] || { usage; exit 2; }; MODE=router; ROUTER=$2; shift 2;;
 --output) [[ $# -ge 2 && -n $2 ]] || { usage; exit 2; }; OUT=$2; shift 2;;
 --timeout) [[ $# -ge 2 && $2 =~ ^[1-9][0-9]{0,4}$ ]] || { usage; exit 2; }; LIMIT=$2; shift 2;;
 --help|-h) usage; exit 0;; *) usage; exit 2;; esac
done
valid_router(){ [[ $1 =~ ^([A-Za-z0-9][A-Za-z0-9_.-]*@)?[A-Za-z0-9][A-Za-z0-9.-]*$ ]]; }
if [[ $MODE == router ]] && ! valid_router "$ROUTER"; then echo 'Invalid router target (use root@192.168.1.1 or hostname).'; exit 2; fi
command -v timeout >/dev/null || { echo 'GNU timeout required.'; exit 1; }
mkdir -p -- "$OUT" || exit 1
OUT=$(cd -- "$OUT" && pwd -P) || exit 1
REPORT=$(mktemp -d "$OUT/audit-linux-$(date -u +%Y%m%dT%H%M%SZ)-XXXXXX") || exit 1
STATUS=$REPORT/status.tsv
printf 'check\tstatus\texit_code\tfile\n' > "$STATUS"
printf 'toolkit=2.0\nplatform=linux\nutc=%s\nuid=%s\nmode=%s\n' "$(date -u +%FT%TZ)" "$EUID" "$MODE" > "$REPORT/manifest.txt"
N=0
record(){ printf '%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$4" >> "$STATUS"; }
collect(){
 local label=$1 seconds=$2 kind=$3; shift 3
 local rc=0 state=ok file
 N=$((N+1)); printf -v file '%04d-%s.txt' "$N" "$label"
 printf 'Collecting %s\n' "$label"
 if ! command -v "$1" >/dev/null 2>&1; then printf 'Missing command: %s\n' "$1" > "$REPORT/$file"; record "$label" missing - "$file"; return 0; fi
 { printf 'UTC: %s\nCommand:' "$(date -u +%FT%TZ)"; printf ' %q' "$@"; printf '\n\n'; timeout -k 5 "$seconds" "$@"; rc=$?; printf '\nExit code: %s\n' "$rc"; } > "$REPORT/$file" 2>&1
 case "$rc" in 0) state=ok;; 124|137) state=timeout_or_killed;; 1) if [[ $kind == clam ]]; then state=detection; else state=review; fi;; *) state=error;; esac
 if [[ $kind == router && $rc == 0 ]]; then
  if ! grep -q '^ROUTER_AUDIT_END$' "$REPORT/$file"; then state=incomplete;
  elif grep -Eq '^STATUS (missing:|[^:]+: [1-9][0-9]*)' "$REPORT/$file"; then state=review; fi
 fi
 record "$label" "$state" "$rc" "$file"
}
run(){ local label=$1; shift; collect "$label" "$LIMIT" standard "$@"; }
slow(){ local label=$1; shift; collect "$label" 600 standard "$@"; }
quick(){
 run host bash -c 'date -Is; uname -a; cat /etc/os-release; uptime; df -hT; free -h'
 run processes ps auxf --sort=-%cpu
 run sockets ss -tunap
 run interfaces ip addr
 run routes ip route
 run neighbors ip neigh
 run recent-temp find /tmp /var/tmp /dev/shm -xdev -type f -mtime -14 -ls
 run deleted-executables bash -c 'for p in /proc/[0-9]*/exe; do t=$(readlink "$p" 2>/dev/null) || continue; case "$t" in *"(deleted)"*) printf "%s %s\n" "$p" "$t";; esac; done; true'
}
services(){
 run running-services systemctl list-units --type=service --state=running --no-pager
 run installed-services systemctl list-unit-files --type=service --no-pager
 run timers systemctl list-timers --all --no-pager
 run cron bash -c 'ls -la /etc/cron* /var/spool/cron/crontabs /var/spool/cron 2>/dev/null; while IFS=: read -r u rest; do t=$(crontab -u "$u" -l 2>/dev/null) && printf "\n--- %s ---\n%s\n" "$u" "$t"; done < <(getent passwd); true'
 run startup bash -c 'ls -la /etc/rc.local /etc/profile.d /etc/init.d /etc/systemd/system /etc/ld.so.preload 2>/dev/null; find /root /home -xdev -maxdepth 5 \( -name authorized_keys -o -name .bashrc -o -name .profile -o -path "*/.config/autostart/*" -o -path "*/.config/systemd/user/*" \) -type f -ls 2>/dev/null; true'
 run recent-config find /etc /usr/local /opt -xdev -type f -mtime -14 -ls
 run warnings journalctl --since '7 days ago' -p warning --no-pager -n 1500
}
permissions(){
 run accounts getent passwd
 run groups getent group
 run privileged-accounts bash -c 'getent passwd | awk -F: '\''$3==0{print $1}'\''; for g in sudo wheel docker lxd adm; do getent group "$g"; done; true'
 run sudo-config ls -la /etc/sudoers /etc/sudoers.d
 run sudo-rules bash -c 'if command -v visudo >/dev/null; then visudo -c; else exit 127; fi; for f in /etc/sudoers /etc/sudoers.d/*; do [ -f "$f" ] && grep -vE "^[[:space:]]*#|^[[:space:]]*$" "$f"; done; true'
 run ssh-effective sshd -T
 run ssh-keys bash -c 'find /root /home -xdev -maxdepth 4 -name authorized_keys -type f -print -exec ssh-keygen -lf {} \; 2>/dev/null; true'
 run logins last -ai -n 100
 run failed-logins lastb -ai -n 100
 run ssh-log journalctl --since '7 days ago' -u ssh -u sshd --no-pager -n 2000
 run privileged-files find /usr /bin /sbin /opt -xdev -type f \( -perm -4000 -o -perm -2000 \) -ls
 run writable-config find /etc -xdev -type f -perm -0002 -ls
}
network(){
 run sockets ss -tunap
 run nftables nft list ruleset
 run iptables iptables-save
 run ip6tables ip6tables-save
 run ufw ufw status verbose
 run firewalld firewall-cmd --list-all-zones
 run mounts findmnt -o TARGET,SOURCE,FSTYPE
 run docker-containers docker ps -a --no-trunc --format '{{.ID}} {{.Image}} {{.Names}} {{.Status}} {{.Ports}}'
 run docker-networks docker network ls
 run docker-images docker image ls --digests
 run docker-privileges bash -c 'if ! command -v docker >/dev/null; then exit 127; fi; ids=$(docker ps -aq) || exit; for id in $ids; do docker inspect --format '\''{{.Name}} privileged={{.HostConfig.Privileged}} user={{.Config.User}} network={{.HostConfig.NetworkMode}} mounts={{range .Mounts}}{{.Source}}:{{.Destination}}:{{.RW}} {{end}} caps={{.HostConfig.CapAdd}}'\'' "$id" || exit; done'
 run pihole-status pihole status
}
updates(){
 run apt-cached-upgrades apt list --upgradable
 run apt-cache-age bash -c 'ls -ld /var/lib/apt/lists; ls -lt /var/lib/apt/lists | head -25; if [ -e /var/run/reboot-required ]; then echo REBOOT_REQUIRED; fi; true'
 run apt-policy apt-cache policy
 run packages dpkg-query -W
 slow package-integrity dpkg -V
 run clam-version clamscan --version
 run signature-files bash -c 'ls -lh --time-style=long-iso /var/lib/clamav 2>/dev/null'
}
rootkits(){ slow rkhunter rkhunter --check --sk --nocolors; slow chkrootkit chkrootkit; slow lynis lynis audit system --no-colors --quick; }
clam(){ local target=$1; [[ $target == /* && -e $target ]] || { echo 'Use an existing absolute path.'; return; }; collect clam-scan 14400 clam clamscan -r -i --cross-fs=no '--exclude-dir=^/(proc|sys|dev|run)(/|$)' -- "$target"; }
confirm(){ local ans; read -r -p "$1 [type YES]: " ans && [[ $ans == YES ]]; }
install(){ confirm 'Trusted host ONLY: install packages via APT?' || return 0; collect apt-refresh 600 standard apt-get update; collect apt-install 1800 standard apt-get install -y clamav clamav-freshclam rkhunter chkrootkit lynis tcpdump nethogs; }
refresh(){ confirm 'Trusted host ONLY: update ClamAV signatures? Uses network.' || return 0; if command -v systemctl >/dev/null && systemctl is-active --quiet clamav-freshclam; then echo 'Updater already running; leave it running. Check signature age in updates.'; return; fi; collect freshclam 600 standard freshclam; }
router_payload(){ cat <<'ROUTER_PAYLOAD'
# Read-only OpenWrt audit; compatible with BusyBox ash.
export LC_ALL=C
section() {
  name=$1; shift
  printf '\n===== %s =====\n' "$name"
  if ! command -v "$1" >/dev/null 2>&1; then printf 'STATUS missing: %s\n' "$1"; return; fi
  "$@" 2>&1; rc=$?
  printf 'STATUS %s: %s\n' "$name" "$rc"
}
section board ubus call system board
section uptime uptime
section processes ps w
section leases cat /tmp/dhcp.leases
section neighbors ip neigh
section routes ip route
section interfaces ip -s link
section sockets netstat -lntup
section firewall-config uci show firewall
section firewall-runtime nft list ruleset
section firewall-legacy iptables-save
section dns sh -c 'uci show dhcp | grep -E "\.server=|\.address=|\.noresolv=|\.resolvfile="'
section dns-resolvers cat /etc/resolv.conf
section ssh-config uci show dropbear
section users cat /etc/passwd
section groups cat /etc/group
section startup ls -la /etc/rc.d /etc/crontabs /etc/init.d /etc/rc.local /etc/dropbear/authorized_keys
section cron sh -c 'for f in /etc/crontabs/*; do [ -f "$f" ] && { printf "\n%s\n" "$f"; cat "$f"; }; done; true'
section packages sh -c 'if command -v apk >/dev/null; then apk info -v; elif command -v opkg >/dev/null; then opkg list-installed; else exit 127; fi'
section conntrack sh -c 'if [ -r /proc/net/nf_conntrack ]; then head -n 300 /proc/net/nf_conntrack; elif command -v conntrack >/dev/null; then conntrack -L 2>&1 | head -n 300; else echo unavailable; fi'
section logs logread
printf '\nROUTER_AUDIT_END\n'
ROUTER_PAYLOAD
}
router(){ local target=$1; valid_router "$target" || { echo 'Invalid router target.'; return 1; }; [[ $target == *@* ]] || target="root@$target"; echo 'SSH requires an already trusted host key and usable authentication (key/agent). No host-key bypass.'; collect router 180 router ssh -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=10 "$target" 'sh -s' < <(router_payload); }
summary(){
 { echo 'AUDIT FIRST: no clean/infected verdict. Check status.tsv and individual outputs. Missing/review/error/timeout/incomplete require review.'; echo 'Local package update list may be stale; no network refresh was performed by default.'; echo 'Rootkit scans may write their own local logs. A compromised OS can falsify reports.'; echo 'ClamAV detection lines:'; grep -H ' FOUND$' "$REPORT"/*-clam-scan.txt 2>/dev/null || true; echo 'Status counts:'; awk -F '\t' 'NR>1{n[$2]++} END{for(k in n)print k,n[k]}' "$STATUS"; } > "$REPORT/review.txt"
}
archive(){
 summary
 local name=${REPORT##*/} tmp
 if command -v zip >/dev/null; then
  tmp=$(mktemp -d "$OUT/.archive-XXXXXX") || return 1
  if (cd "$REPORT" && zip -q -r "$tmp/$name.zip" .) && mv -- "$tmp/$name.zip" "$REPORT.zip"; then rmdir -- "$tmp"; echo "ZIP: $REPORT.zip"; else rm -rf -- "$tmp"; echo 'ZIP failed; report directory retained.' >&2; return 1; fi
 elif command -v python3 >/dev/null; then
  python3 -c 'import shutil,sys; shutil.make_archive(sys.argv[1],"zip",sys.argv[1])' "$REPORT" && echo "ZIP: $REPORT.zip" || return 1
 else echo 'zip and python3 unavailable; report directory retained.' >&2; return 1; fi
}
finish(){ local rc=$?; trap - EXIT; archive || true; echo "Reports: $REPORT"; if [[ $EUID == 0 && ${SUDO_UID:-} =~ ^[0-9]+$ && ${SUDO_GID:-} =~ ^[0-9]+$ ]]; then chown -R -- "$SUDO_UID:$SUDO_GID" "$REPORT"; [[ ! -f $REPORT.zip ]] || chown -- "$SUDO_UID:$SUDO_GID" "$REPORT.zip"; fi; exit "$rc"; }
trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
full(){ quick; services; permissions; network; updates; rootkits; }
if [[ $MODE == quick ]]; then quick; exit; elif [[ $MODE == full ]]; then full; exit; elif [[ $MODE == router ]]; then router "$ROUTER"; exit; fi
while true; do
 cat <<'MENU'
SECURITY AUDIT 2.0 — Linux / OpenWrt
 1) Live processes, connections and host triage
 2) Services, scheduled tasks and persistence
 3) Users, permissions, SSH and login audit
 4) Firewall, network, Docker and Pi-hole audit
 5) Cached updates, package integrity, scanner signature age
 6) Rootkit and security tools (if installed)
 7) Complete audit (1–6, no whole-disk scan)
 8) ClamAV file/directory or / scan (report only)
 9) OpenWrt router over SSH
10) Export report ZIP / summary
11) Optional install scanners (changes system)
12) Optional update ClamAV signatures (network)
13) Optional bandwidth snapshot (NetHogs)
14) Optional packet capture (sensitive)
15) Optional refresh APT metadata and list available updates
 0) Exit and export ZIP
MENU
 read -r -p 'Choice: ' choice || break
 case "$choice" in
 1) quick;; 2) services;; 3) permissions;; 4) network;; 5) updates;; 6) rootkits;; 7) full;;
 8) read -r -p 'Absolute scan path (/ for root filesystem): ' p && clam "$p";;
 9) read -r -p 'Router hostname or root@IP: ' r && router "$r";;
 10) archive;; 11) install;; 12) refresh;;
 13) if confirm 'Collect 15 seconds of process network usage?'; then collect bandwidth 15 standard nethogs -t -d 2; fi;;
 14) if confirm 'Capture packet headers (private information possible)?'; then collect packet-capture 35 standard tcpdump -i any -nn -s 96 -c 5000 -w "$REPORT/capture-$((N+1)).pcap"; fi;;
 15) if confirm 'Trusted host ONLY: contact APT repositories and refresh local metadata (no upgrades)?'; then collect apt-refresh 600 standard apt-get update; run apt-cached-upgrades apt list --upgradable; fi;;
 0) break;; *) echo 'Invalid choice.';; esac
done
