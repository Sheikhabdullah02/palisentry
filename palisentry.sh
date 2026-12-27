#!/usr/bin/env bash
set -u -o pipefail
VERSION="1.0.0"
IOC_FILE=""; ALLOW_FILE=""; CONN_FILE=""; LOG_DIR="./logs"
DO_APPLY=0; DO_ROLLBACK=0; SELFTEST=0; QUIET=0
BACKEND="${FW_BACKEND:-auto}"
OT_PORTS=(502 102 20000 44818)
# Private and special ranges are never blocked, whatever the threat list says.
DEFAULT_ALLOW=("10.0.0.0/8" "172.16.0.0/12" "192.168.0.0/16" "127.0.0.0/8" "0.0.0.0/8" "224.0.0.0/4" "169.254.0.0/16")
read -ra OT_PEERS <<<"${OT_PEERS:-}"
declare -a ALLOW=() IOC_ID=() IOC_TYPE=() IOC_VAL=() IOC_PORT=() IOC_CONF=() IOC_ACT=() IOC_DESC=()
declare -a PLAN=() PLAN_ID=() MATCHES=() ALERTS=()
N_SKIPPED=0; N_INVALID=0; N_CONN=0
TS_RUN="$(date -u +%Y%m%dT%H%M%SZ)"

usage(){ cat <<EOF
Usage: bash palisentry.sh -i IOC.csv [options]
  -i FILE   IOC list (CSV: ioc_id,type,value,port_proto,first_seen,last_seen,confidence,action,activity)
  -a FILE   extra allow-list (one IPv4 or CIDR per line, '#' comments)
  -c FILE   read connections from FILE in 'ss -Htn' format instead of the live system (testing)
  -l DIR    log directory (default ./logs)
  --apply     build AND apply firewall blocks (still requires typed confirmation)
  --rollback  remove the rules previously added by this tool (requires confirmation)
  --selftest  run built-in validation unit tests and exit
  -q          quiet console (log file unaffected)
  -h          help
Default mode is DRY-RUN: nothing on the system is modified.
OT_PEERS="IP IP"  machines allowed to reach industrial ports (others raise an alert)
Backend: env FW_BACKEND=auto|nft|iptables|simulate (simulate never touches the host firewall).
EOF
}
LOG=""
log(){
  local l="$1" e="$2"; shift 2; local line
  line="ts=$(date -u +%Y-%m-%dT%H:%M:%SZ) level=$l event=$e msg=\"$*\""
  [[ -n "$LOG" ]] && printf '%s\n' "$line" >>"$LOG"
  (( QUIET )) || case "$l" in ERROR|ALERT) printf '  [%s] %s\n' "$l" "$*" >&2;; *) printf '  [%s] %s\n' "$l" "$*";; esac
}
die(){ local code="$1"; shift; log ERROR fatal "$*"; printf 'ERROR: %s\n' "$*" >&2; exit "$code"; }
is_octet(){ [[ "$1" =~ ^(0|[1-9][0-9]{0,2})$ ]] && (( $1 <= 255 )); }
is_ipv4(){ local IFS=.; local -a o=($1); [[ "$1" =~ ^[0-9.]*[0-9]$ ]] && (( ${#o[@]} == 4 )) && is_octet "${o[0]}" && is_octet "${o[1]}" && is_octet "${o[2]}" && is_octet "${o[3]}"; }
ip2int(){ local IFS=.; local -a o=($1); echo $(( (o[0]<<24)+(o[1]<<16)+(o[2]<<8)+o[3] )); }
is_cidr(){ local ip="${1%/*}" p="${1#*/}"; [[ "$1" == */* ]] && is_ipv4 "$ip" && [[ "$p" =~ ^[0-9]{1,2}$ ]] && (( p >= 16 && p <= 32 )); }
is_target(){ is_ipv4 "$1" || is_cidr "$1"; }
net_of(){ local ip="${1%/*}" p=32; [[ "$1" == */* ]] && p="${1#*/}"; local m=$(( (0xFFFFFFFF << (32-p)) & 0xFFFFFFFF )); echo $(( $(ip2int "$ip") & m )); }
pfx_of(){ [[ "$1" == */* ]] && echo "${1#*/}" || echo 32; }
in_cidr(){
  local a="$1" b="$2" pa pb; pa=$(pfx_of "$a"); pb=$(pfx_of "$b"); (( pa >= pb )) || return 1
  local mb=$(( (0xFFFFFFFF << (32-pb)) & 0xFFFFFFFF )); (( ( $(net_of "$a") & mb ) == $(net_of "$b") ))
}
overlaps(){ in_cidr "$1" "$2" || in_cidr "$2" "$1"; }
is_allowlisted(){ local t="$1" a; for a in "${ALLOW[@]}"; do overlaps "$t" "$a" && { echo "$a"; return 0; }; done; return 1; }
load_allow(){
  local a line; ALLOW=("${DEFAULT_ALLOW[@]}")
  if [[ -n "$ALLOW_FILE" ]]; then
    [[ -r "$ALLOW_FILE" ]] || die 2 "allow-list not readable: $ALLOW_FILE"
    while IFS= read -r line || [[ -n "$line" ]]; do
      line="${line%%#*}"; line="${line//[[:space:]]/}"; [[ -z "$line" ]] && continue
      if is_target "$line"; then ALLOW+=("$line"); else log WARN allow_invalid "ignored invalid allow-list entry: $line"; fi
    done <"$ALLOW_FILE"
  fi
  if command -v ip >/dev/null 2>&1; then
    while read -r a; do is_ipv4 "$a" && ALLOW+=("$a"); done < <(ip -4 route show default 2>/dev/null | awk '{for(i=1;i<NF;i++) if($i=="via") print $(i+1)}')
    while read -r a; do is_ipv4 "${a%/*}" && ALLOW+=("${a%/*}"); done < <(ip -4 -o addr show 2>/dev/null | awk '{print $4}')
  else log WARN dep_missing "'ip' not found: gateway/local-address auto-protection skipped"; fi
  log INFO allow_loaded "allow-list entries: ${#ALLOW[@]}"
}
load_iocs(){
  [[ -n "$IOC_FILE" ]] || die 2 "no IOC file supplied (-i)"
  [[ -r "$IOC_FILE" ]] || die 2 "IOC file missing or unreadable: $IOC_FILE"
  [[ -s "$IOC_FILE" ]] || die 2 "IOC file is empty: $IOC_FILE"
  local hdr; IFS= read -r hdr <"$IOC_FILE"
  [[ "$hdr" == ioc_id,type,value,port_proto,first_seen,last_seen,confidence,action,activity ]] || die 2 "IOC header invalid (expected: ioc_id,type,value,port_proto,first_seen,last_seen,confidence,action,activity)"
  local id ty va pp fs ls co ac de n=0
  while IFS=, read -r id ty va pp fs ls co ac de; do
    [[ "$id" == ioc_id || -z "$id" || "$id" == \#* ]] && continue; n=$((n+1))
    if [[ ! "$id" =~ ^[A-Za-z0-9_-]+$ ]]; then N_INVALID=$((N_INVALID+1)); log WARN ioc_invalid "line $n: bad identifier"; continue; fi
    if [[ "$ty" == external_adversary || "$ty" == c2_server || "$ty" == payload_host ]] && ! is_target "$va"; then
      N_INVALID=$((N_INVALID+1)); log WARN ioc_invalid "$id: '$va' is not a valid IPv4/CIDR (>=/16); ignored"; continue; fi
    IOC_ID+=("$id"); IOC_TYPE+=("$ty"); IOC_VAL+=("$va"); IOC_PORT+=("$pp"); IOC_CONF+=("$co"); IOC_ACT+=("$ac"); IOC_DESC+=("$de")
  done <"$IOC_FILE"
  (( ${#IOC_ID[@]} > 0 )) || die 2 "no valid IOCs loaded from $IOC_FILE"
  log INFO ioc_loaded "valid IOCs: ${#IOC_ID[@]} invalid/skipped: $N_INVALID"
}
hex2ip(){ local h="$1"; printf '%d.%d.%d.%d' $((16#${h:6:2})) $((16#${h:4:2})) $((16#${h:2:2})) $((16#${h:0:2})); }
collect_conns(){
  if [[ -n "$CONN_FILE" ]]; then [[ -r "$CONN_FILE" ]] || die 2 "connection file unreadable: $CONN_FILE"
    awk '{print $(NF-1), $NF}' "$CONN_FILE"; return; fi
  if command -v ss >/dev/null 2>&1; then ss -Htn 2>/dev/null | awk '{print $(NF-1), $NF}'
  elif command -v netstat >/dev/null 2>&1; then netstat -tn 2>/dev/null | awk '$1 ~ /^tcp/ {print $4, $5}'
  elif [[ -r /proc/net/tcp ]]; then
    log WARN dep_missing "ss/netstat missing: using /proc/net/tcp"
    local sl la ra rest; while read -r sl la ra rest; do [[ "$sl" == sl ]] && continue
      printf '%s:%d %s:%d\n' "$(hex2ip "${la%:*}")" $((16#${la#*:})) "$(hex2ip "${ra%:*}")" $((16#${ra#*:})); done </proc/net/tcp
  else die 3 "no way to enumerate connections (need ss, netstat or /proc/net/tcp)"; fi
}
check_conns(){
  local l p lip lport pip pport i seen=" " data
  data="$(collect_conns)" || exit $?
  while read -r l p; do
    [[ -z "${l:-}" || "$l" == *\[* || "$l" == *:*:* ]] && continue
    lip="${l%:*}"; lport="${l##*:}"; pip="${p%:*}"; pport="${p##*:}"; is_ipv4 "$pip" || continue
    N_CONN=$((N_CONN+1))
    for i in "${!IOC_ID[@]}"; do
      case "${IOC_TYPE[$i]}" in external_adversary|c2_server|payload_host|internal_host) ;; *) continue;; esac
      is_target "${IOC_VAL[$i]}" || continue
      if in_cidr "$pip" "${IOC_VAL[$i]}"; then
        MATCHES+=("${IOC_ID[$i]}|$pip:$pport|$lip:$lport|${IOC_CONF[$i]}|${IOC_DESC[$i]}")
        log ALERT ioc_match "ioc=${IOC_ID[$i]} peer=$pip:$pport local=$lip:$lport confidence=${IOC_CONF[$i]} activity=${IOC_DESC[$i]}"
      fi
    done
    for q in "${OT_PORTS[@]}"; do
      if [[ "$lport" == "$q" && "$pip" != 127.* ]]; then
        local ok=0 a; for a in "${OT_PEERS[@]}"; do [[ "$pip" == "$a" ]] && ok=1; done
        if (( ! ok )) && [[ "$seen" != *" $pip:$q "* ]]; then seen+="$pip:$q "
          ALERTS+=("unexpected_ot_peer|$pip|$lip:$lport"); log ALERT unexpected_ot_peer "peer=$pip reached local OT port $lport (not in OT peer list); review manually - no automatic block" ; fi
      fi
    done
  done <<<"$data"
  log INFO conns_checked "connections examined: $N_CONN"
}
build_plan(){
  local i v hit
  for i in "${!IOC_ID[@]}"; do
    v="${IOC_VAL[$i]}"
    if [[ "${IOC_ACT[$i]}" != block ]]; then log INFO plan_skip "${IOC_ID[$i]} $v action=${IOC_ACT[$i]}: log-only"; N_SKIPPED=$((N_SKIPPED+1)); continue; fi
    if [[ "${IOC_TYPE[$i]}" != external_adversary && "${IOC_TYPE[$i]}" != c2_server && "${IOC_TYPE[$i]}" != payload_host ]]; then log WARN plan_refuse "${IOC_ID[$i]}: type ${IOC_TYPE[$i]} is never blocked"; N_SKIPPED=$((N_SKIPPED+1)); continue; fi
    if [[ "${IOC_CONF[$i]}" != High ]]; then log INFO plan_skip "${IOC_ID[$i]} $v confidence=${IOC_CONF[$i]} (< High): not a block candidate"; N_SKIPPED=$((N_SKIPPED+1)); continue; fi
    if hit="$(is_allowlisted "$v")"; then log WARN safety_refusal "${IOC_ID[$i]} $v overlaps allow-listed $hit: NEVER blocked"; N_SKIPPED=$((N_SKIPPED+1)); continue; fi
    PLAN+=("$v"); PLAN_ID+=("${IOC_ID[$i]}"); log INFO plan_add "${IOC_ID[$i]} $v queued for block (High confidence, not allow-listed)"
  done
}
STATE="$LOG_DIR/applied.state"; SIM="$LOG_DIR/simulated_ruleset.txt"
pick_backend(){
  [[ "$BACKEND" == auto ]] || return 0
  if command -v nft >/dev/null 2>&1; then BACKEND=nft; elif command -v iptables >/dev/null 2>&1; then BACKEND=iptables; else die 3 "no firewall backend (nft/iptables); use FW_BACKEND=simulate to demonstrate"; fi
}
need_root(){ [[ "$BACKEND" == simulate ]] || (( EUID == 0 )) || die 4 "applying firewall changes requires root (backend=$BACKEND)"; }
confirm(){ local word="$1" ans; printf '\n  >>> Administrator confirmation required. Type %s to continue: ' "$word" >&2
  read -r ans || ans=""; [[ "$ans" == "$word" ]] || { log WARN confirm_denied "confirmation '$word' not given: no changes made"; return 1; }; log INFO confirm_ok "administrator typed $word"; }
fw_apply(){
  local v i c; echo "$BACKEND,init" >"$STATE"
  case "$BACKEND" in
  nft) nft add table inet palisentry && nft add chain inet palisentry sa_in '{ type filter hook input priority -10; policy accept; }' && nft add chain inet palisentry sa_out '{ type filter hook output priority -10; policy accept; }' && nft add chain inet palisentry sa_fwd '{ type filter hook forward priority -10; policy accept; }' || return 1
       for v in "${PLAN[@]}"; do for c in sa_in sa_fwd; do nft add rule inet palisentry $c ip saddr "$v" counter drop comment \"palisentry\"; done; for c in sa_out sa_fwd; do nft add rule inet palisentry $c ip daddr "$v" counter drop comment \"palisentry\"; done; echo "nft,$v" >>"$STATE"; log ACTION fw_block "nft table inet palisentry: drop $v"; done;;
  iptables) iptables -N PALISENTRY_IN 2>/dev/null; iptables -N PALISENTRY_OUT 2>/dev/null
       iptables -C INPUT -j PALISENTRY_IN 2>/dev/null || iptables -I INPUT 1 -j PALISENTRY_IN
       iptables -C FORWARD -j PALISENTRY_IN 2>/dev/null || iptables -I FORWARD 1 -j PALISENTRY_IN
       iptables -C OUTPUT -j PALISENTRY_OUT 2>/dev/null || iptables -I OUTPUT 1 -j PALISENTRY_OUT
       iptables -C FORWARD -j PALISENTRY_OUT 2>/dev/null || iptables -I FORWARD 1 -j PALISENTRY_OUT
       for v in "${PLAN[@]}"; do iptables -A PALISENTRY_IN -s "$v" -j DROP; iptables -A PALISENTRY_OUT -d "$v" -j DROP; echo "iptables,$v" >>"$STATE"; log ACTION fw_block "iptables PALISENTRY chains: drop $v"; done;;
  simulate) for v in "${PLAN[@]}"; do echo "SIMULATED DROP in/out/fwd $v" >>"$SIM"; echo "simulate,$v" >>"$STATE"; log ACTION fw_block "SIMULATED drop $v (host firewall untouched)"; done;;
  *) die 2 "unknown backend: $BACKEND";; esac
}
fw_rollback(){
  [[ -s "$STATE" ]] || { log INFO rollback_none "no applied state found in $STATE: nothing to roll back"; return 0; }
  local be; be="$(head -n1 "$STATE" | cut -d, -f1)"
  case "$be" in
  nft) nft delete table inet palisentry && log ACTION fw_rollback "deleted nft table inet palisentry";;
  iptables) iptables -D INPUT -j PALISENTRY_IN 2>/dev/null; iptables -D FORWARD -j PALISENTRY_IN 2>/dev/null; iptables -D OUTPUT -j PALISENTRY_OUT 2>/dev/null; iptables -D FORWARD -j PALISENTRY_OUT 2>/dev/null
       iptables -F PALISENTRY_IN; iptables -F PALISENTRY_OUT; iptables -X PALISENTRY_IN; iptables -X PALISENTRY_OUT; log ACTION fw_rollback "removed PALISENTRY chains and jumps";;
  simulate) echo "SIMULATED ROLLBACK: all simulated rules removed" >>"$SIM"; log ACTION fw_rollback "simulated rules removed";;
  *) die 2 "state file names unknown backend '$be'";; esac
  mv -f "$STATE" "$STATE.rolled_back_$TS_RUN"; log INFO rollback_done "state archived; rollback complete"
}
summary(){
  local f="$LOG_DIR/incident_summary_$TS_RUN.txt" m
  { echo "=== INCIDENT SUMMARY ($TS_RUN, UTC) ==="; echo "Mode: $([[ $DO_APPLY == 1 ]] && echo APPLY || echo DRY-RUN)  Backend: $BACKEND"
    echo "IOCs loaded: ${#IOC_ID[@]} (invalid ignored: $N_INVALID)   Connections examined: $N_CONN"
    echo "IOC matches: ${#MATCHES[@]}   Unexpected OT peers: ${#ALERTS[@]}"
    for m in "${MATCHES[@]:-}"; do [[ -n "$m" ]] && echo "  MATCH  $m"; done
    for m in "${ALERTS[@]:-}"; do [[ -n "$m" ]] && echo "  ALERT  $m"; done
    echo "Block candidates: ${#PLAN[@]} (${PLAN[*]:-none})  Skipped/refused: $N_SKIPPED"
    echo "Log: $LOG"; } | tee "$f"
  log INFO summary_written "$f"
}
selftest(){ local pass=0 fail=0 t
  chk(){ if eval "$2"; then pass=$((pass+1)); printf '  PASS  %s\n' "$1"; else fail=$((fail+1)); printf '  FAIL  %s\n' "$1"; fi; }
  chk "valid IPv4 203.0.113.5"        'is_ipv4 203.0.113.5'
  chk "reject 999.1.1.1"                '! is_ipv4 999.1.1.1'
  chk "reject trailing dot 1.2.3.4."   '! is_ipv4 1.2.3.4.'
  chk "reject 1.2.3"                    '! is_ipv4 1.2.3'
  chk "reject leading zero 010.1.1.1"   '! is_ipv4 010.1.1.1'
  chk "reject text 'abc'"               '! is_ipv4 abc'
  chk "valid CIDR 198.51.100.0/24"      'is_cidr 198.51.100.0/24'
  chk "reject too-broad CIDR /8"        '! is_cidr 10.0.0.0/8'
  chk "in_cidr 198.51.100.79 in /24"    'in_cidr 198.51.100.79 198.51.100.0/24'
  chk "not in_cidr 198.51.101.1"        '! in_cidr 198.51.101.1 198.51.100.0/24'
  ALLOW=("${DEFAULT_ALLOW[@]}")
  chk "allow-list protects 10.50.0.10"  'is_allowlisted 10.50.0.10 >/dev/null'
  chk "CIDR overlapping allow-list refused (10.50.0.0/24)" 'is_allowlisted 10.50.0.0/24 >/dev/null'
  chk "external C2 not allow-listed"    '! is_allowlisted 192.0.2.112 >/dev/null'
  printf '  self-test: %d passed, %d failed\n' "$pass" "$fail"; (( fail == 0 )); }
while (( $# )); do case "$1" in
  -i) IOC_FILE="${2:-}"; shift 2;; -a) ALLOW_FILE="${2:-}"; shift 2;; -c) CONN_FILE="${2:-}"; shift 2;; -l) LOG_DIR="${2:-}"; shift 2;;
  --apply) DO_APPLY=1; shift;; --rollback) DO_ROLLBACK=1; shift;; --selftest) SELFTEST=1; shift;; -q) QUIET=1; shift;; -h|--help) usage; exit 0;;
  *) usage >&2; printf 'ERROR: unknown option %s\n' "$1" >&2; exit 2;; esac; done
BASH_MAJOR="${BASH_VERSINFO[0]}"; (( BASH_MAJOR >= 4 )) || { echo "ERROR: bash >= 4 required" >&2; exit 3; }
for d in date sort mkdir awk; do command -v "$d" >/dev/null 2>&1 || { echo "ERROR: missing dependency: $d" >&2; exit 3; }; done
if (( SELFTEST )); then echo "== SELF-TEST =="; selftest; exit $?; fi
mkdir -p "$LOG_DIR" 2>/dev/null || { echo "ERROR: cannot create log dir $LOG_DIR" >&2; exit 2; }
STATE="$LOG_DIR/applied.state"; SIM="$LOG_DIR/simulated_ruleset.txt"; LOG="$LOG_DIR/palisentry_$TS_RUN.log"
echo "=============================================================="; echo " PALISENTRY v$VERSION  mode: $([[ $DO_APPLY == 1 || $DO_ROLLBACK == 1 ]] && echo 'CHANGE-CAPABLE (confirmation required)' || echo 'DRY-RUN (no changes)')"; echo "=============================================================="
log INFO start "version=$VERSION user=$(id -un 2>/dev/null) host=$(hostname 2>/dev/null) apply=$DO_APPLY rollback=$DO_ROLLBACK"
if (( DO_ROLLBACK )); then pick_backend; need_root; confirm ROLLBACK || exit 4; fw_rollback; exit $?; fi
load_allow; load_iocs; check_conns; build_plan
echo; echo "  Block plan (${#PLAN[@]} verified targets):"; for i in "${!PLAN[@]}"; do printf '    %-8s %s\n' "${PLAN_ID[$i]}" "${PLAN[$i]}"; done
RC=0; (( ${#MATCHES[@]} > 0 )) && RC=1
if (( DO_APPLY )); then
  if (( ${#PLAN[@]} == 0 )); then log INFO apply_skip "nothing to apply"
  else pick_backend; need_root; log INFO apply_request "backend=$BACKEND targets=${PLAN[*]}"
    if confirm APPLY; then fw_apply || { log ERROR apply_failed "firewall apply failed: automatically rolling back partial changes"; fw_rollback; RC=4; }; else RC=4; fi; fi
else
  for v in "${PLAN[@]:-}"; do [[ -n "$v" ]] && log INFO dry_run "WOULD block $v (nft: ip saddr/daddr $v drop in table inet palisentry, chains sa_in/sa_out/sa_fwd)"; done
  log INFO dry_run_end "dry-run complete: no firewall changes were made"
fi
summary; exit $RC
