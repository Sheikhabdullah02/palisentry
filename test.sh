#!/usr/bin/env bash
# Run as root to include the real firewall test, which uses an isolated network namespace.
cd "$(dirname "$0")" || exit 1
L="$(mktemp -d)"; trap 'rm -rf "$L"' EXIT; FAILED=0
export FW_BACKEND=simulate OT_PEERS="10.50.0.10 10.50.0.20"
T="examples/threats.csv"; C="examples/connections.txt"
check(){ # name, expected exit code, expected text, command
  local out code; out="$(bash -c "$4" 2>&1)"; code=$?
  if [[ $code == "$2" && "$out" == *"$3"* ]]; then echo "ok    $1"; else echo "FAIL  $1 (exit $code)"; echo "$out" | tail -5; FAILED=1; fi
}
check "address checks"            0 "0 failed"                       "bash palisentry.sh --selftest"
check "dry run finds matches"     1 "IOC matches: 5"                 "bash palisentry.sh -i $T -c $C -l $L/a"
check "dry run plans 3 blocks"    1 "Block plan (3 verified"         "bash palisentry.sh -i $T -c $C -l $L/a"
check "unknown industrial peer"   1 "Unexpected OT peers: 1"         "bash palisentry.sh -i $T -c $C -l $L/a"
check "unsafe targets refused"    1 "Block plan (1 verified"         "bash palisentry.sh -i examples/unsafe-threats.csv -c <(echo 'ESTAB 0 0 10.0.0.1:1 203.0.113.50:443') -l $L/b"
check "wrong word changes nothing" 4 "no changes made"               "echo no | bash palisentry.sh -i $T -c $C -l $L/c --apply"
check "nothing was applied"       1 ""                               "test -e $L/c/applied.state"
check "apply after confirmation"  1 "SIMULATED drop 192.0.2.112"     "echo APPLY | bash palisentry.sh -i $T -c $C -l $L/c --apply"
check "refused rollback reported" 4 "no changes made"                "echo no | bash palisentry.sh -l $L/c --rollback"
check "rollback"                  0 "rollback complete"              "echo ROLLBACK | bash palisentry.sh -l $L/c --rollback"
check "missing threat list"       2 "missing or unreadable"          "bash palisentry.sh -i nope.csv -l $L/d"
for fw in nft iptables; do
  show="nft list ruleset"; [[ $fw == iptables ]] && show="iptables -S"
  if (( EUID == 0 )) && command -v $fw >/dev/null && unshare -n $show >/dev/null 2>&1; then
    check "real $fw rules added and removed" 0 "" "export FW_BACKEND=$fw; unshare -n bash -c 'echo APPLY | bash palisentry.sh -i $T -c $C -l $L/$fw --apply -q; $show | grep -q 192.0.2.112 || exit 9; echo ROLLBACK | bash palisentry.sh -l $L/$fw --rollback -q || exit 8; ! $show | grep -qi palisentry'"
  else echo "skip  real $fw rules (needs root and $fw)"; fi
done
exit $FAILED
