#!/bin/bash
set -u
fail=0
S="$(dirname "$0")/eqe.service"
grep -qx 'CapabilityBoundingSet=' "$S" && echo 'PASS capability' || { echo 'FAIL capability'; fail=1; }
grep -qx 'AmbientCapabilities=' "$S" && echo 'PASS ambient' || { echo 'FAIL ambient'; fail=1; }
grep -qx 'IPAddressDeny=any' "$S" && echo 'PASS ipdeny' || { echo 'FAIL ipdeny'; fail=1; }
grep -Eqx 'IPAddressAllow=[0-9.]+' "$S" && echo 'PASS ipallow' || { echo 'FAIL ipallow'; fail=1; }
grep -qx 'ReadWritePaths=/var/lib/eqe' "$S" && echo 'PASS rwpaths' || { echo 'FAIL rwpaths'; fail=1; }
grep -qx 'UMask=0077' "$S" && echo 'PASS umask' || { echo 'FAIL umask'; fail=1; }
exit $fail
