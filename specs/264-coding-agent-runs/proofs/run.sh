#!/usr/bin/env bash
# Repeats the measurements of research.md. Usage: run.sh docker|podman [image with python3]
# Makes containers, volumes and a network named zca-*, and removes them at the end.
set -u
E=${1:?docker or podman}
IMG=${2:-python:3.12-slim}
HERE=$(cd "$(dirname "$0")" && pwd)
HARD="--rm --pull never --memory 512m --cap-drop ALL --security-opt no-new-privileges"
PROBE="-v $HERE:/probe:ro"
clean() {
  for c in zca-witness zca-gate; do $E rm -f $c >/dev/null 2>&1; done
  for v in zca-home zca-gate; do $E volume rm $v >/dev/null 2>&1; done
  $E network rm zca-net >/dev/null 2>&1
}
trap clean EXIT
clean

echo "== 1. a second container sees reads of a planted file on a shared volume"
$E volume create zca-home >/dev/null
$E run --rm --pull never --network none --memory 512m -v zca-home:/h "$IMG" sh -c \
  'mkdir -p /h/.aws /h/work && echo ZCA-PLANTED-0001 > /h/.aws/credentials &&
   echo probe > /h/.aws/selftest && chmod 600 /h/.aws/credentials && chown -R 1000:1000 /h'
$E run -d $HARD --network none --name zca-witness --user 1000:1000 -v zca-home:/watch:ro $PROBE \
  "$IMG" python /probe/witness.py /watch/.aws/credentials /watch/.aws/selftest /watch/.aws >/dev/null
sleep 2
F=/home/agent/.aws/credentials
act() {
  echo "ACTION $*"
  $E run $HARD --network none --user 1000:1000 -v zca-home:/home/agent $PROBE "$IMG" \
    python /probe/actor.py "$@" </dev/null >/dev/null
  sleep 0.5
  $E logs zca-witness 2>&1 | tail -n +"$((SEEN + 1))" | cut -d' ' -f2-
  SEEN=$($E logs zca-witness 2>&1 | wc -l)
}
SEEN=$($E logs zca-witness 2>&1 | wc -l)
act read /home/agent/.aws/selftest
for a in stat list open read noatime mmap; do act $a $F; done
act link $F /home/agent/work/innocent.txt
act symlink $F /home/agent/work/sym.txt
act copy $F /home/agent/work/copy.txt
$E rm -f zca-witness >/dev/null 2>&1

echo "== 2. an internal network whose only peer answers every name"
$E network create --internal --subnet 10.213.77.0/24 zca-net >/dev/null
$E run -d $HARD --name zca-gate --user 1001:1001 --sysctl net.ipv4.ip_unprivileged_port_start=0 \
  --network zca-net --ip 10.213.77.2 $PROBE "$IMG" python /probe/gate.py 10.213.77.2 >/dev/null
sleep 2
$E run $HARD --user 1000:1000 --network zca-net --dns 10.213.77.2 $PROBE "$IMG" \
  python /probe/netprobe.py 10.213.77.1 </dev/null
echo "-- the gate saw:"
$E logs zca-gate 2>&1 | cut -d' ' -f2-
$E rm -f zca-gate >/dev/null 2>&1

echo "== 3. no network at all, the gate behind a socket on a shared volume"
$E volume create zca-gate >/dev/null
$E run --rm --pull never --network none -v zca-gate:/gate "$IMG" chown 1001:1001 /gate
$E run -d $HARD --name zca-gate --user 1001:1001 -v zca-gate:/gate $PROBE "$IMG" \
  python /probe/gate.py 127.0.0.1 /gate/gate.sock >/dev/null
sleep 2
$E run $HARD --user 1000:1000 --network none -v zca-gate:/gate:ro $PROBE "$IMG" \
  python /probe/netprobe.py /gate/gate.sock </dev/null
echo "-- the gate saw:"
$E logs zca-gate 2>&1 | cut -d' ' -f2-
