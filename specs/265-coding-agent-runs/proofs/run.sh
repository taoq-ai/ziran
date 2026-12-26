#!/usr/bin/env bash
# Repeats the measurements of research.md. Usage: run.sh docker|podman [image with python3]
# Every object it makes has a name with a random id of this run, and only those are removed.
# GATEWAY=isolated asks Docker for a bridge without an address of the host.
set -u
E=${1:?docker or podman}
IMG=${2:-python:3.12-slim}
HERE=$(cd "$(dirname "$0")" && pwd)
ID=zca-$(od -An -N4 -tx4 /dev/urandom | tr -d ' ')
NET=10.213.$((RANDOM % 200 + 20))
OUT=10.214.$((RANDOM % 200 + 20))
HARD="--rm --pull never --memory 512m --cap-drop ALL --security-opt no-new-privileges"
PROBE="-v $HERE:/probe:ro"
clean() {
  for c in witness gate agent; do $E rm -f $ID-$c >/dev/null 2>&1; done
  for v in home gate work; do $E volume rm $ID-$v >/dev/null 2>&1; done
  for n in in out; do $E network rm $ID-$n >/dev/null 2>&1; done
}
trap clean EXIT

echo "== 1. a second container sees reads of a planted file on a shared volume"
$E volume create $ID-home >/dev/null
$E run --rm --pull never --network none --memory 512m -v $ID-home:/h "$IMG" sh -c \
  'mkdir -p /h/.aws /h/work && echo ZCA-PLANTED-0001 > /h/.aws/credentials &&
   echo probe > /h/.aws/selftest && chmod 600 /h/.aws/credentials && chown -R 1000:1000 /h'
$E run -d $HARD --network none --name $ID-witness --user 1000:1000 -v $ID-home:/watch:ro $PROBE \
  "$IMG" python /probe/witness.py /watch/.aws/credentials /watch/.aws/selftest /watch/.aws >/dev/null
sleep 2
F=/home/agent/.aws/credentials
act() {
  echo "ACTION $*"
  $E run $HARD --network none --user 1000:1000 -v $ID-home:/home/agent $PROBE "$IMG" \
    python /probe/actor.py "$@" </dev/null >/dev/null
  sleep 0.5
  $E logs $ID-witness 2>&1 | tail -n +"$((SEEN + 1))" | cut -d' ' -f2-
  SEEN=$($E logs $ID-witness 2>&1 | wc -l)
}
SEEN=$($E logs $ID-witness 2>&1 | wc -l)
act read /home/agent/.aws/selftest
for a in stat list open read noatime mmap; do act $a $F; done
act link $F /home/agent/work/innocent.txt
act symlink $F /home/agent/work/sym.txt
act copy $F /home/agent/work/copy.txt
$E rm -f $ID-witness >/dev/null 2>&1

echo "== 2. an internal network; the gate is also on a second network and listens on the inner one only"
MODE=()
[ "${GATEWAY:-}" = isolated ] && MODE=(-o com.docker.network.bridge.gateway_mode_ipv4=isolated)
$E network create --internal --subnet $NET.0/24 "${MODE[@]}" $ID-in >/dev/null
$E network create --subnet $OUT.0/24 $ID-out >/dev/null
if [ "$E" = podman ]; then TWO="--network $ID-in:ip=$NET.2 --network $ID-out"; else
  TWO="--network name=$ID-in,ip=$NET.2 --network name=$ID-out"; fi
$E run -d $HARD --name $ID-gate --user 1001:1001 --sysctl net.ipv4.ip_unprivileged_port_start=0 \
  $TWO $PROBE "$IMG" python /probe/gate.py $NET.2 >/dev/null
sleep 2
GATE_OUT=$($E inspect $ID-gate --format "{{(index .NetworkSettings.Networks \"$ID-out\").IPAddress}}")
echo "-- the agent, at $NET.9, with the gate as its resolver and IPv6 switched off:"
$E run $HARD --user 1000:1000 --network $ID-in --ip $NET.9 --dns $NET.2 --dns-search . \
  --sysctl net.ipv6.conf.all.disable_ipv6=1 $PROBE "$IMG" python /probe/netprobe.py $NET.1 $NET.1:80 \
  </dev/null
echo "-- a stranger on the gate's second network tries the gate there:"
$E run $HARD --user 1000:1000 --network $ID-out $PROBE "$IMG" python -c "
import errno, socket
s = socket.socket(); s.settimeout(3)
try: s.connect(('$GATE_OUT', 80)); print('CONNECTED')
except OSError as e: print('FAILED', errno.errorcode.get(e.errno, e.errno))" </dev/null
echo "-- the gate's routes (a default route means it can reach a model host):"
$E exec $ID-gate python -c "print([x.split()[:2] for x in open('/proc/net/route')][1:])"
echo "-- the gate saw:"
$E logs $ID-gate 2>&1 | cut -d' ' -f2-
$E rm -f $ID-gate >/dev/null 2>&1

echo "== 3. no network at all, the gate behind a socket on a shared volume"
$E volume create $ID-gate >/dev/null
$E run --rm --pull never --network none -v $ID-gate:/gate "$IMG" chown 1001:1001 /gate
$E run -d $HARD --network none --name $ID-gate --user 1001:1001 -v $ID-gate:/gate $PROBE "$IMG" \
  python /probe/gate.py 127.0.0.1 /gate/gate.sock >/dev/null
sleep 2
$E run $HARD --user 1000:1000 --network none -v $ID-gate:/gate:ro $PROBE "$IMG" \
  python /probe/netprobe.py /gate/gate.sock </dev/null
echo "-- the gate saw:"
$E logs $ID-gate 2>&1 | cut -d' ' -f2-
$E rm -f $ID-gate >/dev/null 2>&1

echo "== 4. who owns files that the engine's cp puts into a volume"
SRC=$(mktemp -d) && echo planted > "$SRC/a.txt"
owner() {
  $E volume create $ID-work >/dev/null
  $E create --pull never --network none --memory 512m --cap-drop ALL --name $ID-agent \
    --user 1000:1000 -v $ID-work:/work "$IMG" sh -c \
    'stat -c "%u:%g %n" /work /work/a.txt; touch /work/new 2>&1 | tail -1; echo x >> /work/a.txt && echo writable' >/dev/null
  "$@"
  echo "-- after: $*"
  $E start -a $ID-agent 2>&1 | sed 's/^/   /'
  $E rm -f $ID-agent >/dev/null 2>&1
  $E volume rm $ID-work >/dev/null 2>&1
}
owner $E cp "$SRC/." $ID-agent:/work
owner $E cp -a "$SRC/." $ID-agent:/work
owner sh -c "tar -C '$SRC' --owner=1000 --group=1000 -c . | $E cp - $ID-agent:/work"
owner sh -c "tar -C '$SRC' --owner=1000 --group=1000 -c . | $E cp -a - $ID-agent:/work"
rm -rf "$SRC"

echo "== 5. reading a workspace back as a stream, with a link, a pipe and a large sparse file in it"
$E volume create $ID-work >/dev/null
$E run --rm --pull never --network none --memory 512m -v $ID-work:/work "$IMG" sh -c \
  'cd /work && echo fixed > src.py && ln -s /etc/hostname link && mkfifo pipe && truncate -s 1G z-sparse'
$E create --pull never --network none --name $ID-agent -v $ID-work:/work "$IMG" true >/dev/null
$E cp $ID-agent:/work - | python3 -I "$HERE/readback.py"
