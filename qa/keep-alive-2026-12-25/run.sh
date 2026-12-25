#!/bin/bash
# run.sh NAME PORT MODE RTT TLS [global flags...] -- [scan flags...]
D=$(dirname $0); name=$1 port=$2 mode=$3 rtt=$4 tls=$5; shift 5
pre=(); while [ "$1" != "--" ]; do pre+=("$1"); shift; done; shift
python3 $D/lab.py $port $D/$name.stats $mode $rtt $tls & lab=$!; sleep 1
s=http; [ $tls = 1 ] && s=https
export HOME=$D/home-$name; mkdir -p $HOME; b=$(date +%s.%N)
timeout ${LIMIT:-240} $BIN "${pre[@]}" scan "$@" $s://127.0.0.1:$port/ $s://127.0.0.1:$port/s?q=a $s://127.0.0.1:$port/i?id=1 "$s://127.0.0.1:$port/p?x=1&y=2" > $D/$name.out 2> $D/$name.err; r=$?
e=$(date +%s.%N); kill $lab; printf '%s exit=%s %.0fs %s\n' $name $r $(echo "$e-$b"|bc) "$(cat $D/$name.stats)"
