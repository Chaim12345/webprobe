#!/bin/bash
# usage: run.sh <jar> <n> <factor>
set -u
D=/var/tmp/tmg; JAR=$1; N=$2
echo "$3" > $D/factor
rm -f $D/burp-out.txt $D/s.burp $D/req$N.jsonl
python3 -I $D/srv.py 18790 $D/req$N.jsonl $D/factor & SRV=$!
pgrep -f "[X]vfb :92" >/dev/null || (Xvfb :92 -screen 0 1600x1000x24 -nolisten tcp > $D/xvfb.log 2>&1 &)
sleep 2
# The previous run ended the JVM, so Burp asks about safe mode: answer No.
( sleep 45; DISPLAY=:92 xdotool search --name "Burp Suite" >/dev/null 2>&1 && DISPLAY=:92 xdotool mousemove 872 551 click 1 ) &
DISPLAY=:92 timeout 2400 /opt/BurpSuite/jre/bin/java -Xmx2000m -Duser.home=/var/tmp/m940-home -Djava.util.prefs.userRoot=/var/tmp/m940-home -jar $JAR --project-file=$D/s.burp --config-file=$D/project.json --user-config-file=$D/user.json > $D/burp$N.log 2>&1
kill $SRV
cp $D/burp-out.txt $D/out$N.txt 2>/dev/null || (echo "NO OUTPUT"; grep -v "^\s*at " $D/burp$N.log | tail -15)
