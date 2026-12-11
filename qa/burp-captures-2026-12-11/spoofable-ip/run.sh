#!/bin/bash
set -u
D=/var/tmp/spoof
rm -f $D/burp-out.txt $D/s.burp $D/req.jsonl
python3 -I $D/srv.py 18795 $D/req.jsonl & SRV=$!
pgrep -f "[X]vfb :92" >/dev/null || (Xvfb :92 -screen 0 1600x1000x24 -nolisten tcp > $D/xvfb.log 2>&1 &)
sleep 2
( sleep 45; DISPLAY=:92 xdotool search --name "Burp Suite" >/dev/null 2>&1 && DISPLAY=:92 xdotool mousemove 872 551 click 1 ) &
DISPLAY=:92 timeout 2400 /opt/BurpSuite/jre/bin/java -Xmx2000m -Duser.home=/var/tmp/m940-home -Djava.util.prefs.userRoot=/var/tmp/m940-home -jar /opt/BurpSuite/burpsuite.jar --project-file=$D/s.burp --config-file=$D/project.json --user-config-file=$D/user.json > $D/burp.log 2>&1
kill $SRV
cat $D/burp-out.txt 2>/dev/null | grep -v "timing.detail" || (echo "NO OUTPUT"; grep -v "^\s*at " $D/burp.log | tail -15)
