#!/usr/bin/env bash
# macro-cap: isolated Burp on Xvfb :93, proxy listener 6570 only
cd /var/tmp/macro-cap
Xvfb :93 -screen 0 1600x1000x24 -nolisten tcp > xvfb.log 2>&1 &
echo $! > xvfb.pid
sleep 2
DISPLAY=:93 /opt/BurpSuite/jre/bin/java -Xmx1g -Duser.home=/var/tmp/macro-cap/home -Djava.util.prefs.userRoot=/var/tmp/macro-cap/home -jar /opt/BurpSuite/burpsuite.jar --project-file=/var/tmp/macro-cap/macro.burp --config-file=/var/tmp/macro-cap/project.json --user-config-file=/var/tmp/macro-cap/user.json > burp.log 2>&1 &
echo $! > burp.pid
