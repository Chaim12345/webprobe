#!/bin/bash
# Isolated Burp 2026.11.3. usage: burp.sh NAME [extra burp args]. The licence copy is removed on exit.
W=${W:?work folder}; H=$W/burp/home; N=$1; shift
mkdir -p $H/.java/.userPrefs/burp $W/burp/tmp $W/burp/io; chmod 700 $W/burp $H
cp ${PREFS:?licence preferences file} $H/.java/.userPrefs/burp/
trap 'rm -rf $H/.java/.userPrefs/burp' EXIT
trap 'kill $J 2>/dev/null' TERM INT
env -u NO_PROXY -u no_proxy HOME=$H DISPLAY=${BURP_DISPLAY:-:160} /opt/BurpSuite/jre/bin/java -Xmx2g -Dparity.io=$W/burp/io -Duser.home=$H -Djava.util.prefs.userRoot=$H -Djava.io.tmpdir=$W/burp/tmp \
  --add-opens=java.desktop/javax.swing=ALL-UNNAMED --add-opens=java.base/java.lang=ALL-UNNAMED \
  -jar ${BURP_JAR:?} --config-file=$W/burp/project.json --user-config-file=$W/burp/user.json "$@" > $W/burp/$N.log 2>&1 &
J=$!; echo $J > $W/burp/java.pid; wait $J; wait $J 2>/dev/null
