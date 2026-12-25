#!/bin/bash
# Full Burp reference scan inside netns parity, after the WebProbe scan has ended. usage: full.sh (run outside the namespace)
W=${W:?work folder}; D=$W/burp/full; NS="ip netns exec parity"
mkdir -p $D
# wait for the WebProbe scan, and never run beside a compiler
while [ ! -f $W/wp/full/wp-status.txt ] || [ -n "$(ip netns pids parity)" ] || pgrep -x "cargo|rustc" >/dev/null; do sleep 30; done
sleep 30
rm -f $W/burp/java.pid $W/burp/full.burp
trap 'rm -rf $W/burp/home/.java/.userPrefs/burp' EXIT
cd $W/target
setsid $NS ./demo-target -addr 127.0.0.1:3012 > $D/target.log 2>&1 & echo $! > $D/target.pid
setsid $NS python3 -I $W/tools/full_relay.py 3011 3012 $D/c2s > $D/relay.log 2>&1 & echo $! > $D/relay.pid
export BURP_DISPLAY=:162
setsid $NS Xvfb :162 -screen 0 1600x1000x24 -nolisten tcp > $D/xvfb.log 2>&1 & echo $! > $D/xvfb.pid; sleep 3
python3 -I $W/tools/nsmem.py $D & M=$!
bash $W/tools/sample.sh > $D/sample.log 2>&1 & S=$!
python3 -I $W/tools/watch.py $D & WA=$!
$NS $W/tools/launch.sh full > $D/launch.log 2>&1
if [ ! -s $W/burp/io/v.cmd.out ]; then echo "helper did not answer" > $D/status; else
  echo "exportUser" > $W/burp/io/eu.cmd; echo "exportProject" > $W/burp/io/ep.cmd
  for i in $(seq 40); do [ -f $W/burp/io/eu.cmd.out ] && [ -f $W/burp/io/ep.cmd.out ] && break; sleep 3; done
  cp $W/burp/io/eu.cmd.out $D/export-user.json; cp $W/burp/io/ep.cmd.out $D/export-project.json
  if python3 -I -c 'import json,sys
u=json.load(open(sys.argv[1]));p=json.load(open(sys.argv[2]))
uc=u["user_options"]["misc"]["collaborator_server"]; pc=p["project_options"]["misc"]["collaborator_server"]
print("user",uc);print("project",pc)
rp=p["project_options"]["resource_pools"]["default_resource_pool"];print("pool",rp)
sys.exit(0 if rp["auto_backoff_after_503_status_returned"] is False and rp["auto_backoff_after_429_status_returned"] is False and uc.get("type")=="none" and pc.get("type")=="none" and pc.get("use_user_config") is False else 1)' $D/export-user.json $D/export-project.json > $D/collab.txt 2>&1; then
    $NS python3 -I $W/tools/burp_scan.py $W/target/urls.json $D > $D/scan.log 2>&1 & P=$!; echo $P > $D/scanpoll.pid; wait $P; echo "scan rc=$?" > $D/status
  else echo "collaborator not off in export: no scan" > $D/status; fi
fi
sleep 5
[ -s $W/burp/java.pid ] && kill $(cat $W/burp/java.pid) 2>/dev/null
for i in $(seq 30); do [ -s $W/burp/java.pid ] && kill -0 $(cat $W/burp/java.pid) 2>/dev/null || break; sleep 1; done
kill $M $S $WA $(cat $D/target.pid) $(cat $D/relay.pid) $(cat $D/xvfb.pid) 2>/dev/null
echo finished >> $D/status
