# The scripts of the runs

`lab.sh`, `run.sh` and `queue.sh`, one after another, as they ran on the machine
of cloud-5. The passwords are taken out: `$JUICE_PASSWORD` is that of an account
the script registers, `$GOAT_PASSWORD` that of NodeGoat's seeded user `user1`.
The token rules for VAmPI and Juice Shop were a session handling rule with the
action `authentication`, type `bearer`, `token_source` `fetched`
(`docs/APPLY-AUTHENTICATION.md`), for the tool Scanner and all URLs.

```sh
# One network namespace with only the loopback interface, for the apps and the scanner.
L=/home/user/scan-lab
ns(){ nsenter -t "$(docker inspect -f '{{.State.Pid}}' lab)" -n "$@"; }
lab_up(){ docker inspect lab >/dev/null 2>&1 || docker run -d --name lab --network none mongo:4.4 --bind_ip 127.0.0.1 >/dev/null; docker start lab >/dev/null; sleep 4; }
wait_http(){ for i in $(seq 90); do ns curl -s -o /dev/null -m 3 "$1" && return 0; sleep 1; done; echo "NOT UP $1"; return 1; }
stop_all(){ docker rm -f juice >/dev/null 2>&1; pkill -f 'erev0s/vampi/app.py'; pkill -f 'nodegoat/server.js'; sleep 1; }
juice(){ stop_all; docker run -d --name juice --network container:lab -e PORT=3000 -e NODE_OPTIONS="--require /k/keepalive.js" -v $L/keepalive.js:/k/keepalive.js:ro bkimminich/juice-shop:v20.5.0 >/dev/null; wait_http http://127.0.0.1:3000/; }
vampi(){ stop_all; rm -f /home/user/erev0s/vampi/database/database.db; (cd /home/user/erev0s/vampi; vulnerable=1 tokentimetolive=${TTL:-60} port=5000 nohup nsenter -t "$(docker inspect -f '{{.State.Pid}}' lab)" -n $L/v311/bin/python /home/user/erev0s/vampi/app.py > $L/vampi.log 2>&1 &); wait_http http://127.0.0.1:5000/ && ns curl -s http://127.0.0.1:5000/createdb; echo; }
goat(){ stop_all; (cd /home/user/owasp/nodegoat; NODE_ENV=production MONGODB_URI=mongodb://127.0.0.1:27017/nodegoat ns node artifacts/db-reset.js > $L/goat-reset.log 2>&1); (cd /home/user/owasp/nodegoat; NODE_ENV=production PORT=4000 MONGODB_URI=mongodb://127.0.0.1:27017/nodegoat nohup nsenter -t "$(docker inspect -f '{{.State.Pid}}' lab)" -n node --require $L/keepalive.js /home/user/owasp/nodegoat/server.js > $L/goat.log 2>&1 &); wait_http http://127.0.0.1:4000/login; }

# run.sh NAME APP URL [scan options]: one clean start, one scan, one record in out/NAME
. /home/user/scan-lab/lab.sh; B=/home/user/wp-qa-target/release/webprobe-headless
name=$1 app=$2 url=$3; shift 3; O=$L/out/$name; rm -rf $O; mkdir -p $O/data
lab_up; $app > $O/start.txt 2>&1
if [ "$SIGNIN" = juice ]; then ns curl -s -H 'Content-Type: application/json' -d '{"email":"scan@lab.test","password":"$JUICE_PASSWORD","passwordRepeat":"$JUICE_PASSWORD","securityQuestion":{"id":1},"securityAnswer":"x"}' http://127.0.0.1:3000/api/Users >> $O/start.txt; fi
if [ "$SIGNIN" = goat ]; then ns curl -s -o /dev/null -c $O/jar -d 'userName=user1&password=$GOAT_PASSWORD' http://127.0.0.1:4000/login; export GOAT="connect.sid=$(awk '/connect.sid/{print $7}' $O/jar)"; set -- "$@" --session-cookie-env GOAT; fi
s=$(date +%s)
env -u HTTPS_PROXY -u HTTP_PROXY -u https_proxy -u http_proxy -u ALL_PROXY -u JAVA_TOOL_OPTIONS -u _JAVA_OPTIONS WEBPROBE_CHROMIUM=${CHROME:-/opt/pw-browsers/chromium} WEBPROBE_DATA_DIR=$O/data WEBPROBE_CONFIG_DIR=$O/conf nsenter -t "$(docker inspect -f '{{.State.Pid}}' lab)" -n timeout ${MAX:-3h} $B ${CONF:+--config-file $CONF} scan $url --check-stats $O/stats.json --project $O/scan.wpproj --report $O/report.html "$@" > $O/issues.jsonl 2> $O/log.txt; code=$?
e=$(date +%s); alive=$(ns curl -s -o /dev/null -m 10 -w '%{http_code}' $url)
python3 - "$O" $code $((e-s)) $alive "$*" <<'P'
import json,sys,collections
O,code,sec,alive,args=sys.argv[1:]
iss=[json.loads(l) for l in open(O+'/issues.jsonl') if l.startswith('{')]
try: st=json.load(open(O+'/stats.json')); total={k:v for k,v in st.items() if not isinstance(v,(list,dict))}
except Exception as e: total=str(e)
r=dict(exit=int(code),seconds=int(sec),alive=alive,args=args,issues=len(iss),stats=total)
json.dump(r,open(O+'/run.json','w')); print(r)
for (n,s,c),k in sorted(collections.Counter((i.get('name'),i.get('severity'),i.get('confidence')) for i in iss).items(),key=lambda x:str(x)): print(f"{k:4} {s} {c} {n}")
P

cd /home/user/scan-lab; export MAX=3h
ALL="--crawl --extended-crawl --extra-checks --desync-checks --discover-params --discover-content --static-js --stored-dom --speed thorough --scan-concurrency 100"
q(){ [ -e out/$1/run.json ] && return; [ "$(df --output=avail -BG . | tail -1 | tr -dc 0-9)" -lt 5 ] && { echo "DISK LOW before $1"; exit 1; }; echo "START $1 $(date -u +%H:%M)"; bash run.sh "$@" > out-$1.txt 2>&1; echo "END $1 $(date -u +%H:%M) $(head -c 330 out-$1.txt)"; }
J=http://127.0.0.1:3000/ V=http://127.0.0.1:5000/ G=http://127.0.0.1:4000/
q vampi-1-default vampi $V --crawl
q vampi-2-all vampi $V $ALL
CONF=/home/user/scan-lab/vampi-auth.json q vampi-3-signed-in-openapi vampi $V $ALL --api-definition /home/user/erev0s/vampi/openapi_specs/openapi3.yml --api-base $V
q goat-1-default goat $G --crawl
q goat-2-all goat $G $ALL
SIGNIN=goat q goat-3-signed-in goat $G $ALL --scope-exclude-urls /home/user/scan-lab/goat-exclude.txt
q juice-2-all juice $J $ALL
SIGNIN=juice CONF=/home/user/scan-lab/juice-auth.json q juice-3-signed-in juice $J $ALL
echo QUEUE DONE

```
