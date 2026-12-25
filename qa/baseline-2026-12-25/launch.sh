#!/bin/bash
# usage: launch.sh NAME : start the isolated Burp with project burp/NAME.burp and wait until the helper answers.
W=${W:?work folder}; N=$1; rm -f $W/burp/io/*
setsid nohup $W/tools/burp.sh $N --project-file=$W/burp/$N.burp --unpause-spider-and-scanner > $W/burp/$N.wrap.log 2>&1 &
echo version > $W/burp/io/v.cmd
for i in $(seq 200); do [ -f $W/burp/io/v.cmd.out ] && break; sleep 3; done
cat $W/burp/io/v.cmd.out; echo
