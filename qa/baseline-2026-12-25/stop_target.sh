#!/bin/bash
for f in $1/target.pid $1/relay.pid; do [ -f $f ] && kill $(cat $f) 2>/dev/null; done; true
