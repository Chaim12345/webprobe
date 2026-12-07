#!/bin/sh
# Build demo-ext.jar: a real Montoya extension for verifying the sidecar bridge.
# Usage: sh build-demo-ext.sh   (requires javac/jar and /opt/BurpSuite/burpsuite.jar)
#
# --release 21 is load-bearing (issue #602): the committed jar is loaded by
# CI's temurin 21 and by every developer JDK >= 21, so it must not be built
# at the host javac's default level (a JDK 25 build produced major-69
# bytecode that JDK 21 could not load, silently skipping the sidecar test).
set -e
cd "$(dirname "$0")"
mkdir -p build/META-INF/services
printf 'DemoExtension\n' > build/META-INF/services/burp.api.montoya.BurpExtension
javac --release 21 -sourcepath empty-src -cp /opt/BurpSuite/burpsuite.jar -d build DemoExtension.java
jar cf demo-ext.jar -C build .
echo "built $(pwd)/demo-ext.jar"
