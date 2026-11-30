#!/usr/bin/env bash
# Builds malimite_runner/_bridge/java-bridge.js, which the runner puts in front of the probes when the
# Frida Python module is version 17 or newer. Needs node and npm. The output is not committed.
set -euo pipefail
cd "$(dirname "$0")"
npm install --no-audit --no-fund --ignore-scripts
./node_modules/.bin/esbuild java-bridge-entry.js --bundle --format=iife --platform=neutral \
  --main-fields=module,main --target=es2020 --outfile=../malimite_runner/_bridge/java-bridge.js
