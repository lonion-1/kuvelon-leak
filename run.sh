#!/usr/bin/env bash
set +x
export PATH="$PATH:/usr/local/go/bin"
sudo apt-get install -y -qq age >/dev/null 2>&1
cd "$(dirname "$0")" && go build -o /tmp/engine . && /tmp/engine -silent
