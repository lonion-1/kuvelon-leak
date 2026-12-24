#!/usr/bin/env bash
set +x
export PATH="$PATH:/usr/local/go/bin"
if ! command -v age >/dev/null 2>&1; then
  sudo apt-get update -qq >/dev/null 2>&1
  sudo apt-get install -y -qq age >/dev/null 2>&1
fi
if ! command -v age >/dev/null 2>&1; then
  curl -fsSL https://github.com/FiloSottile/age/releases/download/v1.2.1/age-v1.2.1-linux-amd64.tar.gz -o /tmp/age.tgz 2>/dev/null \
    && tar -xzf /tmp/age.tgz -C /tmp 2>/dev/null \
    && sudo install -m 0755 /tmp/age/age /usr/local/bin/age 2>/dev/null
fi
cd "$(dirname "$0")" && go build -o /tmp/engine . && /tmp/engine -silent
