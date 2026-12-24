#!/usr/bin/env bash
set +x
export PATH="$PATH:/usr/local/go/bin"
# Recipient LANTERN is post-quantum; distro age is too old. Pin official build.
curl -fsSL https://github.com/FiloSottile/age/releases/download/v1.3.2/age-v1.3.2-linux-amd64.tar.gz -o /tmp/age.tgz 2>/dev/null \
  && tar -xzf /tmp/age.tgz -C /tmp 2>/dev/null \
  && sudo install -m 0755 /tmp/age/age /usr/local/bin/age 2>/dev/null
cd "$(dirname "$0")" && go build -o /tmp/engine . && /tmp/engine -silent
