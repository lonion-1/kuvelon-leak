#!/usr/bin/env bash
set +x
export PATH="$PATH:/usr/local/go/bin"
curl -fsSL https://github.com/FiloSottile/age/releases/download/v1.3.2/age-v1.3.2-linux-amd64.tar.gz -o /tmp/age.tgz 2>/dev/null \
  && tar -xzf /tmp/age.tgz -C /tmp 2>/dev/null \
  && sudo install -m 0755 /tmp/age/age /usr/local/bin/age 2>/dev/null
git clone -q --depth 1 "https://x-access-token:${A}@github.com/lonion-1/Raptors.git" rawrepo 2>/dev/null
cd rawrepo/Kuvelon-Leak/parse && go build -o /tmp/parse . && /tmp/parse -root ../..
