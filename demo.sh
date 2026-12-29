#!/usr/bin/env bash

# Terminates the script on any error
set -euo pipefail

# Get the directory of the script
cd "$(dirname "$0")"

step() {
  printf '\n\033[1;34m== %s ==\033[0m\n' "$*";
}

run() {
  printf '\033[1;32m$\033[0m %s' "$1"
  if [ -n "${NOPAUSE:-}" ]; then echo; else read -rs; echo; fi
  eval "$1"
  echo
}

# Start the system as a whole
step "Starting the system with Strategy B + NER, 2 masker instances"

run 'STRATEGY=B NER=on docker compose up -d'

# wait until both maskers have their partitions
grep -m1 ASSIGNED <(docker compose logs -f --no-log-prefix masker-1) >/dev/null
grep -m1 ASSIGNED <(docker compose logs -f --no-log-prefix masker-2) >/dev/null

run 'docker compose logs masker-1 masker-2 | grep -E "READY|ASSIGNED" | tail -4'

# generate the dataset only if it is missing
if [ ! -f data/events.jsonl ]; then
  run 'docker compose run --rm tools python -m generator.generator generate'
fi

run 'docker compose run --rm tools python -m bench.load --limit 3000 --out results/demo'

# ======
# Step 1
step "[Step 1] A log line before and after masking (free-text field included)"

# the dataset is always the same, so the event ids are fixed
run 'grep e0000009 data/events.jsonl | python3 -m json.tool'

run 'grep e0000009 results/demo/masked.jsonl | python3 -m json.tool'

# ======
# Step 2
step "[Step 2] The same user gets the same pseudonym on different parallel instances"

# two events of one user, with 2 maskers each goes to another instance
run 'grep -E "e0000136|e0000151" data/events.jsonl'

run 'grep -E "e0000136|e0000151" results/demo/masked.jsonl'

# ======
# Step 3
step "[Step 3] Authorised de-pseudonymization (and a denied one) + access log"
run 'TOKEN=$(docker compose exec -T -e VAULT_ADDR=http://127.0.0.1:8200 -e VAULT_TOKEN=dev-only-root-token vault vault kv get -field=analyst_token secret/dapr/pseudo)'

run 'P=$(grep e0000136 results/demo/masked.jsonl | grep -o "user_[0-9a-f]*" | head -1)'

run 'curl -s localhost:8000/reveal -H "Authorization: Bearer $TOKEN" -H "X-Analyst: analyst1" -d "{\"pseudonym\": \"$P\", \"reason\": \"incident INC-42\"}"'

run 'curl -s localhost:8000/reveal -H "Authorization: Bearer guess" -H "X-Analyst: mallory" -d "{\"pseudonym\": \"$P\", \"reason\": \"curious\"}"'

run 'tail -2 logs/access.log'

# ======
# Step 4
step "[Step 4] Leakage checker on the masked output"
run 'docker compose run --rm tools python -m leakage.leakage --file results/demo/masked.jsonl'