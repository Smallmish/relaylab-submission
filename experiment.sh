#!/usr/bin/env bash
set -euo pipefail
export RELAYLAB_PASSWORD="${RELAYLAB_PASSWORD:-$(openssl rand -hex 24)}"
export LAB_UID="$(id -u)" LAB_GID="$(id -g)"
mkdir -p reports
trap 'docker compose logs --no-color turn >reports/coturn.log; docker compose down' EXIT
docker compose pull
docker compose up -d turn
docker compose run --rm -T cli --profile smoke --rate 10 --report /reports/smoke.json
if [[ "${1:-}" == full ]]; then
    for profile in stable churn; do
        for repeat in 1 2 3; do
            docker compose run --rm -T cli --profile smoke --rate 10 --report "/reports/warmup-$profile-$repeat.json"
            docker compose run --rm -T cli --profile "$profile" --rate 10 --report "/reports/$profile-$repeat.json"
            sleep 2
        done
    done
    docker compose run --rm -T cli --profile stop --rate 10 --report /reports/stop.json
fi
# Let coturn finish asynchronous allocation bookkeeping before capturing its log.
sleep 2
