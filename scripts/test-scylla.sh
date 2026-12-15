#!/usr/bin/env bash
# Linux Docker Engine. No host ports, pre-existing containers or external databases.
set -euo pipefail
cd "$(dirname "$0")/.."
nodes=1
if [[ ${1:-} == --cluster ]]; then nodes=3; fi
containers=()
addresses=()
cleanup() {
  for id in "${containers[@]}"; do docker rm -fv "$id" >/dev/null || true; done
}
trap cleanup EXIT
admin() {
  # The disposable image uses its built-in bootstrap account.
  docker exec -i "$1" cqlsh -u cassandra -p cassandra "${@:2}"
}

seed=()
for ((i=0;i<nodes;i++)); do
  id=$(docker run -d scylladb/scylla:2025.1 --smp 1 --memory 1G --overprovisioned 1 \
    --developer-mode 1 --reactor-backend epoll --cluster-name "ea-test-$$" \
    --authenticator PasswordAuthenticator --authorizer CassandraAuthorizer "${seed[@]}")
  containers+=("$id")
  ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$id")
  [[ -n "$ip" ]]
  addresses+=("$ip:9042")
  seed=(--seeds "${addresses[0]%:*}")
  for ((k=0;k<120;k++)); do
    if admin "$id" -e 'SELECT cluster_name FROM system.local' >/dev/null 2>&1; then break; fi
    sleep 2
  done
  if ((k==120)); then echo 'ScyllaDB startup timed out' >&2; exit 1; fi
done

first=${containers[0]}
export TEST_SCYLLA_KEYSPACE=ea_test_auth
export TEST_SCYLLA_USERNAME=ea_test_app
TEST_SCYLLA_PASSWORD=$(openssl rand -hex 24)
TEST_SCYLLA_NODES=$(IFS=,; echo "${addresses[*]}")
export TEST_SCYLLA_PASSWORD TEST_SCYLLA_NODES
unset TEST_SCYLLA_CA_CERT
admin "$first" <<CQL
CREATE KEYSPACE ea_test_auth WITH replication={'class':'NetworkTopologyStrategy','datacenter1':$nodes} AND TABLETS={'enabled':false};
CREATE KEYSPACE ea_test_other WITH replication={'class':'NetworkTopologyStrategy','datacenter1':$nodes} AND TABLETS={'enabled':false};
CREATE ROLE ea_test_app WITH PASSWORD='$TEST_SCYLLA_PASSWORD' AND LOGIN=true;
CQL
for ks in ea_test_auth ea_test_other; do
  admin "$first" -k "$ks" < server/db/scylla.cql
done
admin "$first" <<'CQL'
INSERT INTO ea_test_other.ea_lookup (lookup_key,user_id) VALUES ('control',11111111-2222-3333-4444-555555555555);
GRANT SELECT ON TABLE ea_test_auth.ea_accounts TO ea_test_app;
GRANT MODIFY ON TABLE ea_test_auth.ea_accounts TO ea_test_app;
GRANT SELECT ON TABLE ea_test_auth.ea_lookup TO ea_test_app;
GRANT MODIFY ON TABLE ea_test_auth.ea_lookup TO ea_test_app;
CQL

cargo test --locked --test contract -- --test-threads=1

admin "$first" -e "SELECT * FROM ea_test_other.ea_lookup" | grep '11111111-2222-3333-4444-555555555555'
admin "$first" -e "SELECT count(*) FROM ea_test_other.ea_accounts" | grep -E '^[[:space:]]*0[[:space:]]*$'
