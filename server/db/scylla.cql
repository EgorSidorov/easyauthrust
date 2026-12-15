-- Run with cqlsh -k <existing_keyspace> -f server/db/scylla.cql.
-- The two EasyAuth implementations use the same schema. No seed data.
CREATE TABLE IF NOT EXISTS ea_accounts (
    user_id uuid PRIMARY KEY,
    rev uuid,
    doc text,
    avatar blob
);

-- Keys are namespaced SHA-256 digests, never cleartext credentials.
CREATE TABLE IF NOT EXISTS ea_lookup (
    lookup_key text PRIMARY KEY,
    user_id uuid
);
