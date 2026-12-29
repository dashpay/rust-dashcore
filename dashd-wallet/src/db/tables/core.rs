use super::TableSet;

/// WL2 design §17.1 describes the columns.
pub(crate) const TABLES: TableSet = TableSet {
    owner: "core",
    migrations: &[TABLES_1, KEY_META_2],
};

const TABLES_1: &str = "
    CREATE TABLE schema_versions (
        owner TEXT PRIMARY KEY NOT NULL,
        version INTEGER NOT NULL
    ) STRICT, WITHOUT ROWID;
    CREATE TABLE meta (
        key TEXT PRIMARY KEY NOT NULL,
        value BLOB NOT NULL
    ) STRICT, WITHOUT ROWID;
    CREATE TABLE keystore (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        core BLOB NOT NULL
    ) STRICT;
    CREATE TABLE imported (
        script BLOB PRIMARY KEY NOT NULL,
        public BLOB NOT NULL,
        secret BLOB,
        sealed BLOB,
        birth INTEGER NOT NULL,
        CHECK ((secret IS NULL) <> (sealed IS NULL))
    ) STRICT, WITHOUT ROWID;
    CREATE TABLE key_meta (
        key_id BLOB PRIMARY KEY NOT NULL,
        created INTEGER NOT NULL,
        origin BLOB
    ) STRICT, WITHOUT ROWID;
    CREATE TABLE watched (
        script BLOB PRIMARY KEY NOT NULL,
        created INTEGER NOT NULL
    ) STRICT, WITHOUT ROWID;
    CREATE TABLE sealed (
        source BLOB NOT NULL,
        key_id BLOB NOT NULL,
        pubkey BLOB NOT NULL,
        secret BLOB,
        record BLOB,
        PRIMARY KEY (source, key_id),
        CHECK ((secret IS NULL) <> (record IS NULL))
    ) STRICT, WITHOUT ROWID;
    CREATE TABLE hd_accounts (
        account INTEGER PRIMARY KEY,
        external_next INTEGER NOT NULL,
        internal_next INTEGER NOT NULL
    ) STRICT;
    CREATE TABLE descriptors (
        id BLOB PRIMARY KEY NOT NULL,
        descriptor TEXT NOT NULL,
        range_start INTEGER NOT NULL,
        range_end INTEGER NOT NULL,
        next_index INTEGER NOT NULL,
        created INTEGER NOT NULL,
        active INTEGER NOT NULL,
        internal INTEGER,
        label TEXT NOT NULL,
        backing_account INTEGER,
        backing_chain INTEGER,
        xpubs BLOB NOT NULL,
        secret_key_ids BLOB NOT NULL
    ) STRICT;
    CREATE TABLE scripts (
        script BLOB NOT NULL,
        source BLOB NOT NULL,
        idx INTEGER NOT NULL,
        pubkeys BLOB NOT NULL,
        created INTEGER,
        PRIMARY KEY (script, source)
    ) STRICT, WITHOUT ROWID;
    CREATE INDEX scripts_by_source ON scripts (source, idx);
    CREATE TABLE keypool (
        idx INTEGER PRIMARY KEY,
        pubkey BLOB NOT NULL,
        internal INTEGER NOT NULL,
        created INTEGER NOT NULL
    ) STRICT;
    CREATE TABLE redeem_scripts (
        script_id BLOB PRIMARY KEY NOT NULL,
        script BLOB NOT NULL
    ) STRICT;
    CREATE TABLE txs (
        txid BLOB PRIMARY KEY NOT NULL,
        tx BLOB NOT NULL,
        state INTEGER NOT NULL CHECK (state BETWEEN 0 AND 3),
        block BLOB,
        height INTEGER,
        pos INTEGER,
        order_pos INTEGER NOT NULL,
        time_received INTEGER NOT NULL,
        time_smart INTEGER NOT NULL,
        from_me INTEGER NOT NULL,
        time_is_tx_time INTEGER NOT NULL,
        order_form BLOB NOT NULL
    ) STRICT;
    CREATE INDEX txs_by_order ON txs (order_pos);
    CREATE INDEX txs_by_height ON txs (height);
    CREATE TABLE tx_values (
        txid BLOB NOT NULL,
        key TEXT NOT NULL,
        value TEXT NOT NULL,
        PRIMARY KEY (txid, key)
    ) STRICT, WITHOUT ROWID;
    CREATE TABLE address_book (
        script BLOB PRIMARY KEY NOT NULL,
        label TEXT,
        purpose INTEGER
    ) STRICT, WITHOUT ROWID;
    CREATE TABLE dest_data (
        script BLOB NOT NULL,
        key TEXT NOT NULL,
        value BLOB NOT NULL,
        PRIMARY KEY (script, key)
    ) STRICT, WITHOUT ROWID;
    CREATE TABLE locked_coins (
        txid BLOB NOT NULL,
        vout INTEGER NOT NULL,
        PRIMARY KEY (txid, vout)
    ) STRICT, WITHOUT ROWID;";

/// Adds `pubkey`. Files of version 1 that were made from 2026-12-23 on have the column already; for
/// the others its name means that of `none`.
const KEY_META_2: &str = "
    CREATE TABLE key_meta_2 (
        key_id BLOB PRIMARY KEY NOT NULL,
        created INTEGER NOT NULL,
        origin BLOB,
        pubkey BLOB
    ) STRICT, WITHOUT ROWID;
    INSERT INTO key_meta_2
        SELECT key_id, created, origin,
            (SELECT pubkey FROM key_meta AS same WHERE same.key_id = old.key_id)
        FROM key_meta AS old, (SELECT NULL AS pubkey) AS none;
    DROP TABLE key_meta;
    ALTER TABLE key_meta_2 RENAME TO key_meta;";
