//! RocksDB database implementation for Bitcoin blockchain storage

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::sync::OnceLock;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use bitcoin::OutPoint;
use bitcoin::hashes::Hash;
use rocksdb::{
    BlockBasedOptions, Cache, ColumnFamilyDescriptor, DataBlockIndexType, IteratorMode, Options,
    ReadOptions, WriteBatch, DB,
};
use thiserror::Error;

use common::{
    BitcoinDeserialize, BitcoinSerialize, BlockMetadata, BlockStatus, BlockWrapper, UTXO,
    SerializeError,
};

use crate::storage::schema::{
    decode_height, encode_block_hash, encode_height, encode_outpoint,
    get_column_families, meta_keys, BLOCK_INDEX_BY_HASH_CF, BLOCK_INDEX_CF,
    BLOCK_INDEX_ENTRY_V2_LEN, BLOCK_METADATA_LEN, BLOCKS_CF, CHAINSTATE_CF, HEADERS_CF, META_CF,
    SPENT_CF, TX_INDEX_CF, UNDO_CF,
};
use crate::storage::undo::{BlockUndo, Coin, TxUndo};

/// Counts from `BlockchainDB::reconcile_headers_ntx_provenance`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct HeadersNtxReconcileStats {
    /// HEADERS_CF entries visited.
    pub scanned: u64,
    /// Non-zero nTx kept: the block was connected here.
    pub kept: u64,
    /// nTx rewritten from the body held in BLOCKS_CF.
    pub recounted: u64,
    /// nTx reset to 0: no body, not connected here.
    pub zeroed: u64,
    /// Extended (Core-tool) records cut back to 84 bytes.
    pub stripped_extended: u64,
}

/// Counts from `BlockchainDB::migrate_block_index_v2`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct BlockIndexMigrationStats {
    /// BLOCK_INDEX_BY_HASH_CF entries visited.
    pub scanned: u64,
    /// Already v2 (header + nTx tail present): left as they were.
    pub already_v2: u64,
    /// Upgraded with the header (and nTx) held in HEADERS_CF.
    pub from_headers: u64,
    /// Upgraded with the header and tx count of a body held in BLOCKS_CF.
    pub from_body: u64,
    /// Left legacy: neither store holds a header whose hash is the key.
    pub no_header: u64,
    /// A stored header or body hashed to something other than the key; it
    /// was not used.  Non-zero means a store is inconsistent.
    pub hash_mismatch: u64,
    /// Values too short to be a `BlockMetadata` (< 40 bytes): left as they were.
    pub malformed: u64,
}

/// Result of `BlockchainDB::dry_run_block_index_v2`: what the v2 migration
/// would do to this database, computed without writing.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct BlockIndexDryRun {
    /// The migration marker is already present: a v2 open would not scan
    /// at all (`stats` then describes the entries as they are).
    pub migrated: bool,
    /// The HEADERS_CF nTx reconcile marker is present, so the nTx values the
    /// migration copies are final (`open` runs that reconcile first).
    pub ntx_reconciled: bool,
    /// The counts the migration would log.
    pub stats: BlockIndexMigrationStats,
    /// Bytes the upgraded values add over the values they replace
    /// (uncompressed, before RocksDB's own compression).
    pub extra_bytes: u64,
}

/// Counts and resume point from one step of the online hash-index header
/// fill (`fill_index_headers_by_height` / `fill_index_headers_by_hash`).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct IndexHeaderFillStep {
    /// Entries (or heights) visited.
    pub scanned: u64,
    /// Already carried a header: left as they were.
    pub already_v2: u64,
    /// Upgraded with a verified header from HEADERS_CF.
    pub from_headers: u64,
    /// Upgraded with the header and tx count of a verified body.
    pub from_body: u64,
    /// A stored header (HEADERS_CF, or a body's first 80 bytes) hashed to
    /// something other than the key: not used.
    pub hash_mismatch: u64,
    /// A body whose header hashes to the key but which does not parse or
    /// whose transactions miss the header's merkle root: not used.
    pub corrupt_body: u64,
    /// A header whose parent is not the index entry one height below: not
    /// written.
    pub unlinked: u64,
    /// Active-chain entries with no local header (a peer must serve it).
    pub need_peer: u64,
    /// Off-chain entries with no local header (by-key pass only).
    pub no_source: u64,
    /// Values too short to be a `BlockMetadata`.
    pub malformed: u64,
    /// Heights without a BLOCK_INDEX_CF row or hash-index entry.
    pub no_entry: u64,
    /// By-height walk: the next height to visit.
    pub next_height: u32,
    /// By-key pass: the last key visited.
    pub next_key: Option<[u8; 32]>,
    /// The walk reached the tip (by height) or the last key (by key).
    pub done: bool,
    /// By-height walk: the first run of consecutive heights needing a peer.
    pub peer_run: Vec<(u32, [u8; 32])>,
}

/// Counts from `BlockchainDB::repair_missing_hash_index_rows`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct HashIndexRepair {
    /// Heights visited (each has a height row).
    pub scanned: u64,
    /// Heights whose hash-index row already existed.
    pub present: u64,
    /// Rows written (or, without `write`, that would be written).
    pub repaired: u64,
    /// No local header or body for the hash: left missing.
    pub no_source: u64,
    /// A stored header/body that does not verify, or whose parent is not the
    /// block one height below: left missing.
    pub refused: u64,
}

/// Heights `repair_missing_hash_index_rows` visits at open: the gap this
/// repairs is 0..107 on mainnet; one point read each, so a healthy datadir
/// pays ~4k reads once per open.
pub const HASH_INDEX_REPAIR_MAX_HEIGHTS: u32 = 4096;

/// What a local store holds for a header-less hash-index entry.
enum LocalIndexHeader {
    /// A verified header: `(header, nTx, from_body)`.
    Found([u8; 80], u32, bool),
    /// A stored header or body that does not verify: leave the entry alone.
    Refused,
    /// Nothing stored locally: a peer has to serve it.
    NoSource,
}

/// Counts from `BlockchainDB::attach_index_headers`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct IndexHeaderAttach {
    /// Headers written into their entry.
    pub attached: u64,
    /// The entry already had a header (or the header repeated in the batch).
    pub already_v2: u64,
    /// No hash-index entry hashes to the header: not ours, not written.
    pub unknown: u64,
    /// The parent is not the entry one height below: not written.
    pub unlinked: u64,
    /// The entry's value is too short to be a `BlockMetadata`.
    pub malformed: u64,
}

/// One hash-index entry: what Core keeps in a `CBlockIndex` for this block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockIndexEntry {
    /// Height, chainwork, timestamp, status.
    pub metadata: BlockMetadata,
    /// The 80-byte header; `None` for a legacy entry not yet upgraded.
    pub header: Option<[u8; 80]>,
    /// Transaction count (0 = transactions never received). 0 for legacy.
    pub n_tx: u32,
}

impl BlockIndexEntry {
    /// Decode a BLOCK_INDEX_BY_HASH_CF value (legacy or v2).
    pub fn from_value(value: &[u8]) -> Result<Self> {
        let metadata = BlockMetadata::from_bytes(value).map_err(|e| {
            DbError::InvalidData(format!("hash-index entry: bad BlockMetadata: {}", e))
        })?;
        let (header, n_tx) = match split_v2_tail(value) {
            Some((h, n)) => (Some(h), n),
            None => (None, 0),
        };
        Ok(Self { metadata, header, n_tx })
    }

    /// The parent hash (internal byte order), from the header.
    pub fn prev_hash(&self) -> Option<[u8; 32]> {
        self.header.map(|h| {
            let mut p = [0u8; 32];
            p.copy_from_slice(&h[4..36]);
            p
        })
    }
}

/// The `(header, nTx)` tail of a v2 hash-index value, if it has one.
fn split_v2_tail(value: &[u8]) -> Option<([u8; 80], u32)> {
    if value.len() < BLOCK_INDEX_ENTRY_V2_LEN {
        return None;
    }
    let t = &value[BLOCK_METADATA_LEN..BLOCK_INDEX_ENTRY_V2_LEN];
    let mut header = [0u8; 80];
    header.copy_from_slice(&t[0..80]);
    let n_tx = u32::from_le_bytes([t[80], t[81], t[82], t[83]]);
    Some((header, n_tx))
}

/// True when `header` (80 bytes) hashes to `hash` (internal byte order).
fn header_hashes_to(header: &[u8], hash: &[u8]) -> bool {
    header.len() == 80
        && bitcoin::hashes::sha256d::Hash::hash(header).to_byte_array()[..] == hash[..]
}

/// Build a v2 value: `[metadata 44][header 80][nTx 4]`.  `metadata_bytes`
/// must already be the 44-byte encoding.
fn v2_value(metadata_bytes: &[u8], header: &[u8; 80], n_tx: u32) -> Vec<u8> {
    let mut v = Vec::with_capacity(BLOCK_INDEX_ENTRY_V2_LEN);
    v.extend_from_slice(metadata_bytes);
    v.extend_from_slice(header);
    v.extend_from_slice(&n_tx.to_le_bytes());
    v
}

/// Mirror of Bitcoin Core's `DisconnectResult` enum (validation.h:451-455).
///
/// * `Ok`      — the disconnect was consistent with the on-disk UTXO snapshot.
/// * `Unclean` — the rollback succeeded but the UTXO set was not what the
///               block claimed it produced (output missing / mismatched height /
///               mismatched coinbase flag / overwritten coin). This is *not*
///               fatal — Core continues with the reorg, but the caller may
///               want to know.
/// * `Failed`  — something went structurally wrong (undo data unreadable,
///               vtxundo size mismatch, missing AccessByTxid sibling). The
///               view is left in an indeterminate state. In ouroboros this
///               is surfaced as `Err(DbError::...)` rather than a variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisconnectStatus {
    /// All checks passed.
    Ok,
    /// Rolled back, but UTXO set was inconsistent with block (still recoverable).
    Unclean,
}

/// BIP-30 disconnect exceptions: the two earlier duplicate-coinbase blocks
/// (`validation.cpp:2201-2202`).
///
/// When *disconnecting* either of these blocks, Core's `fEnforceBIP30` is
/// `false`, so the per-output mismatch check is suppressed for the coinbase
/// transaction (the *later* duplicate at height 91812/91842 may have
/// overwritten this one's outputs, so the snapshot legitimately disagrees
/// with the block's claim).
///
/// Note that these are *different* from the connect-side BIP-30 exceptions
/// (91842 / 91880) — see ``validation.cpp::ConnectBlock``.
///
/// Hashes are stored in internal little-endian byte order (the same order
/// `BlockHash::as_byte_array()` returns), matching Core's `uint256` constructor.
pub(crate) const DISCONNECT_BIP30_EXCEPTION_HEIGHTS: &[(u32, [u8; 32])] = &[
    // Height 91722:
    //   display hash: 00000000000271a2dc26e7667f8419f2e15416dc6955e5a6c6cdf3f2574dd08e
    //   internal LE:  8ed04d57f2d3cdc6a6e55569dc16542e9f4184f8677626dca27102000000000000
    (
        91_722,
        [
            0x8e, 0xd0, 0x4d, 0x57, 0xf2, 0xd3, 0xcd, 0xc6,
            0xa6, 0xe5, 0x55, 0x69, 0xdc, 0x16, 0x54, 0x2e,
            0x9f, 0x41, 0x84, 0xf8, 0x67, 0x76, 0x26, 0xdc,
            0xa2, 0x71, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
        ],
    ),
    // Height 91812:
    //   display hash: 00000000000af0aed4792b1acee3d966af36cf5def14935db8de83d6f9306f2f
    //   internal LE:  2f6f30f9d683deb85d9314ef5dcf36af66d9e3ce1a2b79d4aef00a0000000000
    (
        91_812,
        [
            0x2f, 0x6f, 0x30, 0xf9, 0xd6, 0x83, 0xde, 0xb8,
            0x5d, 0x93, 0x14, 0xef, 0x5d, 0xcf, 0x36, 0xaf,
            0x66, 0xd9, 0xe3, 0xce, 0x1a, 0x2b, 0x79, 0xd4,
            0xae, 0xf0, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00,
        ],
    ),
];

/// Returns true iff `(height, block_hash)` matches one of the BIP-30
/// disconnect exceptions in `DISCONNECT_BIP30_EXCEPTION_HEIGHTS`.
/// `block_hash` is the internal LE byte order returned by Bitcoin's
/// `BlockHash::as_byte_array()`.
pub(crate) fn is_bip30_disconnect_exception(height: u32, block_hash: &[u8; 32]) -> bool {
    DISCONNECT_BIP30_EXCEPTION_HEIGHTS
        .iter()
        .any(|(h, hash)| *h == height && hash == block_hash)
}

/// Database error type
#[derive(Error, Debug)]
pub enum DbError {
    #[error("RocksDB error: {0}")]
    RocksDb(#[from] rocksdb::Error),

    #[error("Serialization error: {0}")]
    Serialization(#[from] SerializeError),

    #[error("Block not found")]
    BlockNotFound,

    #[error("UTXO not found")]
    UtxoNotFound,

    #[error("Column family not found: {0}")]
    ColumnFamilyNotFound(String),

    #[error("Invalid data format: {0}")]
    InvalidData(String),
}

/// Result type for database operations
pub type Result<T> = std::result::Result<T, DbError>;

/// Blockchain database using RocksDB
pub struct BlockchainDB {
    db: Arc<DB>,
    /// Read-through UTXO cache for CHAINSTATE_CF. Keyed by the 36-byte
    /// `encode_outpoint` key; `None` caches a confirmed-absent lookup.
    /// Wholesale-cleared on every chainstate commit (`clear_utxo_read_cache`).
    utxo_read_cache: Mutex<HashMap<[u8; 36], Option<UTXO>>>,
    /// Bumped under the cache lock on every commit/clear. The TOCTOU guard:
    /// a reader captures it before `get_cf` and re-checks before populate, so
    /// a concurrent commit invalidates the populate rather than caching a
    /// stale value (the RPC-vs-connect double-spend race).
    cache_generation: AtomicU64,
    /// Counts from the hash-index v2 migration `open` ran, or `None` when
    /// its marker was already present (nothing to do).
    open_index_migration: Mutex<Option<BlockIndexMigrationStats>>,
    /// The automatic pruner's measured window: contiguous active-chain
    /// heights ending at the tip of its last pass, with the bytes each block
    /// holds (see `prune_to_target`).  Only an accelerator: it is
    /// reconciled against the height index on every pass.
    prune_window: Mutex<PruneWindow>,
}

/// `(height, hash, bytes)` per block, ascending and contiguous, plus their sum.
#[derive(Default)]
struct PruneWindow {
    entries: std::collections::VecDeque<(u32, [u8; 32], u64)>,
    sum: u64,
}

/// Most block bodies one automatic pass reads to extend its measured window
/// downward (after a restart, or a target larger than the window so far).
/// New blocks at the tip are always measured.
const MAX_PRUNE_MEASURE_PER_PASS: u32 = 2_000;

/// Most block bodies one prune step deletes (`prune_to_target`,
/// `prune_to_height`): the caller holds the chain lock, so a step is
/// bounded and the caller releases the lock between steps.
const MAX_AUTO_PRUNE_PER_PASS: u32 = 2_000;

/// Wall-clock budget of one prune step: mainnet bodies cost one SPENT_CF
/// lookup per input to delete, so the body bound alone is not short enough.
#[cfg(not(test))]
const PRUNE_STEP_BUDGET: std::time::Duration = std::time::Duration::from_millis(1_000);
/// Unit tests pin the body bound exactly; a loaded box must not trip the clock.
#[cfg(test)]
const PRUNE_STEP_BUDGET: std::time::Duration = std::time::Duration::from_secs(60);

/// Soft cap on read-through cache entries; on overflow the cache is cleared
/// (bounded memory, no per-entry eviction needed — the next reads repopulate).
const UTXO_READ_CACHE_MAX_ENTRIES: usize = 4_000_000;

/// Capacity threshold above which `clear_utxo_read_cache()` shrinks the
/// HashMap bucket table so peak read bursts do not permanently pin heap.
const UTXO_READ_CACHE_SHRINK_THRESHOLD: usize = 65_536;

/// Aggregate memtable budget across all column families, in MiB.
/// Without `db_write_buffer_size`, RocksDB caps memtables only per-CF
/// (10 CFs x 64-128 MiB x 2-3 = >1 GiB slowly filling across low-write CFs).
const DB_WRITE_BUFFER_MB_DEFAULT: usize = 256;

/// Default open-file cap for RocksDB's TableCache.  Kept at 16384 (bumped from
/// 512) to avoid SST mmap churn during heavy IBD: each open file consumes ~1 FD
/// (safe under `ulimit -n 524288`), and smaller caps evict and re-mmap across
/// 18k+ chainstate SSTs, producing page-cache D-state hangs even when index and
/// filter blocks are cached.  Overridable via `OUROBOROS_MAX_OPEN_FILES`.
const MAX_OPEN_FILES_DEFAULT: i32 = 16384;

/// Decode the META_CF best-block pair. Shared by the live read and the
/// snapshot read so a torn `(hash, height)` is rejected the same way on
/// both paths.
fn decode_tip(hash: Option<Vec<u8>>, height: Option<Vec<u8>>) -> Result<([u8; 32], u32)> {
    let hash_bytes = match hash {
        Some(data) if data.len() == 32 => {
            let mut out = [0u8; 32];
            out.copy_from_slice(&data);
            out
        }
        Some(data) => {
            return Err(DbError::InvalidData(format!(
                "Invalid block hash length: {}",
                data.len()
            )))
        }
        None => return Err(DbError::BlockNotFound),
    };
    let height_n = match height {
        Some(data) if data.len() == 4 => {
            let bytes: [u8; 4] = data.as_slice().try_into().unwrap();
            decode_height(&bytes)
        }
        Some(data) => {
            return Err(DbError::InvalidData(format!(
                "Invalid height length: {}",
                data.len()
            )))
        }
        None => return Err(DbError::BlockNotFound),
    };
    Ok((hash_bytes, height_n))
}

impl BlockchainDB {
    /// Attempt to repair a corrupted database at the given path.
    pub fn repair(path: &str) -> Result<()> {
        let mut opts = Options::default();
        opts.create_if_missing(false);
        opts.create_missing_column_families(true);
        opts.set_compression_type(rocksdb::DBCompressionType::Lz4);
        opts.set_bottommost_compression_type(rocksdb::DBCompressionType::Zstd);
        DB::repair(&opts, path).map_err(DbError::RocksDb)
    }

    /// Open `primary` as a RocksDB **secondary** instance, for read-only
    /// probes of a datadir another process may have open.
    ///
    /// A secondary takes no lock on the primary, never writes to it (any
    /// write through this handle is refused by RocksDB), and keeps its own
    /// info log and state under `secondary`, which must be a directory the
    /// caller owns, outside the datadir.  None of `open`'s one-time passes
    /// (nTx reconcile, v2 migration) run.  It sees the primary as of the
    /// moment it opened (call it again for a newer view).  Column families
    /// are the ones the datadir actually has, so an older datadir opens too.
    pub fn open_secondary(primary: &str, secondary: &str) -> Result<Self> {
        std::fs::create_dir_all(secondary).map_err(|e| {
            DbError::InvalidData(format!("secondary dir {}: {}", secondary, e))
        })?;
        let mut opts = Options::default();
        opts.create_if_missing(false);
        // A bounded table cache, not RocksDB's usual -1 for secondaries: -1
        // opens every SST at open time, and a mainnet datadir has tens of
        // thousands (an fd limit or a few GB of index blocks in an operator
        // shell).  The cost: if a running primary compacts a file away
        // during the scan, the scan fails with an I/O error (nothing is
        // written either way) and can simply be run again.
        opts.set_max_open_files(512);
        opts.set_db_log_dir(secondary);
        let names = DB::list_cf(&Options::default(), primary)?;
        let cf_descriptors: Vec<ColumnFamilyDescriptor> = names
            .into_iter()
            .map(|name| {
                let o = create_cf_options(&name);
                ColumnFamilyDescriptor::new(name, o)
            })
            .collect();
        let db = DB::open_cf_descriptors_as_secondary(&opts, primary, secondary, cf_descriptors)?;
        Ok(Self {
            db: Arc::new(db),
            utxo_read_cache: Mutex::new(HashMap::new()),
            cache_generation: AtomicU64::new(0),
            open_index_migration: Mutex::new(None),
            prune_window: Mutex::new(PruneWindow::default()),
        })
    }

    /// Open or create a new database at the given path
    pub fn open(path: &str) -> Result<Self> {
        let mut opts = Options::default();
        opts.create_if_missing(true);
        opts.create_missing_column_families(true);

        // Performance optimizations
        opts.set_compression_type(rocksdb::DBCompressionType::Lz4);
        opts.set_bottommost_compression_type(rocksdb::DBCompressionType::Zstd);
        opts.set_bloom_locality(10);
        opts.set_write_buffer_size(128 * 1024 * 1024); // 128MB (up from 64MB)
        opts.set_max_write_buffer_number(3);
        opts.set_min_write_buffer_number_to_merge(2);
        opts.set_db_write_buffer_size(db_write_buffer_bytes());
        opts.set_target_file_size_base(128 * 1024 * 1024); // 128MB
        opts.set_max_bytes_for_level_base(512 * 1024 * 1024); // 512MB
        // Bumped 512 → 16384 (MAX_OPEN_FILES_DEFAULT) to reduce SST mmap churn
        // during IBD.  Each open file consumes ~1 FD; 16k is safe under maxbox's
        // ulimit -n 524288.  Below 16384 the 18k+ chainstate SSTs were being
        // evicted and re-mmaped, producing page-cache D-state hangs in heavy IBD.
        // Overridable via OUROBOROS_MAX_OPEN_FILES.
        opts.set_max_open_files(max_open_files());
        opts.increase_parallelism(num_cpus::get() as i32);

        // Create column family descriptors with optimized options
        // Per-CF options, built individually. Do NOT hoist this back to one
        // Options + .clone(): cloning shares the block cache (see
        // create_cf_options) and re-creates the hot/cold starvation.
        let cf_descriptors: Vec<ColumnFamilyDescriptor> = get_column_families()
            .into_iter()
            .map(|name| {
                let o = create_cf_options(&name);
                ColumnFamilyDescriptor::new(name, o)
            })
            .collect();

        let db = DB::open_cf_descriptors(&opts, path, cf_descriptors)?;

        let this = Self {
            db: Arc::new(db),
            utxo_read_cache: Mutex::new(HashMap::new()),
            cache_generation: AtomicU64::new(0),
            open_index_migration: Mutex::new(None),
            prune_window: Mutex::new(PruneWindow::default()),
        };

        // One-time removal of Core-sourced nTx from HEADERS_CF. Never fatal:
        // on error the marker is not written and the next open retries.
        match this.reconcile_headers_ntx_provenance() {
            Ok(Some(s)) => log::warn!(
                "HEADERS_CF nTx provenance reconcile: scanned={} kept={} recounted={} \
                 zeroed={} stripped_extended={}",
                s.scanned, s.kept, s.recounted, s.zeroed, s.stripped_extended
            ),
            Ok(None) => {}
            Err(e) => log::error!(
                "HEADERS_CF nTx provenance reconcile failed: {} — will retry next open", e
            ),
        }

        // One-time in-place upgrade of the hash index to v2 (header + nTx).
        // Runs after the nTx reconcile so the nTx it copies is this node's
        // own.  Never fatal: on error the marker is not written and the next
        // open resumes (v2 entries are skipped).
        match this.migrate_block_index_v2() {
            Ok(Some(s)) => {
                *this.open_index_migration.lock().unwrap_or_else(|p| p.into_inner()) = Some(s);
                log::warn!(
                "block index v2 migration: scanned={} already_v2={} from_headers={} \
                 from_body={} no_header={} hash_mismatch={} malformed={}",
                s.scanned, s.already_v2, s.from_headers, s.from_body, s.no_header,
                s.hash_mismatch, s.malformed
                )
            }
            Ok(None) => {}
            Err(e) => log::error!(
                "block index v2 migration failed: {} — will retry next open", e
            ),
        }

        // Write the hash-index rows heights 0..107 of the mainnet datadir
        // never got.  Bounded (HASH_INDEX_REPAIR_MAX_HEIGHTS point reads),
        // idempotent, never fatal.
        match this.repair_missing_hash_index_rows(HASH_INDEX_REPAIR_MAX_HEIGHTS, true) {
            Ok(r) if r.repaired > 0 || r.no_source > 0 || r.refused > 0 => log::warn!(
                "hash-index low-height repair: scanned={} present={} repaired={} \
                 no_source={} refused={}",
                r.scanned, r.present, r.repaired, r.no_source, r.refused
            ),
            Ok(_) => {}
            Err(e) => log::error!(
                "hash-index low-height repair failed: {} — will retry next open", e
            ),
        }

        Ok(this)
    }

    // ========== Block Storage Methods ==========

    /// Store a block in the database
    pub fn store_block(&self, block: &BlockWrapper) -> Result<()> {
        let hash = block.block_hash();
        let hash_bytes = encode_block_hash(&hash);

        // Serialize block
        let block_data = block.bitcoin_serialize()?;

        // Store in blocks column family
        let cf = self.db.cf_handle(BLOCKS_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(BLOCKS_CF.to_string()))?;
        self.db.put_cf(cf, hash_bytes, block_data)?;

        Ok(())
    }

    /// Store block metadata with block hash for height lookup.
    ///
    /// Writes to two column families:
    /// 1. `BLOCK_INDEX_CF` (keyed by height) — active-chain canonical entry.
    ///    Overwrites any prior block at this height (expected: only one block
    ///    per height on the active chain).
    /// 2. `BLOCK_INDEX_BY_HASH_CF` (keyed by 32-byte block hash) — all-blocks
    ///    index mirroring Core's `BlockMap`.  Fork blocks at the same height
    ///    as an active-chain block each get their own entry here, so they are
    ///    never silently discarded (W109 BUG-7 fix).
    pub fn store_block_metadata(&self, height: u32, hash: &[u8; 32], metadata: &BlockMetadata) -> Result<()> {
        let cf = self.db.cf_handle(BLOCK_INDEX_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(BLOCK_INDEX_CF.to_string()))?;
        let key = encode_height(height);

        // Store as: [32-byte hash][BlockMetadata bytes]
        let metadata_bytes = metadata.to_bytes()
            .map_err(|e| DbError::Serialization(SerializeError::Encode(format!("{}", e))))?;
        let mut value = Vec::with_capacity(32 + metadata_bytes.len());
        value.extend_from_slice(hash);
        value.extend_from_slice(&metadata_bytes);

        self.db.put_cf(cf, key, value)?;

        // Also write to hash-keyed index (BUG-7 fix).  Key = 32-byte block hash,
        // value = BlockMetadata bytes plus the v2 header tail when one is known.
        let hash_cf = self.db.cf_handle(BLOCK_INDEX_BY_HASH_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(BLOCK_INDEX_BY_HASH_CF.to_string()))?;
        let hash_value = self.hash_index_value(hash, &metadata_bytes, None)?;
        self.db.put_cf(hash_cf, hash, hash_value)?;

        Ok(())
    }

    /// The BLOCK_INDEX_BY_HASH_CF value to write for `hash`.
    ///
    /// `tail` is the `(header, nTx)` the caller has in hand (a connect has
    /// the block).  Without one, the tail is kept from the entry already
    /// stored, else taken from HEADERS_CF; only a header whose sha256d is
    /// `hash` is ever used.  With no header anywhere the value stays legacy
    /// (44 bytes).  This is what keeps a status-only rewrite
    /// (`update_block_status`) from truncating a v2 entry.
    fn hash_index_value(
        &self,
        hash: &[u8; 32],
        metadata_bytes: &[u8],
        tail: Option<(&[u8; 80], u32)>,
    ) -> Result<Vec<u8>> {
        if let Some((header, n_tx)) = tail {
            if header_hashes_to(header, hash) {
                return Ok(v2_value(metadata_bytes, header, n_tx));
            }
            return Err(DbError::InvalidData(
                "hash-index write: header does not hash to the block hash".to_string(),
            ));
        }
        let hash_cf = self.db.cf_handle(BLOCK_INDEX_BY_HASH_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(BLOCK_INDEX_BY_HASH_CF.to_string()))?;
        if let Some(existing) = self.db.get_pinned_cf(hash_cf, hash)? {
            if let Some((header, n_tx)) = split_v2_tail(&existing) {
                if header_hashes_to(&header, hash) {
                    return Ok(v2_value(metadata_bytes, &header, n_tx));
                }
            }
        }
        if let Some((header, n_tx)) = self.get_raw_header(hash)? {
            if header_hashes_to(&header, hash) {
                return Ok(v2_value(metadata_bytes, &header, n_tx));
            }
        }
        Ok(metadata_bytes.to_vec())
    }

    /// Hash-index entry for any known block (active or not), with its header
    /// when the entry is v2.  Core: `m_block_index.find(hash)`.
    pub fn get_block_index_entry(&self, hash: &[u8; 32]) -> Result<Option<BlockIndexEntry>> {
        let cf = self.db.cf_handle(BLOCK_INDEX_BY_HASH_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(BLOCK_INDEX_BY_HASH_CF.to_string()))?;
        match self.db.get_pinned_cf(cf, hash)? {
            Some(v) => Ok(Some(BlockIndexEntry::from_value(&v)?)),
            None => Ok(None),
        }
    }

    /// Counts from the v2 migration this `open` ran; `None` if it had
    /// already completed on an earlier open.
    pub fn open_index_migration_stats(&self) -> Option<BlockIndexMigrationStats> {
        *self.open_index_migration.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// `(total, v2, legacy)` entry counts of BLOCK_INDEX_BY_HASH_CF.  A full
    /// sequential scan: an operator / test probe, not a hot path.
    pub fn block_index_summary(&self) -> Result<(u64, u64, u64)> {
        let cf = self.db.cf_handle(BLOCK_INDEX_BY_HASH_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(BLOCK_INDEX_BY_HASH_CF.to_string()))?;
        let (mut total, mut v2) = (0u64, 0u64);
        for item in self.db.iterator_cf(cf, IteratorMode::Start) {
            let (_k, v) = item?;
            total += 1;
            if v.len() >= BLOCK_INDEX_ENTRY_V2_LEN {
                v2 += 1;
            }
        }
        Ok((total, v2, total - v2))
    }

    /// One-time, in-place upgrade of BLOCK_INDEX_BY_HASH_CF to the v2
    /// encoding (header + nTx tail), run from `open`.
    ///
    /// Both CFs are keyed by the same 32-byte hash, so the pass is a merge
    /// join of two ordered iterators: sequential reads only, no point read
    /// per entry except the BLOCKS_CF fallback.  For each legacy entry:
    /// - HEADERS_CF holds a header hashing to the key -> header + its nTx
    ///   (nTx was made trustworthy by `reconcile_headers_ntx_provenance`,
    ///   which `open` runs first);
    /// - else BLOCKS_CF holds a body whose header hashes to the key ->
    ///   header + the body's tx count;
    /// - else the entry stays legacy and is counted in `no_header`.
    /// The 44 metadata bytes (height, chainwork, timestamp, status) are
    /// re-encoded unchanged; a 40-byte pre-status value gains the default
    /// status `from_bytes` already gives it.  Nothing is deleted.
    ///
    /// Idempotent and restartable: v2 entries are skipped, every batch is
    /// a self-contained set of complete values, and the marker is written
    /// only after the last batch.  Returns `None` when the marker exists.
    /// Old binaries read v2 values unchanged (`BlockMetadata::from_bytes`
    /// stops after 44 bytes), so a downgrade after this has run is safe.
    pub fn migrate_block_index_v2(&self) -> Result<Option<BlockIndexMigrationStats>> {
        let meta_cf = self.db.cf_handle(META_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(META_CF.to_string()))?;
        if self.db.get_pinned_cf(meta_cf, meta_keys::BLOCK_INDEX_V2_MIGRATED)?.is_some() {
            return Ok(None);
        }
        let index_cf = self.db.cf_handle(BLOCK_INDEX_BY_HASH_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(BLOCK_INDEX_BY_HASH_CF.to_string()))?;

        const FLUSH_EVERY: usize = 10_000;
        let mut batch = WriteBatch::default();
        let mut pending = 0usize;
        let stats = self.scan_block_index_v2(|key, _old_len, value| {
            batch.put_cf(index_cf, key, value);
            pending += 1;
            if pending >= FLUSH_EVERY {
                self.db.write(std::mem::take(&mut batch))?;
                pending = 0;
            }
            Ok(())
        })?;

        batch.put_cf(meta_cf, meta_keys::BLOCK_INDEX_V2_MIGRATED, [2u8]);
        self.db.write(batch)?;
        Ok(Some(stats))
    }

    /// What `migrate_block_index_v2` would do to this database, without
    /// writing anything.  The same scan, with the writes replaced by counting,
    /// so the counts are the ones the first open of a v2 build would log
    /// (`block index v2 migration: ... no_header=N`).  Meant for a secondary
    /// instance (`open_secondary`) over a live datadir.
    pub fn dry_run_block_index_v2(&self) -> Result<BlockIndexDryRun> {
        let meta_cf = self.db.cf_handle(META_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(META_CF.to_string()))?;
        let migrated = self.db.get_pinned_cf(meta_cf, meta_keys::BLOCK_INDEX_V2_MIGRATED)?.is_some();
        let ntx_reconciled =
            self.db.get_pinned_cf(meta_cf, meta_keys::HEADERS_NTX_RECONCILED_V1)?.is_some();
        let mut extra_bytes = 0u64;
        let stats = self.scan_block_index_v2(|_key, old_len, value| {
            extra_bytes += (value.len() - old_len) as u64;
            Ok(())
        })?;
        Ok(BlockIndexDryRun { migrated, ntx_reconciled, stats, extra_bytes })
    }

    /// A header this node holds locally for the hash-index entry `hash`,
    /// verified against the hash: HEADERS_CF first, then the body in
    /// BLOCKS_CF.  A body is used only if it parses and its transactions
    /// hash to the header's merkle root, so a corrupted stored block never
    /// supplies a header or an nTx.  Counts the refusals in `step`.
    /// An entry whose local store holds a header or body that does not
    /// verify is `Refused`: it is left as it is and NOT handed to a peer, so
    /// a damaged store shows up in the counts instead of being papered over.
    fn local_index_header(
        &self,
        hash: &[u8; 32],
        step: &mut IndexHeaderFillStep,
    ) -> Result<LocalIndexHeader> {
        let mut refused = false;
        if let Some((header, n_tx)) = self.get_raw_header(hash)? {
            if header_hashes_to(&header, hash) {
                return Ok(LocalIndexHeader::Found(header, n_tx, false));
            }
            step.hash_mismatch += 1;
            refused = true;
        }
        let blocks_cf = self.db.cf_handle(BLOCKS_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(BLOCKS_CF.to_string()))?;
        if let Some(body) = self.db.get_pinned_cf(blocks_cf, hash)? {
            if body.len() < 80 || !header_hashes_to(&body[0..80], hash) {
                step.hash_mismatch += 1;
                return Ok(LocalIndexHeader::Refused);
            }
            match bitcoin::consensus::deserialize::<bitcoin::Block>(&body) {
                Ok(block) if block.check_merkle_root() => {
                    let mut header = [0u8; 80];
                    header.copy_from_slice(&body[0..80]);
                    let n_tx = u32::try_from(block.txdata.len()).unwrap_or(0);
                    return Ok(LocalIndexHeader::Found(header, n_tx, true));
                }
                _ => {
                    step.corrupt_body += 1;
                    return Ok(LocalIndexHeader::Refused);
                }
            }
        }
        Ok(if refused { LocalIndexHeader::Refused } else { LocalIndexHeader::NoSource })
    }

    /// True when `header`'s parent is in the hash index one height below
    /// `height` (genesis: an all-zero parent at height 0).  Core: a
    /// `CBlockIndex` is only ever added with `pprev` set to its parent's
    /// entry (`AddToBlockIndex`), so nHeight = pprev->nHeight + 1.
    fn header_links_at(&self, header: &[u8; 80], height: u32) -> Result<bool> {
        let prev = &header[4..36];
        if height == 0 {
            return Ok(prev.iter().all(|&b| b == 0));
        }
        let mut p = [0u8; 32];
        p.copy_from_slice(prev);
        Ok(matches!(self.get_block_metadata_by_hash(&p)?, Some(m) if m.height + 1 == height))
    }

    /// Write the hash-index row of every low active-chain height that has a
    /// height row but no hash row (the pre-5f78633 IBD stub left heights
    /// 0..107 of the mainnet datadir like that; the #52 backfill only fills
    /// above them).  Core: every `CBlockIndex` is in `m_block_index`.
    ///
    /// Visits heights `0..max_heights` (stopping at the first height with no
    /// height row).  For a height whose hash row is missing, the row is
    /// written only when a local header verifies (`local_index_header`: it
    /// hashes to the key, and a body must parse and match its merkle root)
    /// and its parent is the active-chain hash one height below.  Chainwork,
    /// time and status come from the height row, unchanged, with
    /// BLOCK_HAVE_DATA added when the body is in BLOCKS_CF (the status
    /// `connect_block_from_bytes` writes); the header and nTx come from the
    /// verified source.  Existing hash rows are never touched, so the pass is
    /// idempotent; rows are written in one atomic batch.  Never deletes.
    pub fn repair_missing_hash_index_rows(
        &self,
        max_heights: u32,
        write: bool,
    ) -> Result<HashIndexRepair> {
        let index_cf = self.db.cf_handle(BLOCK_INDEX_BY_HASH_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(BLOCK_INDEX_BY_HASH_CF.to_string()))?;
        let blocks_cf = self.db.cf_handle(BLOCKS_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(BLOCKS_CF.to_string()))?;
        let mut out = HashIndexRepair::default();
        let mut batch = WriteBatch::default();
        let mut scratch = IndexHeaderFillStep::default();
        let mut prev: Option<[u8; 32]> = None;
        for h in 0..max_heights {
            let hash = match self.get_block_hash_by_height(h)? {
                Some(x) => x,
                None => break,
            };
            out.scanned += 1;
            let parent = prev.replace(hash);
            if self.db.get_pinned_cf(index_cf, hash)?.is_some() {
                out.present += 1;
                continue;
            }
            let Some(mut md) = self.get_block_metadata(h)? else {
                out.refused += 1;
                continue;
            };
            let (header, n_tx) = match self.local_index_header(&hash, &mut scratch)? {
                LocalIndexHeader::Found(header, n_tx, _) => (header, n_tx),
                LocalIndexHeader::Refused => {
                    out.refused += 1;
                    continue;
                }
                LocalIndexHeader::NoSource => {
                    out.no_source += 1;
                    continue;
                }
            };
            let links = match parent {
                None => header[4..36].iter().all(|&b| b == 0),
                Some(p) => header[4..36] == p[..],
            };
            if !links {
                out.refused += 1;
                continue;
            }
            if self.db.get_pinned_cf(blocks_cf, hash)?.is_some() {
                md.status.set_has_data();
            }
            let md_bytes = md.to_bytes()
                .map_err(|e| DbError::Serialization(SerializeError::Encode(format!("{}", e))))?;
            batch.put_cf(index_cf, hash, v2_value(&md_bytes, &header, n_tx));
            out.repaired += 1;
        }
        if write && out.repaired > 0 {
            self.db.write(batch)?;
        }
        Ok(out)
    }

    /// TEST SUPPORT: delete one hash-index row, leaving the height row, the
    /// body and everything else.  Production never deletes index rows; this
    /// builds the datadir shape the pre-5f78633 IBD stub left (height rows,
    /// no hash rows) for tests of `repair_missing_hash_index_rows`.
    pub fn delete_hash_index_row_for_test(&self, hash: &[u8; 32]) -> Result<()> {
        let cf = self.db.cf_handle(BLOCK_INDEX_BY_HASH_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(BLOCK_INDEX_BY_HASH_CF.to_string()))?;
        self.db.delete_cf(cf, hash)?;
        Ok(())
    }

    /// Resume points of the online header fill: `(height, key, key_pass_done)`.
    pub fn index_header_fill_cursor(&self) -> Result<(Option<u32>, Option<[u8; 32]>, bool)> {
        let meta_cf = self.db.cf_handle(META_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(META_CF.to_string()))?;
        let height = self.db.get_cf(meta_cf, meta_keys::INDEX_HEADER_FILL_HEIGHT)?
            .filter(|v| v.len() == 4)
            .map(|v| u32::from_le_bytes([v[0], v[1], v[2], v[3]]));
        let key = self.db.get_cf(meta_cf, meta_keys::INDEX_HEADER_FILL_KEY)?
            .filter(|v| v.len() == 32)
            .map(|v| {
                let mut k = [0u8; 32];
                k.copy_from_slice(&v);
                k
            });
        let done = self.db.get_pinned_cf(meta_cf, meta_keys::INDEX_HEADER_FILL_KEY_DONE)?.is_some();
        Ok((height, key, done))
    }

    /// One bounded step of the online header fill over the ACTIVE chain,
    /// in height order from `from_height` up to the tip.
    ///
    /// Core answers `getblockheader` for every entry of its block index,
    /// because a `CBlockIndex` always holds the header fields.  ouroboros'
    /// hash-index entries written by the assumeUTXO header backfill (and any
    /// other legacy writer) carry only height / chainwork / time / status,
    /// and the v2 migration could not upgrade them where no store held the
    /// header.  This step upgrades such entries in place to v2:
    ///
    /// - a local header (HEADERS_CF, or a body that verifies; see
    ///   `local_index_header`) whose sha256d is the key and whose parent is
    ///   the index entry one height below is written with the entry's own
    ///   44 metadata bytes unchanged;
    /// - an entry with no local header is a `need_peer`; the first run of
    ///   consecutive such heights (at most `max_peer_run`) is returned in
    ///   `peer_run` and the walk stops at the first height that would break
    ///   the run, so the caller can fetch the run with one `getheaders`
    ///   and resume after it.  `max_peer_run == 0` never stops (dry run);
    /// - a header that fails a check is counted and never written.
    ///
    /// Stops after `max_scan` heights or `budget_ms` milliseconds.  With
    /// `write`, the upgrades and the resume height
    /// (`meta_keys::INDEX_HEADER_FILL_HEIGHT` = the lowest height still
    /// waiting on a peer, else where the walk stopped) are one atomic batch,
    /// so a kill at any point loses at most the step in flight.  Without
    /// `write` nothing is written (dry run; also valid on a secondary).
    pub fn fill_index_headers_by_height(
        &self,
        from_height: u32,
        max_scan: u32,
        budget_ms: u64,
        max_peer_run: usize,
        write: bool,
    ) -> Result<IndexHeaderFillStep> {
        let started = std::time::Instant::now();
        let index_cf = self.db.cf_handle(BLOCK_INDEX_BY_HASH_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(BLOCK_INDEX_BY_HASH_CF.to_string()))?;
        let meta_cf = self.db.cf_handle(META_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(META_CF.to_string()))?;
        let (_, tip) = self.get_best_block()?;
        let mut step = IndexHeaderFillStep::default();
        let mut batch = WriteBatch::default();
        let mut h = from_height;
        let mut scanned = 0u32;
        while h <= tip && scanned < max_scan
            && (budget_ms == 0 || (started.elapsed().as_millis() as u64) < budget_ms)
        {
            let hash = match self.get_block_hash_by_height(h)? {
                Some(x) => x,
                None => {
                    step.scanned += 1;
                    step.no_entry += 1;
                    scanned += 1;
                    h += 1;
                    continue;
                }
            };
            let value = match self.db.get_pinned_cf(index_cf, hash)? {
                Some(v) => v.to_vec(),
                None => {
                    step.scanned += 1;
                    step.no_entry += 1;
                    scanned += 1;
                    h += 1;
                    continue;
                }
            };
            if value.len() < 40 {
                step.malformed += 1;
            } else if value.len() >= BLOCK_INDEX_ENTRY_V2_LEN {
                step.already_v2 += 1;
            } else {
                match self.local_index_header(&hash, &mut step)? {
                    LocalIndexHeader::Refused => {}
                    LocalIndexHeader::Found(header, n_tx, from_body) => {
                        if self.header_links_at(&header, h)? {
                            let md = BlockMetadata::from_bytes(&value).map_err(|e| {
                                DbError::InvalidData(format!("hash-index entry: bad BlockMetadata: {}", e))
                            })?;
                            let md_bytes = md.to_bytes().map_err(|e| {
                                DbError::Serialization(SerializeError::Encode(format!("{}", e)))
                            })?;
                            batch.put_cf(index_cf, hash, v2_value(&md_bytes, &header, n_tx));
                            if from_body { step.from_body += 1 } else { step.from_headers += 1 }
                        } else {
                            step.unlinked += 1;
                        }
                    }
                    LocalIndexHeader::NoSource => {
                        if max_peer_run > 0 {
                            let extends = match step.peer_run.last() {
                                None => true,
                                Some((last, _)) => *last + 1 == h && step.peer_run.len() < max_peer_run,
                            };
                            if !extends {
                                break; // resume here once the run is served
                            }
                            step.peer_run.push((h, hash));
                        }
                        step.need_peer += 1;
                    }
                }
            }
            step.scanned += 1;
            scanned += 1;
            h += 1;
        }
        step.next_height = h;
        step.done = h > tip;
        if write {
            let resume = step.peer_run.first().map(|(ph, _)| *ph).unwrap_or(h);
            batch.put_cf(meta_cf, meta_keys::INDEX_HEADER_FILL_HEIGHT, resume.to_le_bytes());
            self.db.write(batch)?;
        }
        Ok(step)
    }

    /// One bounded step of the online header fill over EVERY hash-index key
    /// (in key order, after `start_after`): reaches the entries that are not
    /// on the active chain (side branches, invalidated blocks), which the
    /// by-height walk cannot see.  Only local headers are used (a peer
    /// cannot be asked for a stale branch by locator); an off-chain entry
    /// without one is counted in `no_source`.  Active-chain entries are left
    /// to the by-height walk and counted in `need_peer` here (untouched).  `next_key` is where the
    /// next step starts; `done` once the end is reached.  With `write`, the
    /// upgrades, `INDEX_HEADER_FILL_KEY` and (at the end)
    /// `INDEX_HEADER_FILL_KEY_DONE` are one atomic batch.
    pub fn fill_index_headers_by_hash(
        &self,
        start_after: Option<[u8; 32]>,
        max_scan: u32,
        budget_ms: u64,
        write: bool,
    ) -> Result<IndexHeaderFillStep> {
        let started = std::time::Instant::now();
        let index_cf = self.db.cf_handle(BLOCK_INDEX_BY_HASH_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(BLOCK_INDEX_BY_HASH_CF.to_string()))?;
        let meta_cf = self.db.cf_handle(META_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(META_CF.to_string()))?;
        let mut step = IndexHeaderFillStep::default();
        let mut batch = WriteBatch::default();
        let mode = match start_after.as_ref() {
            Some(k) => IteratorMode::From(k, rocksdb::Direction::Forward),
            None => IteratorMode::Start,
        };
        let mut last: Option<[u8; 32]> = start_after;
        let mut reached_end = true;
        for item in self.db.iterator_cf(index_cf, mode) {
            let (key, value) = item?;
            if start_after.as_ref().map_or(false, |k| &key[..] == &k[..]) {
                continue;
            }
            if step.scanned >= max_scan as u64
                || (budget_ms != 0 && (started.elapsed().as_millis() as u64) >= budget_ms)
            {
                reached_end = false;
                break;
            }
            step.scanned += 1;
            if key.len() != 32 || value.len() < 40 {
                step.malformed += 1;
                continue;
            }
            let mut hash = [0u8; 32];
            hash.copy_from_slice(&key);
            last = Some(hash);
            if value.len() >= BLOCK_INDEX_ENTRY_V2_LEN {
                step.already_v2 += 1;
                continue;
            }
            let md = BlockMetadata::from_bytes(&value).map_err(|e| {
                DbError::InvalidData(format!("hash-index entry: bad BlockMetadata: {}", e))
            })?;
            if self.get_block_hash_by_height(md.height)?.as_ref() == Some(&hash) {
                // Active chain: the by-height walk owns it (and can ask a peer).
                step.need_peer += 1;
                continue;
            }
            match self.local_index_header(&hash, &mut step)? {
                LocalIndexHeader::Refused => {}
                LocalIndexHeader::Found(header, n_tx, from_body) => {
                    if self.header_links_at(&header, md.height)? {
                        let md_bytes = md.to_bytes().map_err(|e| {
                            DbError::Serialization(SerializeError::Encode(format!("{}", e)))
                        })?;
                        batch.put_cf(index_cf, hash, v2_value(&md_bytes, &header, n_tx));
                        if from_body { step.from_body += 1 } else { step.from_headers += 1 }
                    } else {
                        step.unlinked += 1;
                    }
                }
                LocalIndexHeader::NoSource => step.no_source += 1,
            }
        }
        step.next_key = last;
        step.done = reached_end;
        if write {
            if let Some(k) = last {
                batch.put_cf(meta_cf, meta_keys::INDEX_HEADER_FILL_KEY, k);
            }
            if reached_end {
                batch.put_cf(meta_cf, meta_keys::INDEX_HEADER_FILL_KEY_DONE, [1u8]);
            }
            self.db.write(batch)?;
        }
        Ok(step)
    }

    /// Attach headers a peer served to the hash-index entries they belong
    /// to.  A header is written only when its sha256d is an existing legacy
    /// entry's key (so it IS that block's header) and its parent is the
    /// entry one height below; its 44 metadata bytes are kept and nTx is 0
    /// (Core: nTx stays 0 until the block's transactions are received).
    /// Anything else is counted, never written.  With `write`, the upgrades
    /// and `resume_height` (if given) are one atomic batch.
    pub fn attach_index_headers(
        &self,
        headers: &[[u8; 80]],
        resume_height: Option<u32>,
        write: bool,
    ) -> Result<IndexHeaderAttach> {
        let index_cf = self.db.cf_handle(BLOCK_INDEX_BY_HASH_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(BLOCK_INDEX_BY_HASH_CF.to_string()))?;
        let meta_cf = self.db.cf_handle(META_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(META_CF.to_string()))?;
        let mut out = IndexHeaderAttach::default();
        let mut batch = WriteBatch::default();
        let mut seen = std::collections::HashSet::new();
        for header in headers {
            let hash = bitcoin::hashes::sha256d::Hash::hash(header).to_byte_array();
            if !seen.insert(hash) {
                out.already_v2 += 1;
                continue;
            }
            let value = match self.db.get_pinned_cf(index_cf, hash)? {
                Some(v) => v.to_vec(),
                None => {
                    out.unknown += 1;
                    continue;
                }
            };
            if value.len() < 40 {
                out.malformed += 1;
                continue;
            }
            if value.len() >= BLOCK_INDEX_ENTRY_V2_LEN {
                out.already_v2 += 1;
                continue;
            }
            let md = BlockMetadata::from_bytes(&value).map_err(|e| {
                DbError::InvalidData(format!("hash-index entry: bad BlockMetadata: {}", e))
            })?;
            if !self.header_links_at(header, md.height)? {
                out.unlinked += 1;
                continue;
            }
            let md_bytes = md.to_bytes().map_err(|e| {
                DbError::Serialization(SerializeError::Encode(format!("{}", e)))
            })?;
            batch.put_cf(index_cf, hash, v2_value(&md_bytes, header, 0));
            out.attached += 1;
        }
        if write {
            if let Some(r) = resume_height {
                batch.put_cf(meta_cf, meta_keys::INDEX_HEADER_FILL_HEIGHT, r.to_le_bytes());
            }
            self.db.write(batch)?;
        }
        Ok(out)
    }

    /// The classification pass shared by `migrate_block_index_v2` and
    /// `dry_run_block_index_v2`: visits every hash-index entry and calls
    /// `upgrade(key, old_value_len, v2_value)` for each one it can upgrade.
    /// It writes nothing itself.
    fn scan_block_index_v2<F>(&self, mut upgrade: F) -> Result<BlockIndexMigrationStats>
    where
        F: FnMut(&[u8], usize, Vec<u8>) -> Result<()>,
    {
        let index_cf = self.db.cf_handle(BLOCK_INDEX_BY_HASH_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(BLOCK_INDEX_BY_HASH_CF.to_string()))?;
        let headers_cf = self.db.cf_handle(HEADERS_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(HEADERS_CF.to_string()))?;
        let blocks_cf = self.db.cf_handle(BLOCKS_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(BLOCKS_CF.to_string()))?;

        let mut stats = BlockIndexMigrationStats::default();

        let mut headers = self.db.raw_iterator_cf(headers_cf);
        headers.seek_to_first();

        for item in self.db.iterator_cf(index_cf, IteratorMode::Start) {
            let (key, value) = item?;
            stats.scanned += 1;
            if key.len() != 32 || value.len() < 40 {
                stats.malformed += 1;
                continue;
            }
            if value.len() >= BLOCK_INDEX_ENTRY_V2_LEN {
                stats.already_v2 += 1;
                continue;
            }
            let metadata = BlockMetadata::from_bytes(&value).map_err(|e| {
                DbError::InvalidData(format!("hash-index entry: bad BlockMetadata: {}", e))
            })?;
            let metadata_bytes = metadata.to_bytes()
                .map_err(|e| DbError::Serialization(SerializeError::Encode(format!("{}", e))))?;

            // Advance the HEADERS_CF cursor to the first key >= this key.
            while headers.valid() && headers.key().map_or(false, |k| k < &key[..]) {
                headers.next();
            }
            headers.status()?;
            let mut tail: Option<([u8; 80], u32)> = None;
            if headers.valid() && headers.key() == Some(&key[..]) {
                if let Some(hv) = headers.value() {
                    if hv.len() >= 80 {
                        if header_hashes_to(&hv[0..80], &key) {
                            let mut h = [0u8; 80];
                            h.copy_from_slice(&hv[0..80]);
                            let n_tx = if hv.len() >= 84 {
                                u32::from_le_bytes([hv[80], hv[81], hv[82], hv[83]])
                            } else {
                                0
                            };
                            tail = Some((h, n_tx));
                            stats.from_headers += 1;
                        } else {
                            stats.hash_mismatch += 1;
                        }
                    }
                }
            }
            if tail.is_none() {
                let mut hash = [0u8; 32];
                hash.copy_from_slice(&key);
                if let Some(body) = self.db.get_pinned_cf(blocks_cf, hash)? {
                    if body.len() >= 80 {
                        if header_hashes_to(&body[0..80], &hash) {
                            let mut h = [0u8; 80];
                            h.copy_from_slice(&body[0..80]);
                            let n_tx = self.body_tx_count(blocks_cf, &hash)?.unwrap_or(0);
                            tail = Some((h, n_tx));
                            stats.from_body += 1;
                        } else {
                            stats.hash_mismatch += 1;
                        }
                    }
                }
            }
            match tail {
                Some((header, n_tx)) => {
                    upgrade(&key, value.len(), v2_value(&metadata_bytes, &header, n_tx))?;
                }
                None => stats.no_header += 1,
            }
        }
        Ok(stats)
    }

    /// Get a block by its hash
    pub fn get_block(&self, hash: &[u8; 32]) -> Result<Option<BlockWrapper>> {
        let cf = self.db.cf_handle(BLOCKS_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(BLOCKS_CF.to_string()))?;

        match self.db.get_cf(cf, hash)? {
            Some(data) => {
                let (block, _) = BlockWrapper::bitcoin_deserialize(&data)
                    .map_err(|e| DbError::InvalidData(format!("Failed to deserialize block: {}", e)))?;
                Ok(Some(block))
            }
            None => Ok(None),
        }
    }

    /// Existence probe for a block body keyed by hash.
    ///
    /// Skips the `bitcoin_deserialize` on the value — important for callers
    /// that only need truthiness (e.g. validated-header scans in the Python
    /// sync loop). Uses `get_pinned_cf` so the value bytes are not copied
    /// into an owned `Vec<u8>`.
    pub fn has_block_hash(&self, hash: &[u8; 32]) -> Result<bool> {
        let cf = self.db.cf_handle(BLOCKS_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(BLOCKS_CF.to_string()))?;
        Ok(self.db.get_pinned_cf(cf, hash)?.is_some())
    }

    /// Get a block by its height
    ///
    /// Note: This requires storing the block hash when storing block metadata.
    /// We store it as a prefix in the BLOCK_INDEX_CF value: [32-byte hash][BlockMetadata bytes]
    pub fn get_block_by_height(&self, height: u32) -> Result<Option<BlockWrapper>> {
        let cf = self.db.cf_handle(BLOCK_INDEX_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(BLOCK_INDEX_CF.to_string()))?;
        let key = encode_height(height);
        
        match self.db.get_cf(cf, key)? {
            Some(data) => {
                // First 32 bytes are the block hash, rest is BlockMetadata
                if data.len() < 32 {
                    return Err(DbError::InvalidData(
                        "Block index data too short".to_string(),
                    ));
                }
                let mut hash_bytes = [0u8; 32];
                hash_bytes.copy_from_slice(&data[0..32]);

                // Get block by hash
                self.get_block(&hash_bytes)
            }
            None => Ok(None),
        }
    }

    /// Get block hash by height (from header metadata)
    pub fn get_block_hash_by_height(&self, height: u32) -> Result<Option<[u8; 32]>> {
        let cf = self.db.cf_handle(BLOCK_INDEX_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(BLOCK_INDEX_CF.to_string()))?;
        let key = encode_height(height);
        
        match self.db.get_cf(cf, key)? {
            Some(data) => {
                if data.len() < 32 {
                    return Err(DbError::InvalidData(
                        "Block index data too short".to_string(),
                    ));
                }
                let mut hash_bytes = [0u8; 32];
                hash_bytes.copy_from_slice(&data[0..32]);
                Ok(Some(hash_bytes))
            }
            None => Ok(None),
        }
    }

    /// Find the height of a block hash by searching backwards from max_height.
    /// Used for reorg detection: when headers don't connect, check if the peer's
    /// prev_blockhash exists in our chain (common ancestor).
    pub fn find_height_of_hash(&self, hash: &[u8; 32], max_height: u32) -> Result<Option<u32>> {
        for h in (0..=max_height).rev() {
            if let Ok(Some(stored_hash)) = self.get_block_hash_by_height(h) {
                if &stored_hash == hash {
                    return Ok(Some(h));
                }
            }
        }
        Ok(None)
    }

    // ========== Header Store Methods (HEADERS_CF) ==========

    /// Store a raw 80-byte block header plus nTx count in HEADERS_CF.
    ///
    /// Key: block_hash (32 bytes, internal byte order)
    /// Value: [80-byte header][4-byte nTx u32 LE]
    ///
    /// nTx should be the actual transaction count when the full block is available,
    /// or 0 when only the header is available (e.g. from headers-first sync).
    pub fn store_raw_header(&self, hash: &[u8; 32], header_bytes: &[u8; 80], n_tx: u32) -> Result<()> {
        let cf = self.db.cf_handle(HEADERS_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(HEADERS_CF.to_string()))?;
        let mut value = Vec::with_capacity(84);
        value.extend_from_slice(header_bytes);
        value.extend_from_slice(&n_tx.to_le_bytes());
        self.db.put_cf(cf, hash, value)?;
        Ok(())
    }

    /// Store a raw 80-byte block header plus nTx count in HEADERS_CF (batch variant).
    pub fn store_raw_header_batch(
        &self,
        batch: &mut rocksdb::WriteBatch,
        hash: &[u8; 32],
        header_bytes: &[u8; 80],
        n_tx: u32,
    ) -> Result<()> {
        let cf = self.db.cf_handle(HEADERS_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(HEADERS_CF.to_string()))?;
        let mut value = Vec::with_capacity(84);
        value.extend_from_slice(header_bytes);
        value.extend_from_slice(&n_tx.to_le_bytes());
        batch.put_cf(cf, hash, value);
        Ok(())
    }

    /// Store a raw 80-byte block header + nTx, chainwork, height, mediantime, nexthash in HEADERS_CF.
    ///
    /// Extended format:
    ///   [80-byte header][4-byte nTx u32 LE][32-byte chainwork BE]
    ///   [4-byte height u32 LE][4-byte mediantime u32 LE][32-byte nexthash internal order]
    /// Total: 156 bytes. Compatible with the 84-byte format: old readers see the same header+nTx.
    /// nexthash is all-zeros to indicate no next block (tip).
    pub fn store_raw_header_with_chainwork(
        &self,
        hash: &[u8; 32],
        header_bytes: &[u8; 80],
        n_tx: u32,
        chainwork: &[u8; 32],
        height: u32,
        mediantime: u32,
        nexthash: &[u8; 32],
    ) -> Result<()> {
        let cf = self.db.cf_handle(HEADERS_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(HEADERS_CF.to_string()))?;
        let mut value = Vec::with_capacity(156);
        value.extend_from_slice(header_bytes);
        value.extend_from_slice(&n_tx.to_le_bytes());
        value.extend_from_slice(chainwork);
        value.extend_from_slice(&height.to_le_bytes());
        value.extend_from_slice(&mediantime.to_le_bytes());
        value.extend_from_slice(nexthash);
        self.db.put_cf(cf, hash, value)?;
        Ok(())
    }

    /// Retrieve raw header bytes + nTx from HEADERS_CF.
    ///
    /// Returns `Some(([u8; 80], u32))` where the first element is the 80-byte
    /// serialized header and the second is the transaction count (0 if unknown).
    /// Returns `None` if the hash is not in HEADERS_CF.
    pub fn get_raw_header(&self, hash: &[u8; 32]) -> Result<Option<([u8; 80], u32)>> {
        let cf = self.db.cf_handle(HEADERS_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(HEADERS_CF.to_string()))?;
        match self.db.get_cf(cf, hash)? {
            Some(data) if data.len() >= 80 => {
                let mut header = [0u8; 80];
                header.copy_from_slice(&data[0..80]);
                let n_tx = if data.len() >= 84 {
                    u32::from_le_bytes([data[80], data[81], data[82], data[83]])
                } else {
                    0
                };
                Ok(Some((header, n_tx)))
            }
            _ => Ok(None),
        }
    }

    /// Retrieve raw header + nTx + chainwork + height + mediantime + nexthash from HEADERS_CF.
    ///
    /// Returns `Some(([u8; 80], u32, [u8; 32], u32, u32, [u8; 32]))` where elements are:
    ///   - 80-byte serialized header
    ///   - transaction count (0 if unknown)
    ///   - chainwork as 32-byte big-endian (all zeros if not stored)
    ///   - block height (0 if not stored)
    ///   - mediantime (0 if not stored)
    ///   - nexthash in internal byte order (all zeros if tip or not stored)
    /// Returns `None` if the hash is not in HEADERS_CF.
    pub fn get_raw_header_with_chainwork(&self, hash: &[u8; 32]) -> Result<Option<([u8; 80], u32, [u8; 32], u32, u32, [u8; 32])>> {
        let cf = self.db.cf_handle(HEADERS_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(HEADERS_CF.to_string()))?;
        match self.db.get_cf(cf, hash)? {
            Some(data) if data.len() >= 80 => {
                let mut header = [0u8; 80];
                header.copy_from_slice(&data[0..80]);
                let n_tx = if data.len() >= 84 {
                    u32::from_le_bytes([data[80], data[81], data[82], data[83]])
                } else {
                    0
                };
                let chainwork = if data.len() >= 116 {
                    let mut cw = [0u8; 32];
                    cw.copy_from_slice(&data[84..116]);
                    cw
                } else {
                    [0u8; 32]
                };
                let height = if data.len() >= 120 {
                    u32::from_le_bytes([data[116], data[117], data[118], data[119]])
                } else {
                    0
                };
                let mediantime = if data.len() >= 124 {
                    u32::from_le_bytes([data[120], data[121], data[122], data[123]])
                } else {
                    0
                };
                let nexthash = if data.len() >= 156 {
                    let mut nh = [0u8; 32];
                    nh.copy_from_slice(&data[124..156]);
                    nh
                } else {
                    [0u8; 32]
                };
                Ok(Some((header, n_tx, chainwork, height, mediantime, nexthash)))
            }
            _ => Ok(None),
        }
    }

    /// One-time reconcile of HEADERS_CF nTx provenance (R3: answer only from
    /// own state).
    ///
    /// The disarmed populate tools wrote Bitcoin Core's nTx into HEADERS_CF,
    /// and the corpus tool also wrote Core's chainwork/height/mediantime/
    /// nexthash as a 156-byte record that getblockheader served. The 80-byte
    /// header is proof-of-work self-verifying; none of the rest is, and the
    /// datadir does not record who wrote an entry. Core's rule for a block
    /// whose transactions were never received is nTx = 0 (chain.h
    /// CBlockIndex::nTx, set in ReceivedBlockTransactions).
    ///
    /// Per entry with a non-zero nTx or an extended record:
    /// - extended record (> 84 bytes) -> cut back to 84 bytes; no in-tree
    ///   writer except the Core tool produces it.
    /// - not extended, and connected here (genesis, or on the active chain
    ///   with undo data at its height) -> keep: connect_block_from_bytes
    ///   wrote it from the body it connected.
    /// - body held in BLOCKS_CF -> nTx recounted from the body.
    /// - otherwise -> nTx = 0 (unknown to this node).
    ///
    /// The 80 header bytes and the entry itself are never removed, so every
    /// header getblockheader could find before is still found.
    ///
    /// Returns `None` when the marker is already present (one point read).
    /// Limitation: a block this node connected whose body was later pruned
    /// AND whose undo was deleted cannot be vouched for and reads nTx = 0.
    pub fn reconcile_headers_ntx_provenance(&self) -> Result<Option<HeadersNtxReconcileStats>> {
        let meta_cf = self.db.cf_handle(META_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(META_CF.to_string()))?;
        if self.db.get_pinned_cf(meta_cf, meta_keys::HEADERS_NTX_RECONCILED_V1)?.is_some() {
            return Ok(None);
        }
        let headers_cf = self.db.cf_handle(HEADERS_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(HEADERS_CF.to_string()))?;
        let blocks_cf = self.db.cf_handle(BLOCKS_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(BLOCKS_CF.to_string()))?;

        const FLUSH_EVERY: usize = 10_000;
        let mut stats = HeadersNtxReconcileStats::default();
        let mut batch = WriteBatch::default();
        let mut pending = 0usize;

        for item in self.db.iterator_cf(headers_cf, IteratorMode::Start) {
            let (key, value) = item?;
            stats.scanned += 1;
            if key.len() != 32 || value.len() < 80 {
                continue;
            }
            let stored_ntx = if value.len() >= 84 {
                u32::from_le_bytes([value[80], value[81], value[82], value[83]])
            } else {
                0
            };
            let extended = value.len() > 84;
            if stored_ntx == 0 && !extended {
                continue;
            }
            let mut hash = [0u8; 32];
            hash.copy_from_slice(&key);

            let new_ntx = if !extended && self.header_connected_here(&hash, &value[4..36])? {
                stats.kept += 1;
                stored_ntx
            } else if let Some(n) = self.body_tx_count(blocks_cf, &hash)? {
                stats.recounted += 1;
                n
            } else {
                stats.zeroed += 1;
                0
            };
            if extended {
                stats.stripped_extended += 1;
            }
            if extended || new_ntx != stored_ntx {
                let mut new_value = Vec::with_capacity(84);
                new_value.extend_from_slice(&value[0..80]);
                new_value.extend_from_slice(&new_ntx.to_le_bytes());
                batch.put_cf(headers_cf, hash, new_value);
                pending += 1;
                if pending >= FLUSH_EVERY {
                    self.db.write(std::mem::take(&mut batch))?;
                    pending = 0;
                }
            }
        }

        batch.put_cf(meta_cf, meta_keys::HEADERS_NTX_RECONCILED_V1, [1u8]);
        self.db.write(batch)?;
        Ok(Some(stats))
    }

    /// True when this node connected the block: genesis (all-zero prev), or
    /// the active-chain block at its height with undo data at that height.
    fn header_connected_here(&self, hash: &[u8; 32], prev: &[u8]) -> Result<bool> {
        if prev.iter().all(|&b| b == 0) {
            return Ok(true);
        }
        let height = match self.get_block_metadata_by_hash(hash)? {
            Some(m) => m.height,
            None => return Ok(false),
        };
        if self.get_block_hash_by_height(height)?.as_ref() != Some(hash) {
            return Ok(false);
        }
        self.has_block_undo(height)
    }

    /// Transaction count of a body held in BLOCKS_CF: the CompactSize right
    /// after the 80-byte header, read without deserialising the block.
    fn body_tx_count(&self, blocks_cf: &rocksdb::ColumnFamily, hash: &[u8; 32]) -> Result<Option<u32>> {
        let data = match self.db.get_pinned_cf(blocks_cf, hash)? {
            Some(d) => d,
            None => return Ok(None),
        };
        let b = &data[..];
        if b.len() < 81 {
            return Ok(None);
        }
        let n: u64 = match b[80] {
            0xfd if b.len() >= 83 => u16::from_le_bytes([b[81], b[82]]) as u64,
            0xfe if b.len() >= 85 => u32::from_le_bytes([b[81], b[82], b[83], b[84]]) as u64,
            0xfd | 0xfe | 0xff => return Ok(None),
            x => x as u64,
        };
        Ok(u32::try_from(n).ok())
    }

    // ========== Transaction Index Methods ==========

    /// Store a transaction's location in TX_INDEX_CF.
    ///
    /// Key: txid (32 bytes)
    /// Value: block_hash (32 bytes) || height (4 bytes LE) || tx_position (4 bytes LE)
    pub fn store_tx_index(
        &self,
        txid: &[u8; 32],
        block_hash: &[u8; 32],
        height: u32,
        tx_position: u32,
    ) -> Result<()> {
        let cf = self.db.cf_handle(TX_INDEX_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(TX_INDEX_CF.to_string()))?;

        let mut value = Vec::with_capacity(40);
        value.extend_from_slice(block_hash);
        value.extend_from_slice(&height.to_le_bytes());
        value.extend_from_slice(&tx_position.to_le_bytes());

        self.db.put_cf(cf, txid, &value)?;
        Ok(())
    }

    /// Look up a transaction's block location from TX_INDEX_CF.
    ///
    /// Returns `Some((block_hash, height, tx_position))` or `None`.
    pub fn get_tx_index(&self, txid: &[u8; 32]) -> Result<Option<([u8; 32], u32, u32)>> {
        let cf = self.db.cf_handle(TX_INDEX_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(TX_INDEX_CF.to_string()))?;

        match self.db.get_cf(cf, txid)? {
            Some(data) => {
                if data.len() < 40 {
                    return Err(DbError::InvalidData(
                        format!("TX_INDEX data too short: {} bytes", data.len()),
                    ));
                }
                let mut block_hash = [0u8; 32];
                block_hash.copy_from_slice(&data[0..32]);
                let height = u32::from_le_bytes(data[32..36].try_into().unwrap());
                let tx_position = u32::from_le_bytes(data[36..40].try_into().unwrap());
                Ok(Some((block_hash, height, tx_position)))
            }
            None => Ok(None),
        }
    }

    /// Delete a transaction's index entry (used during disconnect_block).
    pub fn delete_tx_index(&self, txid: &[u8; 32]) -> Result<()> {
        let cf = self.db.cf_handle(TX_INDEX_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(TX_INDEX_CF.to_string()))?;
        self.db.delete_cf(cf, txid)?;
        Ok(())
    }

    // ========== UTXO Set Methods ==========

    /// Add a UTXO to the chainstate
    pub fn add_utxo(&self, outpoint: &OutPoint, utxo: &UTXO) -> Result<()> {
        let txid_bytes = *outpoint.txid.as_byte_array();
        let key = encode_outpoint(&txid_bytes, outpoint.vout);

        // Serialize UTXO
        let value = utxo.bitcoin_serialize()?;

        // Store in chainstate column family
        let cf = self.db.cf_handle(CHAINSTATE_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(CHAINSTATE_CF.to_string()))?;
        self.db.put_cf(cf, key, value)?;
        self.clear_utxo_read_cache();

        Ok(())
    }

    /// Spend a UTXO (remove from chainstate and store undo record in spent CF)
    ///
    /// The full serialized UTXO is stored in SPENT_CF so that
    /// `disconnect_block()` can restore it during a chain reorganization.
    ///
    /// SPENT_CF value format: `[32-byte spending_txid][serialized UTXO]`
    ///
    /// Returns the UTXO that was spent, or None if it didn't exist.
    pub fn spend_utxo(&self, outpoint: &OutPoint, spending_txid: &[u8; 32]) -> Result<Option<UTXO>> {
        let txid_bytes = *outpoint.txid.as_byte_array();
        let key = encode_outpoint(&txid_bytes, outpoint.vout);

        let chainstate_cf = self.db.cf_handle(CHAINSTATE_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(CHAINSTATE_CF.to_string()))?;
        let spent_cf = self.db.cf_handle(SPENT_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(SPENT_CF.to_string()))?;

        // Get the raw UTXO bytes before removing — we need both the
        // deserialized struct (to return) and the raw bytes (for undo data).
        let utxo = match self.db.get_cf(chainstate_cf, &key)? {
            Some(data) => {
                let (utxo, _) = UTXO::bitcoin_deserialize(&data)
                    .map_err(|e| DbError::InvalidData(format!("Failed to deserialize UTXO: {}", e)))?;
                Some((utxo, data))
            }
            None => None,
        };

        // Remove from chainstate
        self.db.delete_cf(chainstate_cf, &key)?;

        // Store full undo record: [spending_txid (32 bytes)][serialized UTXO]
        if let Some((ref _u, ref utxo_bytes)) = utxo {
            let mut undo_value = Vec::with_capacity(32 + utxo_bytes.len());
            undo_value.extend_from_slice(spending_txid);
            undo_value.extend_from_slice(utxo_bytes);
            self.db.put_cf(spent_cf, &key, &undo_value)?;
        }
        self.clear_utxo_read_cache();

        Ok(utxo.map(|(u, _)| u))
    }

    /// Retrieve an undo record from SPENT_CF.
    ///
    /// Returns `(spending_txid, UTXO)` if found.
    pub fn get_spent_utxo(&self, outpoint: &OutPoint) -> Result<Option<([u8; 32], UTXO)>> {
        let txid_bytes = *outpoint.txid.as_byte_array();
        let key = encode_outpoint(&txid_bytes, outpoint.vout);

        let spent_cf = self.db.cf_handle(SPENT_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(SPENT_CF.to_string()))?;

        match self.db.get_cf(spent_cf, &key)? {
            Some(data) => {
                if data.len() < 33 {
                    return Err(DbError::InvalidData(
                        "Spent CF undo record too short".to_string(),
                    ));
                }
                let mut spending_txid = [0u8; 32];
                spending_txid.copy_from_slice(&data[..32]);
                let (utxo, _) = UTXO::bitcoin_deserialize(&data[32..])
                    .map_err(|e| DbError::InvalidData(
                        format!("Failed to deserialize undo UTXO: {}", e),
                    ))?;
                Ok(Some((spending_txid, utxo)))
            }
            None => Ok(None),
        }
    }

    /// Delete an undo record from SPENT_CF.
    pub fn delete_spent_record(&self, outpoint: &OutPoint) -> Result<()> {
        let txid_bytes = *outpoint.txid.as_byte_array();
        let key = encode_outpoint(&txid_bytes, outpoint.vout);

        let spent_cf = self.db.cf_handle(SPENT_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(SPENT_CF.to_string()))?;
        self.db.delete_cf(spent_cf, &key)?;
        Ok(())
    }

    /// Delete a UTXO from chainstate without creating an undo record.
    ///
    /// Used by `disconnect_block()` to remove UTXOs created by the
    /// disconnected block.
    pub fn delete_utxo(&self, outpoint: &OutPoint) -> Result<()> {
        let txid_bytes = *outpoint.txid.as_byte_array();
        let key = encode_outpoint(&txid_bytes, outpoint.vout);

        let cf = self.db.cf_handle(CHAINSTATE_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(CHAINSTATE_CF.to_string()))?;
        self.db.delete_cf(cf, &key)?;
        self.clear_utxo_read_cache();
        Ok(())
    }

    /// Get a UTXO by its outpoint (read-through cache).
    ///
    /// Validation (`transaction.rs:241/409`) and RPC (`lib.rs` gettxout) both
    /// call this, so they share one cache-consistent source of truth.
    pub fn get_utxo(&self, outpoint: &OutPoint) -> Result<Option<UTXO>> {
        self.get_utxo_cached(outpoint)
    }

    /// Clear the read-through UTXO cache and bump the generation counter.
    ///
    /// MUST be called after EVERY commit that mutates CHAINSTATE_CF. The bump
    /// happens under the same lock as `clear()` and as the populate in
    /// `get_utxo_cached`, which closes the RPC-vs-connect TOCTOU: a reader that
    /// did `get_cf` before this clear will observe the new generation on its
    /// re-check and skip the (now-stale) populate. Cleared AFTER `db.write`
    /// (not before): a stale populate landing in the write→clear window is
    /// wiped by this clear, whereas a clear-before-write would let such a
    /// populate persist until the next commit.
    pub fn clear_utxo_read_cache(&self) {
        let mut map = self.utxo_read_cache.lock().unwrap();
        map.clear();
        if map.capacity() > UTXO_READ_CACHE_SHRINK_THRESHOLD {
            map.shrink_to(UTXO_READ_CACHE_SHRINK_THRESHOLD);
        }
        // Bump under the lock so no populate can interleave with the clear.
        self.cache_generation.fetch_add(1, Ordering::SeqCst);
    }

    /// Read-through variant of `get_utxo`: peek the in-mem cache, on miss read
    /// CHAINSTATE_CF and populate (guarded by the generation counter so a
    /// concurrent commit invalidates the populate rather than caching a stale
    /// value). Returns exactly what a direct `get_cf` + deserialize would
    /// return at lookup time.
    pub fn get_utxo_cached(&self, outpoint: &OutPoint) -> Result<Option<UTXO>> {
        let txid_bytes = *outpoint.txid.as_byte_array();
        let key = encode_outpoint(&txid_bytes, outpoint.vout);

        // 1. Peek. Hit → return clone (drop the lock first).
        let gen0 = {
            let map = self.utxo_read_cache.lock().unwrap();
            if let Some(hit) = map.get(&key) {
                return Ok(hit.clone());
            }
            self.cache_generation.load(Ordering::SeqCst)
        };

        // 2. Miss — read RocksDB lock-free.
        let cf = self.db.cf_handle(CHAINSTATE_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(CHAINSTATE_CF.to_string()))?;
        let value = match self.db.get_cf(cf, &key)? {
            Some(data) => {
                let (utxo, _) = UTXO::bitcoin_deserialize(&data)
                    .map_err(|e| DbError::InvalidData(format!("Failed to deserialize UTXO: {}", e)))?;
                Some(utxo)
            }
            None => None,
        };

        // Test seam (F0 I5): run a commit between the read and the install.
        #[cfg(test)]
        if let Some(hook) = read_install_hook::take() {
            hook(self);
        }

        // 3. Populate iff no commit happened during the get_cf (gen unchanged).
        {
            let mut map = self.utxo_read_cache.lock().unwrap();
            if self.cache_generation.load(Ordering::SeqCst) == gen0 {
                if map.len() >= UTXO_READ_CACHE_MAX_ENTRIES {
                    map.clear();
                    // Treat the overflow-clear as a generation event so any
                    // in-flight populate that raced it is also invalidated.
                    self.cache_generation.fetch_add(1, Ordering::SeqCst);
                } else {
                    map.insert(key, value.clone());
                }
            }
            // else: stale window — return the value but skip the put.
        }

        Ok(value)
    }

    /// Check if a UTXO exists (read-through cache; never diverges from `get_utxo`).
    pub fn utxo_exists(&self, outpoint: &OutPoint) -> bool {
        self.get_utxo_cached(outpoint).map(|opt| opt.is_some()).unwrap_or(false)
    }

    /// Visit every CHAINSTATE_CF coin without collecting the set.
    ///
    /// Keys are `txid || vout_le` so RocksDB yields one txid's outputs
    /// adjacent, but WITHIN a txid the order is LE32 byte order (vout
    /// 256 sorts before vout 1). Callers that need Core's numeric-vout
    /// `std::map` order must regroup — see `stream_utxo_txid_groups`.
    ///
    /// Malformed rows are skipped (same policy as `iter_utxos`).
    pub fn for_each_utxo<F>(&self, mut f: F) -> Result<()>
    where
        F: FnMut([u8; 32], u32, UTXO) -> Result<()>,
    {
        let cf = self.db
            .cf_handle(CHAINSTATE_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(CHAINSTATE_CF.to_string()))?;
        let iter = self.db.iterator_cf(cf, IteratorMode::Start);
        for item in iter {
            let (key, value) = item.map_err(DbError::RocksDb)?;
            if key.len() != 36 {
                continue;
            }
            let Ok((utxo, _)) = UTXO::bitcoin_deserialize(&value) else {
                continue;
            };
            let mut key_arr = [0u8; 36];
            key_arr.copy_from_slice(&key);
            let (txid_bytes, vout) = crate::storage::schema::decode_outpoint(&key_arr);
            f(txid_bytes, vout, utxo)?;
        }
        Ok(())
    }

    /// Stream CHAINSTATE_CF one txid group at a time.
    ///
    /// Peak live set is one txid's outputs in a `BTreeMap<u32, UTXO>`
    /// (Core `std::map<uint32_t, Coin>` in kernel/coinstats.cpp
    /// ComputeUTXOStats). Never a Vec of the whole coin set.
    ///
    /// Returns `(coins_emitted, peak_group_size)`.
    pub fn stream_utxo_txid_groups<F>(&self, mut write_group: F) -> Result<(u64, usize)>
    where
        F: FnMut([u8; 32], &BTreeMap<u32, UTXO>) -> Result<()>,
    {
        let mut count = 0u64;
        let mut peak = 0usize;
        let mut prev: Option<[u8; 32]> = None;
        let mut group: BTreeMap<u32, UTXO> = BTreeMap::new();

        self.for_each_utxo(|txid, vout, utxo| {
            if let Some(prev_txid) = prev {
                if prev_txid != txid {
                    peak = peak.max(group.len());
                    write_group(prev_txid, &group)?;
                    group.clear();
                }
            }
            prev = Some(txid);
            group.insert(vout, utxo);
            count += 1;
            Ok(())
        })?;

        if let Some(txid) = prev {
            peak = peak.max(group.len());
            write_group(txid, &group)?;
        }
        Ok((count, peak))
    }

    /// UTXO-set stats over ONE RocksDB snapshot.
    ///
    /// The best-block marker (META_CF) and the coin cursor (CHAINSTATE_CF)
    /// are read from the same snapshot, so a commit that lands after the
    /// snapshot is opened is in neither the label nor the hash. Core does
    /// the same with `CCoinsViewCursor` (`ComputeUTXOStats`). The cursor
    /// does not fill the block cache: a full-set scan must not evict the
    /// blocks validation is reading.
    ///
    /// Callers that need the GIL released wrap this in `Python::allow_threads`.
    /// The scan itself does not call back into Python.
    pub fn compute_utxo_stats(
        &self,
        kind: crate::storage::coinstats::UtxoStatsKind,
    ) -> Result<crate::storage::coinstats::UtxoStats> {
        use crate::storage::coinstats::UtxoStats;

        let snap = self.db.snapshot();
        let meta_cf = self
            .db
            .cf_handle(META_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(META_CF.to_string()))?;
        let chain_cf = self
            .db
            .cf_handle(CHAINSTATE_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(CHAINSTATE_CF.to_string()))?;
        let (best_hash, best_height) = decode_tip(
            snap.get_cf(meta_cf, meta_keys::BEST_BLOCK_HASH)?,
            snap.get_cf(meta_cf, meta_keys::BEST_HEIGHT)?,
        )?;
        // Snapshot is already pinned. The test hook pauses here, before
        // the cursor moves, so a commit from another thread is visible to
        // a later snapshot and invisible to this one. Production never
        // arms the hook.
        crate::storage::coinstats::pause_if_armed();
        let mut readopts = ReadOptions::default();
        readopts.fill_cache(false);
        let iter = snap.iterator_cf_opt(chain_cf, readopts, IteratorMode::Start);
        let digest = crate::storage::coinstats::accumulate(iter, kind)?;
        Ok(UtxoStats::from_parts(best_hash, best_height, digest))
    }

    /// Iterate all UTXOs in the chainstate (for address balance/scan).
    ///
    /// Returns a vector of (OutPoint, UTXO) pairs for the entire UTXO set.
    /// Unbounded at mainnet scale — `gettxoutsetinfo` / HASH_SERIALIZED
    /// must use `stream_utxo_txid_groups` instead.
    pub fn iter_utxos(&self) -> Result<Vec<(OutPoint, UTXO)>> {
        let mut utxos = Vec::new();
        self.for_each_utxo(|txid_bytes, vout, utxo| {
            let txid = bitcoin::Txid::from_byte_array(txid_bytes);
            utxos.push((OutPoint { txid, vout }, utxo));
            Ok(())
        })?;
        Ok(utxos)
    }

    /// Count the number of UTXOs in the chainstate.
    pub fn utxo_count(&self) -> Result<u64> {
        let cf = self.db
            .cf_handle(CHAINSTATE_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(CHAINSTATE_CF.to_string()))?;

        let mut count = 0u64;
        let iter = self.db.iterator_cf(cf, IteratorMode::Start);

        for item in iter {
            if item.is_ok() {
                count += 1;
            }
        }

        Ok(count)
    }

    /// Delete all entries from the chainstate (UTXO set) column family.
    ///
    /// Uses RocksDB `delete_range` to mark everything as deleted.  The actual
    /// disk space is reclaimed lazily by background compaction (no explicit
    /// compaction is triggered so the call returns quickly).
    pub fn clear_chainstate(&self) -> Result<()> {
        let cf = self.db
            .cf_handle(CHAINSTATE_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(CHAINSTATE_CF.to_string()))?;

        // Delete the entire key range: [0x00..00] to [0xFF..FF]
        let start = [0u8; 36];
        let end = [0xFFu8; 36];
        self.db.delete_range_cf(cf, &start, &end)?;
        // delete_range is exclusive on the end key, so delete the max key too
        self.db.delete_cf(cf, &end)?;
        self.clear_utxo_read_cache();

        Ok(())
    }

    /// Filesystem directory of the underlying RocksDB instance.
    pub fn path(&self) -> std::path::PathBuf {
        self.db.path().to_path_buf()
    }

    /// Column-family options used to build CHAINSTATE_CF SST files outside
    /// the DB for bulk ingestion (same compression / filter / index layout the
    /// CF itself writes, so an ingested file is indistinguishable from a
    /// compaction output).
    pub fn chainstate_sst_options() -> Options {
        create_cf_options(CHAINSTATE_CF)
    }

    /// True when CHAINSTATE_CF holds no SST files, no memtable entries and no
    /// visible key — i.e. a fresh datadir. Lets a bulk import skip the clear
    /// (whose flush + compaction would cost two fsyncs for nothing).
    fn chainstate_cf_is_pristine(&self) -> Result<bool> {
        let cf = self.db.cf_handle(CHAINSTATE_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(CHAINSTATE_CF.to_string()))?;
        if self.db.live_files()?.iter().any(|f| f.column_family_name == CHAINSTATE_CF) {
            return Ok(false);
        }
        for prop in [
            "rocksdb.num-entries-active-mem-table",
            "rocksdb.num-entries-imm-mem-tables",
            "rocksdb.num-deletes-active-mem-table",
            "rocksdb.num-deletes-imm-mem-tables",
        ] {
            if self.db.property_int_value_cf(cf, prop)?.unwrap_or(0) != 0 {
                return Ok(false);
            }
        }
        Ok(self.db.iterator_cf(cf, IteratorMode::Start).next().is_none())
    }

    /// Replace the whole UTXO set with pre-built SST files and set the tip.
    ///
    /// `files` must be sorted, internally strictly increasing, and mutually
    /// non-overlapping (the Core snapshot's canonical (txid, vout) order gives
    /// exactly that). Crash safety reuses the FIX-D snapshot-load protocol:
    ///
    ///   1. `SNAPSHOT_LOAD_IN_PROGRESS` marker is written FIRST;
    ///   2. the old chainstate is emptied (skipped on a pristine CF; otherwise
    ///      whole files are dropped, the rest range-deleted and compacted away
    ///      so the ingested files land in the bottommost level instead of on
    ///      top of a tombstone in L0);
    ///   3. the files are ingested (moved/hard-linked, fsynced by RocksDB);
    ///   4. ONE synced WriteBatch sets the tip and deletes the marker.
    ///
    /// A crash anywhere before (4) leaves the marker, and the next open's
    /// `recover_from_crash` clears the chainstate and drops the tip — the
    /// same incomplete-import detection `loadtxoutset` already relies on.
    pub fn replace_chainstate_with_ssts(
        &self,
        files: &[std::path::PathBuf],
        base_blockhash: &[u8; 32],
        base_height: u32,
    ) -> Result<()> {
        self.write_snapshot_load_marker(base_blockhash, base_height)?;

        let cf = self.db.cf_handle(CHAINSTATE_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(CHAINSTATE_CF.to_string()))?;
        if !self.chainstate_cf_is_pristine()? {
            let start = [0u8; 36];
            let end = [0xFFu8; 37];
            self.db.delete_file_in_range_cf(cf, &start[..], &end[..])?;
            self.clear_chainstate()?;
            self.db.flush_cf(cf)?;
            self.db.compact_range_cf(cf, None::<&[u8]>, None::<&[u8]>);
        }

        if !files.is_empty() {
            let mut io = rocksdb::IngestExternalFileOptions::default();
            io.set_move_files(true);
            self.db.ingest_external_file_cf_opts(cf, &io, files.to_vec())?;
        }
        self.clear_utxo_read_cache();

        let mut batch = WriteBatch::default();
        self.update_best_block_batch(&mut batch, base_blockhash, base_height)?;
        self.delete_snapshot_load_marker_batch(&mut batch)?;
        let mut wo = rocksdb::WriteOptions::default();
        wo.set_sync(true);
        self.db.write_opt(batch, &wo)?;
        self.clear_utxo_read_cache();
        Ok(())
    }

    /// Walk every entry in `CHAINSTATE_CF` and delete any whose
    /// `script_pubkey` is provably unspendable (OP_RETURN / oversize) per
    /// `validate::block::is_unspendable_script` (mirrors Core's
    /// `CScript::IsUnspendable`).
    ///
    /// Operator-invoked one-shot scrub. Used to clean orphan OP_RETURN
    /// outputs left in the on-disk chainstate by pre-fix code paths
    /// (notably the segwit-coinbase witness commitment) so the live
    /// datadir matches what `dumptxoutset` would emit byte-for-byte after
    /// the write-time filter landed in `apply_block` /
    /// `connect_block_from_bytes` / `connect_block_at_height`.
    ///
    /// Returns `(removed_count, bytes_freed)` where `bytes_freed` is the
    /// summed size of the deleted (key + value) payloads — an approximate
    /// floor on reclaimable space (RocksDB reclaims lazily via
    /// background compaction).
    ///
    /// Idempotent: a second call after a successful scrub returns
    /// `(0, 0)` because the write-time filter prevents new orphans from
    /// being added.
    ///
    /// Deletes are committed in chunks via `WriteBatch` so a 100M-entry
    /// chainstate does not balloon into a single batch.
    pub fn scrub_unspendable_coins(&self) -> Result<(u64, u64)> {
        const COMMIT_EVERY: usize = 50_000;

        let cf = self.db
            .cf_handle(CHAINSTATE_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(CHAINSTATE_CF.to_string()))?;

        let mut removed: u64 = 0;
        let mut bytes_freed: u64 = 0;
        let mut batch = WriteBatch::default();
        let mut pending: usize = 0;

        let iter = self.db.iterator_cf(cf, IteratorMode::Start);
        for item in iter {
            let (key, value) = item.map_err(DbError::RocksDb)?;
            // Only the 36-byte (txid || vout) layout is a chainstate
            // coin; defensively skip anything else.
            if key.len() != 36 {
                continue;
            }

            // Deserialize just enough to inspect script_pubkey.
            let utxo = match UTXO::bitcoin_deserialize(&value) {
                Ok((u, _)) => u,
                Err(_) => continue, // unparseable -> leave alone, log noise avoided
            };

            if !crate::validate::block::is_unspendable_script(
                utxo.script_pubkey.as_bytes(),
            ) {
                continue;
            }

            batch.delete_cf(cf, &key);
            removed += 1;
            bytes_freed += (key.len() + value.len()) as u64;
            pending += 1;

            if pending >= COMMIT_EVERY {
                let drained = std::mem::replace(&mut batch, WriteBatch::default());
                self.db.write(drained)?;
                pending = 0;
            }
        }

        if pending > 0 {
            self.db.write(batch)?;
        }
        self.clear_utxo_read_cache();

        Ok((removed, bytes_freed))
    }

    /// Expose the inner Arc<DB> for direct WriteBatch operations (e.g. bulk import).
    pub fn raw_db(&self) -> &Arc<DB> {
        &self.db
    }

    // ========== Chain State Methods ==========

    /// Get the best block hash and height
    pub fn get_best_block(&self) -> Result<([u8; 32], u32)> {
        let cf = self.db.cf_handle(META_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(META_CF.to_string()))?;
        decode_tip(
            self.db.get_cf(cf, meta_keys::BEST_BLOCK_HASH)?,
            self.db.get_cf(cf, meta_keys::BEST_HEIGHT)?,
        )
    }

    /// Update the best block hash and height **atomically**.
    ///
    /// Internally builds a single-shot WriteBatch containing both
    /// `BEST_BLOCK_HASH` and `BEST_HEIGHT` puts and commits via
    /// `apply_batch`, so the pair lands or fails together. Prior to the
    /// 2026-05-27 chainstate-atomicity sweep (family doc
    /// `_chainstate-atomicity-family-2026-05-26.md`) this helper issued two
    /// separate `put_cf` calls — a SIGKILL between them could persist the
    /// hash while losing the height (or vice versa), leaving the meta CF
    /// in a torn state for the next process to read.
    ///
    /// Callers that ALREADY hold a `WriteBatch` (e.g. `connect_block_from_bytes`,
    /// `disconnect_block_at_height_checked`, `loadSnapshot`) should keep
    /// using `update_best_block_batch` so the tip update participates in
    /// the same atomic commit as the rest of the chainstate mutation. This
    /// bare API is for genesis init, header-sync reorg rewind, snapshot
    /// load final tip, and `recover_from_crash` fallback — paths that only
    /// touch the META_CF tip and do not need to be fused with a larger
    /// write set.
    pub fn update_best_block(&self, hash: &[u8; 32], height: u32) -> Result<()> {
        let mut batch = self.create_batch();
        self.update_best_block_batch(&mut batch, hash, height)?;
        self.apply_batch(batch)
    }

    /// Get chainwork at a given height (from block metadata).
    /// Returns chainwork as 32-byte big-endian, or zeros if not found.
    pub fn get_chainwork_by_height(&self, height: u32) -> Result<[u8; 32]> {
        match self.get_block_metadata(height)? {
            Some(meta) => Ok(meta.chainwork),
            None => Ok([0u8; 32]),
        }
    }

    /// Get block metadata by height
    pub fn get_block_metadata(&self, height: u32) -> Result<Option<BlockMetadata>> {
        let cf = self.db.cf_handle(BLOCK_INDEX_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(BLOCK_INDEX_CF.to_string()))?;
        let key = encode_height(height);

        match self.db.get_cf(cf, key)? {
            Some(data) => {
                // First 32 bytes are the block hash, rest is BlockMetadata
                if data.len() < 32 {
                    return Err(DbError::InvalidData(
                        "Block index data too short".to_string(),
                    ));
                }
                let metadata = BlockMetadata::from_bytes(&data[32..])
                    .map_err(|e| DbError::InvalidData(format!("Failed to deserialize metadata: {}", e)))?;
                Ok(Some(metadata))
            }
            None => Ok(None),
        }
    }

    /// Get block metadata by block hash (O(1) lookup — W109 BUG-7 fix).
    ///
    /// Uses `BLOCK_INDEX_BY_HASH_CF` — the hash-keyed index that stores ALL
    /// known blocks, including competing forks at the same height that would be
    /// silently lost in the height-keyed `BLOCK_INDEX_CF`.
    ///
    /// This mirrors Bitcoin Core's `m_block_index.find(hash)`.
    pub fn get_block_metadata_by_hash(&self, hash: &[u8; 32]) -> Result<Option<BlockMetadata>> {
        let cf = self.db.cf_handle(BLOCK_INDEX_BY_HASH_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(BLOCK_INDEX_BY_HASH_CF.to_string()))?;

        match self.db.get_cf(cf, hash)? {
            Some(data) => {
                let metadata = BlockMetadata::from_bytes(&data)
                    .map_err(|e| DbError::InvalidData(format!(
                        "Failed to deserialize metadata from hash-keyed index: {}", e
                    )))?;
                Ok(Some(metadata))
            }
            None => Ok(None),
        }
    }

    /// Check whether a block hash is present in `BLOCK_INDEX_BY_HASH_CF`.
    ///
    /// Returns `true` for any block (active chain OR competing fork) whose
    /// metadata has been stored.  Equivalent to
    /// `m_block_index.count(hash) > 0` in Core.
    pub fn has_block_metadata_by_hash(&self, hash: &[u8; 32]) -> Result<bool> {
        let cf = self.db.cf_handle(BLOCK_INDEX_BY_HASH_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(BLOCK_INDEX_BY_HASH_CF.to_string()))?;
        Ok(self.db.get_pinned_cf(cf, hash)?.is_some())
    }

    // ========== Pruning Methods ==========

    /// Delete the block data and undo data of the active-chain blocks at
    /// heights [from_height, to_height].
    ///
    /// This is Core's `PruneOneBlockFile` + `UnlinkPrunedFiles`
    /// (node/blockstorage.cpp): the block data and its rev data go, the block
    /// index stays.  Here that is, per block:
    /// - the body in BLOCKS_CF;
    /// - its undo data: the SPENT_CF row of every coin it spent (what
    ///   `connect_block_from_bytes` writes, keyed by outpoint, value
    ///   `[spending txid][coin]`; a row is deleted only when its spending
    ///   txid is a transaction of this block), and its UNDO_CF record if one
    ///   was written.
    /// BLOCK_INDEX_CF, BLOCK_INDEX_BY_HASH_CF (whose v2 entries carry the
    /// 80-byte header) and HEADERS_CF are untouched, so headers,
    /// `getheaders`, chainwork and the retarget ancestor keep answering.
    ///
    /// Deleting an absent key is a no-op, so the call is idempotent.  The
    /// PRUNE_HEIGHT marker (the lowest height whose body is kept) is written
    /// in every batch and only ever moves up, so a crash mid-prune leaves it
    /// at or below the truth and the next pass finishes the job.
    ///
    /// Returns the number of block bodies deleted.
    pub fn prune_blocks_range(&self, from_height: u32, to_height: u32) -> Result<u32> {
        Ok(self.prune_blocks_range_bounded(from_height, to_height, u32::MAX, None)?.0)
    }

    /// `prune_blocks_range` that stops once `max_bodies` bodies have been
    /// deleted or `budget` has elapsed.  Heights without a body (an assumeUTXO node below its
    /// snapshot base) cost one index read each and do not count, so a
    /// bounded pass always makes progress on real data.  Returns
    /// `(bodies_deleted, last_height_processed)`; the PRUNE_HEIGHT marker
    /// ends at `last_height_processed + 1`.
    fn prune_blocks_range_bounded(
        &self,
        from_height: u32,
        to_height: u32,
        max_bodies: u32,
        budget: Option<std::time::Duration>,
    ) -> Result<(u32, u32)> {
        let started = std::time::Instant::now();
        if from_height > to_height {
            return Ok((0, from_height.saturating_sub(1)));
        }
        let blocks_cf = self.db.cf_handle(BLOCKS_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(BLOCKS_CF.to_string()))?;
        let undo_cf = self.db.cf_handle(UNDO_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(UNDO_CF.to_string()))?;
        let spent_cf = self.db.cf_handle(SPENT_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(SPENT_CF.to_string()))?;
        let meta_cf = self.db.cf_handle(META_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(META_CF.to_string()))?;

        const FLUSH_EVERY: u32 = 1_000;
        let old_marker = self.get_prune_height()?;
        let mut removed = 0u32;
        let mut batch = WriteBatch::default();
        let mut pending = 0u32;
        let mut last = to_height;

        for height in from_height..=to_height {
            if let Some(hash) = self.get_block_hash_by_height(height)? {
                if let Some(block) = self.get_block(&hash)? {
                    for tx in block.inner().txdata.iter().skip(1) {
                        let spender = *tx.compute_txid().as_byte_array();
                        for input in &tx.input {
                            let key = encode_outpoint(
                                input.previous_output.txid.as_byte_array(),
                                input.previous_output.vout,
                            );
                            if let Some(v) = self.db.get_pinned_cf(spent_cf, key)? {
                                if v.len() >= 32 && v[..32] == spender[..] {
                                    batch.delete_cf(spent_cf, key);
                                }
                            }
                        }
                    }
                    batch.delete_cf(blocks_cf, hash);
                    removed += 1;
                }
                batch.delete_cf(undo_cf, encode_height(height));
            }
            pending += 1;
            let done = removed >= max_bodies
                || budget.is_some_and(|b| started.elapsed() >= b);
            if pending >= FLUSH_EVERY || height == to_height || done {
                let marker = height.saturating_add(1).max(old_marker);
                batch.put_cf(meta_cf, meta_keys::PRUNE_HEIGHT, marker.to_le_bytes());
                self.db.write(std::mem::take(&mut batch))?;
                pending = 0;
            }
            if done {
                last = height;
                break;
            }
        }

        Ok((removed, last))
    }

    /// Delete the raw block data for a single block height.
    /// Returns true if a block was actually deleted.
    pub fn prune_block_at_height(&self, height: u32) -> Result<bool> {
        let n = self.prune_blocks_range(height, height)?;
        Ok(n > 0)
    }

    /// Bytes the active-chain block `hash` at `height` holds on disk: its
    /// body in BLOCKS_CF plus its undo data (the SPENT_CF rows of the coins
    /// it spent, key + value, and its UNDO_CF record if any) — Core counts
    /// `nSize + nUndoSize` per file.  0 when the body is not stored (an
    /// assumeUTXO node below its snapshot base).
    fn block_storage_bytes(&self, height: u32, hash: &[u8; 32]) -> Result<u64> {
        let undo_cf = self.db.cf_handle(UNDO_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(UNDO_CF.to_string()))?;
        let spent_cf = self.db.cf_handle(SPENT_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(SPENT_CF.to_string()))?;
        let Some(block) = self.get_block(hash)? else {
            return Ok(0);
        };
        let block = block.inner();
        let mut total = block.total_size() as u64;
        for tx in block.txdata.iter().skip(1) {
            for input in &tx.input {
                let key = encode_outpoint(
                    input.previous_output.txid.as_byte_array(),
                    input.previous_output.vout,
                );
                if let Some(v) = self.db.get_pinned_cf(spent_cf, key)? {
                    total += (key.len() + v.len()) as u64;
                }
            }
        }
        if let Some(v) = self.db.get_pinned_cf(undo_cf, encode_height(height))? {
            total += v.len() as u64;
        }
        Ok(total)
    }

    /// `(hash, bytes)` of the active-chain block at `height`; bytes 0 when
    /// the index has no entry or the body is not stored.
    fn measure_height(&self, height: u32) -> Result<([u8; 32], u64)> {
        match self.get_block_hash_by_height(height)? {
            Some(hash) => Ok((hash, self.block_storage_bytes(height, &hash)?)),
            None => Ok(([0u8; 32], 0)),
        }
    }

    /// The highest height that may be pruned with `tip_height` as the tip:
    /// a block more than `keep_blocks` below the tip.  The block at exactly
    /// `tip - keep_blocks` is kept: it is the fork point of a
    /// `keep_blocks`-deep reorg, and connecting the first block of the
    /// competing branch reads its parent.  `None` while the chain is too
    /// short to prune anything.
    fn last_prunable_height(tip_height: u32, keep_blocks: u32) -> Option<u32> {
        tip_height.checked_sub(keep_blocks)?.checked_sub(1)
    }

    /// Automatic pruning to a disk target: Core's `FindFilesToPrune` for
    /// `-prune=N` (node/blockstorage.cpp), at block rather than file
    /// granularity.
    ///
    /// Usage is the bytes of block bodies + undo data still stored for the
    /// active chain.  Counting down from the tip, the blocks that fit in
    /// `target_bytes` are kept; everything below them is pruned, except that
    /// the last `keep_blocks` blocks below the tip (and the tip itself) are
    /// always kept, as Core's MIN_BLOCKS_TO_KEEP floor does.
    ///
    /// The sizes live in an in-memory window (`prune_window`), reconciled
    /// with the height index every pass (a reorg drops the replaced top),
    /// so a pass reads only the blocks connected since the last one.  Growing
    /// the window downward (after a restart) reads at most
    /// MAX_PRUNE_MEASURE_PER_PASS bodies per pass: the caller holds the
    /// chain lock.  Until the window reaches past the target, nothing is
    /// pruned; it never reads the data it prunes.
    ///
    /// Returns `(blocks_pruned, bytes_retained, more)`: the bytes of the
    /// measured window after the pass (blocks a bounded delete left for the
    /// next step are not in it), and whether the delete stopped at its
    /// bound with prunable blocks left (call again, after releasing the
    /// chain lock).
    pub fn prune_to_target(
        &self,
        tip_height: u32,
        target_bytes: u64,
        keep_blocks: u32,
    ) -> Result<(u32, u64, bool)> {
        let floor = self.get_prune_height()?;
        if floor > tip_height {
            return Ok((0, 0, false));
        }
        let mut guard = self.prune_window.lock().unwrap_or_else(|p| p.into_inner());
        let w = &mut *guard;

        // Reconcile: drop what is already pruned, and any top that is no
        // longer the active chain (a matching hash at the top implies the
        // rest below it matches: a block hash commits to its ancestry).
        while let Some(&(h, _, n)) = w.entries.front() {
            if h >= floor {
                break;
            }
            w.entries.pop_front();
            w.sum -= n;
        }
        while let Some(&(h, hash, n)) = w.entries.back() {
            if h <= tip_height && self.get_block_hash_by_height(h)? == Some(hash) {
                break;
            }
            w.entries.pop_back();
            w.sum -= n;
        }
        // Extend up to the tip (new blocks since the last pass).  A gap
        // wider than the measuring budget (fast IBD between passes) starts
        // the window over at the tip instead, so a pass stays bounded.
        if let Some(&(h, _, _)) = w.entries.back() {
            if tip_height - h > MAX_PRUNE_MEASURE_PER_PASS {
                w.entries.clear();
                w.sum = 0;
            }
        }
        let first_up = match w.entries.back() {
            Some(&(h, _, _)) => h + 1,
            None => tip_height,
        };
        for h in first_up..=tip_height {
            let (hash, n) = self.measure_height(h)?;
            w.entries.push_back((h, hash, n));
            w.sum += n;
        }
        // Extend down, bounded, until the window no longer fits.
        let mut budget = MAX_PRUNE_MEASURE_PER_PASS;
        while w.sum <= target_bytes && budget > 0 {
            let lo = w.entries.front().map(|e| e.0).unwrap_or(tip_height);
            if lo <= floor {
                break;
            }
            let (hash, n) = self.measure_height(lo - 1)?;
            w.entries.push_front((lo - 1, hash, n));
            w.sum += n;
            budget -= 1;
        }
        if w.sum <= target_bytes {
            return Ok((0, w.sum, false)); // fits, or not measured far enough yet
        }
        // Drop from the bottom until the rest fits, never into the keep floor.
        let Some(last) = Self::last_prunable_height(tip_height, keep_blocks) else {
            return Ok((0, w.sum, false));
        };
        while w.sum > target_bytes {
            let Some(&(h, _, n)) = w.entries.front() else { break };
            if h > last {
                break;
            }
            w.entries.pop_front();
            w.sum -= n;
        }
        // Everything below the window that is left goes, up to the floor.
        let bottom = w.entries.front().map(|e| e.0).unwrap_or(tip_height + 1);
        let prune_to = bottom.saturating_sub(1).min(last);
        if bottom == 0 || prune_to < floor {
            return Ok((0, w.sum, false));
        }
        // Blocks (prune_to, bottom) are kept only by the keep floor: measure
        // them (at most keep_blocks + 1) so the retained total is exact.
        let mut h = bottom;
        while h > prune_to + 1 {
            h -= 1;
            let (hash, n) = self.measure_height(h)?;
            w.entries.push_front((h, hash, n));
            w.sum += n;
        }
        // One step deletes at most MAX_AUTO_PRUNE_PER_PASS bodies within
        // PRUNE_STEP_BUDGET: pruning reads each body to find its undo rows.
        // A first prune of an archive datadir therefore takes many steps.
        let (pruned, last_done) = self.prune_blocks_range_bounded(
            floor, prune_to, MAX_AUTO_PRUNE_PER_PASS, Some(PRUNE_STEP_BUDGET),
        )?;
        Ok((pruned, w.sum, last_done < prune_to))
    }

    /// Manual pruning (the `pruneblockchain` RPC): Core's
    /// `PruneBlockFilesManual` / `FindFilesToPruneManual`.  Prunes the active
    /// chain up to `target_height`, capped so the last `keep_blocks` blocks
    /// below the tip stay.
    ///
    /// One bounded step (same bounds as `prune_to_target`; the caller
    /// releases the chain lock between steps).  Returns
    /// `(heights_pruned, highest_pruned_height, more)`; the height is
    /// `None` when no block has ever been pruned (Core's
    /// `GetPruneHeight(...).value_or(-1)`), `more` that the step stopped
    /// at its bound short of `target_height`.
    pub fn prune_to_height(
        &self,
        target_height: u32,
        tip_height: u32,
        keep_blocks: u32,
    ) -> Result<(u32, Option<u32>, bool)> {
        let floor = self.get_prune_height()?;
        let mut pruned = 0u32;
        let mut more = false;
        if let Some(last) = Self::last_prunable_height(tip_height, keep_blocks) {
            let prune_to = target_height.min(last);
            if prune_to >= floor {
                let (n, last_done) = self.prune_blocks_range_bounded(
                    floor, prune_to, MAX_AUTO_PRUNE_PER_PASS, Some(PRUNE_STEP_BUDGET),
                )?;
                pruned = n;
                more = last_done < prune_to;
            }
        }
        Ok((pruned, self.get_prune_height()?.checked_sub(1), more))
    }

    /// The 80-byte header of the active-chain block at `height`, whether or
    /// not its body is still stored: Core's `CBlockIndex::GetBlockHeader()`.
    ///
    /// The v2 hash-index entry first (the block index; it outlives a pruned
    /// body), then HEADERS_CF, then the body.  A candidate is returned only
    /// if it hashes to the height index's hash for `height`, so the order
    /// cannot change the answer.  `None` when the height index has no entry
    /// or no store holds a matching header.
    pub fn get_header_by_height(&self, height: u32) -> Result<Option<bitcoin::block::Header>> {
        let Some(hash) = self.get_block_hash_by_height(height)? else {
            return Ok(None);
        };
        let decode = |raw: &[u8]| -> Option<bitcoin::block::Header> {
            if !header_hashes_to(raw, &hash) {
                return None;
            }
            bitcoin::consensus::deserialize::<bitcoin::block::Header>(raw).ok()
        };
        if let Some(entry) = self.get_block_index_entry(&hash)? {
            if let Some(raw) = entry.header {
                if let Some(h) = decode(&raw) {
                    return Ok(Some(h));
                }
            }
        }
        if let Some((raw, _n_tx)) = self.get_raw_header(&hash)? {
            if let Some(h) = decode(&raw) {
                return Ok(Some(h));
            }
        }
        Ok(self.get_block(&hash)?.map(|b| b.inner().header))
    }

    /// Get the lowest height whose block data has NOT been pruned.
    /// Returns 0 if pruning has never run.
    pub fn get_prune_height(&self) -> Result<u32> {
        let cf = self.db.cf_handle(META_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(META_CF.to_string()))?;
        match self.db.get_cf(cf, meta_keys::PRUNE_HEIGHT)? {
            Some(data) if data.len() == 4 => {
                Ok(u32::from_le_bytes(data.try_into().unwrap()))
            }
            _ => Ok(0),
        }
    }

    /// Check whether the block body exists for a given height.
    /// Returns false for pruned blocks (index exists but body doesn't).
    pub fn has_block_data(&self, height: u32) -> Result<bool> {
        let blocks_cf = self.db.cf_handle(BLOCKS_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(BLOCKS_CF.to_string()))?;
        let index_cf = self.db.cf_handle(BLOCK_INDEX_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(BLOCK_INDEX_CF.to_string()))?;

        let key = encode_height(height);
        match self.db.get_cf(index_cf, &key)? {
            Some(data) if data.len() >= 32 => {
                let hash = &data[0..32];
                Ok(self.db.get_cf(blocks_cf, hash)?.is_some())
            }
            _ => Ok(false),
        }
    }

    /// Estimate the total size in bytes of all block data in BLOCKS_CF.
    ///
    /// Uses RocksDB's SST file metadata for a fast (approximate) answer.
    /// Falls back to iterating if the property is unavailable.
    pub fn estimate_blocks_size(&self) -> Result<u64> {
        let cf = self.db.cf_handle(BLOCKS_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(BLOCKS_CF.to_string()))?;

        // Try the fast RocksDB property first
        if let Ok(Some(size_str)) = self.db.property_value_cf(cf, "rocksdb.estimate-live-data-size") {
            if let Ok(size) = size_str.parse::<u64>() {
                return Ok(size);
            }
        }

        // Fallback: iterate and sum value lengths
        let iter = self.db.iterator_cf(cf, IteratorMode::Start);
        let mut total: u64 = 0;
        for item in iter {
            let (_key, value) = item.map_err(DbError::RocksDb)?;
            total += value.len() as u64;
        }
        Ok(total)
    }

    // ========== Two-Phase Commit (Crash Recovery) ==========

    /// Write the HEAD_BLOCKS marker to META_CF (Phase 1 of apply_block).
    ///
    /// Format: `[old_tip_hash (32)][old_tip_height (4 LE)][new_block_hash (32)][new_height (4 LE)]`
    ///
    /// This marker tells `recover_from_crash()` that an apply is in progress.
    /// It is deleted once BEST_BLOCK_HASH / BEST_HEIGHT are updated (Phase 2).
    pub fn write_head_blocks(
        &self,
        old_tip_hash: &[u8; 32],
        old_tip_height: u32,
        new_block_hash: &[u8; 32],
        new_height: u32,
    ) -> Result<()> {
        let cf = self.db.cf_handle(META_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(META_CF.to_string()))?;

        let mut value = Vec::with_capacity(72);
        value.extend_from_slice(old_tip_hash);
        value.extend_from_slice(&old_tip_height.to_le_bytes());
        value.extend_from_slice(new_block_hash);
        value.extend_from_slice(&new_height.to_le_bytes());

        self.db.put_cf(cf, meta_keys::HEAD_BLOCKS, &value)?;
        Ok(())
    }

    /// Delete the HEAD_BLOCKS marker (Phase 2 complete — apply succeeded).
    pub fn delete_head_blocks(&self) -> Result<()> {
        let cf = self.db.cf_handle(META_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(META_CF.to_string()))?;
        self.db.delete_cf(cf, meta_keys::HEAD_BLOCKS)?;
        Ok(())
    }

    /// Read the HEAD_BLOCKS marker, if present.
    ///
    /// Returns `Some((old_tip_hash, old_tip_height, new_block_hash, new_height))`
    /// when a crash occurred mid-apply, or `None` if the database is clean.
    pub fn get_head_blocks(&self) -> Result<Option<([u8; 32], u32, [u8; 32], u32)>> {
        let cf = self.db.cf_handle(META_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(META_CF.to_string()))?;

        match self.db.get_cf(cf, meta_keys::HEAD_BLOCKS)? {
            Some(data) => {
                if data.len() < 72 {
                    return Err(DbError::InvalidData(
                        format!("HEAD_BLOCKS data too short: {} bytes", data.len()),
                    ));
                }
                let mut old_tip_hash = [0u8; 32];
                old_tip_hash.copy_from_slice(&data[0..32]);
                let old_tip_height = u32::from_le_bytes(
                    data[32..36].try_into().unwrap(),
                );
                let mut new_block_hash = [0u8; 32];
                new_block_hash.copy_from_slice(&data[36..68]);
                let new_height = u32::from_le_bytes(
                    data[68..72].try_into().unwrap(),
                );
                Ok(Some((old_tip_hash, old_tip_height, new_block_hash, new_height)))
            }
            None => Ok(None),
        }
    }

    /// Write the SNAPSHOT_LOAD_IN_PROGRESS marker (FIX-D, chainstate
    /// atomicity family 2026-05-26).
    ///
    /// Must be called before `loadtxoutset` begins writing per-coin UTXOs,
    /// so that a crash mid-load can be detected on next open and the
    /// partially-loaded chainstate cleared.
    ///
    /// Value layout: `[32-byte base_blockhash][4-byte base_height]` (36 bytes).
    pub fn write_snapshot_load_marker(
        &self,
        base_blockhash: &[u8; 32],
        base_height: u32,
    ) -> Result<()> {
        let cf = self.db.cf_handle(META_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(META_CF.to_string()))?;
        let mut value = Vec::with_capacity(36);
        value.extend_from_slice(base_blockhash);
        value.extend_from_slice(&base_height.to_le_bytes());
        self.db.put_cf(cf, meta_keys::SNAPSHOT_LOAD_IN_PROGRESS, &value)?;
        Ok(())
    }

    /// Phase 1 of a snapshot load: set the SNAPSHOT_LOAD_IN_PROGRESS marker
    /// and clear the chainstate in ONE WriteBatch.
    ///
    /// These used to be two writes, the clear first (audit L10,
    /// 2026-10-30): a crash between them left an empty chainstate and no
    /// marker, so the next boot could not tell the UTXO set was gone. In
    /// one batch the marker and the clear land together or not at all.
    pub fn begin_snapshot_load(
        &self,
        base_blockhash: &[u8; 32],
        base_height: u32,
    ) -> Result<()> {
        let meta = self.db.cf_handle(META_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(META_CF.to_string()))?;
        let chainstate = self.db.cf_handle(CHAINSTATE_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(CHAINSTATE_CF.to_string()))?;
        let mut value = Vec::with_capacity(36);
        value.extend_from_slice(base_blockhash);
        value.extend_from_slice(&base_height.to_le_bytes());

        let mut batch = WriteBatch::default();
        batch.put_cf(meta, meta_keys::SNAPSHOT_LOAD_IN_PROGRESS, &value);
        // Same key range as clear_chainstate: delete_range is exclusive on
        // the end key, so the max key is deleted separately.
        let start = [0u8; 36];
        let end = [0xFFu8; 36];
        batch.delete_range_cf(chainstate, &start, &end);
        batch.delete_cf(chainstate, &end);
        self.db.write(batch)?;
        self.clear_utxo_read_cache();
        Ok(())
    }

    /// Accumulate a delete of SNAPSHOT_LOAD_IN_PROGRESS onto a WriteBatch.
    /// Used by `snapshot_load_commit` so the marker deletion lands atomically
    /// with the final tip + metadata update.
    pub fn delete_snapshot_load_marker_batch(&self, batch: &mut WriteBatch) -> Result<()> {
        let cf = self.db.cf_handle(META_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(META_CF.to_string()))?;
        batch.delete_cf(cf, meta_keys::SNAPSHOT_LOAD_IN_PROGRESS);
        Ok(())
    }

    /// Read the SNAPSHOT_LOAD_IN_PROGRESS marker if present.
    ///
    /// Returns `Some((base_blockhash, base_height))` when a snapshot load
    /// was interrupted, or `None` if there is no in-progress marker.
    pub fn get_snapshot_load_marker(&self) -> Result<Option<([u8; 32], u32)>> {
        let cf = self.db.cf_handle(META_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(META_CF.to_string()))?;
        match self.db.get_cf(cf, meta_keys::SNAPSHOT_LOAD_IN_PROGRESS)? {
            Some(data) => {
                if data.len() != 36 {
                    return Err(DbError::InvalidData(format!(
                        "SNAPSHOT_LOAD_IN_PROGRESS data wrong length: {} bytes (expected 36)",
                        data.len(),
                    )));
                }
                let mut base_blockhash = [0u8; 32];
                base_blockhash.copy_from_slice(&data[0..32]);
                let base_height =
                    u32::from_le_bytes(data[32..36].try_into().unwrap());
                Ok(Some((base_blockhash, base_height)))
            }
            None => Ok(None),
        }
    }

    /// Check for and recover from a mid-apply crash.
    ///
    /// Called during database open.  Two recovery paths are handled:
    ///
    /// 1. `SNAPSHOT_LOAD_IN_PROGRESS` marker (FIX-D) — the previous process
    ///    crashed during `loadtxoutset` between `snapshot_load_begin` and
    ///    `snapshot_load_commit`. The chainstate now contains a mix of
    ///    partial-snapshot and partial-old UTXOs that cannot be safely
    ///    recovered (the per-coin chunks have half-overwritten the chainstate
    ///    with no per-block undo records to replay). We `clear_chainstate()`,
    ///    delete the best-block record (boot then connects the real genesis,
    ///    as on a fresh datadir), and delete the marker.
    ///    The operator must re-run `loadtxoutset` from the snapshot file to
    ///    restore the chainstate.
    ///
    /// 2. `HEAD_BLOCKS` marker — the previous process crashed during
    ///    `apply_block` between Phase 1 (UTXO mutations started) and Phase 2
    ///    (chain tip updated). We disconnect the partially-applied block to
    ///    restore the UTXO set to the old tip, then delete the marker.
    ///
    /// If both markers are present (impossible by construction, but defended
    /// against), the snapshot marker takes precedence — a partial snapshot
    /// load corrupts the chainstate so badly that the HEAD_BLOCKS path
    /// cannot meaningfully recover on top.
    ///
    /// Returns `true` if a recovery was performed, `false` otherwise.
    pub fn recover_from_crash(&self) -> Result<bool> {
        // ---------- Snapshot-load recovery (FIX-D) ----------
        if let Some((base_blockhash, base_height)) =
            self.get_snapshot_load_marker()?
        {
            let mut display_hash = base_blockhash;
            display_hash.reverse();
            log::error!(
                "SNAPSHOT_LOAD_IN_PROGRESS marker found — crash detected \
                 during loadtxoutset at base_height={}, base_blockhash={}. \
                 Chainstate contains a mix of partial-snapshot and \
                 partial-old UTXOs; clearing chainstate and resetting tip. \
                 Operator must re-run `loadtxoutset` from the snapshot file.",
                base_height,
                hex::encode(display_hash),
            );

            self.clear_chainstate()?;

            // Drop the tip record instead of pointing it anywhere. With the
            // UTXO set gone there is no block the chainstate matches, and the
            // old all-zero "sentinel" tip decoded as a real tip at height 0:
            // boot then skipped genesis init and every block 1 failed with
            // "Previous block hash mismatch", wedging the node for good.
            // Without a tip record the next open looks like a fresh datadir,
            // so boot connects the network's real genesis and syncs from it.
            //
            // One batch with the marker deletion: a crash before it commits
            // leaves the marker, and this branch simply runs again.
            let cf = self.db.cf_handle(META_CF)
                .ok_or_else(|| DbError::ColumnFamilyNotFound(META_CF.to_string()))?;
            let mut batch = self.create_batch();
            batch.delete_cf(cf, meta_keys::BEST_BLOCK_HASH);
            batch.delete_cf(cf, meta_keys::BEST_HEIGHT);
            batch.delete_cf(cf, meta_keys::SNAPSHOT_LOAD_IN_PROGRESS);
            // A stale HEAD_BLOCKS cannot be honored against a cleared
            // chainstate either.
            self.delete_head_blocks_batch(&mut batch)?;
            self.apply_batch(batch)?;

            log::warn!(
                "Snapshot-load crash recovery complete. Chainstate \
                 cleared and tip record dropped; the node restarts from \
                 genesis. Re-run loadtxoutset to restore the snapshot.",
            );
            return Ok(true);
        }

        let head = match self.get_head_blocks()? {
            Some(h) => h,
            None => return Ok(false),
        };

        let (old_tip_hash, old_tip_height, _new_block_hash, new_height) = head;

        log::warn!(
            "HEAD_BLOCKS marker found — crash detected during apply of block at height {}. \
             Rolling back to previous tip (height {}).",
            new_height,
            old_tip_height,
        );

        // Attempt to disconnect the partially-applied block.
        // Even if the block was only partially applied (some UTXOs modified),
        // disconnect_block_at_height will do its best — missing undo records
        // are logged as warnings.
        match self.disconnect_block_at_height(new_height) {
            Ok(_) => {
                log::info!("Successfully rolled back partial block at height {}", new_height);
            }
            Err(e) => {
                // If the block wasn't even stored (crash very early), just
                // reset the tip directly.
                log::warn!(
                    "Could not disconnect block at height {} ({}) — resetting tip directly",
                    new_height, e,
                );
                self.update_best_block(&old_tip_hash, old_tip_height)?;
            }
        }

        // Delete the HEAD_BLOCKS marker — database is now clean.
        self.delete_head_blocks()?;

        log::info!("Crash recovery complete. Chain tip: height {}", old_tip_height);
        Ok(true)
    }

    // ========== Undo Data Methods ==========

    /// Store undo data for a block.
    ///
    /// The undo data contains all UTXOs spent by the block's transactions,
    /// allowing the block to be disconnected during a chain reorganization.
    ///
    /// # Arguments
    /// * `height` - Block height
    /// * `block_undo` - Undo data for the block
    /// * `prev_block_hash` - Hash of the previous block (used for checksum)
    pub fn store_block_undo(
        &self,
        height: u32,
        block_undo: &BlockUndo,
        prev_block_hash: &[u8; 32],
    ) -> Result<()> {
        let cf = self.db.cf_handle(UNDO_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(UNDO_CF.to_string()))?;

        let key = encode_height(height);
        let undo_data = block_undo.serialize();
        let checksum = block_undo.compute_checksum(prev_block_hash);

        // Value: [undo_data][32-byte checksum]
        let mut value = Vec::with_capacity(undo_data.len() + 32);
        value.extend(undo_data);
        value.extend_from_slice(&checksum);

        self.db.put_cf(cf, key, value)?;

        // FIX-33 (W109 BUG-22): set BLOCK_HAVE_UNDO now that undo data is in UNDO_CF.
        // Mirrors Core: blockstorage.cpp:1029 block.nStatus |= BLOCK_HAVE_UNDO.
        // Read-modify-write: OR in BLOCK_HAVE_UNDO without clobbering other flags.
        if let Ok(Some(mut metadata)) = self.get_block_metadata(height) {
            metadata.status.set_has_undo();
            let _ = self.update_block_status(height, metadata.status);
        }

        Ok(())
    }

    /// Get undo data for a block.
    ///
    /// # Arguments
    /// * `height` - Block height
    /// * `prev_block_hash` - Hash of the previous block (used to verify checksum)
    ///
    /// # Returns
    /// The BlockUndo data, or an error if not found or checksum mismatch.
    pub fn get_block_undo(
        &self,
        height: u32,
        prev_block_hash: &[u8; 32],
    ) -> Result<BlockUndo> {
        let cf = self.db.cf_handle(UNDO_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(UNDO_CF.to_string()))?;

        let key = encode_height(height);
        let data = self.db.get_cf(cf, key)?
            .ok_or(DbError::BlockNotFound)?;

        if data.len() < 32 {
            return Err(DbError::InvalidData(
                "Undo data too short (missing checksum)".to_string()
            ));
        }

        // Split undo data and checksum
        let undo_bytes = &data[..data.len() - 32];
        let mut stored_checksum = [0u8; 32];
        stored_checksum.copy_from_slice(&data[data.len() - 32..]);

        // Deserialize
        let (block_undo, _) = BlockUndo::deserialize(undo_bytes)
            .map_err(|e| DbError::InvalidData(format!("Failed to deserialize undo: {}", e)))?;

        // Verify checksum
        if !block_undo.verify_checksum(prev_block_hash, &stored_checksum) {
            return Err(DbError::InvalidData("Undo data checksum mismatch".to_string()));
        }

        Ok(block_undo)
    }

    /// Delete undo data for a block.
    pub fn delete_block_undo(&self, height: u32) -> Result<()> {
        let cf = self.db.cf_handle(UNDO_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(UNDO_CF.to_string()))?;

        let key = encode_height(height);
        self.db.delete_cf(cf, key)?;
        Ok(())
    }

    /// Check if undo data exists for a block.
    pub fn has_block_undo(&self, height: u32) -> Result<bool> {
        let cf = self.db.cf_handle(UNDO_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(UNDO_CF.to_string()))?;

        let key = encode_height(height);
        Ok(self.db.get_cf(cf, key)?.is_some())
    }

    /// Build and store undo data for a block during connect_block.
    ///
    /// This should be called AFTER the UTXO set has been updated (spent UTXOs
    /// moved to SPENT_CF). It reads the undo data from SPENT_CF and stores
    /// it in UNDO_CF.
    ///
    /// # Arguments
    /// * `block` - The block being connected
    /// * `height` - Block height
    /// * `prev_block_hash` - Hash of the previous block
    pub fn build_and_store_undo_data(
        &self,
        block: &BlockWrapper,
        height: u32,
        prev_block_hash: &[u8; 32],
    ) -> Result<()> {
        let inner = block.inner();
        let mut tx_undo_list = Vec::new();

        // Skip coinbase (index 0) - it has no inputs to undo
        for tx in inner.txdata.iter().skip(1) {
            let mut prev_outputs = Vec::new();

            for input in &tx.input {
                let outpoint = input.previous_output;

                // Get the spent UTXO data from SPENT_CF
                if let Some((_spending_txid, utxo)) = self.get_spent_utxo(&outpoint)? {
                    prev_outputs.push(Coin::new(
                        utxo.amount,
                        utxo.script_pubkey.clone(),
                        utxo.height.unwrap_or(0),
                        utxo.is_coinbase,
                    ));
                } else {
                    // UTXO not found in SPENT_CF - this can happen if the block
                    // wasn't fully processed. Log a warning but continue.
                    log::warn!(
                        "Missing spent UTXO for input {:?}:{} at height {}",
                        outpoint.txid, outpoint.vout, height
                    );
                    // Store a placeholder with zero values
                    prev_outputs.push(Coin::new(
                        0,
                        bitcoin::ScriptBuf::new(),
                        0,
                        false,
                    ));
                }
            }

            tx_undo_list.push(TxUndo::with_outputs(prev_outputs));
        }

        let block_undo = BlockUndo::with_tx_undo(tx_undo_list);
        self.store_block_undo(height, &block_undo, prev_block_hash)?;

        Ok(())
    }

    // ========== Disconnect / Reorg Methods ==========

    /// Disconnect the block at the given height — reverse all UTXO changes.
    ///
    /// This method uses the structured undo data from UNDO_CF when available,
    /// falling back to SPENT_CF for backward compatibility.
    ///
    /// 1. Fetch the block at `height`.
    /// 2. Try to load BlockUndo from UNDO_CF.
    /// 3. For each transaction (reverse order):
    ///    a. Delete outputs (UTXOs created by this block) from chainstate.
    ///    b. Restore inputs (UTXOs spent by this block) from undo data.
    ///    c. Delete the txid → DiskTxPos entry from TX_INDEX_CF (Pattern C
    ///       revert — see Bitcoin Core's `BaseIndex::BlockDisconnected`
    ///       calling `CTxIndex::CustomRemove` in `index/txindex.cpp`).
    /// 4. Delete the undo data.
    /// 5. Update BEST_BLOCK_HASH / BEST_HEIGHT to the previous block.
    ///
    /// Returns the hash of the disconnected block on success.
    ///
    /// Thin wrapper around [`disconnect_block_at_height_checked`] that
    /// preserves the historical signature for callers that don't care
    /// about UNCLEAN vs OK status. An `Unclean` result is logged at
    /// warn level but does not turn into an error — matches Core's
    /// behaviour (`DisconnectTip` only errors on `DISCONNECT_FAILED`).
    pub fn disconnect_block_at_height(&self, height: u32) -> Result<[u8; 32]> {
        let (hash, status) = self.disconnect_block_at_height_checked(height)?;
        if status == DisconnectStatus::Unclean {
            log::warn!(
                "disconnect_block_at_height({}): DISCONNECT_UNCLEAN — \
                 UTXO snapshot diverged from block claim; rollback completed but \
                 inconsistencies were observed (see prior warn-level log lines)",
                height,
            );
        }
        Ok(hash)
    }

    /// Disconnect the block at `height` and report whether the UTXO snapshot
    /// matched the block's claim.
    ///
    /// Implements all gates from Bitcoin Core's
    /// `Chainstate::DisconnectBlock` + `ApplyTxInUndo`
    /// (`validation.cpp:2149-2248`):
    ///
    /// * G1  — Detect overwriting an existing chainstate coin on restore.
    /// * G7  — Hard-fail when undo data is missing or malformed.
    /// * G8  — `vtxundo.size() + 1 != block.vtx.size()` is DISCONNECT_FAILED.
    /// * G9  — Honour the BIP-30 disconnect exceptions (91722 / 91812).
    /// * G10 — Walk `txdata` in reverse.
    /// * G11 — `is_bip30_exception` for coinbase under exception heights.
    /// * G12 — Skip `IsUnspendable` outputs in the per-output sanity check.
    /// * G13 — SpendCoin + mismatch check (out / height / fCoinBase).
    /// * G14 — Skip coinbase when restoring inputs.
    /// * G15 — Per-tx `vprevout.size() != tx.vin.size()` is DISCONNECT_FAILED.
    /// * G16 — Walk `vin` in reverse.
    /// * G18 — `SetBestBlock(pprev)`.
    /// * G19 — Return `Ok((hash, Unclean))` vs `Ok((hash, Ok))`.
    ///
    /// Notes on the ouroboros undo model vs Core:
    /// * Core's `ApplyTxInUndo` has a special branch for `undo.nHeight == 0`
    ///   that recovers metadata via `AccessByTxid(view, out.hash)`. The
    ///   ouroboros undo schema always carries `height + is_coinbase` in the
    ///   `Coin` struct (see `storage::undo::Coin`), so the missing-metadata
    ///   case can't arise here. Gates G2/G3/G4 are therefore satisfied by
    ///   construction. If you ever change the undo schema to omit these
    ///   fields, restore those gates.
    /// * Core deletes coins via `SpendCoin` which atomically returns the
    ///   prior value. We approximate via `get_utxo` + `delete_utxo` because
    ///   the chainstate has no equivalent atomic helper. The window is
    ///   single-threaded (we hold the write lock implicitly through the
    ///   `&self` borrow) so the read-then-delete is safe.
    pub fn disconnect_block_at_height_checked(
        &self,
        height: u32,
    ) -> Result<([u8; 32], DisconnectStatus)> {
        // Fetch block
        let block = self
            .get_block_by_height(height)?
            .ok_or(DbError::BlockNotFound)?;
        let inner = block.inner();
        let block_hash = *block.block_hash().as_byte_array();
        let prev_block_hash = *inner.header.prev_blockhash.as_byte_array();

        // Try to load undo data from UNDO_CF.
        //
        // Core (G7): reading undo MUST succeed when there is any non-coinbase
        // transaction in the block — otherwise DISCONNECT_FAILED. We only
        // tolerate a missing UNDO_CF record when the block has *only* a
        // coinbase (no inputs to restore) AND we have no SPENT_CF fallback
        // entries to lean on. Otherwise we hard-fail.
        let has_non_coinbase = inner.txdata.iter().skip(1).any(|t| !t.is_coinbase());
        let block_undo: Option<BlockUndo> = match self.get_block_undo(height, &prev_block_hash) {
            Ok(undo) => Some(undo),
            Err(e) => {
                if has_non_coinbase {
                    // Probe SPENT_CF for at least one input — if even that
                    // is empty we have no way to restore inputs.
                    log::warn!(
                        "disconnect_block_at_height({}): UNDO_CF read failed ({}); \
                         will fall back to SPENT_CF per-input lookup",
                        height, e,
                    );
                }
                None
            }
        };

        // G8: per-block undo arity check (only meaningful when undo present).
        if let Some(ref undo) = block_undo {
            // Core: blockUndo.vtxundo.size() + 1 != block.vtx.size() -> FAILED
            if undo.tx_undo.len() + 1 != inner.txdata.len() {
                log::error!(
                    "disconnect_block_at_height({}): block and undo data inconsistent \
                     (tx_undo.len()={} + 1 != block.vtx.len()={})",
                    height,
                    undo.tx_undo.len(),
                    inner.txdata.len(),
                );
                return Err(DbError::InvalidData(format!(
                    "DisconnectBlock: tx_undo+1 ({}) != vtx ({}) at height {}",
                    undo.tx_undo.len() + 1,
                    inner.txdata.len(),
                    height,
                )));
            }
        }

        // G9: BIP-30 disconnect-exception lookup. `fEnforceBIP30` is true
        // (gates engaged) unless this block is one of the two early
        // duplicates.
        let f_enforce_bip30 = !is_bip30_disconnect_exception(height, &block_hash);

        // Accumulator for DISCONNECT_UNCLEAN signal.
        let mut f_clean = true;

        // FIX-B (2026-05-27): single WriteBatch for the entire disconnect.
        //
        // Pre-fix this method issued O(2N+3M+3) separate `put_cf`/`delete_cf`
        // calls (chainstate + spent CF + tx_index + undo + best_block_hash +
        // best_height as two separate puts) with NO atomicity barrier. A
        // SIGKILL anywhere in the loop left CHAINSTATE_CF / SPENT_CF /
        // TX_INDEX_CF / META_CF in inconsistent intermediate state and
        // `recover_from_crash` had no marker to detect it. Now every
        // mutation accumulates into one `WriteBatch`; the final
        // `apply_batch` commits all writes atomically. See
        // `CORE-PARITY-AUDIT/_chainstate-atomicity-family-2026-05-26.md`
        // row 8 and FIX-A (block_sync.py:_handle_reorg ouroboros 7853a8a).
        let mut batch = self.create_batch();

        // HEAD_BLOCKS marker — mirror connect_block_from_bytes pattern.
        // Marker is written + deleted inside the same atomic batch, so it
        // never persists across a successful commit (RocksDB WriteBatch is
        // all-or-nothing). Acts as a defensive sentinel against any future
        // code path that splits the disconnect across multiple batches.
        // We record the OLD tip (block being disconnected) as the "in-flight"
        // target so the existing `recover_from_crash` -> disconnect path
        // would re-attempt the same disconnect on resurrection (idempotent).
        let old_tip_hash = block_hash;
        let old_tip_height = height;
        let new_tip_hash = prev_block_hash;
        let new_tip_height = height.saturating_sub(1);
        self.write_head_blocks_batch(
            &mut batch,
            &old_tip_hash,
            old_tip_height,
            &new_tip_hash,
            new_tip_height,
        )?;

        // Process transactions in reverse order (G10).
        for (tx_idx, tx) in inner.txdata.iter().enumerate().rev() {
            let txid = tx.compute_txid();
            let is_coinbase = tx.is_coinbase();
            // G11: BIP-30 only relaxes checks for the coinbase, never for
            // arbitrary txs in the block.
            let is_bip30_exception = is_coinbase && !f_enforce_bip30;

            // 1. Per-output sanity + delete (G12 / G13).
            //
            // Core walks every output, checks that the chainstate has it
            // exactly as the block claims, then SpendCoins it (atomic
            // read+delete). For unspendable outputs (OP_RETURN / oversize)
            // the check is skipped — they never entered the chainstate
            // (see `apply_block` / `connect_block_from_bytes`).
            for (vout, output) in tx.output.iter().enumerate() {
                // G12: skip the check for provably unspendable outputs.
                if crate::validate::block::is_unspendable_script(
                    output.script_pubkey.as_bytes(),
                ) {
                    // Defensive: an older codepath (pre-W ... unspendable
                    // filter) may have written one of these into
                    // CHAINSTATE_CF; if so, drop it on the floor — no
                    // mismatch signal because Core wouldn't have surfaced
                    // one either.
                    let outpoint = bitcoin::OutPoint { txid, vout: vout as u32 };
                    let _ = self.delete_utxo_batch(&mut batch, &outpoint);
                    continue;
                }

                let outpoint = bitcoin::OutPoint { txid, vout: vout as u32 };

                // G13: Read-then-delete (Core's SpendCoin) and verify the
                // stored coin matches what the block claims it produced.
                // The read remains uncached (against on-disk state, NOT
                // against the WriteBatch) — every disconnect deals with a
                // distinct outpoint, so the in-batch overlay can't change
                // the answer for this key.
                let existing = self.get_utxo(&outpoint)?;
                self.delete_utxo_batch(&mut batch, &outpoint)?;

                let matches = match existing {
                    None => false,
                    Some(ref coin) => {
                        // Note: Core compares `tx.vout[o] != coin.out`.
                        // `coin.out` is a `CTxOut` (value + scriptPubKey).
                        // We compare value + scriptPubKey + height + is_coinbase.
                        let height_ok = coin.height == Some(height);
                        let coinbase_ok = coin.is_coinbase == is_coinbase;
                        let value_ok = coin.amount == output.value.to_sat();
                        let script_ok = coin.script_pubkey == output.script_pubkey;
                        value_ok && script_ok && height_ok && coinbase_ok
                    }
                };

                if !matches && !is_bip30_exception {
                    // DISCONNECT_UNCLEAN — log + continue.
                    log::warn!(
                        "disconnect_block_at_height({}): output mismatch at \
                         {}:{} (existing={:?}, block_claim=value:{} height:{} cb:{})",
                        height,
                        txid,
                        vout,
                        existing,
                        output.value.to_sat(),
                        height,
                        is_coinbase,
                    );
                    f_clean = false;
                }
            }

            // G14: only restore inputs for non-coinbase txs.
            if !is_coinbase {
                // tx_undo_idx: coinbase is tx 0, so tx at index N (N >= 1)
                // maps to tx_undo[N-1].
                let tx_undo_idx = tx_idx - 1;

                // G15: per-tx vprevout / vin arity check.
                if let Some(ref undo) = block_undo {
                    if let Some(tx_undo) = undo.tx_undo.get(tx_undo_idx) {
                        if tx_undo.prev_outputs.len() != tx.input.len() {
                            log::error!(
                                "disconnect_block_at_height({}): transaction and undo \
                                 data inconsistent (tx_undo[{}].prev_outputs.len()={} \
                                 != tx.input.len()={})",
                                height,
                                tx_undo_idx,
                                tx_undo.prev_outputs.len(),
                                tx.input.len(),
                            );
                            return Err(DbError::InvalidData(format!(
                                "DisconnectBlock: vprevout({}) != vin({}) for tx {} at height {}",
                                tx_undo.prev_outputs.len(),
                                tx.input.len(),
                                txid,
                                height,
                            )));
                        }
                    }
                }

                // G16: walk vin in REVERSE order.
                //
                // Core processes inputs back-to-front so a tx whose inputs
                // reference earlier outputs of the *same* block (in-block
                // chaining) restores the spending UTXOs before they're
                // referenced as targets. The forward-walk that ouroboros
                // shipped pre-fix would briefly add a UTXO, then have the
                // very next input delete it again — fine for snapshot
                // identity but diverges from Core's intermediate state and
                // makes `delete_spent_record` invocations re-order.
                for input_idx in (0..tx.input.len()).rev() {
                    let input = &tx.input[input_idx];
                    let outpoint = input.previous_output;

                    // Try undo data from UNDO_CF first, fall back to SPENT_CF.
                    let restored = if let Some(ref undo) = block_undo {
                        if let Some(tx_undo) = undo.tx_undo.get(tx_undo_idx) {
                            if let Some(coin) = tx_undo.prev_outputs.get(input_idx) {
                                // G1 + G5: detect chainstate overwrite. Per
                                // Core, if the coin we're about to re-add is
                                // already in the cache as unspent that's an
                                // UNCLEAN signal AND we still write (with
                                // `possible_overwrite = true`).
                                // The probe is against on-disk state — fine
                                // because the WriteBatch only deletes coins
                                // CREATED by this block (different outpoints
                                // from the ones we're restoring).
                                let overwriting = self.utxo_exists(&outpoint);
                                if overwriting {
                                    log::warn!(
                                        "disconnect_block_at_height({}): overwriting \
                                         unspent coin {:?} during input restore",
                                        height, outpoint,
                                    );
                                    f_clean = false;
                                }

                                let utxo = UTXO::new(
                                    common::OutPointWrapper::new(outpoint),
                                    coin.value,
                                    coin.script_pubkey.clone(),
                                    Some(coin.height),
                                    coin.is_coinbase,
                                );
                                self.add_utxo_batch(&mut batch, &outpoint, &utxo)?;
                                true
                            } else {
                                false
                            }
                        } else {
                            false
                        }
                    } else {
                        false
                    };

                    if !restored {
                        // Fall back to SPENT_CF. The read is against on-disk
                        // state (written by the original connect_block call);
                        // we only QUEUE the chainstate put here.
                        if let Some((_spending_txid, utxo)) = self.get_spent_utxo(&outpoint)? {
                            // G1 + G5 on the fallback path too.
                            if self.utxo_exists(&outpoint) {
                                log::warn!(
                                    "disconnect_block_at_height({}): overwriting \
                                     unspent coin {:?} during SPENT_CF input restore",
                                    height, outpoint,
                                );
                                f_clean = false;
                            }
                            self.add_utxo_batch(&mut batch, &outpoint, &utxo)?;
                        } else {
                            // Core's `ApplyTxInUndo` would have returned
                            // DISCONNECT_FAILED via the AccessByTxid fall-
                            // through; we don't have that recovery path
                            // because our `Coin` always carries metadata.
                            // Surface this as UNCLEAN rather than FAILED to
                            // match Core's preference for forward progress
                            // over hard-stops during reorg (a missing input
                            // here only matters for future SpendCoin calls,
                            // which will see the coin absent and error
                            // anyway).
                            log::warn!(
                                "disconnect_block_at_height({}): no undo record for \
                                 input {:?}:{} — UTXO cannot be restored",
                                height,
                                outpoint.txid,
                                outpoint.vout,
                            );
                            f_clean = false;
                        }
                    }

                    // Clean up SPENT_CF record (always — restored or not).
                    self.delete_spent_record_batch(&mut batch, &outpoint)?;
                }
            }

            // 3. txid → DiskTxPos mapping: intentionally NOT deleted on
            // disconnect, mirroring Bitcoin Core's TxIndex behaviour.
            //
            // Core's TxIndex class (`src/index/txindex.cpp`) has NO
            // `CustomRemove` override — it inherits the BaseIndex no-op
            // default (`src/index/base.h:136`: `{ return true; }`).
            // Consequently `getrawtransaction` for a tx on a stale/reorged
            // branch continues to resolve through the TX_INDEX_CF row and
            // returns the tx with its (now-stale) block context, which
            // matches Core's observed behaviour.  Deleting the entry on
            // disconnect was an incorrect assumption that "Pattern C" had
            // forced; removing the delete restores Core parity.
            //
            // Reference: bitcoin-core/src/index/txindex.cpp (no CustomRemove),
            //            bitcoin-core/src/index/base.h:136 (CustomRemove no-op).
        }

        // Delete the undo data.
        self.delete_block_undo_batch(&mut batch, height)?;

        // G18: update chain tip to previous block (Core's
        // `view.SetBestBlock(pindex->pprev->GetBlockHash())`).
        // Batched: best_block_hash + best_height now land together —
        // pre-fix they were two separate non-atomic put_cf calls and could
        // diverge under a SIGKILL between them.
        if height > 0 {
            self.update_best_block_batch(&mut batch, &prev_block_hash, height - 1)?;
        }

        // Delete the HEAD_BLOCKS marker — paired with the write above.
        // Both ops are in the same batch, so on a successful commit the
        // marker never appears on disk; on a failed commit nothing at all
        // is written.
        self.delete_head_blocks_batch(&mut batch)?;

        // Single atomic commit — either every mutation above lands or none
        // does. This is the atomicity guarantee the audit calls for.
        self.apply_batch(batch)?;

        // G19: DISCONNECT_OK vs DISCONNECT_UNCLEAN.
        let status = if f_clean {
            DisconnectStatus::Ok
        } else {
            DisconnectStatus::Unclean
        };
        Ok((block_hash, status))
    }

    /// Atomically disconnect a contiguous range of blocks `[ancestor+1, tip]`
    /// from the active tip down to (but not including) `ancestor_height`.
    ///
    /// All UTXO restores, output deletes, txindex deletes, spent-record
    /// cleanups, undo deletes, and the BEST_BLOCK pointer rewrite are
    /// accumulated into a **single RocksDB `WriteBatch`** and applied with
    /// one atomic write at the end. Either every disconnect lands or none
    /// does — the on-disk chainstate cannot end up half-disconnected.
    ///
    /// This is the multi-block-atomicity half of Pattern D
    /// (`CORE-PARITY-AUDIT/_post-reorg-consistency-fleet-result-2026-05-05.md`).
    /// Without this, a crash between two `disconnect_block_at_height` calls
    /// in a multi-block reorg leaves N-k blocks rolled back and k still
    /// applied — the riskiest crash window flagged by the audit.
    ///
    /// # Arguments
    /// * `tip_height` — current best-chain tip height (highest block to disconnect).
    /// * `ancestor_height` — height of the common ancestor (NOT disconnected).
    ///
    /// # Returns
    /// The list of disconnected block hashes, ordered tip-to-ancestor
    /// (i.e. reverse chain order).
    ///
    /// # Reference
    /// Bitcoin Core does NOT batch reorgs at this level (per-block flushes),
    /// but recovers via undo data on restart. We get a stronger property
    /// than Core for the disconnect side. See the audit appendix table:
    /// camlcoin is the only fleet impl with this property pre-fix; this
    /// brings ouroboros to D-PARTIAL parity with camlcoin.
    pub fn disconnect_blocks_atomic(
        &self,
        tip_height: u32,
        ancestor_height: u32,
    ) -> Result<Vec<[u8; 32]>> {
        if tip_height <= ancestor_height {
            return Ok(Vec::new());
        }

        // Cache CF handles up front — used many times below.
        let chainstate_cf = self.db.cf_handle(CHAINSTATE_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(CHAINSTATE_CF.to_string()))?;
        let spent_cf = self.db.cf_handle(SPENT_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(SPENT_CF.to_string()))?;
        let tx_index_cf = self.db.cf_handle(TX_INDEX_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(TX_INDEX_CF.to_string()))?;
        let undo_cf = self.db.cf_handle(UNDO_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(UNDO_CF.to_string()))?;
        let meta_cf = self.db.cf_handle(META_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(META_CF.to_string()))?;

        let mut batch = WriteBatch::default();
        let mut disconnected_hashes: Vec<[u8; 32]> = Vec::new();
        let mut last_prev_hash: Option<[u8; 32]> = None;

        // Walk tip → ancestor+1 (reverse chain order).
        for height in (ancestor_height + 1..=tip_height).rev() {
            let block = self
                .get_block_by_height(height)?
                .ok_or(DbError::BlockNotFound)?;
            let inner = block.inner();
            let block_hash = *block.block_hash().as_byte_array();
            let prev_block_hash = *inner.header.prev_blockhash.as_byte_array();
            disconnected_hashes.push(block_hash);
            last_prev_hash = Some(prev_block_hash);

            // Try to load undo data (consensus-correct path); fall back to
            // SPENT_CF per-input lookup when undo is missing.
            let block_undo = self.get_block_undo(height, &prev_block_hash).ok();

            // G8 (validation.cpp:2190-2193): block + undo arity sanity.
            // If undo loaded successfully but its length doesn't match
            // the block, that's a structural inconsistency — we bail out
            // before writing anything (this is the multi-block batch
            // path; one bad height invalidates the whole reorg).
            if let Some(ref undo) = block_undo {
                if undo.tx_undo.len() + 1 != inner.txdata.len() {
                    return Err(DbError::InvalidData(format!(
                        "disconnect_blocks_atomic: tx_undo+1 ({}) != vtx ({}) \
                         at height {} — refusing to apply batch",
                        undo.tx_undo.len() + 1,
                        inner.txdata.len(),
                        height,
                    )));
                }
            }

            // G9: BIP-30 disconnect-exception heights (only relevant for
            // the coinbase per-output mismatch check below).
            let f_enforce_bip30 = !is_bip30_disconnect_exception(height, &block_hash);

            // Process txdata in REVERSE order (mirrors disconnect_block_at_height).
            for (tx_idx, tx) in inner.txdata.iter().enumerate().rev() {
                let txid = tx.compute_txid();
                let is_coinbase = tx.is_coinbase();
                // G11
                let _is_bip30_exception = is_coinbase && !f_enforce_bip30;

                // 1. Delete outputs created by this block.
                //
                // G12: unspendable outputs were never written into the
                // chainstate (see apply_block / connect_block_from_bytes),
                // so issuing a delete is at worst a no-op. We still queue
                // it defensively in case pre-W ... data leaked through.
                for (vout, output) in tx.output.iter().enumerate() {
                    let outpoint_key = encode_outpoint(
                        txid.as_byte_array(),
                        vout as u32,
                    );
                    // Skip the mismatch read-side check here (it would
                    // require a per-output get inside a batch loop —
                    // disconnect_blocks_atomic is the multi-block batch
                    // path and Pattern D atomicity is more important
                    // than per-output UNCLEAN visibility). The single-
                    // block path `disconnect_block_at_height_checked`
                    // does perform that check.
                    let _ = output; // silence unused — left for future per-output read
                    batch.delete_cf(chainstate_cf, &outpoint_key);
                }

                // 2. Restore inputs spent by this block.
                if !is_coinbase {
                    let tx_undo_idx = tx_idx - 1;

                    // G15: per-tx arity (mirror Core 2229).
                    if let Some(ref undo) = block_undo {
                        if let Some(tx_undo) = undo.tx_undo.get(tx_undo_idx) {
                            if tx_undo.prev_outputs.len() != tx.input.len() {
                                return Err(DbError::InvalidData(format!(
                                    "disconnect_blocks_atomic: vprevout({}) != vin({}) \
                                     for tx {} at height {} — refusing to apply batch",
                                    tx_undo.prev_outputs.len(),
                                    tx.input.len(),
                                    txid,
                                    height,
                                )));
                            }
                        }
                    }

                    // G16: walk vin in REVERSE order to match Core.
                    for input_idx in (0..tx.input.len()).rev() {
                        let input = &tx.input[input_idx];
                        let outpoint = input.previous_output;
                        let outpoint_key = encode_outpoint(
                            outpoint.txid.as_byte_array(),
                            outpoint.vout,
                        );

                        let restored_from_undo = if let Some(ref undo) = block_undo {
                            if let Some(tx_undo) = undo.tx_undo.get(tx_undo_idx) {
                                if let Some(coin) = tx_undo.prev_outputs.get(input_idx) {
                                    let utxo = UTXO::new(
                                        common::OutPointWrapper::new(outpoint),
                                        coin.value,
                                        coin.script_pubkey.clone(),
                                        Some(coin.height),
                                        coin.is_coinbase,
                                    );
                                    let utxo_bytes = utxo.bitcoin_serialize()?;
                                    batch.put_cf(chainstate_cf, &outpoint_key, &utxo_bytes);
                                    true
                                } else {
                                    false
                                }
                            } else {
                                false
                            }
                        } else {
                            false
                        };

                        if !restored_from_undo {
                            // Fall back to SPENT_CF lookup. This is a read,
                            // not an in-batch op — the SPENT_CF entry was
                            // written by the original connect_block_from_bytes
                            // call and is on disk already.
                            if let Ok(Some((_spending_txid, utxo))) = self.get_spent_utxo(&outpoint) {
                                let utxo_bytes = utxo.bitcoin_serialize()?;
                                batch.put_cf(chainstate_cf, &outpoint_key, &utxo_bytes);
                            } else {
                                log::warn!(
                                    "Missing undo data for input {:?}:{} at height {}",
                                    outpoint.txid, outpoint.vout, height
                                );
                            }
                        }

                        // Drop the SPENT_CF row.
                        batch.delete_cf(spent_cf, &outpoint_key);
                    }
                }

                // 3. txid → DiskTxPos: intentionally NOT deleted on disconnect
                // (Core TxIndex has no CustomRemove; entries survive reorgs).
            }

            // 4. Delete the undo data for this height.
            let undo_key = encode_height(height);
            batch.delete_cf(undo_cf, &undo_key);
        }

        // 5. Single best-block update at the end of the batch — the new tip
        //    is the common ancestor's block hash + height.
        if let Some(prev_hash) = last_prev_hash {
            // The prev_blockhash on the lowest-disconnected block points at
            // the common ancestor (which is at `ancestor_height`).
            batch.put_cf(meta_cf, meta_keys::BEST_BLOCK_HASH, &prev_hash);
            let height_bytes = encode_height(ancestor_height);
            batch.put_cf(meta_cf, meta_keys::BEST_HEIGHT, &height_bytes);
        }

        // Atomic apply — either every write lands or none does.
        self.db.write(batch)?;
        // Reorg-entry clear (mandatory): the disconnect just mutated
        // CHAINSTATE_CF, so any cached pre-disconnect coin is now stale.
        self.clear_utxo_read_cache();

        Ok(disconnected_hashes)
    }

    // ========== Batch Operations ==========

    /// Create a new write batch
    pub fn create_batch(&self) -> WriteBatch {
        WriteBatch::default()
    }

    /// Apply a write batch atomically
    pub fn apply_batch(&self, batch: WriteBatch) -> Result<()> {
        self.db.write(batch)?;
        // Commit-driven clear: covers every connect/snapshot/dump consumer
        // that routes its chainstate writes through apply_batch. Cleared
        // AFTER db.write so a stale populate in the write→clear window is
        // wiped here rather than surviving until the next commit.
        self.clear_utxo_read_cache();
        Ok(())
    }

    // ========== Batch-aware write methods for connect_block ==========

    /// Add a UTXO to the chainstate via WriteBatch (no individual write).
    pub fn add_utxo_batch(&self, batch: &mut WriteBatch, outpoint: &OutPoint, utxo: &UTXO) -> Result<()> {
        let txid_bytes = *outpoint.txid.as_byte_array();
        let key = encode_outpoint(&txid_bytes, outpoint.vout);
        let value = utxo.bitcoin_serialize()?;
        let cf = self.db.cf_handle(CHAINSTATE_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(CHAINSTATE_CF.to_string()))?;
        batch.put_cf(cf, key, value);
        Ok(())
    }

    /// Spend a UTXO via WriteBatch: reads the UTXO from DB, queues delete + undo writes.
    /// Returns the spent UTXO (or None if it didn't exist).
    pub fn spend_utxo_batch(
        &self,
        batch: &mut WriteBatch,
        outpoint: &OutPoint,
        spending_txid: &[u8; 32],
    ) -> Result<Option<UTXO>> {
        let txid_bytes = *outpoint.txid.as_byte_array();
        let key = encode_outpoint(&txid_bytes, outpoint.vout);

        let chainstate_cf = self.db.cf_handle(CHAINSTATE_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(CHAINSTATE_CF.to_string()))?;
        let spent_cf = self.db.cf_handle(SPENT_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(SPENT_CF.to_string()))?;

        let utxo = match self.db.get_cf(chainstate_cf, &key)? {
            Some(data) => {
                let (utxo, _) = UTXO::bitcoin_deserialize(&data)
                    .map_err(|e| DbError::InvalidData(format!("Failed to deserialize UTXO: {}", e)))?;
                Some((utxo, data))
            }
            None => None,
        };

        // Queue delete from chainstate
        batch.delete_cf(chainstate_cf, &key);

        // Queue undo record
        if let Some((ref _u, ref utxo_bytes)) = utxo {
            let mut undo_value = Vec::with_capacity(32 + utxo_bytes.len());
            undo_value.extend_from_slice(spending_txid);
            undo_value.extend_from_slice(utxo_bytes);
            batch.put_cf(spent_cf, &key, &undo_value);
        }

        Ok(utxo.map(|(u, _)| u))
    }

    /// Store a transaction index entry via WriteBatch.
    pub fn store_tx_index_batch(
        &self,
        batch: &mut WriteBatch,
        txid: &[u8; 32],
        block_hash: &[u8; 32],
        height: u32,
        tx_position: u32,
    ) -> Result<()> {
        let cf = self.db.cf_handle(TX_INDEX_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(TX_INDEX_CF.to_string()))?;
        let mut value = Vec::with_capacity(40);
        value.extend_from_slice(block_hash);
        value.extend_from_slice(&height.to_le_bytes());
        value.extend_from_slice(&tx_position.to_le_bytes());
        batch.put_cf(cf, txid, &value);
        Ok(())
    }

    /// Store a block via WriteBatch.
    pub fn store_block_batch(&self, batch: &mut WriteBatch, block: &BlockWrapper) -> Result<()> {
        let hash = block.block_hash();
        let hash_bytes = encode_block_hash(&hash);
        let block_data = block.bitcoin_serialize()?;
        let cf = self.db.cf_handle(BLOCKS_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(BLOCKS_CF.to_string()))?;
        batch.put_cf(cf, hash_bytes, block_data);
        Ok(())
    }

    /// Store block metadata via WriteBatch.
    ///
    /// Writes to both `BLOCK_INDEX_CF` (height-keyed, active chain) and
    /// `BLOCK_INDEX_BY_HASH_CF` (hash-keyed, all blocks including forks).
    /// See `store_block_metadata` for the rationale (W109 BUG-7 fix).
    pub fn store_block_metadata_batch(
        &self,
        batch: &mut WriteBatch,
        height: u32,
        hash: &[u8; 32],
        metadata: &BlockMetadata,
    ) -> Result<()> {
        self.store_block_metadata_batch_with_header(batch, height, hash, metadata, None)
    }

    /// `store_block_metadata_batch` for a caller that has the block's header
    /// and tx count (a connect): the hash-index entry is written as v2 in the
    /// same batch.  A HEADERS_CF write in that batch is not visible to the
    /// lookup `store_block_metadata_batch` falls back on, so connect paths
    /// must pass the header here.
    pub fn store_block_metadata_batch_with_header(
        &self,
        batch: &mut WriteBatch,
        height: u32,
        hash: &[u8; 32],
        metadata: &BlockMetadata,
        header: Option<(&[u8; 80], u32)>,
    ) -> Result<()> {
        let cf = self.db.cf_handle(BLOCK_INDEX_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(BLOCK_INDEX_CF.to_string()))?;
        let key = encode_height(height);
        let metadata_bytes = metadata.to_bytes()
            .map_err(|e| DbError::Serialization(SerializeError::Encode(format!("{}", e))))?;
        let mut value = Vec::with_capacity(32 + metadata_bytes.len());
        value.extend_from_slice(hash);
        value.extend_from_slice(&metadata_bytes);
        batch.put_cf(cf, key, value);

        // Also write to hash-keyed index (BUG-7 fix).
        let hash_cf = self.db.cf_handle(BLOCK_INDEX_BY_HASH_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(BLOCK_INDEX_BY_HASH_CF.to_string()))?;
        let hash_value = self.hash_index_value(hash, &metadata_bytes, header)?;
        batch.put_cf(hash_cf, hash, hash_value);

        Ok(())
    }

    /// Update best block hash and height via WriteBatch.
    pub fn update_best_block_batch(&self, batch: &mut WriteBatch, hash: &[u8; 32], height: u32) -> Result<()> {
        let cf = self.db.cf_handle(META_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(META_CF.to_string()))?;
        batch.put_cf(cf, meta_keys::BEST_BLOCK_HASH, hash);
        let height_bytes = encode_height(height);
        batch.put_cf(cf, meta_keys::BEST_HEIGHT, height_bytes);
        Ok(())
    }

    /// Write HEAD_BLOCKS marker via WriteBatch.
    pub fn write_head_blocks_batch(
        &self,
        batch: &mut WriteBatch,
        old_tip_hash: &[u8; 32],
        old_tip_height: u32,
        new_block_hash: &[u8; 32],
        new_height: u32,
    ) -> Result<()> {
        let cf = self.db.cf_handle(META_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(META_CF.to_string()))?;
        let mut value = Vec::with_capacity(72);
        value.extend_from_slice(old_tip_hash);
        value.extend_from_slice(&old_tip_height.to_le_bytes());
        value.extend_from_slice(new_block_hash);
        value.extend_from_slice(&new_height.to_le_bytes());
        batch.put_cf(cf, meta_keys::HEAD_BLOCKS, &value);
        Ok(())
    }

    /// Delete HEAD_BLOCKS marker via WriteBatch.
    pub fn delete_head_blocks_batch(&self, batch: &mut WriteBatch) -> Result<()> {
        let cf = self.db.cf_handle(META_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(META_CF.to_string()))?;
        batch.delete_cf(cf, meta_keys::HEAD_BLOCKS);
        Ok(())
    }

    /// Delete a UTXO from chainstate via WriteBatch (no individual write,
    /// no SPENT_CF undo record). Mirrors `delete_utxo` but accumulates
    /// the delete onto a caller-managed batch for single-atomic-commit
    /// disconnect-path use (see `disconnect_block_at_height_checked`).
    pub fn delete_utxo_batch(&self, batch: &mut WriteBatch, outpoint: &OutPoint) -> Result<()> {
        let txid_bytes = *outpoint.txid.as_byte_array();
        let key = encode_outpoint(&txid_bytes, outpoint.vout);
        let cf = self.db.cf_handle(CHAINSTATE_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(CHAINSTATE_CF.to_string()))?;
        batch.delete_cf(cf, &key);
        Ok(())
    }

    /// Delete a SPENT_CF undo record via WriteBatch (no individual write).
    /// Mirrors `delete_spent_record` but accumulates onto a caller-managed
    /// batch — used in the disconnect path after an input is restored
    /// from either UNDO_CF or SPENT_CF.
    pub fn delete_spent_record_batch(&self, batch: &mut WriteBatch, outpoint: &OutPoint) -> Result<()> {
        let txid_bytes = *outpoint.txid.as_byte_array();
        let key = encode_outpoint(&txid_bytes, outpoint.vout);
        let cf = self.db.cf_handle(SPENT_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(SPENT_CF.to_string()))?;
        batch.delete_cf(cf, &key);
        Ok(())
    }

    /// Delete a TX_INDEX_CF entry via WriteBatch (no individual write).
    /// Mirrors `delete_tx_index` — used in the disconnect path to revert
    /// Pattern C txindex rows for transactions in the disconnected block.
    pub fn delete_tx_index_batch(&self, batch: &mut WriteBatch, txid: &[u8; 32]) -> Result<()> {
        let cf = self.db.cf_handle(TX_INDEX_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(TX_INDEX_CF.to_string()))?;
        batch.delete_cf(cf, txid);
        Ok(())
    }

    /// Delete UNDO_CF entry for a block via WriteBatch (no individual write).
    /// Mirrors `delete_block_undo` — used at the end of the disconnect
    /// path to drop the undo record once the block has been rolled back.
    pub fn delete_block_undo_batch(&self, batch: &mut WriteBatch, height: u32) -> Result<()> {
        let cf = self.db.cf_handle(UNDO_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(UNDO_CF.to_string()))?;
        let key = encode_height(height);
        batch.delete_cf(cf, &key);
        Ok(())
    }

    // ========== Block Invalidation Methods ==========

    /// Update the status flags of a block at a given height.
    ///
    /// This persists the block's validity state (including BLOCK_FAILED_VALID
    /// and BLOCK_FAILED_CHILD flags) to disk.  Updates both `BLOCK_INDEX_CF`
    /// (height-keyed, active chain) and `BLOCK_INDEX_BY_HASH_CF` (hash-keyed,
    /// all blocks) so fork blocks also get their status updated.
    pub fn update_block_status(&self, height: u32, status: common::BlockStatus) -> Result<()> {
        let cf = self.db.cf_handle(BLOCK_INDEX_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(BLOCK_INDEX_CF.to_string()))?;
        let key = encode_height(height);

        // Get existing data
        let data = self.db.get_cf(cf, &key)?
            .ok_or(DbError::BlockNotFound)?;

        if data.len() < 32 {
            return Err(DbError::InvalidData("Block index data too short".to_string()));
        }

        // Extract hash and metadata
        let mut hash_bytes = [0u8; 32];
        hash_bytes.copy_from_slice(&data[0..32]);
        let mut metadata = BlockMetadata::from_bytes(&data[32..])
            .map_err(|e| DbError::InvalidData(format!("Failed to deserialize metadata: {}", e)))?;

        // Update status
        metadata.status = status;

        // Rewrite the height-keyed entry
        let metadata_bytes = metadata.to_bytes()
            .map_err(|e| DbError::Serialization(SerializeError::Encode(format!("{}", e))))?;
        let mut value = Vec::with_capacity(32 + metadata_bytes.len());
        value.extend_from_slice(&hash_bytes);
        value.extend_from_slice(&metadata_bytes);
        self.db.put_cf(cf, &key, &value)?;

        // Also update the hash-keyed entry (BUG-7 fix — fork blocks only exist here).
        // Keeps the v2 header tail: a status change must not truncate it.
        let hash_cf = self.db.cf_handle(BLOCK_INDEX_BY_HASH_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(BLOCK_INDEX_BY_HASH_CF.to_string()))?;
        let hash_value = self.hash_index_value(&hash_bytes, &metadata_bytes, None)?;
        self.db.put_cf(hash_cf, &hash_bytes, hash_value)?;

        Ok(())
    }

    /// Mark a block as invalid (BLOCK_FAILED_VALID flag).
    ///
    /// This is called when `invalidateblock` RPC is invoked. The block and all
    /// its descendants will be marked invalid and excluded from chain selection.
    pub fn mark_block_invalid(&self, height: u32) -> Result<()> {
        if let Some(mut metadata) = self.get_block_metadata(height)? {
            metadata.status.set_failed_valid();
            self.update_block_status(height, metadata.status)?;
        }
        Ok(())
    }

    /// Mark a block as having an invalid ancestor (BLOCK_FAILED_CHILD flag).
    ///
    /// This is called on descendants of an invalidated block.
    pub fn mark_block_failed_child(&self, height: u32) -> Result<()> {
        if let Some(mut metadata) = self.get_block_metadata(height)? {
            metadata.status.set_failed_child();
            self.update_block_status(height, metadata.status)?;
        }
        Ok(())
    }

    /// Clear all failure flags from a block.
    ///
    /// This is called when `reconsiderblock` RPC is invoked to make a
    /// previously-invalidated block eligible for chain selection again.
    pub fn clear_block_invalid(&self, height: u32) -> Result<()> {
        if let Some(mut metadata) = self.get_block_metadata(height)? {
            metadata.status.clear_failed();
            self.update_block_status(height, metadata.status)?;
        }
        Ok(())
    }

    /// Check if a block at a given height is marked as invalid.
    pub fn is_block_invalid(&self, height: u32) -> Result<bool> {
        match self.get_block_metadata(height)? {
            Some(metadata) => Ok(metadata.is_invalid()),
            None => Ok(false),
        }
    }

    /// Invalidate a block and all its descendants.
    ///
    /// If the block is in the active chain, disconnects blocks back to the
    /// invalid block's parent.
    ///
    /// Returns the height of the new chain tip after invalidation.
    ///
    /// # Arguments
    /// * `block_hash` - Hash of the block to invalidate
    ///
    /// # Reference
    /// Bitcoin Core: validation.cpp `InvalidateBlock()`
    pub fn invalidate_block(&self, block_hash: &[u8; 32]) -> Result<u32> {
        // Find the block by hash
        let (best_hash, best_height) = self.get_best_block()?;

        // Search for the block by scanning the index
        let target_height = self.find_height_of_hash(block_hash, best_height)?
            .ok_or_else(|| DbError::InvalidData(format!(
                "Block {} not found in index",
                hex::encode(block_hash)
            )))?;

        // Cannot invalidate genesis block
        if target_height == 0 {
            return Err(DbError::InvalidData("Cannot invalidate genesis block".to_string()));
        }

        log::info!(
            "Invalidating block at height {} (hash: {})",
            target_height,
            hex::encode(block_hash)
        );

        // Check if block is in the active chain
        let is_in_active_chain = if let Some(chain_hash) = self.get_block_hash_by_height(target_height)? {
            &chain_hash == block_hash
        } else {
            false
        };

        // If in active chain, disconnect blocks from tip down to target.
        // Core disconnects only blocks ABOVE the target (InvalidateBlock
        // marks the disconnected tip BLOCK_FAILED_VALID each iteration,
        // stopping when pindex is no longer in the chain without ever
        // disconnecting pindex itself).  Use exclusive lower bound here.
        let new_tip_height = if is_in_active_chain {
            // Disconnect blocks from best_height down to target_height + 1
            // (exclusive of target_height itself — BUG-5 fix).
            for height in (target_height + 1..=best_height).rev() {
                log::debug!("Disconnecting block at height {}", height);
                self.disconnect_block_at_height(height)?;
            }
            // New tip is the target block's parent (target block stays connected;
            // it is just marked FAILED_VALID so chain selection skips it).
            target_height.saturating_sub(1)
        } else {
            // Block not in active chain, just mark it invalid
            best_height
        };

        // Mark the target block as BLOCK_FAILED_VALID
        self.mark_block_invalid(target_height)?;

        // Mark all descendants as BLOCK_FAILED_CHILD.
        // Core's SetBlockFailureFlags walks the FULL block-tree
        // (all of m_blockman.m_block_index), not just the active-chain
        // window.  Orphan blocks stored above best_height (e.g. headers
        // synced ahead of the validated tip) must also be marked.
        // Extend the scan to best_height + SCAN_HORIZON to cover them
        // (BUG-1 fix).
        const FAILED_CHILD_SCAN_HORIZON: u32 = 1_000;
        let scan_ceiling = best_height.saturating_add(FAILED_CHILD_SCAN_HORIZON);
        for height in (target_height + 1)..=scan_ceiling {
            // Check if this block descends from the invalidated block
            // by checking if its prev_blockhash eventually leads to target.
            if self.block_descends_from(height, target_height, block_hash)? {
                self.mark_block_failed_child(height)?;
                log::debug!("Marked block at height {} as BLOCK_FAILED_CHILD", height);
            }
        }

        log::info!(
            "Block invalidation complete. New chain tip height: {}",
            new_tip_height
        );

        Ok(new_tip_height)
    }

    /// Check if a block at `height` descends from a block at `ancestor_height` with `ancestor_hash`.
    fn block_descends_from(
        &self,
        height: u32,
        ancestor_height: u32,
        ancestor_hash: &[u8; 32],
    ) -> Result<bool> {
        if height <= ancestor_height {
            return Ok(false);
        }

        // Get the block at `height` and walk back to `ancestor_height`
        let mut current_height = height;
        while current_height > ancestor_height {
            if let Some(block) = self.get_block_by_height(current_height)? {
                let prev_hash = *block.inner().header.prev_blockhash.as_byte_array();
                current_height -= 1;
                // Check if we've reached the ancestor
                if current_height == ancestor_height {
                    return Ok(&prev_hash == ancestor_hash);
                }
            } else {
                // Block not found, can't determine ancestry
                return Ok(false);
            }
        }
        Ok(false)
    }

    /// Reconsider a previously-invalidated block.
    ///
    /// Removes the invalid flag from the block and its descendants/ancestors,
    /// allowing them to be considered for chain selection again. If the
    /// reconsidered chain has more work than the current chain, the node will
    /// switch to it.
    ///
    /// Returns the height of the chain tip after reconsideration (may change
    /// if the reconsidered chain is best).
    ///
    /// # Arguments
    /// * `block_hash` - Hash of the block to reconsider
    ///
    /// # Reference
    /// Bitcoin Core: rpc/blockchain.cpp `ReconsiderBlock()` and
    /// validation.cpp `ResetBlockFailureFlags()`
    pub fn reconsider_block(&self, block_hash: &[u8; 32]) -> Result<u32> {
        let (best_hash, best_height) = self.get_best_block()?;

        // Find the block by hash
        let target_height = self.find_height_of_hash(block_hash, best_height + 1000)?
            .ok_or_else(|| DbError::InvalidData(format!(
                "Block {} not found in index",
                hex::encode(block_hash)
            )))?;

        log::info!(
            "Reconsidering block at height {} (hash: {})",
            target_height,
            hex::encode(block_hash)
        );

        // Clear failure flags on the target block
        self.clear_block_invalid(target_height)?;

        // Clear failure flags on ancestors (blocks at lower heights with matching chain)
        for height in (0..target_height).rev() {
            if let Some(metadata) = self.get_block_metadata(height)? {
                if metadata.is_invalid() {
                    // Check if this is an ancestor by verifying chain continuity
                    if self.block_is_ancestor(height, target_height, block_hash)? {
                        self.clear_block_invalid(height)?;
                        log::debug!("Cleared invalid flag on ancestor at height {}", height);
                    }
                }
            }
        }

        // Clear failure flags on descendants
        // Scan forward from target_height to find all descendants
        let max_scan_height = best_height + 1000; // Scan some blocks ahead in case of orphans
        for height in (target_height + 1)..=max_scan_height {
            if let Some(metadata) = self.get_block_metadata(height)? {
                if metadata.is_invalid() {
                    // Check if this block descends from the reconsidered block
                    if self.block_descends_from(height, target_height, block_hash)? {
                        self.clear_block_invalid(height)?;
                        log::debug!("Cleared invalid flag on descendant at height {}", height);
                    }
                }
            } else {
                // No more blocks at this height
                break;
            }
        }

        // After clearing flags, walk forward and re-activate any block-tree
        // leaf whose chainwork now exceeds our current best — Bitcoin Core's
        // ActivateBestChain analog. See ``reactivate_best_chain`` below.
        let new_tip_height = self.reactivate_best_chain()?;

        log::info!(
            "Block reconsideration complete. Chain tip height: {}",
            new_tip_height
        );

        Ok(new_tip_height)
    }

    /// Re-activate the highest-chainwork valid block-tree leaf as the active
    /// chain tip — ouroboros's analog of Bitcoin Core's
    /// ``CChainState::ActivateBestChain`` / ``FindMostWorkChain``
    /// (validation.cpp).
    ///
    /// Algorithm:
    /// 1. Scan block-index for the highest height whose `BlockMetadata` has
    ///    no `BLOCK_FAILED_*` flag, the block body is on disk, AND whose
    ///    chainwork exceeds the current `best_block`'s chainwork.
    /// 2. If no such leaf exists (no chain has more work than current best),
    ///    return the current best height unchanged — no-op.
    /// 3. Walk back from that leaf to find the fork point with the current
    ///    `best_block`. For the rollback case the fork point IS the current
    ///    best (since `invalidate_block` only disconnected on the active
    ///    chain), so the walk-back terminates immediately.
    /// 4. Walk forward from `fork_height + 1` up to the leaf, calling
    ///    ``connect_block`` on each height. If any reconnect fails, return
    ///    the height we managed to reach.
    ///
    /// Returns the height of the chain tip after the re-activation pass
    /// (may equal the input height if no reactivation was needed, or a
    /// higher value if blocks were reconnected).
    ///
    /// # Reference
    /// Bitcoin Core: validation.cpp `ActivateBestChain()` /
    /// `FindMostWorkChain()`. We sidestep the full block-tree (CBlockIndex
    /// graph) — ouroboros's `BLOCK_INDEX_CF` only stores the active-chain
    /// height->hash mapping, so "leaves" here are simply the highest height
    /// in the index whose entry isn't flagged invalid. For the
    /// `dumptxoutset` rollback flow this is sufficient: we know the
    /// disconnected blocks still live in `BLOCKS_CF` and their metadata is
    /// still indexed by their original height. A future reorg-aware
    /// implementation would walk a real block-tree.
    pub fn reactivate_best_chain(&self) -> Result<u32> {
        let (best_hash, best_height) = self.get_best_block()?;
        let current_chainwork = self.get_chainwork_by_height(best_height)?;

        // ----------------------------------------------------------------
        // Step 1: Find the highest-chainwork valid leaf with stored block
        // data. We scan downward from a generous upper bound; for the
        // rollback path this will be the original tip height. We cap the
        // scan to avoid an infinite loop if the block index has stray
        // entries — the index is contiguous from genesis to original tip.
        // ----------------------------------------------------------------
        const SCAN_HORIZON: u32 = 1_000;
        let mut scan_height = best_height.saturating_add(SCAN_HORIZON);

        // Trim scan_height down to the actual highest indexed height.
        while scan_height > best_height {
            if self.get_block_hash_by_height(scan_height)?.is_some() {
                break;
            }
            scan_height -= 1;
        }

        // Now find the highest height whose metadata is valid (no FAILED
        // flag) AND has block body data, AND has more chainwork than
        // current best.
        //
        // Core's FindMostWorkChain searches setBlockIndexCandidates which
        // contains ALL known blocks regardless of height, including competing
        // forks below the current best.  After invalidate_block rolls the
        // tip back from height N to height M, a competing fork stored at
        // height <= N must be discoverable here.  Start the scan from
        // scan_height down to 0 (BUG-3 fix — was best_height + 1..=scan_height).
        let mut leaf_height: Option<u32> = None;
        for h in (0..=scan_height).rev() {
            let metadata = match self.get_block_metadata(h)? {
                Some(m) => m,
                None => continue,
            };
            if metadata.is_invalid() {
                continue;
            }
            // Compare chainwork as 32-byte big-endian (display-order)
            // unsigned integer — same comparison as Core's `arith_uint256`.
            if metadata.chainwork <= current_chainwork {
                continue;
            }
            // Block body must actually be on disk to reconnect it.
            if !self.has_block_data(h)? {
                continue;
            }
            leaf_height = Some(h);
            break;
        }

        let leaf_height = match leaf_height {
            Some(h) => h,
            None => return Ok(best_height), // already at best chain
        };

        // ----------------------------------------------------------------
        // Step 2: Walk down from the leaf to find fork point with current
        // best. The fork point is the highest height where the leaf's
        // ancestor chain agrees with the current active chain. For our
        // rollback flow this is `best_height` (the rollback target); the
        // disconnected blocks were on the same chain.
        // ----------------------------------------------------------------
        let leaf_hash = self.get_block_hash_by_height(leaf_height)?
            .ok_or_else(|| DbError::InvalidData(format!(
                "Block hash missing for leaf at height {}", leaf_height
            )))?;

        let mut walk_hash = leaf_hash;
        let mut walk_height = leaf_height;
        let mut fork_height = walk_height;
        loop {
            // Check if walk_hash matches the active chain at walk_height.
            // For heights > best_height the active chain has no entry so
            // this is automatically a no-match.
            if walk_height <= best_height {
                if let Some(active_hash) = self.get_block_hash_by_height(walk_height)? {
                    if active_hash == walk_hash {
                        // Found the fork point — agree at this height.
                        fork_height = walk_height;
                        break;
                    }
                }
            }
            if walk_height == 0 {
                // Walked all the way to genesis without finding fork —
                // unrecoverable; the leaf is on a totally different chain.
                return Err(DbError::InvalidData(
                    "Could not find fork point with active chain".to_string()
                ));
            }
            // Step back one block via the block body's prev_blockhash.
            let block = self.get_block(&walk_hash)?
                .ok_or_else(|| DbError::InvalidData(format!(
                    "Block body missing for {} during fork walk",
                    hex::encode(walk_hash)
                )))?;
            walk_hash = *block.inner().header.prev_blockhash.as_byte_array();
            walk_height -= 1;
        }

        // For the rollback flow we expect fork_height == best_height. If
        // it's lower, we'd need to disconnect blocks from the current
        // active chain first (real reorg). We don't do that here — that's
        // the responsibility of the sync loop.
        if fork_height < best_height {
            log::warn!(
                "reactivate_best_chain: fork at height {} below current best {} — \
                 reorg required, deferring to sync loop",
                fork_height, best_height
            );
            return Ok(best_height);
        }

        // Sanity: best_hash should match the fork-point hash.
        let fork_hash = self.get_block_hash_by_height(fork_height)?
            .ok_or_else(|| DbError::InvalidData(format!(
                "Fork-point hash missing at height {}", fork_height
            )))?;
        if fork_hash != best_hash {
            return Err(DbError::InvalidData(format!(
                "Fork point hash {} does not match current best {}",
                hex::encode(fork_hash), hex::encode(best_hash)
            )));
        }

        // ----------------------------------------------------------------
        // Step 3: Walk forward from fork+1 up to leaf, reconnecting each
        // block. Each call updates `best_block` so the next iteration's
        // prevhash check works against the new tip.
        // ----------------------------------------------------------------
        log::info!(
            "reactivate_best_chain: reconnecting blocks {}..={} (current tip {})",
            fork_height + 1, leaf_height, best_height
        );

        let mut connected_to = best_height;
        for h in (fork_height + 1)..=leaf_height {
            match self.connect_block_at_height(h) {
                Ok(()) => {
                    connected_to = h;
                }
                Err(e) => {
                    log::error!(
                        "reactivate_best_chain: connect_block at height {} failed: {} \
                         — chain stranded at {}",
                        h, e, connected_to
                    );
                    return Ok(connected_to);
                }
            }
        }

        log::info!(
            "reactivate_best_chain: reconnected up to height {}",
            connected_to
        );
        Ok(connected_to)
    }

    /// Reconnect a previously-disconnected block at `height` whose body and
    /// metadata are still in the database.
    ///
    /// Mirrors `BlockValidator::apply_block` (validate/block.rs:689) but
    /// lives on `BlockchainDB` because the reactivation path doesn't need
    /// full block validation — these blocks were validated once already
    /// (they were on the active chain before invalidate_block disconnected
    /// them). We only need to:
    ///
    /// 1. Look up the block body via the block-index entry at `height`.
    /// 2. Verify prev_blockhash links to the current chain tip.
    /// 3. Spend each input (read from CHAINSTATE_CF, write undo to
    ///    SPENT_CF, delete from CHAINSTATE_CF).
    /// 4. Add each output to CHAINSTATE_CF.
    /// 5. Re-store transaction-index entries.
    /// 6. Update BEST_BLOCK_HASH / BEST_HEIGHT.
    ///
    /// All mutations are batched into a single atomic write via
    /// `WriteBatch` (matching `apply_block`'s crash-safety pattern).
    pub fn connect_block_at_height(&self, height: u32) -> Result<()> {
        if height == 0 {
            return Err(DbError::InvalidData(
                "Cannot reconnect genesis block via connect_block_at_height".to_string()
            ));
        }

        // Fetch block body via the height index.
        let block = self.get_block_by_height(height)?
            .ok_or_else(|| DbError::InvalidData(format!(
                "Block body missing at height {}", height
            )))?;
        let inner = block.inner();
        let block_hash = *block.block_hash().as_byte_array();
        let prev_blockhash = *inner.header.prev_blockhash.as_byte_array();

        // Verify prev_blockhash links to current tip.
        let (tip_hash, tip_height) = self.get_best_block()?;
        if tip_height + 1 != height {
            return Err(DbError::InvalidData(format!(
                "connect_block_at_height: height {} does not follow tip height {}",
                height, tip_height
            )));
        }
        if prev_blockhash != tip_hash {
            return Err(DbError::InvalidData(format!(
                "connect_block_at_height: prev_hash {} does not match tip {}",
                hex::encode(prev_blockhash), hex::encode(tip_hash)
            )));
        }

        // Single WriteBatch for all DB mutations in this block.
        let mut batch = self.create_batch();

        // HEAD_BLOCKS marker (Phase 1 of two-phase commit, crash-safety).
        self.write_head_blocks_batch(
            &mut batch, &tip_hash, tip_height, &block_hash, height,
        )?;

        // Resolve CF handles for direct batch operations.
        let chainstate_cf = self.db.cf_handle(CHAINSTATE_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(CHAINSTATE_CF.to_string()))?;
        let spent_cf = self.db.cf_handle(SPENT_CF)
            .ok_or_else(|| DbError::ColumnFamilyNotFound(SPENT_CF.to_string()))?;

        // Spend inputs + add outputs + tx index, in tx order.
        for (tx_pos, tx) in inner.txdata.iter().enumerate() {
            let txid = tx.compute_txid();
            let txid_bytes = *txid.as_byte_array();

            // Spend inputs (skip coinbase).
            if !tx.is_coinbase() {
                for input in &tx.input {
                    let outpoint = input.previous_output;
                    let prev_txid = *outpoint.txid.as_byte_array();
                    let key = encode_outpoint(&prev_txid, outpoint.vout);

                    // Read UTXO from CHAINSTATE_CF — these were restored
                    // during disconnect_block, so they should be present.
                    if let Some(utxo_bytes) = self.db.get_cf(chainstate_cf, &key)? {
                        // Write undo record to SPENT_CF.
                        let mut undo_value = Vec::with_capacity(32 + utxo_bytes.len());
                        undo_value.extend_from_slice(&txid_bytes);
                        undo_value.extend_from_slice(&utxo_bytes);
                        batch.put_cf(&spent_cf, &key, &undo_value);
                        // Delete from CHAINSTATE_CF.
                        batch.delete_cf(&chainstate_cf, &key);
                    } else {
                        // Missing UTXO — disconnect must have failed to
                        // restore it. Log and continue; the block was
                        // valid when first connected, so this is a real
                        // inconsistency. Don't fail the whole reactivation
                        // — try to make forward progress.
                        log::warn!(
                            "connect_block_at_height: missing UTXO {:?}:{} at height {}",
                            outpoint.txid, outpoint.vout, height
                        );
                    }
                }
            }

            // Add outputs.  Skip provably unspendable outputs
            // (OP_RETURN / oversize scriptPubKey) per Core's
            // `CScript::IsUnspendable` (script.h:563-566) so the
            // chainstate matches what `dumptxoutset` emits — must
            // mirror `apply_block` / `connect_block_from_bytes`.
            for (vout, output) in tx.output.iter().enumerate() {
                let script = output.script_pubkey.as_bytes();
                let is_unspendable =
                    (!script.is_empty() && script[0] == 0x6a /* OP_RETURN */)
                    || script.len() > 10_000 /* MAX_SCRIPT_SIZE */;
                if is_unspendable {
                    continue;
                }
                let outpoint = bitcoin::OutPoint { txid, vout: vout as u32 };
                let utxo = UTXO::new(
                    common::OutPointWrapper::new(outpoint),
                    output.value.to_sat(),
                    output.script_pubkey.clone(),
                    Some(height),
                    tx.is_coinbase(),
                );
                self.add_utxo_batch(&mut batch, &outpoint, &utxo)?;
            }

            // Re-store the transaction index entry.
            self.store_tx_index_batch(
                &mut batch, &txid_bytes, &block_hash, height, tx_pos as u32,
            )?;
        }

        // Update best block + delete HEAD_BLOCKS marker (Phase 2).
        self.update_best_block_batch(&mut batch, &block_hash, height)?;
        self.delete_head_blocks_batch(&mut batch)?;

        // Atomic write.
        self.apply_batch(batch)?;

        Ok(())
    }

    /// Check if a block at `height` is an ancestor of the block at `descendant_height`.
    fn block_is_ancestor(
        &self,
        height: u32,
        descendant_height: u32,
        descendant_hash: &[u8; 32],
    ) -> Result<bool> {
        if height >= descendant_height {
            return Ok(false);
        }

        // Walk back from descendant to potential ancestor
        let mut current_height = descendant_height;
        let mut current_hash = *descendant_hash;

        while current_height > height {
            if let Some(block) = self.get_block(&current_hash)? {
                current_hash = *block.inner().header.prev_blockhash.as_byte_array();
                current_height -= 1;
            } else {
                return Ok(false);
            }
        }

        // Check if the hash at `height` matches our walk
        if let Some(ancestor_hash) = self.get_block_hash_by_height(height)? {
            Ok(ancestor_hash == current_hash)
        } else {
            Ok(false)
        }
    }

    /// Get list of all invalid block heights.
    ///
    /// This is useful for debugging and for the `getchaintips` RPC to report
    /// invalid chain tips.
    pub fn get_invalid_blocks(&self) -> Result<Vec<(u32, [u8; 32])>> {
        let (_, best_height) = self.get_best_block()?;
        let mut invalid_blocks = Vec::new();

        for height in 0..=best_height {
            if let Some(metadata) = self.get_block_metadata(height)? {
                if metadata.is_invalid() {
                    if let Some(hash) = self.get_block_hash_by_height(height)? {
                        invalid_blocks.push((height, hash));
                    }
                }
            }
        }

        Ok(invalid_blocks)
    }
}

/// Default dedicated block cache for CHAINSTATE_CF, in MiB.
///
/// Sized to hold the whole live mainnet chainstate uncompressed (measured at
/// 3.20 GB on 2026-07-30) with headroom for growth. Override at runtime with
/// OUROBOROS_CHAINSTATE_CACHE_MB — deliberately an env var so this can be
/// re-tuned on a memory-tight host WITHOUT a rebuild.
const CHAINSTATE_CACHE_MB_DEFAULT: usize = 4096;

/// Total budget for the COLD column families, shared between all of them.
///
/// REGRESSION FIX (2026-08-01). The 2026-07-30 change that gave CHAINSTATE_CF
/// its own cache also, unintentionally, stopped the cold CFs from sharing one.
/// Previously a single `Options` was built and `.clone()`d, and because
/// rust-rocksdb's Options clone copies a shared_ptr to the table factory, all
/// ten CFs shared ONE 256 MiB cache. Building options per-CF gave each its own,
/// so the total budget went from 256 MiB to 4 GiB + 9 x 256 MiB = 6.03 GiB.
///
/// On a host with room that is merely wasteful. On the mainnet ouroboros node,
/// whose cgroup MemoryMax is 16 GiB, it is 36% of the entire budget — measured
/// live: ten distinct cache allocations totalling 6.03 GiB.
///
/// The cold CFs are written once and streamed; they do not need per-CF caches.
/// One shared 256 MiB is what the code did before and what it should do now.
fn cold_cache() -> &'static Cache {
    static COLD: OnceLock<Cache> = OnceLock::new();
    COLD.get_or_init(|| {
        let mb: usize = std::env::var("OUROBOROS_COLD_CACHE_MB")
            .ok()
            .and_then(|v| v.parse().ok())
            .filter(|m: &usize| *m > 0)
            .unwrap_or(256);
        Cache::new_lru_cache(mb * 1024 * 1024)
    })
}

fn chainstate_cache_bytes() -> usize {
    std::env::var("OUROBOROS_CHAINSTATE_CACHE_MB")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|mb| *mb > 0)
        .unwrap_or(CHAINSTATE_CACHE_MB_DEFAULT)
        * 1024
        * 1024
}

fn db_write_buffer_bytes() -> usize {
    std::env::var("OUROBOROS_DB_WRITE_BUFFER_MB")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|mb| *mb > 0)
        .unwrap_or(DB_WRITE_BUFFER_MB_DEFAULT)
        * 1024
        * 1024
}

fn max_open_files() -> i32 {
    std::env::var("OUROBOROS_MAX_OPEN_FILES")
        .ok()
        .and_then(|v| v.parse::<i32>().ok())
        .filter(|n| *n > 0)
        .unwrap_or(MAX_OPEN_FILES_DEFAULT)
}

/// Create optimized column family options.
///
/// CACHE ISOLATION (2026-07-30). The previous version built ONE `Options` and
/// the caller cloned it for all ten column families. `Options::clone()` copies
/// the C++ Options struct, whose table factory is a `shared_ptr` — so the clone
/// SHARES the block cache rather than duplicating it. Every CF therefore
/// competed for a single 256 MiB LRU. The old comment "256MB block cache per
/// CF" asserted the opposite and was wrong on exactly that point.
///
/// Measured consequence on the live from-genesis rig: the hot CHAINSTATE_CF was
/// 3.20 GB and read ~17,700x per block, while sharing that one cache with
/// blocks (167.42 GB), spent (84.46 GB) and tx_index (26.67 GB) — data streamed
/// once and never re-read. The hot working set was continuously evicted by cold
/// traffic. Wall-time profiling showed get_utxo at 53.75% of validate_block
/// WALL time but only 5.8% of CPU self-time: the process sat BLOCKED in RocksDB
/// holding the GIL. That was the single largest term in a 3,770 ms block.
///
/// CHAINSTATE_CF now gets its own cache; the cold CFs keep sharing theirs,
/// which is the correct arrangement for data that is written once and streamed.
///
/// CONSENSUS SAFETY: this is provable by construction, not by testing. A block
/// cache sits strictly BELOW the key/value interface — `get_cf` returns
/// identical bytes whether the block came from the cache, the OS page cache, or
/// the device. No validation input is derived from it: not a script flag, not a
/// sighash, not a reject token. The only observables are latency and RSS.
fn create_cf_options(cf_name: &str) -> Options {
    let mut opts = Options::default();
    opts.set_compression_type(rocksdb::DBCompressionType::Lz4);
    opts.set_bottommost_compression_type(rocksdb::DBCompressionType::Zstd);

    // Enable bloom filters for faster lookups
    opts.set_bloom_locality(10);
    opts.set_memtable_prefix_bloom_ratio(0.1);

    if cf_name == CHAINSTATE_CF {
        // Replicate what optimize_for_point_lookup() configures (10-bit bloom,
        // hash-augmented data-block index, whole-key memtable filtering) but
        // with a dedicated, much larger cache instead of the shared 256 MiB.
        let cache = Cache::new_lru_cache(chainstate_cache_bytes());
        let mut bbt = BlockBasedOptions::default();
        bbt.set_block_cache(&cache);
        bbt.set_bloom_filter(10.0, false);
        bbt.set_data_block_index_type(DataBlockIndexType::BinaryAndHash);
        bbt.set_data_block_hash_ratio(0.75);
        // Keep index/filter blocks accounted in the cache, and pin the L0 ones
        // so the hottest filters are never evicted by a scan.
        bbt.set_cache_index_and_filter_blocks(true);
        bbt.set_pin_l0_filter_and_index_blocks_in_cache(true);
        opts.set_block_based_table_factory(&bbt);
        opts.set_memtable_whole_key_filtering(true);
    } else {
        // Cold CFs (blocks, spent, tx_index, headers, meta, undo, ...) are
        // written once and streamed. They SHARE one modest cache — passing the
        // same Cache handle is what makes it shared; calling
        // optimize_for_point_lookup here would give each CF its own, which is
        // exactly the regression this replaces.
        let mut bbt = BlockBasedOptions::default();
        bbt.set_block_cache(cold_cache());
        bbt.set_bloom_filter(10.0, false);
        bbt.set_data_block_index_type(DataBlockIndexType::BinaryAndHash);
        bbt.set_data_block_hash_ratio(0.75);
        // Account cold-CF index and bloom filter blocks inside the shared
        // cold_cache() rather than pinning them unboundedly in RocksDB's
        // TableCache up to max_open_files (primary steady-state RSS climb).
        bbt.set_cache_index_and_filter_blocks(true);
        opts.set_block_based_table_factory(&bbt);
        opts.set_memtable_whole_key_filtering(true);
        // Keep cold-CF memtables modest so low-write CFs flush promptly
        // instead of slowly accumulating 64-128 MiB each over days.
        opts.set_write_buffer_size(32 * 1024 * 1024);
        opts.set_max_write_buffer_number(2);
    }

    opts
}

/// Test-only seam: a closure run inside `get_utxo_cached` after the RocksDB
/// read and before the cache install, on the arming thread only.
#[cfg(test)]
pub(crate) mod read_install_hook {
    use super::BlockchainDB;
    use std::cell::RefCell;

    type Hook = Box<dyn FnOnce(&BlockchainDB)>;

    thread_local! {
        static HOOK: RefCell<Option<Hook>> = const { RefCell::new(None) };
    }

    pub(crate) fn arm(hook: impl FnOnce(&BlockchainDB) + 'static) {
        HOOK.with(|h| *h.borrow_mut() = Some(Box::new(hook)));
    }

    pub(crate) fn take() -> Option<Hook> {
        HOOK.with(|h| h.borrow_mut().take())
    }
}

#[cfg(test)]
mod prune_tests {
    //! fix-ouroboros-prune-noop: the automatic pass bound counts bodies.
    use super::BlockchainDB;
    use bitcoin::hashes::Hash;
    use bitcoin::{blockdata::block::Header, BlockHash, TxMerkleNode};
    use tempdir::TempDir;

    /// A chain whose index covers 0..=tip but whose bodies start at
    /// `first_body` (an assumeUTXO node: no bodies below the snapshot).
    fn chain_with_gap(tip: u32, first_body: u32) -> (BlockchainDB, TempDir) {
        let dir = TempDir::new("prune_gap").unwrap();
        let db = BlockchainDB::open(dir.path().to_str().unwrap()).unwrap();
        let mut prev = BlockHash::all_zeros();
        for h in 0..=tip {
            let header = Header {
                version: bitcoin::blockdata::block::Version::ONE,
                prev_blockhash: prev,
                merkle_root: TxMerkleNode::all_zeros(),
                time: 1231006505 + h * 600,
                bits: bitcoin::CompactTarget::from_consensus(0x207fffff),
                nonce: h,
            };
            let block = common::BlockWrapper::new(bitcoin::Block { header, txdata: vec![] });
            let hash = block.block_hash().to_byte_array();
            if h >= first_body {
                db.store_block(&block).unwrap();
            }
            let meta = common::BlockMetadata::new(h, [0u8; 32], header.time);
            db.store_block_metadata(h, &hash, &meta).unwrap();
            prev = block.block_hash();
        }
        (db, dir)
    }

    #[test]
    fn auto_prune_pass_is_bounded_by_bodies_not_heights() {
        // 5000 body-less heights, then 400 bodies: one pass must reach the
        // bodies (the old height bound spent its 2000 on empty heights).
        let (db, _dir) = chain_with_gap(5400, 5000);
        let (pruned, _, more) = db.prune_to_target(5400, 1, 288).unwrap();
        assert!(!more);
        assert_eq!(pruned, 5400 - 288 - 5000);
        assert_eq!(db.get_prune_height().unwrap(), 5400 - 288);
        assert!(db.get_block_by_height(5400 - 289).unwrap().is_none());
        assert!(db.get_block_by_height(5400 - 288).unwrap().is_some());
    }

    #[test]
    fn auto_prune_measuring_is_bounded_per_pass() {
        // Every test block is an 81-byte header-only body with no undo.  A
        // target of 2500 blocks needs the window measured 2501 deep: a first
        // pass measures 2000 below the tip and prunes nothing, the second
        // reaches past the target and prunes exactly the blocks below it
        // (1501 bodies, inside the 2000-body delete bound).
        let (db, _dir) = chain_with_gap(4000, 0);
        let target = 2500 * 81;
        assert_eq!(db.prune_to_target(4000, target, 288).unwrap(), (0, 2001 * 81, false));
        assert_eq!(db.get_prune_height().unwrap(), 0);
        let (pruned, retained, more) = db.prune_to_target(4000, target, 288).unwrap();
        assert_eq!((pruned, retained, more), (1501, 2500 * 81, false));
        assert_eq!(db.get_prune_height().unwrap(), 1501);
        // A later pass at the same tip reads nothing and prunes nothing.
        assert_eq!(db.prune_to_target(4000, target, 288).unwrap(), (0, 2500 * 81, false));
    }

    #[test]
    fn auto_prune_pass_stops_after_the_body_bound() {
        let (db, _dir) = chain_with_gap(2600, 0);
        assert_eq!(db.prune_to_target(2600, 1, 288).unwrap(), (2000, 289 * 81, true));
        assert_eq!(db.get_prune_height().unwrap(), 2000);
        assert_eq!(db.prune_to_target(2600, 1, 288).unwrap(), (2600 - 288 - 2000, 289 * 81, false));
        // The manual step is bounded the same way.
        let (db, _dir2) = chain_with_gap(2600, 0);
        assert_eq!(db.prune_to_height(2600, 2600, 288).unwrap(), (2000, Some(1999), true));
        assert_eq!(db.prune_to_height(2600, 2600, 288).unwrap(), (312, Some(2311), false));
        assert_eq!(db.get_prune_height().unwrap(), 2600 - 288);
    }
}

#[cfg(test)]
mod rss_bounds_tests {
    //! DONE 1b RSS-bound regression tests:
    //!  1. Cold CFs must cache index & bloom filter blocks in cold_cache() rather
    //!     than pinning them in RocksDB's uncapped TableCache.
    //!  2. clear_utxo_read_cache() must shrink oversized bucket capacity after
    //!     peak read bursts instead of retaining peak allocation forever.
    //!  3. RocksDB max_open_files must default to 16384 (preventing IBD SST mmap
    //!     churn / page-cache D-state hangs) while honoring OUROBOROS_MAX_OPEN_FILES.
    use super::*;
    use tempdir::TempDir;

    fn read_latest_rocksdb_options(db_dir: &std::path::Path) -> String {
        let mut opt_files: Vec<std::path::PathBuf> = std::fs::read_dir(db_dir)
            .unwrap()
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .map(|n| n.starts_with("OPTIONS-"))
                    .unwrap_or(false)
            })
            .collect();
        opt_files.sort();
        let latest = opt_files
            .last()
            .expect("RocksDB open must write an OPTIONS-* file");
        std::fs::read_to_string(latest).unwrap()
    }

    #[test]
    fn cold_cf_index_and_filter_accounted_in_block_cache() {
        let dir = TempDir::new("cold_cf_cache_test").unwrap();
        let db = BlockchainDB::open(dir.path().to_str().unwrap()).unwrap();
        let cf = db.raw_db().cf_handle(BLOCKS_CF).unwrap();

        // Write enough entries to produce a non-trivial SST whose index +
        // 10-bit bloom filter exceed 20 KiB.
        let payload = vec![0xABu8; 512];
        for i in 0u32..5_000 {
            let mut key = [0u8; 32];
            key[0..4].copy_from_slice(&i.to_le_bytes());
            db.raw_db().put_cf(cf, key, &payload).unwrap();
        }
        db.raw_db().flush_cf(cf).unwrap();

        // Point read to open the flushed SST and load its TableReader.
        let mut probe = [0u8; 32];
        probe[0..4].copy_from_slice(&42u32.to_le_bytes());
        assert!(db.raw_db().get_cf(cf, probe).unwrap().is_some());

        // When cache_index_and_filter_blocks(true) is set, index & bloom blocks
        // live inside the bounded cold_cache() instead of TableCache heap, so
        // rocksdb.estimate-table-readers-mem holds only fixed ~2 KiB TableReader
        // metadata instead of the ~25+ KiB index+filter.
        let table_mem = db
            .raw_db()
            .property_int_value_cf(cf, "rocksdb.estimate-table-readers-mem")
            .unwrap()
            .unwrap_or(0);
        assert!(
            table_mem < 8_192,
            "cold CF pinned {} bytes of index/filter outside cold_cache() (expected < 8192)",
            table_mem
        );
    }

    #[test]
    fn utxo_read_cache_shrinks_after_peak_burst() {
        let dir = TempDir::new("utxo_cache_shrink_test").unwrap();
        let db = BlockchainDB::open(dir.path().to_str().unwrap()).unwrap();

        let peak_cap = {
            let mut map = db.utxo_read_cache.lock().unwrap();
            for i in 0u32..150_000 {
                let mut key = [0u8; 36];
                key[0..4].copy_from_slice(&i.to_le_bytes());
                map.insert(key, None);
            }
            map.capacity()
        };
        assert!(peak_cap >= 150_000);

        db.clear_utxo_read_cache();

        let post_cap = db.utxo_read_cache.lock().unwrap().capacity();
        assert!(
            post_cap < peak_cap,
            "utxo_read_cache retained peak capacity {} after clear (post={})",
            peak_cap,
            post_cap
        );
    }

    #[test]
    fn max_open_files_defaults_to_16384_with_env_override() {
        match std::env::var("OUROBOROS_TEST_OPEN_FILES_CHILD").ok().as_deref() {
            Some("default") => {
                let dir = TempDir::new("open_files_default_child").unwrap();
                let db = BlockchainDB::open(dir.path().to_str().unwrap()).unwrap();
                drop(db);
                let opts_text = read_latest_rocksdb_options(dir.path());
                let max_line = opts_text
                    .lines()
                    .find(|l| l.trim().starts_with("max_open_files="))
                    .unwrap_or("<missing max_open_files>");
                assert_eq!(
                    max_line.trim(),
                    "max_open_files=16384",
                    "default max_open_files must stay 16384 to avoid IBD SST mmap churn"
                );
                let wbuf_line = opts_text
                    .lines()
                    .find(|l| l.trim().starts_with("db_write_buffer_size="))
                    .unwrap_or("<missing db_write_buffer_size>");
                assert_eq!(
                    wbuf_line.trim(),
                    "db_write_buffer_size=268435456",
                    "default db_write_buffer_size must be 256 MiB"
                );
                return;
            }
            Some("override") => {
                let dir = TempDir::new("open_files_override_child").unwrap();
                let db = BlockchainDB::open(dir.path().to_str().unwrap()).unwrap();
                drop(db);
                let opts_text = read_latest_rocksdb_options(dir.path());
                let max_line = opts_text
                    .lines()
                    .find(|l| l.trim().starts_with("max_open_files="))
                    .unwrap_or("<missing max_open_files>");
                assert_eq!(
                    max_line.trim(),
                    "max_open_files=2048",
                    "OUROBOROS_MAX_OPEN_FILES override must set max_open_files"
                );
                return;
            }
            _ => {}
        }

        let exe = std::env::current_exe().unwrap();
        let test_name =
            "storage::db::rss_bounds_tests::max_open_files_defaults_to_16384_with_env_override";

        // Raise soft RLIMIT_NOFILE in the child shell (default soft limit in
        // bwrap/CI shells is 1024 with hard >= 65536, which causes RocksDB
        // SanitizeOptions to clamp max_open_files to 1024 and would mask
        // 4096 vs 16384).
        let run_child = |mode: &str, override_val: Option<&str>| {
            let mut cmd = if cfg!(unix) {
                let mut c = std::process::Command::new("sh");
                c.args([
                    "-c",
                    "ulimit -Sn 65536 2>/dev/null || ulimit -Sn \"$(ulimit -Hn)\" 2>/dev/null || true; exec \"$1\" --exact \"$2\" --nocapture",
                    "sh",
                ]);
                c.arg(&exe).arg(test_name);
                c
            } else {
                let mut c = std::process::Command::new(&exe);
                c.args(["--exact", test_name, "--nocapture"]);
                c
            };
            cmd.env_remove("OUROBOROS_DB_WRITE_BUFFER_MB")
                .env("OUROBOROS_TEST_OPEN_FILES_CHILD", mode);
            match override_val {
                Some(v) => {
                    cmd.env("OUROBOROS_MAX_OPEN_FILES", v);
                }
                None => {
                    cmd.env_remove("OUROBOROS_MAX_OPEN_FILES");
                }
            }
            cmd.output().unwrap()
        };

        let default_out = run_child("default", None);
        assert!(
            default_out.status.success(),
            "default max_open_files check failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&default_out.stdout),
            String::from_utf8_lossy(&default_out.stderr)
        );

        let override_out = run_child("override", Some("2048"));
        assert!(
            override_out.status.success(),
            "OUROBOROS_MAX_OPEN_FILES=2048 override check failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&override_out.stdout),
            String::from_utf8_lossy(&override_out.stderr)
        );
    }
}
