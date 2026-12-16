"""
Transaction mempool management.

This module implements the unconfirmed transaction pool with fee rate
sorting, double spend detection, size management, ancestor/descendant
limits, and standardness checks.
"""

import functools
import logging
import math
import os
import random
import struct
import threading
import time
from ouroboros import clock as _clock
from collections.abc import Callable
from dataclasses import dataclass, field

from ouroboros.database import Transaction
from ouroboros.fatal import (
    INTERNAL_ERROR_MARKER,
    fatal_reason,
    is_fatal,
    is_system_error,
)
from ouroboros.validation import (
    COINBASE_MATURITY,
    MissingAncestorHeaderError,
    TransactionValidator,
    WITNESS_SCALE_FACTOR,
    DEFAULT_BYTES_PER_SIGOP,
    get_sigops_adjusted_weight,
    get_virtual_transaction_size,
    _count_legacy_sigops,
    _count_witness_sigops,
    _get_p2sh_sigops,
    _get_last_push,
    _is_p2sh,
)

logger = logging.getLogger(__name__)

OutPoint = tuple[bytes, int]

# Policy constants
MAX_STANDARD_TX_WEIGHT = 400_000
# Maximum sigop cost for a single transaction in the mempool.
# Reference: Bitcoin Core policy/policy.h MAX_STANDARD_TX_SIGOPS_COST = MAX_BLOCK_SIGOPS_COST/5
MAX_STANDARD_TX_SIGOPS_COST = 16_000
MIN_STANDARD_TX_NONWITNESS_SIZE = 65
MAX_STANDARD_SCRIPTSIG_SIZE = 1650  # Bitcoin Core policy/policy.h MAX_STANDARD_SCRIPTSIG_SIZE
MAX_OP_RETURN_RELAY = 100_000  # MAX_STANDARD_TX_WEIGHT / WITNESS_SCALE_FACTOR (100 kB, policy/policy.h)
# NOT mempool admission gates any more.  Core v31's cluster mempool removed the
# generic ancestor/descendant enforcement from PreChecks; MAX_CLUSTER_COUNT /
# MAX_CLUSTER_SIZE_WEIGHT below are what bound a cluster now.  Core keeps
# DEFAULT_ANCESTOR_LIMIT / DEFAULT_DESCENDANT_LIMIT (policy/policy.h:76-80) only
# so the wallet can size its coin-selection chains (node/interfaces.cpp:709-716
# → wallet/spend.cpp:879-883), and dropped the ancestor/descendant SIZE limits
# entirely.  These four are retained for that reporting/parity role — do not
# reintroduce them as admission checks.
MAX_ANCESTOR_COUNT = 25
MAX_DESCENDANT_COUNT = 25
MAX_ANCESTOR_SIZE_KVB = 101
MAX_DESCENDANT_SIZE_KVB = 101
DUST_RELAY_TX_FEE = 3000  # sat/kB
# Default for -minrelaytxfee, minimum relay fee for transactions.  Bitcoin Core
# policy/policy.h:70 sets this to 100 sat/kvB (0.1 sat/vB).  This is the single
# source-of-truth constant: every admission gate AND every fee-display field
# (getmempoolinfo / getnetworkinfo / REST mempool/info) must derive from it,
# never re-hardcode a literal.
DEFAULT_MIN_RELAY_TX_FEE = 100  # sat/kvB (Core DEFAULT_MIN_RELAY_TX_FEE)
# DEFAULT_INCREMENTAL_RELAY_FEE — sat/kvB (policy/policy.h:48)
# This is the minimum fee increment for relay and for trimming.  Bitcoin Core
# sets this to 100 sat/kvB (NOT 1000).  A higher value incorrectly tightens
# RBF gate 4 and inflates the rolling minimum fee after trim.
DEFAULT_INCREMENTAL_RELAY_FEE = 100  # sat/kvB (Core DEFAULT_INCREMENTAL_RELAY_FEE)
# Rolling fee halflife — seconds (txmempool.h:212)
ROLLING_FEE_HALFLIFE = 60 * 60 * 12  # 12 hours = 43200 s


# ── Core's CTxMemPool::DynamicMemoryUsage() (txmempool.cpp:778) ──────────────
# -maxmempool bounds this number in Core (TrimToSize, LimitMempoolSize), and
# getmempoolinfo reports it as ``usage``.  It is Core's own accounting of its
# C++ structures on x86_64 with glibc, so it is modelled byte for byte here:
# a node that trimmed on any other measure keeps a different set of
# transactions under the same -maxmempool.  The constants were measured
# against Core 31.1 regtest (hotbuns tools/core_mempool_usage_probe.py and its
# recorded output; the shapes are re-checked in
# tests/test_core_dynamic_memory_usage.py).

# sizeof(CTxIn) / sizeof(CTxOut) (CScript is a 40-byte prevector<36>).
CORE_SIZEOF_TXIN = 112
CORE_SIZEOF_TXOUT = 48
# Per transaction alone in its cluster: the mapTx node
# (MallocUsage(sizeof(CTxMemPoolEntry) + 9 pointers)), the TxGraph Entry, the
# SingletonClusterImpl and one m_main_chunkindex node.
CORE_SINGLETON_ENTRY_USAGE = 632
# SingletonClusterImpl: MallocUsage(48) + sizeof(unique_ptr) (txgraph.cpp).
CORE_SINGLETON_CLUSTER_USAGE = 72
# GenericClusterImpl: MallocUsage(104) + sizeof(unique_ptr) (txgraph.cpp).
CORE_GENERIC_CLUSTER_USAGE = 136
# One std::set node of TxGraph's m_main_chunkindex, per chunk.
CORE_CHUNKINDEX_NODE_USAGE = 64
# One indirectmap node of mapNextTx, per spent outpoint.
CORE_MAPNEXTTX_NODE_USAGE = 64
# sizeof(std::pair<Wtxid, TxHandle>), the txns_randomized element.
CORE_TXNS_RANDOMIZED_ELEM = 40


def _llround(x: float) -> int:
    """C llround for a non-negative rate: nearest integer, halves away from 0."""
    return int(math.floor(x + 0.5))


def core_malloc_usage(alloc: int) -> int:
    """memusage::MallocUsage on 64-bit glibc: ``((alloc + 31) >> 4) << 4``."""
    return 0 if alloc <= 0 else ((alloc + 31) >> 4) << 4


def _core_script_usage(length: int) -> int:
    """DynamicUsage(CScript): a prevector<36> allocates only past 36 bytes."""
    return core_malloc_usage(length) if length > 36 else 0


def core_entry_usage(tx: Transaction) -> int:
    """One transaction's share of Core's DynamicMemoryUsage() when it is a
    singleton cluster: RecursiveDynamicUsage(tx) (core_memusage.h: the vin /
    vout vectors, scripts past 36 bytes, witness stacks and items), one
    mapNextTx node per input, and CORE_SINGLETON_ENTRY_USAGE.  Clusters of
    more than one transaction are corrected by core_cluster_usage_correction.
    """
    usage = (CORE_SINGLETON_ENTRY_USAGE
             + core_malloc_usage(CORE_SIZEOF_TXIN * len(tx.inputs))
             + core_malloc_usage(CORE_SIZEOF_TXOUT * len(tx.outputs)))
    for txin in tx.inputs:
        usage += _core_script_usage(len(txin.script_sig))
        witness = txin.witness or []
        # CScriptWitness::stack is a std::vector<std::vector<unsigned char>>.
        usage += core_malloc_usage(24 * len(witness))
        for item in witness:
            usage += core_malloc_usage(len(item))
        usage += CORE_MAPNEXTTX_NODE_USAGE
    for txout in tx.outputs:
        usage += _core_script_usage(len(txout.script_pubkey))
    return usage


def core_cluster_usage_correction(tx_count: int, chunk_count: int) -> int:
    """TxGraph memory of a cluster of *tx_count* transactions in
    *chunk_count* chunks (txgraph.cpp GetMainMemoryUsage /
    GenericClusterImpl::TotalMemoryUsage) less what CORE_SINGLETON_ENTRY_USAGE
    already counts per transaction.  Zero for a singleton.  A
    GenericClusterImpl holds m_mapping and m_linearization (4 bytes per
    transaction each) and a 32-byte DepGraph entry per transaction."""
    if tx_count <= 1:
        return 0
    cluster = (CORE_GENERIC_CLUSTER_USAGE
               + 2 * core_malloc_usage(4 * tx_count)
               + core_malloc_usage(32 * tx_count))
    per_tx_in_basis = CORE_SINGLETON_CLUSTER_USAGE + CORE_CHUNKINDEX_NODE_USAGE
    return cluster + CORE_CHUNKINDEX_NODE_USAGE * chunk_count - per_tx_in_basis * tx_count
MEMPOOL_EXPIRY_HOURS = 336  # 14 days
TX_MAX_STANDARD_VERSION = 3

# TRUC (v3 transaction) policy constants (Bitcoin Core policy/truc_policy.cpp)
TRUC_VERSION = 3  # nVersion == 3 marks a TRUC transaction
TRUC_MAX_VSIZE = 10_000  # max vsize for any TRUC transaction
TRUC_CHILD_MAX_VSIZE = 1_000  # max vsize for a v3 child spending unconfirmed v3 parent
TRUC_ANCESTOR_LIMIT = 2  # v3 tx may have at most 1 unconfirmed ancestor (self + 1)
TRUC_DESCENDANT_LIMIT = 2  # v3 tx may have at most 1 unconfirmed descendant (self + 1)
TX_V3_ANCESTOR_LIMIT = TRUC_ANCESTOR_LIMIT  # alias used in RBF checks
TX_V3_MAX_VSIZE = TRUC_MAX_VSIZE  # alias used in RBF checks

# Package validation limits (BIP 331)
MAX_PACKAGE_COUNT = 25
MAX_PACKAGE_WEIGHT = 404_000  # weight units

# Cluster mempool limits (Bitcoin Core policy/policy.h + kernel/mempool_limits.h)
# DEFAULT_CLUSTER_LIMIT = 64  (policy/policy.h:72)
# DEFAULT_CLUSTER_SIZE_LIMIT_KVB = 101  (policy/policy.h:74)
MAX_CLUSTER_COUNT = 64        # Maximum transactions per cluster
# The *declared* limit, in virtual bytes.  This is the number Core surfaces on
# the wire (rpc/mempool.cpp:1062 pushes `limits.cluster_size_vbytes`), so
# getmempoolinfo.limitclustersize must report exactly this.  It is NOT the
# quantity the gate compares against — see MAX_CLUSTER_SIZE_WEIGHT.
MAX_CLUSTER_SIZE_VBYTES = 101_000  # kernel/mempool_limits.h:22 (101 * 1'000)
# The *enforced* limit, in weight units.  Core converts once, at TxGraph
# construction:
#     txmempool.cpp:181  max_cluster_size = cluster_size_vbytes * WITNESS_SCALE_FACTOR
# and TxGraph then sums an UNROUNDED per-transaction weight quantity
#     txmempool.cpp:1017  GetSigOpsAdjustedWeight(GetTransactionWeight(tx), sigops, nBytesPerSigOp)
# comparing with a strict > (txgraph.cpp:2059).  Summing per-tx ceil(w/4) vbytes
# against 101_000 instead is systematically STRICTER than Core, because
# Σ⌈wᵢ/4⌉ ≥ (Σwᵢ)/4 — so the sum must stay in weight units end to end and the
# single division must never happen per transaction.
MAX_CLUSTER_SIZE_WEIGHT = MAX_CLUSTER_SIZE_VBYTES * WITNESS_SCALE_FACTOR  # 404_000
# Core's bare reject token for BOTH cluster gates, with an empty debug string.
# validation.cpp:1024, :1116, :1343, :1521 — count and size are not
# distinguished on the wire.  Consumers must key off this token, never off
# prose.  ("too-long-mempool-chain" no longer occurs anywhere in Core.)
CLUSTER_REJECT_TOKEN = "too-large-cluster"

# Extra descendant tx size limit for package validation (Bitcoin Core policy/policy.h:90)
# EXTRA_DESCENDANT_TX_SIZE_LIMIT = 10000 weight units; governs the one-extra-tx package
# relaxation. Currently informational — kept here to match Core's constant namespace.
EXTRA_DESCENDANT_TX_SIZE_LIMIT = 10_000

# Ephemeral dust policy constants (Bitcoin Core policy/policy.h)
MAX_DUST_OUTPUTS_PER_TX = 1  # Maximum number of dust outputs per transaction

# MAX_P2SH_SIGOPS — Bitcoin Core policy/policy.h:42
# Maximum number of sigops allowed in a P2SH redeem script that is being spent.
# A standard-relay rule (not consensus): a P2SH input whose redeem script
# would execute more than 15 sigops is rejected as non-standard.
MAX_P2SH_SIGOPS = 15

# Witness standardness constants (Bitcoin Core policy/policy.h + script/script.h + script/interpreter.h)
MAX_STANDARD_P2WSH_SCRIPT_SIZE = 3600    # policy/policy.h
MAX_STANDARD_P2WSH_STACK_ITEMS = 100     # policy/policy.h
MAX_STANDARD_P2WSH_STACK_ITEM_SIZE = 80  # policy/policy.h
MAX_STANDARD_TAPSCRIPT_STACK_ITEM_SIZE = 80  # policy/policy.h (BIP 342)
WITNESS_V0_SCRIPTHASH_SIZE = 32          # script/interpreter.h
WITNESS_V1_TAPROOT_SIZE = 32             # script/interpreter.h
MAX_PUBKEYS_PER_MULTISIG = 20            # script/script.h (bare-multisig relay bound)
ANNEX_TAG = 0x50                         # script/script.h
TAPROOT_LEAF_MASK = 0xfe                 # script/interpreter.h
TAPROOT_LEAF_TAPSCRIPT = 0xc0            # script/interpreter.h (BIP 342 leaf version)


# ═══════════════════════════════════════════════════════════════════════════════
# Cluster Mempool Implementation
#
# A cluster is a connected component in the mempool dependency graph. Transactions
# are connected if one spends from another (parent-child relationship). The cluster
# mempool groups related transactions and uses linearization to determine optimal
# eviction and mining order.
#
# Reference: Bitcoin Core cluster_linearize.h, txgraph.h
# ═══════════════════════════════════════════════════════════════════════════════


@dataclass
class Chunk:
    """A chunk is a group of transactions that are mined together.

    In a linearization, a chunk is an indivisible unit at its combined feerate.
    When mining, we select chunks in decreasing feerate order.
    When evicting, we remove the lowest-feerate chunk.
    """

    txids: set[bytes]
    total_fee: int
    total_size: int  # sigop-adjusted vsize of the members, witness included

    @property
    def fee_rate(self) -> float:
        """Fee rate of this chunk in sat/vB."""
        return self.total_fee / self.total_size if self.total_size > 0 else 0.0

    def __lt__(self, other: "Chunk") -> bool:
        """Compare chunks by fee rate for sorting."""
        return self.fee_rate < other.fee_rate


@dataclass
class Cluster:
    """A cluster is a connected component of transactions in the mempool.

    Transactions are connected if one spends from another (parent-child).
    Each cluster maintains its own linearization, which determines the order
    transactions should be mined in and which transactions to evict first.

    Reference: Bitcoin Core txgraph.h - TxGraph
    """

    txids: set[bytes]
    # Cached linearization (list of txids in mining order)
    _linearization: list[bytes] | None = field(default=None, repr=False)
    # Cached chunks (groups of txs with combined feerate)
    _chunks: list[Chunk] | None = field(default=None, repr=False)

    def __post_init__(self):
        if not isinstance(self.txids, set):
            self.txids = set(self.txids)

    def invalidate_cache(self) -> None:
        """Invalidate cached linearization and chunks."""
        self._linearization = None
        self._chunks = None

    def contains(self, txid: bytes) -> bool:
        """Check if txid is in this cluster."""
        return txid in self.txids

    def size(self) -> int:
        """Number of transactions in this cluster."""
        return len(self.txids)


class ClusterLinearizer:
    """Linearizes a cluster of transactions for optimal mining order.

    The linearization algorithm produces a topologically valid ordering where
    each prefix has a fee rate >= the next prefix. This is done using the
    ancestor-set-based approach:

    1. Repeatedly find the transaction with highest ancestor feerate
    2. Output that transaction and all its ancestors as a "chunk"
    3. Remove them and repeat until empty

    The result is a list of txids in mining order, where earlier transactions
    should be mined before later ones.

    Reference: Bitcoin Core cluster_linearize.h - Linearize()
    """

    def __init__(
        self,
        transactions: dict[bytes, "MempoolEntry"],
    ):
        """Initialize linearizer with mempool transactions.

        Args:
            transactions: Dict mapping txid -> MempoolEntry for all txs in cluster
        """
        self.transactions = transactions

    def _get_ancestor_set_feerate(self, txid: bytes, remaining: set[bytes]) -> float:
        """Compute the ancestor set feerate for a transaction.

        The ancestor set is the transaction plus all its ancestors (within remaining).
        The ancestor set feerate is the total fee divided by total
        sigop-adjusted vsize (witness included), in sat/vB.
        """
        entry = self.transactions.get(txid)
        if entry is None:
            return 0.0

        # Collect ancestors within remaining set
        ancestors = {txid}
        queue = [txid]
        while queue:
            current = queue.pop()
            current_entry = self.transactions.get(current)
            if current_entry is None:
                continue
            for parent_txid in current_entry.parents:
                if parent_txid in remaining and parent_txid not in ancestors:
                    ancestors.add(parent_txid)
                    queue.append(parent_txid)

        # Compute combined feerate
        total_fee = 0
        total_size = 0
        for anc_txid in ancestors:
            anc_entry = self.transactions.get(anc_txid)
            if anc_entry:
                total_fee += anc_entry.fee
                total_size += anc_entry.vsize

        return total_fee / total_size if total_size > 0 else 0.0

    def _get_ancestor_set(self, txid: bytes, remaining: set[bytes]) -> set[bytes]:
        """Get the ancestor set for a transaction within remaining."""
        entry = self.transactions.get(txid)
        if entry is None:
            return set()

        ancestors = {txid}
        queue = [txid]
        while queue:
            current = queue.pop()
            current_entry = self.transactions.get(current)
            if current_entry is None:
                continue
            for parent_txid in current_entry.parents:
                if parent_txid in remaining and parent_txid not in ancestors:
                    ancestors.add(parent_txid)
                    queue.append(parent_txid)

        return ancestors

    def linearize(self, cluster_txids: set[bytes]) -> tuple[list[bytes], list[Chunk]]:
        """Linearize a cluster of transactions.

        Returns:
            (linearization, chunks) where:
            - linearization: List of txids in mining order (parents before children)
            - chunks: List of Chunks representing indivisible mining units
        """
        remaining = set(cluster_txids)
        linearization: list[bytes] = []
        chunks: list[Chunk] = []

        while remaining:
            # Find transaction with highest ancestor set feerate
            best_txid = None
            best_feerate = -1.0

            for txid in remaining:
                feerate = self._get_ancestor_set_feerate(txid, remaining)
                if feerate > best_feerate:
                    best_feerate = feerate
                    best_txid = txid

            if best_txid is None:
                # Should not happen, but handle gracefully
                break

            # Get the ancestor set for this transaction
            ancestor_set = self._get_ancestor_set(best_txid, remaining)

            # Topologically sort the ancestor set (parents before children)
            sorted_ancestors = self._topo_sort(ancestor_set)

            # Add to linearization
            linearization.extend(sorted_ancestors)

            # Create a chunk for this ancestor set
            total_fee = 0
            total_size = 0
            for txid in ancestor_set:
                entry = self.transactions.get(txid)
                if entry:
                    total_fee += entry.fee
                    # Sigop-adjusted vsize (Core GetTxSize), NOT entry.size:
                    # that is the stripped size, which leaves the witness out,
                    # so a witness-heavy low-feerate chunk would look like a
                    # high-feerate one and outlive honest chunks in
                    # TrimToSize.  Core's TxGraph chunk feerates are fee over
                    # sigop-adjusted weight (txmempool.cpp:1017).
                    total_size += entry.vsize

            chunk = Chunk(
                txids=ancestor_set,
                total_fee=total_fee,
                total_size=total_size,
            )

            # Merge with previous chunk if this chunk has higher feerate
            # (this implements the chunking rule from Bitcoin Core)
            while chunks and chunk.fee_rate > chunks[-1].fee_rate:
                prev_chunk = chunks.pop()
                chunk = Chunk(
                    txids=chunk.txids | prev_chunk.txids,
                    total_fee=chunk.total_fee + prev_chunk.total_fee,
                    total_size=chunk.total_size + prev_chunk.total_size,
                )

            chunks.append(chunk)

            # Remove from remaining
            remaining -= ancestor_set

        return linearization, chunks

    def _topo_sort(self, txids: set[bytes]) -> list[bytes]:
        """Topologically sort transactions (parents before children)."""
        # Build in-degree count for each tx (counting only edges within txids)
        in_degree: dict[bytes, int] = dict.fromkeys(txids, 0)

        for txid in txids:
            entry = self.transactions.get(txid)
            if entry:
                for parent_txid in entry.parents:
                    if parent_txid in txids:
                        in_degree[txid] += 1

        # Start with nodes that have no dependencies
        queue = [txid for txid, degree in in_degree.items() if degree == 0]
        result: list[bytes] = []

        while queue:
            # Pick one with no remaining dependencies
            txid = queue.pop(0)
            result.append(txid)

            # Decrease in-degree for children
            entry = self.transactions.get(txid)
            if entry:
                for child_txid in entry.children:
                    if child_txid in in_degree:
                        in_degree[child_txid] -= 1
                        if in_degree[child_txid] == 0:
                            queue.append(child_txid)

        return result


def _max_weight_closure(
    nodes: list[bytes],
    weight: dict[bytes, int],
    parents: dict[bytes, set[bytes]],
    forced: bytes | None = None,
) -> set[bytes]:
    """The smallest parent-closed subset of *nodes* with maximum total weight.

    Picard's reduction to a minimum s-t cut: source -> v (weight > 0),
    v -> sink (weight < 0), v -> parent (infinite); the closure is what the
    source still reaches in the residual graph.  *forced* is joined to the
    source with infinite capacity, so the result must contain it.  Integer
    capacities, Edmonds-Karp; a cluster is at most a few dozen txs.
    """
    inf = sum(abs(w) for w in weight.values()) + 1
    cap: dict[object, dict[object, int]] = {"s": {}, "t": {}}
    for v in nodes:
        cap.setdefault(v, {})
    for v in nodes:
        w = weight[v]
        if v == forced:
            cap["s"][v] = inf
        elif w > 0:
            cap["s"][v] = w
        if w < 0 and v != forced:
            cap[v]["t"] = -w
        for p in parents[v]:
            cap[v][p] = inf
            cap[p].setdefault(v, 0)
        cap[v].setdefault("s", 0)
        cap["t"].setdefault(v, 0)
    while True:
        prev: dict[object, object] = {"s": None}
        queue = ["s"]
        while queue and "t" not in prev:
            u = queue.pop(0)
            for v, c in cap[u].items():
                if c > 0 and v not in prev:
                    prev[v] = u
                    queue.append(v)
        if "t" not in prev:
            return {v for v in prev if v != "s"}
        flow, v = inf, "t"
        while prev[v] is not None:
            flow = min(flow, cap[prev[v]][v])
            v = prev[v]
        v = "t"
        while prev[v] is not None:
            u = prev[v]
            cap[u][v] -= flow
            cap[v][u] = cap[v].get(u, 0) + flow
            v = u


def optimal_chunks(
    txids: set[bytes], fee: dict[bytes, int], size: dict[bytes, int],
    parents: dict[bytes, set[bytes]],
) -> list[tuple[set[bytes], int, int]]:
    """Chunk a cluster the way an optimal linearization does.

    Core v31.1 linearizes each cluster optimally (cluster_linearize.h) and
    chunks it with ChunkLinearizationInfo, which merges a chunk into the
    previous one only when its feerate is strictly higher, so equal-feerate
    chunks stay apart.  Each chunk of that result is the smallest
    highest-feerate parent-closed set of what is left.  Found here exactly:
    Dinkelbach iteration over max-weight closures, then the smallest closure
    at the optimal feerate.  Returns ``[(txids, fee, size), ...]`` best first.
    """
    remaining = set(txids)
    out: list[tuple[set[bytes], int, int]] = []
    while remaining:
        order = sorted(remaining)
        par = {v: parents.get(v, set()) & remaining for v in order}
        best = set(remaining)
        f, s = sum(fee[v] for v in best), sum(size[v] for v in best)
        while True:
            w = {v: fee[v] * s - f * size[v] for v in order}
            cand = _max_weight_closure(order, w, par)
            if not cand or sum(w[v] for v in cand) <= 0:
                break
            best = cand
            f, s = sum(fee[v] for v in best), sum(size[v] for v in best)
        if len(best) > 1:
            w = {v: fee[v] * s - f * size[v] for v in order}
            for v in sorted(best):
                if v not in best:
                    continue
                inner = sorted(best)
                smaller = _max_weight_closure(
                    inner, {u: w[u] for u in inner},
                    {u: par[u] & best for u in inner}, forced=v,
                )
                if len(smaller) < len(best) and sum(w[u] for u in smaller) == 0:
                    best = smaller
            f, s = sum(fee[v] for v in best), sum(size[v] for v in best)
        out.append((best, f, s))
        remaining -= best
    return out


class ClusterManager:
    """Manages clusters of transactions in the mempool.

    This class tracks which transactions belong to which cluster, and provides
    methods for:
    - Finding the cluster a transaction belongs to
    - Merging clusters when a new transaction connects them
    - Splitting clusters when a transaction is removed
    - Getting chunks for eviction and mining

    Reference: Bitcoin Core txgraph.cpp
    """

    def __init__(self, transactions: dict[bytes, "MempoolEntry"]):
        """Initialize cluster manager.

        Args:
            transactions: Reference to mempool's transactions dict
        """
        self.transactions = transactions
        # txid -> cluster_id (arbitrary identifier)
        self._tx_to_cluster: dict[bytes, int] = {}
        # cluster_id -> Cluster
        self._clusters: dict[int, Cluster] = {}
        # Next cluster ID to assign
        self._next_cluster_id = 0
        # Clusters whose membership changed since the mempool last updated
        # its TxGraph usage term (Mempool._cluster_usage_term); a rebuild
        # renumbers every cluster, so it asks for a full recount instead.
        self.usage_dirty: set[int] = set()
        self.usage_reset = False

    def _new_cluster_id(self) -> int:
        """Generate a new unique cluster ID."""
        cid = self._next_cluster_id
        self._next_cluster_id += 1
        return cid

    def _find_connected_component(self, start_txid: bytes) -> set[bytes]:
        """Find all transactions connected to start_txid via parent-child links."""
        if start_txid not in self.transactions:
            return set()

        visited: set[bytes] = set()
        queue = [start_txid]

        while queue:
            txid = queue.pop()
            if txid in visited:
                continue
            if txid not in self.transactions:
                continue

            visited.add(txid)
            entry = self.transactions[txid]

            # Add parents and children
            for parent_txid in entry.parents:
                if parent_txid not in visited and parent_txid in self.transactions:
                    queue.append(parent_txid)
            for child_txid in entry.children:
                if child_txid not in visited and child_txid in self.transactions:
                    queue.append(child_txid)

        return visited

    def add_transaction(self, txid: bytes) -> int | None:
        """Add a transaction to the cluster structure.

        This finds the connected component the tx belongs to and either:
        - Creates a new singleton cluster if no connections
        - Adds to existing cluster if one neighbor
        - Merges clusters if multiple neighbors from different clusters

        Returns the cluster ID the transaction was added to, or None if tx not found.
        """
        if txid not in self.transactions:
            return None

        entry = self.transactions[txid]

        # Find which clusters our parents and children belong to
        neighbor_cluster_ids: set[int] = set()
        for parent_txid in entry.parents:
            if parent_txid in self._tx_to_cluster:
                neighbor_cluster_ids.add(self._tx_to_cluster[parent_txid])
        for child_txid in entry.children:
            if child_txid in self._tx_to_cluster:
                neighbor_cluster_ids.add(self._tx_to_cluster[child_txid])

        if not neighbor_cluster_ids:
            # No neighbors - create singleton cluster
            cluster_id = self._new_cluster_id()
            cluster = Cluster(txids={txid})
            self._clusters[cluster_id] = cluster
            self._tx_to_cluster[txid] = cluster_id
            self.usage_dirty.add(cluster_id)
            return cluster_id

        elif len(neighbor_cluster_ids) == 1:
            # One neighbor cluster - add to it
            cluster_id = next(iter(neighbor_cluster_ids))
            cluster = self._clusters[cluster_id]
            cluster.txids.add(txid)
            cluster.invalidate_cache()
            self._tx_to_cluster[txid] = cluster_id
            self.usage_dirty.add(cluster_id)
            return cluster_id

        else:
            # Multiple neighbor clusters - merge them all
            cluster_ids = list(neighbor_cluster_ids)
            merged_id = cluster_ids[0]
            merged_cluster = self._clusters[merged_id]

            # Add the new transaction
            merged_cluster.txids.add(txid)
            self._tx_to_cluster[txid] = merged_id

            # Merge other clusters into the first
            self.usage_dirty.update(cluster_ids)
            for cid in cluster_ids[1:]:
                other_cluster = self._clusters.pop(cid)
                for other_txid in other_cluster.txids:
                    merged_cluster.txids.add(other_txid)
                    self._tx_to_cluster[other_txid] = merged_id

            merged_cluster.invalidate_cache()
            return merged_id

    def remove_transaction(self, txid: bytes) -> None:
        """Remove a transaction from the cluster structure.

        This may cause the cluster to split into multiple clusters if the
        removed transaction was connecting different parts.
        """
        if txid not in self._tx_to_cluster:
            return

        old_cluster_id = self._tx_to_cluster.pop(txid)
        old_cluster = self._clusters.get(old_cluster_id)

        if old_cluster is None:
            return

        old_cluster.txids.discard(txid)
        self.usage_dirty.add(old_cluster_id)

        if not old_cluster.txids:
            # Cluster is now empty
            del self._clusters[old_cluster_id]
            return

        # Check if cluster needs to split
        # Find connected components among remaining transactions
        remaining = set(old_cluster.txids)
        components: list[set[bytes]] = []

        while remaining:
            start = next(iter(remaining))
            component = self._find_connected_component_within(start, remaining)
            components.append(component)
            remaining -= component

        if len(components) == 1:
            # No split needed, just invalidate cache
            old_cluster.invalidate_cache()
        else:
            # Split into multiple clusters
            # Reuse old cluster for first component
            old_cluster.txids = components[0]
            old_cluster.invalidate_cache()

            # Create new clusters for other components
            for comp in components[1:]:
                new_cluster_id = self._new_cluster_id()
                new_cluster = Cluster(txids=comp)
                self._clusters[new_cluster_id] = new_cluster
                self.usage_dirty.add(new_cluster_id)
                for comp_txid in comp:
                    self._tx_to_cluster[comp_txid] = new_cluster_id

    def _find_connected_component_within(
        self, start_txid: bytes, within: set[bytes]
    ) -> set[bytes]:
        """Find connected component starting from start_txid, only considering txids in 'within'."""
        if start_txid not in within:
            return set()

        visited: set[bytes] = set()
        queue = [start_txid]

        while queue:
            txid = queue.pop()
            if txid in visited or txid not in within:
                continue

            entry = self.transactions.get(txid)
            if entry is None:
                continue

            visited.add(txid)

            # Add parents and children that are in 'within'
            for parent_txid in entry.parents:
                if parent_txid in within and parent_txid not in visited:
                    queue.append(parent_txid)
            for child_txid in entry.children:
                if child_txid in within and child_txid not in visited:
                    queue.append(child_txid)

        return visited

    def get_cluster(self, txid: bytes) -> Cluster | None:
        """Get the cluster containing a transaction."""
        cluster_id = self._tx_to_cluster.get(txid)
        if cluster_id is None:
            return None
        return self._clusters.get(cluster_id)

    def get_cluster_id(self, txid: bytes) -> int | None:
        """Get the cluster ID for a transaction."""
        return self._tx_to_cluster.get(txid)

    def get_all_clusters(self) -> list[Cluster]:
        """Get all clusters."""
        return list(self._clusters.values())

    def get_chunks(self, cluster: Cluster) -> list[Chunk]:
        """Get chunks for a cluster (cached)."""
        if cluster._chunks is not None:
            return cluster._chunks

        # Linearize and get chunks
        linearizer = ClusterLinearizer(self.transactions)
        _, chunks = linearizer.linearize(cluster.txids)
        cluster._chunks = chunks
        return chunks

    def get_linearization(self, cluster: Cluster) -> list[bytes]:
        """Get linearization for a cluster (cached)."""
        if cluster._linearization is not None:
            return cluster._linearization

        # Linearize
        linearizer = ClusterLinearizer(self.transactions)
        linearization, chunks = linearizer.linearize(cluster.txids)
        cluster._linearization = linearization
        cluster._chunks = chunks
        return linearization

    def get_worst_chunk(self) -> tuple[Chunk, int] | None:
        """Get the lowest-feerate chunk across all clusters.

        Returns (chunk, cluster_id) or None if empty.
        """
        worst_chunk: Chunk | None = None
        worst_cluster_id: int | None = None

        for cluster_id, cluster in self._clusters.items():
            chunks = self.get_chunks(cluster)
            if chunks:
                # Last chunk has lowest feerate (chunks are high-to-low)
                last_chunk = chunks[-1]
                if worst_chunk is None or last_chunk.fee_rate < worst_chunk.fee_rate:
                    worst_chunk = last_chunk
                    worst_cluster_id = cluster_id

        if worst_chunk is None or worst_cluster_id is None:
            return None
        return worst_chunk, worst_cluster_id

    def get_mining_chunks(self) -> list[tuple[Chunk, int]]:
        """Get all chunks across all clusters, sorted by feerate (highest first).

        Returns list of (chunk, cluster_id) tuples.
        """
        all_chunks: list[tuple[Chunk, int]] = []

        for cluster_id, cluster in self._clusters.items():
            chunks = self.get_chunks(cluster)
            for chunk in chunks:
                all_chunks.append((chunk, cluster_id))

        # Sort by feerate, highest first
        all_chunks.sort(key=lambda x: x[0].fee_rate, reverse=True)
        return all_chunks

    def check_cluster_limit(self, txid: bytes) -> tuple[bool, str]:
        """Check if a transaction (already in self.transactions) exceeds cluster limits.

        Enforces both limits from Bitcoin Core policy/policy.h:
          - MAX_CLUSTER_COUNT = 64 transactions
          - MAX_CLUSTER_SIZE_VBYTES = 101,000 virtual bytes

        Returns (ok, error_message).
        """
        if txid not in self.transactions:
            return True, ""

        entry = self.transactions[txid]
        tx_vbytes = entry.size

        # Find which clusters our parents and children belong to
        neighbor_cluster_ids: set[int] = set()
        for parent_txid in entry.parents:
            if parent_txid in self._tx_to_cluster:
                neighbor_cluster_ids.add(self._tx_to_cluster[parent_txid])
        for child_txid in entry.children:
            if child_txid in self._tx_to_cluster:
                neighbor_cluster_ids.add(self._tx_to_cluster[child_txid])

        if not neighbor_cluster_ids:
            # New singleton cluster - always OK
            return True, ""

        # Gate 1: count
        total_count = 1  # The new transaction
        for cid in neighbor_cluster_ids:
            cluster = self._clusters.get(cid)
            if cluster:
                total_count += cluster.size()

        if total_count > MAX_CLUSTER_COUNT:
            return False, (
                f"Transaction would create cluster of {total_count} txs "
                f"exceeding limit {MAX_CLUSTER_COUNT}"
            )

        # Gate 2: vbyte size
        total_vbytes = tx_vbytes
        for cid in neighbor_cluster_ids:
            cluster = self._clusters.get(cid)
            if cluster:
                for ctxid in cluster.txids:
                    e = self.transactions.get(ctxid)
                    if e is not None:
                        total_vbytes += e.size

        if total_vbytes > MAX_CLUSTER_SIZE_VBYTES:
            return False, (
                f"Transaction would create cluster of {total_vbytes} vbytes "
                f"exceeding limit {MAX_CLUSTER_SIZE_VBYTES}"
            )

        return True, ""

    def rebuild(self) -> None:
        """Rebuild all cluster data from scratch.

        Call this after bulk modifications to the mempool.
        """
        self._tx_to_cluster.clear()
        self._clusters.clear()
        self._next_cluster_id = 0
        self.usage_dirty.clear()
        self.usage_reset = True

        # Find all connected components
        remaining = set(self.transactions.keys())

        while remaining:
            start = next(iter(remaining))
            component = self._find_connected_component(start)
            component &= remaining  # Only consider remaining txs

            if component:
                cluster_id = self._new_cluster_id()
                cluster = Cluster(txids=component)
                self._clusters[cluster_id] = cluster
                for txid in component:
                    self._tx_to_cluster[txid] = cluster_id
                remaining -= component
            else:
                remaining.discard(start)


# P2A (Pay-to-Anchor) constants
# P2A script: OP_1 OP_PUSHBYTES_2 0x4e73 (4 bytes total)
# This is a witness v1 program with a 2-byte program, anyone-can-spend
P2A_SCRIPT = bytes([0x51, 0x02, 0x4e, 0x73])
P2A_PROGRAM = bytes([0x4e, 0x73])  # The witness program bytes


def is_pay_to_anchor(script_pubkey: bytes) -> bool:
    """Check if a scriptPubKey is a Pay-to-Anchor (P2A) output.

    P2A pattern: OP_1 OP_PUSHBYTES_2 0x4e73 (4 bytes total)
    - Byte 0: OP_1 (0x51) - witness version 1
    - Byte 1: OP_PUSHBYTES_2 (0x02)
    - Bytes 2-3: 0x4e73 - the anchor program

    P2A outputs are designed for CPFP fee bumping in Lightning and other
    protocols. They are anyone-can-spend via witness v1 semantics with an
    empty witness.

    Reference: Bitcoin Core script/script.cpp CScript::IsPayToAnchor()
    """
    return (
        len(script_pubkey) == 4
        and script_pubkey[0] == 0x51  # OP_1 (witness v1)
        and script_pubkey[1] == 0x02  # push 2 bytes
        and script_pubkey[2] == 0x4e  # 'N'
        and script_pubkey[3] == 0x73  # 's'
    )


def is_pay_to_anchor_program(version: int, program: bytes) -> bool:
    """Check if a witness program is P2A given version and program bytes."""
    return (
        version == 1
        and len(program) == 2
        and program[0] == 0x4e
        and program[1] == 0x73
    )


def _is_push_only_from(script: bytes, start: int) -> bool:
    """Return True iff every opcode from `start` is a valid push op.

    Mirrors Bitcoin Core's CScript::IsPushOnly / GetScriptOp semantics:
    returns False if a push opcode's data length extends past end-of-script,
    or if a non-push opcode (>= OP_16+1 == 0x61) is encountered.

    Reference: Bitcoin Core script/script.h CScript::IsPushOnly (line ~436),
    script/solver.cpp Solver() nulldata branch (line ~185).
    """
    i = start
    n = len(script)
    while i < n:
        op = script[i]
        i += 1
        # Non-push opcode (OP_16 is 0x60, everything above is non-push)
        if op > 0x60:
            return False
        # Inline data push: 0x01–0x4b bytes of data follow
        if 0x01 <= op <= 0x4b:
            i += op
            if i > n:
                return False
        elif op == 0x4c:  # OP_PUSHDATA1: next byte is length
            if i >= n:
                return False
            length = script[i]
            i += 1 + length
            if i > n:
                return False
        elif op == 0x4d:  # OP_PUSHDATA2: next 2 bytes are length (LE)
            if i + 2 > n:
                return False
            length = script[i] | (script[i + 1] << 8)
            i += 2 + length
            if i > n:
                return False
        elif op == 0x4e:  # OP_PUSHDATA4: next 4 bytes are length (LE)
            if i + 4 > n:
                return False
            length = (script[i] | (script[i + 1] << 8) |
                      (script[i + 2] << 16) | (script[i + 3] << 24))
            i += 4 + length
            if i > n:
                return False
        # else: OP_0 (0x00) or OP_1–OP_16 (0x51–0x60) — no data, OK
    return True


def _pubkey_valid_size(data: bytes) -> bool:
    """Mirror Bitcoin Core CPubKey::ValidSize (src/pubkey.h:77).

    A serialized pubkey's length must be exactly determined by its header byte:
    33 bytes (compressed, header 0x02/0x03) or 65 bytes (uncompressed, header
    0x04/0x06/0x07).  Used by the P2PK and bare-multisig relay-standardness
    matchers.
    """
    if len(data) == 0:
        return False
    header = data[0]
    if header == 0x02 or header == 0x03:
        return len(data) == 33
    if header == 0x04 or header == 0x06 or header == 0x07:
        return len(data) == 65
    return False


def _get_script_op(script: bytes, i: int) -> tuple[int, int, bytes] | None:
    """Read one (opcode, data) pair starting at byte offset ``i``.

    Mirrors Bitcoin Core CScript::GetOp / GetScriptOp (src/script/script.cpp):
    handles the inline push opcodes (0x01-0x4b) and OP_PUSHDATA1/2/4
    (0x4c/0x4d/0x4e), returning the data bytes for a push or empty bytes for a
    non-push opcode.  Returns ``(opcode, next_index, data)`` or ``None`` if the
    script is malformed (a push runs past end-of-script).
    """
    n = len(script)
    if i >= n:
        return None
    opcode = script[i]
    i += 1
    data = b""
    if opcode <= 0x4b:
        # Direct push of `opcode` bytes.
        if i + opcode > n:
            return None
        data = script[i:i + opcode]
        i += opcode
    elif opcode == 0x4c:  # OP_PUSHDATA1
        if i + 1 > n:
            return None
        length = script[i]
        i += 1
        if i + length > n:
            return None
        data = script[i:i + length]
        i += length
    elif opcode == 0x4d:  # OP_PUSHDATA2
        if i + 2 > n:
            return None
        length = script[i] | (script[i + 1] << 8)
        i += 2
        if i + length > n:
            return None
        data = script[i:i + length]
        i += length
    elif opcode == 0x4e:  # OP_PUSHDATA4
        if i + 4 > n:
            return None
        length = (script[i] | (script[i + 1] << 8) |
                  (script[i + 2] << 16) | (script[i + 3] << 24))
        i += 4
        if i + length > n:
            return None
        data = script[i:i + length]
        i += length
    # else: non-push opcode (OP_0 is 0x00 handled above; OP_1..OP_16 etc.)
    return opcode, i, data


def _check_minimal_push(data: bytes, opcode: int) -> bool:
    """Mirror Bitcoin Core CheckMinimalPush (src/script/script.cpp).

    A push must use the smallest possible opcode for its data.  Used by the
    bare-multisig m/n number decode so non-minimally-encoded counts are
    rejected, matching Core's GetScriptNumber.
    """
    size = len(data)
    if size == 0:
        # Should have used OP_0.
        return opcode == 0x00
    if size == 1 and 1 <= data[0] <= 16:
        # Should have used OP_1..OP_16.
        return False
    if size == 1 and data[0] == 0x81:
        # Should have used OP_1NEGATE.
        return False
    if size <= 75:
        # Must have used a direct push opcode of exactly `size`.
        return opcode == size
    if size <= 255:
        return opcode == 0x4c  # OP_PUSHDATA1
    if size <= 65535:
        return opcode == 0x4d  # OP_PUSHDATA2
    return True


def _decode_minimal_scriptnum(data: bytes) -> int | None:
    """Decode a minimally-encoded CScriptNum (little-endian, sign-magnitude).

    Returns None if the encoding is non-minimal (a trailing 0x00/0x80 padding
    byte), mirroring CScriptNum(..., fRequireMinimal=true).  Used for the
    multisig m/n counts.
    """
    if len(data) == 0:
        return 0
    # Reject non-minimal encoding: the most significant byte must not be 0x00
    # or 0x80 unless it sets the sign bit of the next-most-significant byte.
    if (data[-1] & 0x7f) == 0:
        if len(data) <= 1 or (data[-2] & 0x80) == 0:
            return None
    result = 0
    for idx, b in enumerate(data):
        result |= b << (8 * idx)
    if data[-1] & 0x80:
        # Negative: clear the sign bit and negate.
        result &= ~(0x80 << (8 * (len(data) - 1)))
        return -result
    return result


def _get_script_number(opcode: int, data: bytes, vmin: int, vmax: int) -> int | None:
    """Mirror Bitcoin Core GetScriptNumber (src/script/solver.cpp:64-83).

    Decode a small integer in [vmin, vmax] either from an OP_N opcode or from a
    minimally-encoded push.  Returns None if out of range or non-minimal.
    """
    if opcode == 0x00:
        count = 0  # OP_0
    elif 0x51 <= opcode <= 0x60:
        count = opcode - 0x50  # OP_1..OP_16
    elif 0x01 <= opcode <= 0x4e:
        # Pushdata: require minimal push then decode as a scriptnum.
        if not _check_minimal_push(data, opcode):
            return None
        count = _decode_minimal_scriptnum(data)
        if count is None:
            return None
    else:
        return None
    if count < vmin or count > vmax:
        return None
    return count


def _match_multisig(script: bytes) -> tuple[int, int] | None:
    """Mirror Bitcoin Core MatchMultisig (src/script/solver.cpp:85-105).

    Returns ``(required_sigs, num_keys)`` if ``script`` is a well-formed bare
    multisig (``OP_m <pubkey>... OP_n OP_CHECKMULTISIG``) where each pubkey push
    is PUSHDATA-aware and passes CPubKey::ValidSize, m/n are minimally encoded in
    [1, MAX_PUBKEYS_PER_MULTISIG], and the declared n equals the pubkey count.
    Returns ``None`` otherwise.  RELAY-STANDARDNESS ONLY — never consensus.

    NB: the IsStandard MULTISIG bound (n in [1,3], m in [1,n]) is applied by the
    caller, mirroring Core's split between Solver (this) and IsStandard.
    """
    n = len(script)
    # Must end in OP_CHECKMULTISIG (0xae).
    if n < 1 or script[-1] != 0xae:
        return None

    it = 0
    # First opcode: required_sigs (m), in [1, MAX_PUBKEYS_PER_MULTISIG].
    first = _get_script_op(script, it)
    if first is None:
        return None
    opcode, it, data = first
    req_sigs = _get_script_number(opcode, data, 1, MAX_PUBKEYS_PER_MULTISIG)
    if req_sigs is None:
        return None

    # Pubkey pushes, while the data is a valid pubkey size.
    num_pubkeys = 0
    while True:
        nxt = _get_script_op(script, it)
        if nxt is None:
            return None
        opcode, next_it, data = nxt
        if not _pubkey_valid_size(data):
            break
        num_pubkeys += 1
        it = next_it

    # `opcode`/`data` now hold the count opcode (n).
    num_keys = _get_script_number(opcode, data, req_sigs, MAX_PUBKEYS_PER_MULTISIG)
    if num_keys is None:
        return None
    if num_pubkeys != num_keys:
        return None
    it = next_it

    # The only remaining opcode must be the trailing OP_CHECKMULTISIG.
    last = _get_script_op(script, it)
    if last is None:
        return None
    opcode, it, _ = last
    if opcode != 0xae:
        return None
    # Nothing after OP_CHECKMULTISIG.
    if it != n:
        return None

    return req_sigs, num_keys


def _is_standard_output_type(script_pubkey: bytes) -> bool:
    """Check if a scriptPubKey is a standard output type.

    Standard types:
    - P2PKH: OP_DUP OP_HASH160 <20 bytes> OP_EQUALVERIFY OP_CHECKSIG (25 bytes)
    - P2SH: OP_HASH160 <20 bytes> OP_EQUAL (23 bytes)
    - P2WPKH: OP_0 <20 bytes> (22 bytes)
    - P2WSH: OP_0 <32 bytes> (34 bytes)
    - P2TR: OP_1 <32 bytes> (34 bytes)
    - P2A: OP_1 <2 bytes> (4 bytes)
    - OP_RETURN: OP_RETURN ... (any length) — only if tail is push-only
    - P2PK: <33|65-byte pubkey> OP_CHECKSIG (35 or 67 bytes)
    - Bare multisig (rare but standard)

    Reference: Bitcoin Core script/solver.cpp Solver()
    """
    if not script_pubkey:
        return False

    # OP_RETURN is standard (nulldata) — but only if the tail bytes are all
    # valid push opcodes. A truncated push (e.g. 6a 09 dead beef — PUSH9 with
    # only 4 data bytes) makes this nonstandard.
    # Reference: Bitcoin Core script/solver.cpp Solver() ~line 185:
    #   if (IsPushOnly(script.begin()+1, script.end())) return TX_NULL_DATA;
    if script_pubkey[0] == 0x6a:
        return _is_push_only_from(script_pubkey, 1)

    # P2PKH: OP_DUP OP_HASH160 <20> OP_EQUALVERIFY OP_CHECKSIG
    if (len(script_pubkey) == 25 and script_pubkey[0] == 0x76 and
            script_pubkey[1] == 0xa9 and script_pubkey[2] == 0x14 and
            script_pubkey[23] == 0x88 and script_pubkey[24] == 0xac):
        return True

    # P2SH: OP_HASH160 <20> OP_EQUAL
    if (len(script_pubkey) == 23 and script_pubkey[0] == 0xa9 and
            script_pubkey[1] == 0x14 and script_pubkey[22] == 0x87):
        return True

    # Witness programs (BIP141 + later soft forks).  Core's Solver handles the
    # ENTIRE witness-program family inside one branch (script/solver.cpp ~165-185):
    # any IsWitnessProgram script is classified as a witness type or NONSTANDARD;
    # it never falls through to the multisig/pubkey branches below.  Mirror that
    # structure here so we don't accidentally re-classify a malformed witness
    # program as something else.
    wp = _get_witness_program(script_pubkey)
    if wp is not None:
        version, program = wp
        # P2WPKH: v0, 20-byte program
        if version == 0 and len(program) == 20:
            return True
        # P2WSH: v0, 32-byte program
        if version == 0 and len(program) == WITNESS_V0_SCRIPTHASH_SIZE:
            return True
        # P2TR: v1, 32-byte program
        if version == 1 and len(program) == WITNESS_V1_TAPROOT_SIZE:
            return True
        # P2A (anchor): v1, program == 0x4e73
        if is_pay_to_anchor_program(version, program):
            return True
        # WITNESS_UNKNOWN: any witness program of version >= 1 with a different
        # program length is a *standard* output type (TxoutType::WITNESS_UNKNOWN).
        # Core's IsStandard accepts it (forward-compat for future soft forks);
        # only *spending* such an output is rejected (ValidateInputsStandardness).
        # Reference: script/solver.cpp Solver() (version != 0 → WITNESS_UNKNOWN)
        # + policy/policy.cpp IsStandard() (only NONSTANDARD / out-of-range
        # MULTISIG return false).  RELAY POLICY ONLY — never consensus.
        if version != 0:
            return True
        # v0 with a non-standard program length → NONSTANDARD (matches Core).
        return False

    # P2A short form (OP_1 <2-byte 0x4e73>) is a witness program already handled
    # above, but keep the explicit guard in case _get_witness_program's bounds
    # ever change; harmless and self-documenting.
    if is_pay_to_anchor(script_pubkey):
        return True

    # P2PK: <33|65-byte pubkey> OP_CHECKSIG.  Core's Solver checks this right
    # after NULL_DATA (script/solver.cpp MatchPayToPubkey): the script is
    # exactly 0x41 <65 bytes> 0xac or 0x21 <33 bytes> 0xac, and the key passes
    # CPubKey::ValidSize (header byte fixes the length).  TxoutType::PUBKEY is
    # standard as an output (policy.cpp IsStandard) and as a spent prevout
    # (ValidateInputsStandardness).  RELAY POLICY ONLY.
    n_spk = len(script_pubkey)
    if (n_spk in (35, 67) and script_pubkey[0] == n_spk - 2
            and script_pubkey[-1] == 0xac):
        return _pubkey_valid_size(script_pubkey[1:-1])

    # Bare multisig: OP_m <pubkey>... OP_n OP_CHECKMULTISIG.
    # Faithful to Core's Solver -> MatchMultisig (script/solver.cpp:85-105) +
    # IsStandard MULTISIG bound (policy/policy.cpp:86-94): the script must fully
    # parse as a multisig (PUSHDATA-aware pubkey pushes, valid pubkey sizes,
    # minimal m/n encodings, num_keys <= MAX_PUBKEYS_PER_MULTISIG) AND have
    # n in [1,3], m in [1,n] to be relay-standard.  RELAY POLICY ONLY.
    m_n = _match_multisig(script_pubkey)
    if m_n is not None:
        required_sigs, num_keys = m_n
        # IsStandard MULTISIG bound: 1 <= n <= 3 and 1 <= m <= n.
        if 1 <= num_keys <= 3 and 1 <= required_sigs <= num_keys:
            return True
        return False

    return False


def _get_dust_threshold(script_pubkey: bytes) -> int:
    """Get the dust threshold for a given scriptPubKey (mempool RELAY policy).

    Faithful to Bitcoin Core ``GetDustThreshold`` (policy/policy.cpp:27-63):
    an output is dust when it would cost more in fees to spend than it is
    worth.  The threshold is::

        nSize = GetSerializeSize(txout) + spend_cost
        threshold = CeilDiv(nSize * dustRelayFee, 1000)

    where ``GetSerializeSize(txout)`` = 8 (value, int64) + CompactSize(len)
    + len(scriptPubKey), and ``spend_cost`` is the cost of a spending CTxIn:
    ``32 + 4 + 1 + 107 + 4 = 148`` for a legacy output, or the same with a
    75% segwit discount on the 107-byte script witness
    (``32 + 4 + 1 + (107 // WITNESS_SCALE_FACTOR) + 4 = 67``) for any witness
    program.  The witness branch is keyed on ``IsWitnessProgram`` (Core uses
    one uniform segwit-discounted cost for P2WPKH/P2WSH/P2TR/unknown-witness),
    NOT a per-script-type table.

    Unspendable outputs (OP_RETURN) and Pay-to-Anchor (P2A) outputs return 0.

    This is purely mempool relay policy (IsStandardTx); it is never reachable
    from block/tx connect validation.
    """
    # OP_RETURN and other unspendable scripts can never be dust
    # (Core ``txout.scriptPubKey.IsUnspendable()`` ⇒ return 0).
    if script_pubkey and script_pubkey[0] == 0x6a:
        return 0
    # P2A (Pay-to-Anchor) outputs are exempt from the dust threshold.
    if is_pay_to_anchor(script_pubkey):
        return 0

    script_len = len(script_pubkey)
    if script_len < 0xfd:
        script_len_prefix = 1
    elif script_len <= 0xffff:
        script_len_prefix = 3
    else:
        script_len_prefix = 5
    # GetSerializeSize(CTxOut) = 8 (nValue) + CompactSize(len) + len.
    txout_ser_size = 8 + script_len_prefix + script_len
    if _get_witness_program(script_pubkey) is not None:
        # Spending a witness output: 75% segwit discount on the 107-byte script.
        spend_cost = 32 + 4 + 1 + (107 // WITNESS_SCALE_FACTOR) + 4  # 67
    else:
        spend_cost = 32 + 4 + 1 + 107 + 4  # 148
    n_size = txout_ser_size + spend_cost
    # dustRelayFee.GetFee(nSize) — Core rounds UP (CeilDiv).
    return -((-(n_size * DUST_RELAY_TX_FEE)) // 1000)


def _has_ephemeral_dust(tx: Transaction) -> list[int]:
    """Return indices of outputs that are dust (below threshold).

    Exemptions (never considered dust):
    - OP_RETURN outputs (unspendable)
    - P2A (Pay-to-Anchor) outputs (allowed at 0 value for CPFP)
    """
    dust_indices: list[int] = []
    for idx, out in enumerate(tx.outputs):
        if not out.script_pubkey:
            continue
        # OP_RETURN is never dust (unspendable)
        if out.script_pubkey[0] == 0x6a:
            continue
        # P2A outputs are exempt from dust (threshold is 0)
        # The _get_dust_threshold function handles this, but we can
        # short-circuit here for clarity
        if is_pay_to_anchor(out.script_pubkey):
            continue
        threshold = _get_dust_threshold(out.script_pubkey)
        if out.value < threshold:
            dust_indices.append(idx)
    return dust_indices


def _check_ephemeral_dust(
    tx: Transaction, fee: int
) -> tuple[bool, str]:
    """Check ephemeral dust policy for a transaction with dust outputs.

    Called when a transaction has dust outputs. Validates:
    1. At most MAX_DUST_OUTPUTS_PER_TX (1) dust output
    2. Transaction must have 0 fee (child provides fees via CPFP)
    3. Dust output must be P2A or a standard output type

    Reference: Bitcoin Core policy/ephemeral_policy.cpp PreCheckEphemeralTx()

    Args:
        tx: Transaction with dust outputs
        fee: Transaction fee in satoshis

    Returns:
        (ok, error_message)
    """
    dust_indices = _has_ephemeral_dust(tx)

    if not dust_indices:
        return True, ""

    # Rule 1: At most 1 dust output per transaction
    if len(dust_indices) > MAX_DUST_OUTPUTS_PER_TX:
        return False, (
            f"tx with dust must have at most {MAX_DUST_OUTPUTS_PER_TX} "
            f"dust output(s), has {len(dust_indices)}"
        )

    # Rule 2: Transaction with dust must have 0 fee
    # "We never want to give incentives to mine this transaction alone"
    if fee != 0:
        return False, "tx with dust output must be 0-fee"

    # Rule 3: Dust output must be P2A or standard type
    for idx in dust_indices:
        out = tx.outputs[idx]
        if not _is_standard_output_type(out.script_pubkey):
            return False, f"dust output at index {idx} is not a standard type"

    return True, ""


def _compute_tx_sigop_cost(
    tx: Transaction,
    utxo_resolver,  # callable(prev_txid: bytes, prev_vout: int) -> dict | None
) -> int:
    """Compute the BIP141-weighted sigop cost for a single transaction.

    Mirrors Bitcoin Core consensus/tx_verify.cpp GetTransactionSigOpCost():
      cost = GetLegacySigOpCount(tx) * WITNESS_SCALE_FACTOR
           + GetP2SHSigOpCount(tx, inputs) * WITNESS_SCALE_FACTOR   [non-coinbase]
           + CountWitnessSigOps(...)                                  [non-coinbase]

    Legacy sigops use inaccurate counting (fAccurate=False); P2SH redeem scripts
    and P2WSH witness scripts use accurate counting (fAccurate=True).

    Reference: Bitcoin Core consensus/tx_verify.cpp:143-162
    """
    # Legacy sigops: all inputs + all outputs, inaccurate mode, × WITNESS_SCALE_FACTOR
    legacy = 0
    for out in tx.outputs:
        legacy += _count_legacy_sigops(out.script_pubkey, accurate=False)
    for inp in tx.inputs:
        legacy += _count_legacy_sigops(inp.script_sig, accurate=False)
    cost = legacy * WITNESS_SCALE_FACTOR

    if tx.is_coinbase:
        return cost  # P2SH and witness paths are skipped for coinbase (Core parity)

    # P2SH + witness sigops (non-coinbase only)
    for inp in tx.inputs:
        utxo = utxo_resolver(inp.prev_txid, inp.prev_vout)
        if utxo is None:
            continue
        prev_spk = bytes(utxo["script_pubkey"])

        # P2SH sigops × WITNESS_SCALE_FACTOR
        cost += _get_p2sh_sigops(inp.script_sig, prev_spk) * WITNESS_SCALE_FACTOR

        # Witness sigops × 1 (BIP141 discount)
        witness_spk = prev_spk
        if _is_p2sh(prev_spk):
            redeem = _get_last_push(inp.script_sig)
            if redeem is not None:
                witness_spk = redeem
        cost += _count_witness_sigops(witness_spk, inp.witness)

    return cost


def _validate_inputs_standardness(
    tx: Transaction,
    prev_scripts: dict[int, bytes],
) -> tuple[bool, str]:
    """Validate that every input spends a STANDARD prevout type and, for
    P2SH inputs, that the redeem script does not exceed MAX_P2SH_SIGOPS sigops.

    Mirrors Bitcoin Core policy/policy.cpp ValidateInputsStandardness
    (lines 214-263), which is called from PreChecks (validation.cpp:897) when
    ``require_standard`` is on.  Coinbase txs are exempt.

    Gates enforced (Core parity, in order):
      G1  Every spent prevScript must be a standard output type (Solver result
          != NONSTANDARD).  Rejects spending of arbitrary scripts and
          witness_unknown (anything but P2PK / P2PKH / P2SH / P2WPKH / P2WSH /
          P2TR / P2A / bare-multisig / OP_RETURN).
      G2  WITNESS_UNKNOWN inputs (witness version 2..16 / non-standard program
          length) are rejected even though they may be IsStandard.
      G3  For P2SH inputs, the redeem script (last push of the scriptSig)
          must not have more than MAX_P2SH_SIGOPS=15 accurately-counted sigops.
          Note: the redeem script *itself* is what's executed under P2SH
          rules; counting must be accurate (per-opcode + CHECKMULTISIG-N).

    Args:
        tx: The transaction being submitted.
        prev_scripts: Mapping of input-index → prevout scriptPubKey.  Inputs
            without a mapping (e.g., orphans) are skipped — the caller is
            responsible for orphan handling.

    Returns:
        (ok, error_message).  error_message follows Core's
        "bad-txns-nonstandard-inputs" debug strings.
    """
    if tx.is_coinbase:
        return True, ""

    for idx, tx_in in enumerate(tx.inputs):
        prev_spk = prev_scripts.get(idx)
        if prev_spk is None:
            # No prevout resolved — caller must reject this earlier.  Skip
            # rather than mis-report a standardness error.
            continue
        prev_spk = bytes(prev_spk)

        # G2: WITNESS_UNKNOWN prevouts.  Mirror Core's Solver() ordering
        # (script/solver.cpp:156-177) explicitly here rather than leaning on
        # _is_standard_output_type(): that helper is the IsStandard() proxy for
        # OUTPUTS, and Core's IsStandard accepts WITNESS_UNKNOWN outputs
        # (forward-compat), so it returns True for any version != 0 and can
        # NOT distinguish "spendable-standard" from "witness_unknown".  Solver:
        #   v0/20 -> P2WPKH, v0/32 -> P2WSH, v1/32 -> P2TR, v1/0x4e73 -> ANCHOR,
        #   any other version != 0 -> WITNESS_UNKNOWN, v0 other len -> NONSTANDARD.
        wp = _get_witness_program(prev_spk)
        if wp is not None:
            ver, prog = wp
            is_known = (
                (ver == 0 and len(prog) in (20, WITNESS_V0_SCRIPTHASH_SIZE))
                or (ver == 1 and len(prog) == WITNESS_V1_TAPROOT_SIZE)
                or is_pay_to_anchor_program(ver, prog)
            )
            if not is_known:
                if ver != 0:
                    # policy.cpp ValidateInputsStandardness WITNESS_UNKNOWN arm
                    return False, (
                        f"bad-txns-nonstandard-inputs: input {idx} witness "
                        f"program is undefined (witness version {ver})"
                    )
                # v0 with a non-20/32 program: Solver -> NONSTANDARD
                return False, (
                    f"bad-txns-nonstandard-inputs: input {idx} script unknown"
                )

        # G1: prevScript type must be standard.  We treat
        # _is_standard_output_type() as the Solver-equivalent for the
        # non-witness patterns (P2PK, P2PKH, P2SH, bare multisig, OP_RETURN).
        if not _is_standard_output_type(prev_spk):
            return False, (
                f"bad-txns-nonstandard-inputs: input {idx} script unknown"
            )

        # G3: P2SH redeem-script sigop limit.
        # P2SH detection: 23 bytes, OP_HASH160 <20> OP_EQUAL.
        if len(prev_spk) == 23 and prev_spk[0] == 0xa9 and prev_spk[22] == 0x87:
            # Extract the redeem script: it's the last data push of scriptSig.
            # Core uses EvalScript(stack, scriptSig, SCRIPT_VERIFY_NONE) to
            # derive the full stack; we just take the last push, which is
            # what Core does anyway for the redeem script.
            redeem = _get_last_push(tx_in.script_sig)
            if redeem is None:
                return False, (
                    f"bad-txns-nonstandard-inputs: input {idx} P2SH "
                    f"redeemscript missing"
                )
            # Count sigops in the redeem script accurately (CHECKMULTISIG
            # counts as N when preceded by OP_1..OP_16, else 20).
            redeem_sigops = _count_legacy_sigops(redeem, accurate=True)
            if redeem_sigops > MAX_P2SH_SIGOPS:
                return False, (
                    f"bad-txns-nonstandard-inputs: input {idx} P2SH "
                    f"redeemscript sigops {redeem_sigops} > "
                    f"{MAX_P2SH_SIGOPS} (MAX_P2SH_SIGOPS)"
                )

    return True, ""


def _is_standard_tx(tx: Transaction) -> tuple[bool, str]:
    """Check transaction standardness against Bitcoin Core policy gates.

    Mirrors Bitcoin Core policy/policy.cpp IsStandardTx() and the
    additional pre-checks in validation.cpp AcceptToMemoryPoolWorker().

    Gates (in Core order):
      1. Version ∈ [1, TX_MAX_STANDARD_VERSION]
      2. Weight ≤ MAX_STANDARD_TX_WEIGHT (400 000 WU)
      3. Non-witness size ≥ MIN_STANDARD_TX_NONWITNESS_SIZE (65 bytes)
         — CVE-2017-12842 mitigation (validation.cpp:813)
      4. Per-input: scriptSig size ≤ MAX_STANDARD_SCRIPTSIG_SIZE (1650 B)
      5. Per-input: scriptSig is push-only
      6. Per-output: scriptPubKey is a standard type
      7. Cumulative OP_RETURN (nulldata) payload ≤ MAX_OP_RETURN_RELAY bytes
      8. Dust check (skipped for v3 which uses ephemeral-dust rules)
    """
    if tx.version < 1 or tx.version > TX_MAX_STANDARD_VERSION:
        return False, "version"

    # Gate 2: weight.  Use the real BIP-141 weight formula (stripped_size × 3 +
    # total_size) rather than the previous stripped_size × 4 approximation,
    # which over-counts for segwit transactions and incorrectly rejects large
    # segwit txs that Core accepts.
    # Reference: Bitcoin Core policy/policy.cpp IsStandardTx() ~line 111-115.
    tx_weight = tx.get_weight()
    if tx_weight > MAX_STANDARD_TX_WEIGHT:
        return False, "tx-size"

    # Gate 3: minimum non-witness size (CVE-2017-12842).
    # tx.serialize() returns stripped (no-witness) bytes, matching TX_NO_WITNESS.
    # Reference: Bitcoin Core validation.cpp:813.
    tx_size = len(tx.serialize())
    if tx_size < MIN_STANDARD_TX_NONWITNESS_SIZE:
        return False, "tx-size-small"

    # Gates 4 + 5: per-input scriptSig checks.
    # Reference: Bitcoin Core policy/policy.cpp IsStandardTx() ~line 117-135:
    #   if (txin.scriptSig.size() > MAX_STANDARD_SCRIPTSIG_SIZE) → "scriptsig-size"
    #   if (!txin.scriptSig.IsPushOnly())                        → "scriptsig-not-pushonly"
    for idx, tx_in in enumerate(tx.inputs):
        if len(tx_in.script_sig) > MAX_STANDARD_SCRIPTSIG_SIZE:
            return False, "scriptsig-size"
        if tx_in.script_sig and not _is_push_only_from(tx_in.script_sig, 0):
            return False, "scriptsig-not-pushonly"

    # Gates 6 + 7: per-output type + cumulative datacarrier limit.
    # Reference: Bitcoin Core policy/policy.cpp IsStandardTx() ~line 137-156:
    #   IsStandard(txout.scriptPubKey, whichType) → "scriptpubkey"
    #   NULL_DATA cumulative size > max_datacarrier_bytes → "datacarrier"
    # MAX_OP_RETURN_RELAY = MAX_STANDARD_TX_WEIGHT / WITNESS_SCALE_FACTOR = 100 000 bytes.
    datacarrier_bytes_used = 0
    for idx, out in enumerate(tx.outputs):
        if not _is_standard_output_type(out.script_pubkey):
            return False, "scriptpubkey"
        # Track cumulative OP_RETURN payload bytes.
        if out.script_pubkey and out.script_pubkey[0] == 0x6a:
            datacarrier_bytes_used += len(out.script_pubkey)
            if datacarrier_bytes_used > MAX_OP_RETURN_RELAY:
                return False, "datacarrier"

    # Gate 8: dust output cap.
    # Reference: Bitcoin Core policy/policy.cpp IsStandardTx() lines 158-162:
    #   if (GetDust(tx, dust_relay_fee).size() > MAX_DUST_OUTPUTS_PER_TX) → "dust"
    # MAX_DUST_OUTPUTS_PER_TX = 1.  Up to one dust output is allowed at this
    # gate; the additional rule that a fee-paying tx may not have any dust
    # output is enforced separately by PreCheckEphemeralTx after the fee is
    # known (called from _add_transaction_inner).  v3 transactions submitted
    # individually are rejected earlier in _add_transaction_inner.
    # Prior to this fix this gate rejected any tx with one or more dust
    # outputs, which is stricter than Core (Core allows exactly one).
    if tx.version != 3:
        dust_indices = _has_ephemeral_dust(tx)
        if len(dust_indices) > MAX_DUST_OUTPUTS_PER_TX:
            return False, "dust"

    return True, ""


def _eval_script_sig_to_stack(script_sig: bytes) -> list[bytes] | None:
    """Evaluate a scriptSig into its push-data stack (SCRIPT_VERIFY_NONE semantics).

    Mirrors Bitcoin Core EvalScript(stack, scriptSig, SCRIPT_VERIFY_NONE, ...) as used
    in IsWitnessStandard to extract the redeemScript from a P2SH input.  We do not
    enforce push-only here — that is checked separately by _is_standard_tx gate 5.
    Returns None if parsing fails (malformed script), otherwise the stack.

    Reference: bitcoin-core/src/policy/policy.cpp IsWitnessStandard() line 293.
    """
    stack: list[bytes] = []
    i = 0
    n = len(script_sig)
    while i < n:
        op = script_sig[i]
        i += 1
        if op == 0x00:
            # OP_0 — push empty bytes
            stack.append(b"")
        elif 0x01 <= op <= 0x4b:
            # Inline push: op bytes of data
            if i + op > n:
                return None  # truncated
            stack.append(script_sig[i:i + op])
            i += op
        elif op == 0x4c:  # OP_PUSHDATA1
            if i >= n:
                return None
            length = script_sig[i]
            i += 1
            if i + length > n:
                return None
            stack.append(script_sig[i:i + length])
            i += length
        elif op == 0x4d:  # OP_PUSHDATA2
            if i + 2 > n:
                return None
            length = script_sig[i] | (script_sig[i + 1] << 8)
            i += 2
            if i + length > n:
                return None
            stack.append(script_sig[i:i + length])
            i += length
        elif op == 0x4e:  # OP_PUSHDATA4
            if i + 4 > n:
                return None
            length = (script_sig[i] | (script_sig[i + 1] << 8) |
                      (script_sig[i + 2] << 16) | (script_sig[i + 3] << 24))
            i += 4
            if i + length > n:
                return None
            stack.append(script_sig[i:i + length])
            i += length
        elif 0x51 <= op <= 0x60:
            # OP_1 through OP_16
            stack.append(bytes([op - 0x50]))
        elif op == 0x4f:
            # OP_1NEGATE
            stack.append(b"\x81")
        else:
            # Non-push opcode — skip (SCRIPT_VERIFY_NONE does not enforce push-only)
            # We're just extracting the stack; these won't be present in well-formed P2SH.
            pass
    return stack


def _get_witness_program(script_pubkey: bytes) -> tuple[int, bytes] | None:
    """Extract (version, program) from a witness program scriptPubKey.

    Returns None if script_pubkey is not a witness program (OP_0/OP_1–16 + 2–40 push).
    Mirrors Bitcoin Core CScript::IsWitnessProgram().

    Reference: bitcoin-core/src/script/script.cpp CScript::IsWitnessProgram().
    """
    if len(script_pubkey) < 4 or len(script_pubkey) > 42:
        return None
    version_opcode = script_pubkey[0]
    if version_opcode == 0x00:
        version = 0
    elif 0x51 <= version_opcode <= 0x60:
        version = version_opcode - 0x50
    else:
        return None
    # Second byte must encode the program length
    program_len = script_pubkey[1]
    if program_len + 2 != len(script_pubkey):
        return None
    if program_len < 2 or program_len > 40:
        return None
    return version, script_pubkey[2:]


def _is_witness_standard(
    tx: "Transaction",
    prevscripts: dict[int, bytes],
) -> tuple[bool, str]:
    """Check witness standardness for a transaction.

    Mirrors Bitcoin Core IsWitnessStandard() (policy/policy.cpp lines 265-352).
    `prevscripts` maps input index → scriptPubKey bytes for every input that has
    a non-null witness.  Inputs absent from the map are assumed to have an empty
    witness and are skipped.

    Gates enforced (numbered as in the Bitcoin Core source):
      G1  Coinbase exempt (line 267-268).
      G2  Empty witness inputs are skipped (line 274-275).
      G3  P2A input with any witness → "bad-witness-nonstandard" (line 283-285).
      G4  P2SH-wrapped witness: eval scriptSig push-stack → top = redeemScript;
          fail/empty stack → "bad-witness-nonstandard" (lines 288-299).
      G5  Non-witness prevScript paired with non-empty witness →
          "bad-witness-nonstandard" (lines 305-306).
      G6  P2WSH (v0, 32-byte program) resource limits (lines 309-318):
          - last stack item (witnessScript) ≤ 3600 bytes
          - stack items excluding script ≤ 100
          - each non-script item ≤ 80 bytes
      G7  P2TR (v1, 32-byte program, NOT P2SH-wrapped) limits (lines 321-349):
          - annex (stack[-1][0] == 0x50) present → "bad-witness-nonstandard"
          - script-path: per tapscript-item size ≤ 80 bytes
          - 0-item stack → "bad-witness-nonstandard" (consensus-invalid anyway)

    Reference: bitcoin-core/src/policy/policy.cpp IsWitnessStandard() lines 265-352.
    """
    # G1: coinbase transactions are exempt (line 267-268)
    if tx.is_coinbase:
        return True, ""

    for i, tx_in in enumerate(tx.inputs):
        witness = tx_in.witness  # list[bytes] | None
        # G2: skip inputs with empty/null witness (line 274-275)
        if not witness:
            continue

        prev_script = prevscripts.get(i)
        if prev_script is None:
            # prevScript not provided — caller should provide it for all
            # witness-bearing inputs; skip defensively rather than crash.
            continue

        # G3: P2A input with witness → witness stuffing (line 283-285)
        if is_pay_to_anchor(prev_script):
            return False, "bad-witness-nonstandard"

        # G4: P2SH-wrapped witness path (lines 288-299)
        p2sh = False
        working_script = prev_script
        if (len(prev_script) == 23 and prev_script[0] == 0xa9 and
                prev_script[1] == 0x14 and prev_script[22] == 0x87):
            # prevScript is P2SH — eval scriptSig push stack to get redeemScript
            stack = _eval_script_sig_to_stack(tx_in.script_sig)
            if stack is None or len(stack) == 0:
                return False, "bad-witness-nonstandard"
            working_script = stack[-1]  # redeemScript = top of scriptSig stack
            p2sh = True

        # G5: non-witness prevScript with non-empty witness (lines 305-306)
        wp = _get_witness_program(working_script)
        if wp is None:
            return False, "bad-witness-nonstandard"

        version, program = wp

        # G6: P2WSH (v0, 32-byte program) resource limits (lines 309-318)
        if version == 0 and len(program) == WITNESS_V0_SCRIPTHASH_SIZE:
            # Last witness item is the witnessScript
            witness_script = witness[-1]
            if len(witness_script) > MAX_STANDARD_P2WSH_SCRIPT_SIZE:
                return False, "bad-witness-nonstandard"
            # Stack items excluding the script
            stack_items = witness[:-1]
            if len(stack_items) > MAX_STANDARD_P2WSH_STACK_ITEMS:
                return False, "bad-witness-nonstandard"
            for item in stack_items:
                if len(item) > MAX_STANDARD_P2WSH_STACK_ITEM_SIZE:
                    return False, "bad-witness-nonstandard"

        # G7: P2TR (v1, 32-byte program, NOT P2SH-wrapped) limits (lines 321-349)
        if version == 1 and len(program) == WITNESS_V1_TAPROOT_SIZE and not p2sh:
            stack = list(witness)  # mutable copy; we pop from back
            # Annex check: if stack[-1][0] == ANNEX_TAG and len >= 2 → reject
            if len(stack) >= 2 and stack[-1] and stack[-1][0] == ANNEX_TAG:
                return False, "bad-witness-nonstandard"
            if len(stack) >= 2:
                # Script-path spend: control block = stack[-1], script = stack[-2]
                control_block = stack[-1]
                stack.pop()
                stack.pop()  # discard script
                if not control_block:
                    return False, "bad-witness-nonstandard"
                if (control_block[0] & TAPROOT_LEAF_MASK) == TAPROOT_LEAF_TAPSCRIPT:
                    # Leaf version 0xc0: BIP 342 tapscript stack item size limit
                    for item in stack:
                        if len(item) > MAX_STANDARD_TAPSCRIPT_STACK_ITEM_SIZE:
                            return False, "bad-witness-nonstandard"
            elif len(stack) == 1:
                # Key-path spend: single stack element, no policy limits
                pass
            else:
                # 0 elements: consensus-invalid (line 346-348)
                return False, "bad-witness-nonstandard"

    return True, ""


def _lock_constrained(tx: Transaction) -> bool:
    """Whether nLockTime (BIP113) or a relative lock (BIP68) applies to *tx*:
    an active nLockTime (non-zero, some input not SEQUENCE_FINAL), or a v2+ tx
    with an input whose sequence-lock disable flag (bit 31) is clear."""
    if tx.locktime != 0 and any(i.sequence != 0xFFFFFFFF for i in tx.inputs):
        return True
    return tx.version >= 2 and any(
        not (i.sequence & (1 << 31)) for i in tx.inputs
    )


@dataclass
class MempoolEntry:
    """Entry in the mempool.

    Tracks both raw byte size (for mempool byte-budget accounting) and the
    sigop-adjusted virtual size (vsize) used for fee-rate checks, TRUC limits,
    and RPC reporting — matching Bitcoin Core's CTxMemPoolEntry::GetTxSize().

    Reference: bitcoin-core/src/kernel/mempool_entry.h:110-113
        int32_t GetTxSize() const {
            return GetVirtualTransactionSize(nTxWeight, sigOpCost, ::nBytesPerSigOp);
        }
    """
    tx: Transaction
    fee: int
    fee_rate: float  # sat/vbyte (computed from sigop-adjusted vsize)
    size: int        # stripped (no-witness) byte count — for mempool byte budget
    time_added: float
    height_added: int
    sigop_cost: int = 0  # BIP-141-weighted sigop cost (set at admission time)
    ancestor_count: int = 1
    ancestor_size: int = 0
    descendant_count: int = 1
    descendant_size: int = 0
    # Parent/child txid links for efficient graph traversal
    parents: set[bytes] = field(default_factory=set)
    children: set[bytes] = field(default_factory=set)
    # Ephemeral dust tracking: if this tx has ephemeral dust, track the
    # child that spends it. If child is evicted, this parent must be too.
    # Reference: Bitcoin Core policy/ephemeral_policy.cpp
    has_ephemeral_dust: bool = False
    ephemeral_child: bytes | None = None  # txid of child spending our dust
    # Cached wtxid (populated on insertion) so remove_transaction does not
    # re-serialize and double-SHA256 every SegWit transaction on block confirm.
    wtxid: bytes = b""

    @property
    def vsize(self) -> int:
        """Sigop-adjusted virtual size in bytes.

        Mirrors Bitcoin Core CTxMemPoolEntry::GetTxSize():
            GetVirtualTransactionSize(nTxWeight, sigOpCost, ::nBytesPerSigOp)

        This is the effective size used for:
          - fee-rate calculation and relay checks
          - TRUC (v3) size limits
          - RPC `sendrawtransaction` / `testmempoolaccept` vsize field
          - ancestor/descendant size accounting (ideally; see inline comment)

        Reference: bitcoin-core/src/kernel/mempool_entry.h:110-113,
                   bitcoin-core/src/policy/policy.cpp:395-403.
        """
        weight = self.tx.get_weight()
        return get_virtual_transaction_size(weight, self.sigop_cost, DEFAULT_BYTES_PER_SIGOP)

    @property
    def sigop_adjusted_weight(self) -> int:
        """Sigop-adjusted WEIGHT (not vbytes) — the cluster-size summand.

        This is the exact per-transaction quantity Bitcoin Core hands to TxGraph
        and that TxGraph sums when enforcing the cluster size limit:

            txmempool.cpp:1017
                FeePerWeight feerate(fee, GetSigOpsAdjustedWeight(
                    GetTransactionWeight(*tx), sigops_cost, ::nBytesPerSigOp));
            policy.cpp:390
                GetSigOpsAdjustedWeight = std::max(weight, sigop_cost * bytes_per_sigop)

        Deliberately NOT ``vsize``: vsize is ceil(this / 4), and rounding every
        member up before summing over-counts a cluster by up to 3 weight units
        per transaction.  Also deliberately NOT ``size``: ``size`` is the
        STRIPPED, witness-less byte count kept as ``current_size`` (the
        -maxmempool budget is Core's DynamicMemoryUsage(), not this), which for segwit
        transactions is *smaller* than vsize and would under-count the cluster.

        Reference: bitcoin-core/src/policy/policy.cpp:390,
                   bitcoin-core/src/txmempool.cpp:181,1017,
                   bitcoin-core/src/txgraph.cpp:2059.
        """
        return get_sigops_adjusted_weight(
            self.tx.get_weight(), self.sigop_cost, DEFAULT_BYTES_PER_SIGOP
        )


# Orphan transaction pool
MAX_ORPHAN_TRANSACTIONS = 100
ORPHAN_EXPIRY_SECONDS = 20 * 60  # 20 minutes


class OrphanPool:
    """Pool of transactions whose parent outputs are not yet available.

    When a transaction references UTXOs that are neither in the chain nor
    in the mempool, it is stored here until the missing parents arrive.

    BIP-339 / Core #22677: primary key is wtxid so that two malleable
    variants of the same txid (same non-witness data, different witness)
    are stored separately.  A secondary txid→wtxid index lets callers
    perform the child-lookup by txid (prevout resolution uses txid).
    """

    def __init__(self):
        # orphan wtxid → (Transaction, expiry_time, set of missing parent txids)
        self.orphans: dict[bytes, tuple[Transaction, float, set[bytes]]] = {}
        # secondary: txid → set of wtxids (one txid may have multiple witness variants)
        self.txid_to_wtxids: dict[bytes, set[bytes]] = {}
        # missing parent txid → set of orphan wtxids waiting on it
        self.by_parent: dict[bytes, set[bytes]] = {}
        # DoS attribution (Core txorphanage m_announcer / EraseForPeer):
        # which peer announced each orphan, so that all of a peer's orphans can
        # be dropped the instant it disconnects (FinalizeNode → EraseForPeer).
        # announcing peer addr ("host:port" or None) → set of orphan wtxids
        self.by_peer: dict[object, set[bytes]] = {}
        # orphan wtxid → announcing peer addr (reverse index, for O(1) cleanup
        # on remove()).  None means "no peer attribution" (RPC / reorg refill /
        # package paths) — those are still TTL-expirable but not peer-erasable.
        self.wtxid_to_peer: dict[bytes, object] = {}

    def add(
        self,
        tx: Transaction,
        missing_parents: set[bytes],
        peer: object = None,
    ) -> bool:
        """Add an orphan transaction.  Returns True if added.

        Keyed by wtxid (BIP-339): two transactions with the same txid but
        different witness data are stored as separate orphans.

        *peer* is the announcing peer's addr ("host:port") when the orphan
        arrived over the wire from a live peer; it is recorded so that
        :meth:`erase_for_peer` can drop every orphan a peer announced the
        instant it disconnects (Bitcoin Core txorphanage EraseForPeer, driven
        from net_processing FinalizeNode).  ``None`` for orphans not attributed
        to a peer (RPC submission, reorg refill, package relay).
        """
        wtxid = tx.get_wtxid()
        if wtxid in self.orphans:
            return False
        if len(self.orphans) >= MAX_ORPHAN_TRANSACTIONS:
            self._evict_random()
        expiry = _clock.now() + ORPHAN_EXPIRY_SECONDS
        self.orphans[wtxid] = (tx, expiry, missing_parents)
        txid = tx.get_txid()
        self.txid_to_wtxids.setdefault(txid, set()).add(wtxid)
        for parent in missing_parents:
            self.by_parent.setdefault(parent, set()).add(wtxid)
        self.wtxid_to_peer[wtxid] = peer
        self.by_peer.setdefault(peer, set()).add(wtxid)
        logger.debug(
            f"Added orphan tx wtxid={wtxid.hex()[:16]}... txid={txid.hex()[:16]}... "
            f"(missing {len(missing_parents)} parent(s), "
            f"pool size {len(self.orphans)})"
        )
        return True

    def remove(self, wtxid: bytes) -> None:
        """Remove an orphan by wtxid (primary key)."""
        entry = self.orphans.pop(wtxid, None)
        if entry is None:
            return
        tx, _, missing = entry
        txid = tx.get_txid()
        wtxid_set = self.txid_to_wtxids.get(txid)
        if wtxid_set:
            wtxid_set.discard(wtxid)
            if not wtxid_set:
                del self.txid_to_wtxids[txid]
        for parent in missing:
            s = self.by_parent.get(parent)
            if s:
                s.discard(wtxid)
                if not s:
                    del self.by_parent[parent]
        peer = self.wtxid_to_peer.pop(wtxid, None)
        peer_set = self.by_peer.get(peer)
        if peer_set is not None:
            peer_set.discard(wtxid)
            if not peer_set:
                del self.by_peer[peer]

    def erase_for_peer(self, peer: object) -> int:
        """Remove every orphan announced by *peer*.  Returns count removed.

        Mirrors Bitcoin Core ``TxOrphanage::EraseForPeer`` (txorphanage.cpp),
        called from ``net_processing`` ``FinalizeNode`` when a peer
        disconnects so a malicious peer cannot leave its orphan slots
        occupied after it is gone.  ``peer`` is the announcing addr
        ("host:port") recorded by :meth:`add`.  ``None`` is a valid key
        (unattributed orphans) but the disconnect path never passes it.
        """
        wtxids = list(self.by_peer.get(peer, set()))
        for wtxid in wtxids:
            self.remove(wtxid)
        if wtxids:
            logger.debug(
                f"Erased {len(wtxids)} orphan transaction(s) from peer={peer}"
            )
        return len(wtxids)

    def remove_by_txid(self, txid: bytes) -> None:
        """Remove all orphan entries with the given txid (secondary-index lookup)."""
        wtxids = list(self.txid_to_wtxids.get(txid, set()))
        for wtxid in wtxids:
            self.remove(wtxid)

    def get_orphans_for_parent(self, parent_txid: bytes) -> list[Transaction]:
        """Return orphan txs that are waiting on *parent_txid*."""
        orphan_wtxids = self.by_parent.get(parent_txid, set())
        result = []
        for oid in list(orphan_wtxids):
            entry = self.orphans.get(oid)
            if entry:
                result.append(entry[0])
        return result

    def has(self, txid: bytes) -> bool:
        """Check whether any orphan with the given txid is present (secondary index)."""
        return txid in self.txid_to_wtxids

    def has_wtxid(self, wtxid: bytes) -> bool:
        """Check whether an orphan with the given wtxid is present (primary key)."""
        return wtxid in self.orphans

    def expire(self) -> int:
        """Remove expired orphans.  Returns count removed."""
        now = _clock.now()
        expired = [
            wtxid for wtxid, (_, exp, _) in self.orphans.items()
            if now >= exp
        ]
        for wtxid in expired:
            self.remove(wtxid)
        if expired:
            logger.debug(f"Expired {len(expired)} orphan transaction(s)")
        return len(expired)

    def size(self) -> int:
        return len(self.orphans)

    def _evict_random(self) -> None:
        if not self.orphans:
            return
        victim = random.choice(list(self.orphans))
        logger.debug(f"Evicting random orphan wtxid={victim.hex()[:16]}...")
        self.remove(victim)


@dataclass
class PackageTxResult:
    """One package tx's outcome (Core ``MempoolAcceptResult``).

    *kind*: ``valid`` (accepted now; for a test accept, would be accepted),
    ``mempool`` (already in the pool, Core MEMPOOL_ENTRY),
    ``different-witness`` (same txid, other witness in the pool) or
    ``invalid``.  ``effective_feerate`` is sat/kvB.  ``reject_reason`` is the
    internal token (``"orphan"`` for missing inputs); ``reject_details`` is
    Core's ``TxValidationState::ToString()`` text where this node has it.
    """

    kind: str
    txid: bytes
    wtxid: bytes
    vsize: int | None = None
    fee: int | None = None
    effective_feerate: int | None = None
    effective_includes: list = field(default_factory=list)
    reject_reason: str | None = None
    reject_details: str | None = None
    missing_inputs: bool = False
    other_wtxid: bytes | None = None
    replaced: list = field(default_factory=list)


@dataclass
class PackageAcceptResult:
    """Core ``PackageMempoolAcceptResult``: package state + per-tx results.

    *state*: ``valid`` (PCKG_RESULT_UNSET), ``tx`` (PCKG_TX) or ``policy``
    (PCKG_POLICY).  *message* is Core's ``PackageValidationState::
    ToString()``.  *results* is keyed by wtxid (internal byte order).
    """

    state: str
    message: str
    results: dict = field(default_factory=dict)
    # wtxids whose result decided a failed package evaluation (Core: the
    # results AcceptMultipleTransactions returned, as opposed to the
    # individual results AcceptPackage merges in for the other txs).
    failed_wtxids: list = field(default_factory=list)


def format_money(sats: int) -> str:
    """Core ``FormatMoney`` (util/moneystr.cpp): ``%d.%08d`` with trailing
    zeros trimmed down to two decimals, e.g. 6_000 -> "0.00006",
    100_000_000 -> "1.00"."""
    sign = "-" if sats < 0 else ""
    q, r = divmod(abs(int(sats)), 100_000_000)
    frac = f"{r:08d}".rstrip("0")
    return f"{sign}{q}.{frac.ljust(2, '0')}"


def _core_feerate_str(rate_kvb: int) -> str:
    """Core ``CFeeRate::ToString()`` in its default BTC_KVB format
    (policy/feerate.cpp): ``%d.%08d BTC/kvB`` of the sat/kvB rate."""
    q, r = divmod(int(rate_kvb), 100_000_000)
    return f"{q}.{r:08d} BTC/kvB"


def pays_for_rbf(original_fees: int, replacement_fees: int,
                 replacement_vsize: int, relay_fee_kvb: int,
                 txid: bytes) -> str | None:
    """Core ``PaysForRBF`` (policy/rbf.cpp): ``None`` when the replacement
    pays for the conflicts (rule 3) and for its own relay at
    *relay_fee_kvb* (rule 4), else Core's debug string.  *txid* is internal
    byte order; Core prints it in display order.  Fees are modified fees,
    *replacement_vsize* the sigop-adjusted vsize."""
    if replacement_fees < original_fees:
        return (f"rejecting replacement {txid[::-1].hex()}, less fees than "
                f"conflicting txs; {format_money(replacement_fees)} < "
                f"{format_money(original_fees)}")
    additional = replacement_fees - original_fees
    needed = -((-replacement_vsize * relay_fee_kvb) // 1000)  # CFeeRate::GetFee, rounds up
    if additional < needed:
        return (f"rejecting replacement {txid[::-1].hex()}, not enough "
                f"additional fees to relay; {format_money(additional)} < "
                f"{format_money(needed)}")
    return None


def improves_feerate_diagram(old_chunks: list[tuple[int, int]],
                             new_chunks: list[tuple[int, int]]) -> bool:
    """Core ``CompareChunks(new, old)`` is ``std::is_gt`` (util/feefrac.cpp,
    used by ImprovesFeerateDiagram in policy/rbf.cpp): the cumulative
    (vsize, fee) diagram of *new_chunks* is nowhere below that of
    *old_chunks* and somewhere above it.  Chunks are ``(fee, vsize)``; each
    list is taken in decreasing feerate order, and a diagram that ends
    first continues flat."""
    def by_feerate_desc(a, b):
        # Exact fee/vsize comparison (no float rounding), highest first.
        return (b[0] * a[1] > a[0] * b[1]) - (b[0] * a[1] < a[0] * b[1])

    def diagram(chunks):
        pts = [(0, 0)]
        for fee, size in sorted(chunks, key=functools.cmp_to_key(by_feerate_desc)):
            pts.append((pts[-1][0] + size, pts[-1][1] + fee))
        return pts

    def at(pts, x):
        # Fee of the diagram at size x, as an exact fraction (num, den).
        for (x0, y0), (x1, y1) in zip(pts, pts[1:]):
            if x <= x1:
                if x1 == x0:
                    return (y1, 1)
                return (y0 * (x1 - x0) + (y1 - y0) * (x - x0), x1 - x0)
        return (pts[-1][1], 1)

    old_pts, new_pts = diagram(old_chunks), diagram(new_chunks)
    better = False
    for x in sorted({p[0] for p in old_pts} | {p[0] for p in new_pts}):
        (a, ad), (b, bd) = at(new_pts, x), at(old_pts, x)
        if a * bd < b * ad:
            return False
        if a * bd > b * ad:
            better = True
    return better


DEFAULT_MAX_MEMPOOL_MB = 300  # Core kernel/mempool_options.h DEFAULT_MAX_MEMPOOL_SIZE_MB


def max_mempool_bytes(config) -> int:
    """Mempool size cap in bytes from the node config's ``maxmempool`` (MB).

    Core node/mempool_args.cpp: ``max_size_bytes = -maxmempool * 1'000'000``;
    unset means the 300 MB default.
    """
    raw = (config or {}).get("maxmempool")
    if raw is None:
        raw = DEFAULT_MAX_MEMPOOL_MB
    try:
        mb = int(raw)
    except (TypeError, ValueError):
        mb = DEFAULT_MAX_MEMPOOL_MB
    if mb < 0:
        mb = DEFAULT_MAX_MEMPOOL_MB
    return mb * 1_000_000


class Mempool:
    """Unconfirmed transaction pool"""

    def __init__(
        self,
        validator: TransactionValidator,
        max_size: int = 300_000_000,  # 300 MB
        require_standard: bool = True,
        full_rbf: bool = True,  # BIP125 Full RBF (mempoolfullrbf), default True since v28
        on_tx_removed: Callable | None = None,  # callback: (txid, reason) -> None
        on_tx_added: Callable | None = None,  # callback: (txid, tx, mempool_seq) -> None
    ):
        """Initialize mempool.

        Args:
            validator: Transaction validator instance
            max_size: Maximum mempool size in bytes (default 300MB)
            require_standard: Enforce standardness rules (default True)
            full_rbf: Enable full RBF - allow replacing any unconfirmed tx
                      regardless of BIP125 signaling (default True since v28)
            on_tx_removed: Optional callback invoked when tx is removed from mempool
                           Called with (txid: bytes, reason: str, mempool_seq: int)
            on_tx_added: Optional callback invoked when tx is added to mempool
                         Called with (txid: bytes, tx: Transaction, mempool_seq: int)
        """
        self.validator = validator
        self.max_size = max_size
        self.require_standard = require_standard
        self.full_rbf = full_rbf
        self._on_tx_removed = on_tx_removed
        self._on_tx_added = on_tx_added

        self.transactions: dict[bytes, MempoolEntry] = {}  # txid -> entry
        # BIP 152 / BIP 339 dual index: keep a wtxid->txid map alongside the
        # txid->entry table.  Every entry is registered in both maps in
        # add/remove/clear; the cmpctblock path uses this to look up txs by
        # short-id without a per-call O(N) scan.  Reference: txmempool.h —
        # mapTx is keyed by txid AND wtxid in Bitcoin Core.
        self.wtxid_to_txid: dict[bytes, bytes] = {}
        self.spent_outputs: set[OutPoint] = set()
        # Reverse spend-index: outpoint -> txid of the in-mempool tx that spends
        # it.  Bitcoin Core keeps this as ``mapNextTx`` (txmempool.h) and serves
        # it via ``GetConflictTx``; the gettxspendingprevout RPC uses it for the
        # mempool-spend path.  Maintained in lock-step with ``spent_outputs`` in
        # the same add / remove / clear sites.  An outpoint can be spent by at
        # most one tx in a valid mempool (double-spends are resolved by RBF
        # before insertion), so this is a 1:1 map.
        self.spender_by_outpoint: dict[OutPoint, bytes] = {}

        # Sorted by fee rate (for mining) — lazily rebuilt on read so add/remove
        # stay O(1) instead of O(N) list insert/scan on 50k–80k-tx pools.
        self._by_fee_rate_cache: list[bytes] = []  # txids sorted by fee rate (lowest first)
        self._by_fee_rate_dirty: bool = False
        # Whether initial startup load from mempool.dat has finished (Core
        # CTxMemPool::IsLoaded / getmempoolinfo.loaded). Defaults True for
        # standalone/empty pools; BitcoinNode sets False while background
        # load_from_file is running.
        self._loaded: bool = True
        self._last_load_cancelled: bool = False

        # Tracking
        self.current_size = 0  # bytes

        # Core DynamicMemoryUsage() accounting (see core_entry_usage): the sum
        # of core_entry_usage over every entry, plus an emulation of Core's
        # txns_randomized vector (size and libstdc++ capacity), whose
        # allocation is part of the figure.  It grows by doubling on
        # emplace_back, shrinks to fit when under half full and keeps its
        # capacity on clear() (txmempool.cpp addNewTransaction /
        # removeUnchecked), so an emptied pool reports 64, not 0.  This, not
        # current_size, is what max_size bounds.
        self._core_usage = 0
        self._txns_randomized_size = 0
        self._txns_randomized_capacity = 0
        # TxGraph term of multi-transaction clusters, kept per cluster and
        # updated only for the clusters the ClusterManager marks dirty, so
        # reading DynamicMemoryUsage() costs O(changed clusters), not O(pool).
        self._cluster_usage_corr: dict[int, int] = {}
        self._cluster_usage_total = 0

        # Monotonically increasing mempool sequence number for ZMQ notifications
        # Incremented on every add or remove, providing a total ordering of events
        # Reference: Bitcoin Core txmempool.h m_sequence_number
        self._mempool_sequence: int = 0

        # Rolling minimum fee rate state (txmempool.h:195-197 + txmempool.cpp:829-859)
        # After TrimToSize evicts transactions the rolling minimum rises to
        # evicted_feerate + INCREMENTAL_RELAY_FEE so that evicted txs cannot
        # immediately re-enter.  It decays exponentially with halflife 12 h.
        # blockSinceLastRollingFeeBump is set True on each block; when True the
        # fee can decay; when False (eviction just happened) it is locked.
        self._rolling_minimum_fee_rate: float = 0.0   # sat/kvB as float
        self._last_rolling_fee_update: float = _clock.now()
        self._block_since_last_rolling_fee_bump: bool = False

        # Reentrant lock for snapshot isolation (e.g. getblocktemplate).
        # RLock because _resolve_orphans -> add_transaction recurses.
        self._lock = threading.RLock()

        # Orphan transaction pool
        self.orphan_pool = OrphanPool()
        # Set while a package is being submitted: an insert does not resolve
        # orphans until the package has committed (Core resolves orphans in
        # net_processing after AcceptPackage returns, never inside it).
        self._defer_orphan_resolution: bool = False

        # Cluster mempool manager
        self._cluster_manager = ClusterManager(self.transactions)

        # mapDeltas — per-tx fee-priority delta set by prioritisetransaction.
        # txid -> nFeeDelta (satoshis, may be negative).  Persisted across
        # restart via mempool.dat dump/load (FIX-76, Core parity:
        # node/mempool_persist.cpp:101+166-203).  In-mempool entries are
        # written via the per-tx nFeeDelta field; standalone deltas (for
        # txids not currently in the mempool) ride along in the tail block.
        # All fee comparisons that drive mining selection, RBF Rule 3/4 admission,
        # and mempool min-fee use get_modified_fee(entry) = entry.fee + delta.
        # Reference: bitcoin-core/src/txmempool.{h,cpp} PrioritiseTransaction,
        #            mapDeltas, ApplyDelta, GetModifiedFee.
        self.map_deltas: dict[bytes, int] = {}

        # m_unbroadcast_txids (txmempool.h): txids submitted locally
        # (BroadcastTransaction, i.e. sendrawtransaction and the wallet) that
        # no peer has fetched yet.  Dropped when a peer getdata's the tx or
        # the tx leaves the pool.  Reported as entryToJSON "unbroadcast" and
        # getmempoolinfo "unbroadcastcount".
        self.unbroadcast_txids: set[bytes] = set()

        # Chunk feerates per txid, valid for one (sequence, deltas) state.
        self._chunk_cache_key: object = None
        self._chunk_cache: dict[bytes, tuple[int, int]] = {}

    def __len__(self) -> int:
        """Return the number of transactions in the mempool."""
        return len(self.transactions)

    @property
    def total_size(self) -> int:
        """Alias for current_size (total bytes in mempool)."""
        return self.current_size

    @property
    def mempool_sequence(self) -> int:
        """Current mempool sequence number."""
        return self._mempool_sequence

    def _next_sequence(self) -> int:
        """Get the next mempool sequence number and increment."""
        seq = self._mempool_sequence
        self._mempool_sequence += 1
        return seq

    # ── Rolling Minimum Fee Rate (txmempool.cpp:829-859) ─────────────────────

    def get_min_fee(self) -> float:
        """Return the current rolling minimum fee rate in sat/kvB.

        Mirrors Bitcoin Core CTxMemPool::GetMinFee(sizelimit).
        Reference: txmempool.cpp:829-851.

        The fee decays exponentially when a block has been seen since the last
        bump (blockSinceLastRollingFeeBump=True).  Halflife is accelerated to
        ROLLING_FEE_HALFLIFE/4 when mempool < sizelimit/4, and to
        ROLLING_FEE_HALFLIFE/2 when mempool < sizelimit/2.

        Returns 0.0 when the rolling rate has decayed below
        incremental_relay_feerate/2, otherwise returns
        max(rolling_rate, INCREMENTAL_RELAY_FEE).
        """
        with self._lock:
            return self._get_min_fee_inner()

    @property
    def min_relay_fee(self) -> int:
        """The minimum relay fee floor in sat/kvB (DEFAULT_MIN_RELAY_TX_FEE).

        Single source of truth for the fee-display fields so that getmempoolinfo
        / getnetworkinfo / the REST endpoint READ the real admission floor rather
        than re-hardcoding a literal.  Mirrors Core CTxMemPool::m_opts.min_relay_feerate.
        """
        return DEFAULT_MIN_RELAY_TX_FEE

    @property
    def incremental_relay_fee(self) -> int:
        """The incremental relay fee in sat/kvB (DEFAULT_INCREMENTAL_RELAY_FEE).

        Mirrors Core's -incrementalrelayfee.  Used for the incrementalrelayfee /
        incrementalfee display fields so they too derive from the constant.
        """
        return DEFAULT_INCREMENTAL_RELAY_FEE

    def get_mempool_min_fee(self) -> float:
        """Return mempoolminfee in sat/kvB = max(rolling GetMinFee, min-relay floor).

        Mirrors Core MempoolInfoToJSON: mempoolminfee is
        ValueFromAmount(std::max(pool.GetMinFee(), minrelaytxfee).GetFeePerK()).
        On an empty pool GetMinFee() is 0 so this returns the min-relay floor.
        """
        with self._lock:
            return max(self._get_min_fee_inner(), float(DEFAULT_MIN_RELAY_TX_FEE))

    def _get_min_fee_inner(self) -> float:
        """Unlocked implementation of get_min_fee."""
        if not self._block_since_last_rolling_fee_bump or self._rolling_minimum_fee_rate == 0.0:
            return float(_llround(self._rolling_minimum_fee_rate))

        now = _clock.now()
        if now > self._last_rolling_fee_update + 10:
            halflife = ROLLING_FEE_HALFLIFE
            usage = self._dynamic_memory_usage_inner()
            sizelimit = self.max_size
            if usage < sizelimit / 4:
                halflife /= 4
            elif usage < sizelimit / 2:
                halflife /= 2

            elapsed = now - self._last_rolling_fee_update
            self._rolling_minimum_fee_rate = (
                self._rolling_minimum_fee_rate / (2.0 ** (elapsed / halflife))
            )
            self._last_rolling_fee_update = now

            # Below half the incremental relay fee → treat as zero
            if self._rolling_minimum_fee_rate < DEFAULT_INCREMENTAL_RELAY_FEE / 2.0:
                self._rolling_minimum_fee_rate = 0.0
                return 0.0

        # Core: max(CFeeRate(llround(rollingMinimumFeeRate)), incremental).
        return float(max(_llround(self._rolling_minimum_fee_rate), DEFAULT_INCREMENTAL_RELAY_FEE))

    def _track_package_removed(self, fee_per_kvb: float) -> None:
        """Track the fee rate of an evicted package (txmempool.cpp:853-859).

        Bumps rolling_minimum_fee_rate to *fee_per_kvb* if it is higher than
        the current value, and clears block_since_last_rolling_fee_bump so the
        rate is locked (not decaying) until the next block.
        """
        if fee_per_kvb > self._rolling_minimum_fee_rate:
            self._rolling_minimum_fee_rate = fee_per_kvb
            self._block_since_last_rolling_fee_bump = False

    def snapshot(self) -> tuple[list[bytes], dict[bytes, "MempoolEntry"]]:
        """Take a consistent snapshot of the mempool for template construction.

        Returns a copy of (by_fee_rate, transactions) under the lock so that
        concurrent mutations cannot produce an inconsistent view.
        """
        with self._lock:
            fee_rate_copy = list(self.by_fee_rate)
            txs_copy = dict(self.transactions)
        return fee_rate_copy, txs_copy

    # ── PrioritiseTransaction / mapDeltas / modified-fee accounting ─────────
    # Core:
    #   bitcoin-core/src/txmempool.{h,cpp} CTxMemPool::PrioritiseTransaction,
    #   ApplyDelta, ClearPrioritisation, GetPrioritisedTransactions, mapDeltas.
    #   bitcoin-core/src/kernel/mempool_entry.h GetModifiedFee = m_modified_fee.
    # Delta is consulted everywhere Core uses GetModifiedFee() and persists
    # across restart via dump_to_file/load_from_file (FIX-76, Core parity):
    #   - RBF Rule 3/4 PaysForRBF gates (policy/rbf.cpp lines 107-122),
    #   - admission rolling-min-fee + min-relay gates,
    #   - mining selection (by_fee_rate sort effectively uses raw fee_rate;
    #     get_modified_fee_rate() returns the priority-adjusted rate),
    #   - getmempoolentry / getrawmempool RPC `fees.modified` field,
    #   - getprioritisedtransactions RPC.
    #
    # Saturating add semantics match Core (txmempool.cpp:635 SaturatingAdd).
    # A delta of zero removes the entry from map_deltas (Core also erases the
    # entry when the resulting accumulated delta == 0; txmempool.cpp:644-646).

    _DELTA_MAX = (1 << 63) - 1
    _DELTA_MIN = -(1 << 63)

    @staticmethod
    def _saturating_add(a: int, b: int) -> int:
        """Saturating int64 add (mirrors Core util::SaturatingAdd)."""
        s = a + b
        if s > Mempool._DELTA_MAX:
            return Mempool._DELTA_MAX
        if s < Mempool._DELTA_MIN:
            return Mempool._DELTA_MIN
        return s

    def prioritise_transaction(self, txid: bytes, delta_sats: int) -> None:
        """Apply a fee-priority delta for *txid* (Core: PrioritiseTransaction).

        Accumulates onto any existing delta (saturating int64 add).  Calling
        with ``delta_sats == 0`` is a no-op unless the resulting accumulated
        delta becomes zero, in which case the entry is removed (matches Core
        txmempool.cpp:644-653).

        ``txid`` may name a transaction not currently in the mempool: Core
        stores the delta anyway so that if the tx later arrives it will be
        prioritised.  We follow the same semantics.

        Reference: bitcoin-core/src/txmempool.cpp:630-655.
        """
        with self._lock:
            current = self.map_deltas.get(txid, 0)
            new_delta = self._saturating_add(current, int(delta_sats))
            # The modified fee moves TxGraph's chunking, and with it the
            # chunk-index share of DynamicMemoryUsage(): recount this
            # cluster's usage term on the next read.
            cid = self._cluster_manager.get_cluster_id(txid)
            if cid is not None:
                self._cluster_manager.usage_dirty.add(cid)
            if new_delta == 0:
                self.map_deltas.pop(txid, None)
                logger.info(
                    "PrioritiseTransaction: %s (%sin mempool) delta cleared",
                    txid[::-1].hex(),
                    "" if txid in self.transactions else "not ",
                )
            else:
                self.map_deltas[txid] = new_delta
                logger.info(
                    "PrioritiseTransaction: %s (%sin mempool) fee += %d, new delta=%d",
                    txid[::-1].hex(),
                    "" if txid in self.transactions else "not ",
                    int(delta_sats),
                    new_delta,
                )

    def get_modified_fee(self, txid_or_entry) -> int:
        """Return entry.fee + map_deltas[txid] (Core CTxMemPoolEntry::GetModifiedFee).

        Accepts either a txid (bytes) or a MempoolEntry.  Used by RBF Rule 3/4,
        mining selection, and getmempoolentry RPC.
        """
        if isinstance(txid_or_entry, (bytes, bytearray, memoryview)):
            txid = bytes(txid_or_entry)
            entry = self.transactions.get(txid)
            if entry is None:
                return 0
        else:
            entry = txid_or_entry
            txid = entry.tx.get_txid()
        return int(entry.fee) + int(self.map_deltas.get(txid, 0))

    def get_modified_fee_rate(self, txid_or_entry) -> float:
        """Return modified fee rate in sat/vB (modified_fee / vsize).

        Used by mining selection to honour prioritisetransaction without
        re-sorting the entire by_fee_rate list on every delta change.
        Reference: Core CompareTxIterByModifiedFeeRate / DescendantScoreCompare.
        """
        if isinstance(txid_or_entry, (bytes, bytearray, memoryview)):
            txid = bytes(txid_or_entry)
            entry = self.transactions.get(txid)
            if entry is None:
                return 0.0
        else:
            entry = txid_or_entry
            txid = entry.tx.get_txid()
        modified = int(entry.fee) + int(self.map_deltas.get(txid, 0))
        size = entry.size if entry.size > 0 else 1
        return modified / size

    def clear_prioritisation(self, txid: bytes) -> None:
        """Drop *txid*'s entry from map_deltas (Core ClearPrioritisation).

        Called when a tx confirms in a block (removeForBlock clears delta —
        txmempool.cpp:420) and when a tx is removed for being conflicted with
        a new block-included tx (removeConflicts — txmempool.cpp:398).  Other
        removal reasons (REPLACED, SIZELIMIT, EXPIRY, REORG) preserve the
        delta so the tx is re-prioritised if it re-enters.
        """
        with self._lock:
            self.map_deltas.pop(txid, None)

    def get_prioritised_transactions(self) -> list[dict]:
        """Return per-tx delta info for the getprioritisedtransactions RPC.

        Mirrors Core CTxMemPool::GetPrioritisedTransactions (txmempool.cpp:673).
        Each entry: {txid: bytes, fee_delta: int, in_mempool: bool,
                     modified_fee: int|None}.
        """
        with self._lock:
            result = []
            for txid, delta in self.map_deltas.items():
                entry = self.transactions.get(txid)
                in_mempool = entry is not None
                modified_fee = (
                    int(entry.fee) + int(delta) if in_mempool else None
                )
                result.append({
                    "txid": txid,
                    "fee_delta": int(delta),
                    "in_mempool": in_mempool,
                    "modified_fee": modified_fee,
                })
            return result

    def add_transaction(
        self, tx: Transaction, height: int, peer: object = None
    ) -> tuple[bool, str]:
        """Validate and add *tx* to the mempool at *height*; returns ``(ok, error_message)``.

        *peer* is the announcing peer's addr ("host:port") when the tx arrived
        from a live peer; it is recorded on the orphan (if the tx turns out to
        be an orphan) so ``OrphanPool.erase_for_peer`` can drop it on
        disconnect.  ``None`` for RPC / reorg-refill / package callers.
        """
        if is_fatal():
            # Core AbortNode: no mempool acceptance after a fatal system error.
            return False, f"{INTERNAL_ERROR_MARKER}: node halted ({fatal_reason()})"
        with self._lock:
            return self._add_transaction_inner(tx, height, peer=peer)

    def accept_to_memory_pool(
        self, tx: Transaction, height: int, test_accept: bool = False
    ) -> dict:
        """AcceptToMemoryPool - main entry point matching Bitcoin Core's AcceptToMemoryPool.

        Validates and adds a transaction to the mempool, handling RBF conflicts.

        Args:
            tx: The transaction to validate and add
            height: Current block height
            test_accept: When True, validate only without adding to mempool

        Returns:
            dict with keys: accepted (bool), txid (bytes), fee (int),
            vsize (int), reject_reason (str or None)
        """
        txid = tx.get_txid()

        if test_accept:
            # Dry-run: route through the SINGLE real acceptance path so the
            # verdict is byte-for-byte what an actual relay would decide — every
            # gate (coinbase, duplicate, IsStandardTx version/dust/datacarrier,
            # input/witness standardness, sigop cost, the full consensus
            # validator with STANDARD_SCRIPT_VERIFY_FLAGS, RBF/TRUC/ancestor
            # limits, ephemeral-dust, AND the min-relay-fee floor) — without
            # inserting the tx or storing an orphan. The previous inline
            # implementation only checked coinbase/duplicate/IsStandardTx and so
            # ACCEPTED below-min-relay (zero-fee) txs that a real relay rejects.
            # The workspace receives fee and vsize as soon as they are known,
            # so a would-accept verdict can report them (Core's
            # testmempoolaccept prints vsize and fees.base for an allowed tx).
            ws: dict = {}
            with self._lock:
                ok, reason = self._add_transaction_inner(
                    tx, height, test_accept=True, workspace=ws
                )
            return {
                "accepted": ok, "txid": txid,
                "fee": int(ws.get("fee", 0)) if ok else 0,
                "vsize": int(ws.get("vsize", 0)) if ok else 0,
                "reject_reason": None if ok else self._rpc_reject_reason(reason),
            }

        ok, error = self.add_transaction(tx, height)
        if ok:
            with self._lock:
                entry = self.transactions.get(txid)
            fee = int(entry.fee) if entry else 0
            vsize = entry.vsize if entry else 0
            return {
                "accepted": True, "txid": txid, "fee": fee,
                "vsize": vsize, "reject_reason": None,
            }
        else:
            return {
                "accepted": False, "txid": txid, "fee": 0,
                "vsize": 0, "reject_reason": self._rpc_reject_reason(error),
            }

    @staticmethod
    def _rpc_reject_reason(reason: str) -> str:
        """Normalize an internal mempool control token to the token Core's
        mempool RPC layer surfaces.

        The only divergence is ``"orphan"``: the mempool keeps it as an internal
        control signal (``node.py`` branches on ``error == "orphan"`` to store
        the orphan and fetch its parents), whereas Bitcoin Core's
        ``rpc/mempool.cpp:400`` remaps the TX_MISSING_INPUTS result to
        ``"missing-inputs"`` at the RPC boundary.  Every other reason is already
        a bare Core token and passes through unchanged.
        """
        if reason == "orphan":
            return "missing-inputs"
        return reason

    def _mempool_parent_coins(self, tx: Transaction, coin_height: int) -> dict:
        """Coins this tx spends from in-mempool parents (CCoinsViewMemPool).

        Keyed ``(prev_txid, prev_vout)`` in the same shape the validator's
        ``intra_block_utxos`` overlay takes.  Only outpoints the chain UTXO
        set does not hold are included; *coin_height* is tip + 1 (Core
        MEMPOOL_HEIGHT resolved by CalculateLockPointsAtTip).
        """
        coins: dict = {}
        for tx_in in tx.inputs:
            parent = self.transactions.get(tx_in.prev_txid)
            if parent is None or tx_in.prev_vout >= len(parent.tx.outputs):
                continue
            if self.validator.db.get_utxo(tx_in.prev_txid, tx_in.prev_vout) is not None:
                continue
            out = parent.tx.outputs[tx_in.prev_vout]
            coins[(tx_in.prev_txid, tx_in.prev_vout)] = {
                'txid': tx_in.prev_txid,
                'vout': tx_in.prev_vout,
                'value': out.value,
                'script_pubkey': out.script_pubkey,
                'height': coin_height,
                'is_coinbase': False,
            }
        return coins

    def _add_transaction_inner(
        self, tx: Transaction, height: int, test_accept: bool = False,
        peer: object = None, bypass_limits: bool = False,
        store_orphan: bool = True,
        package_coins: dict | None = None,
        package_feerate: bool = False,
        workspace: dict | None = None,
        package_member: bool = False,
        allow_replacement: bool = False,
    ) -> tuple[bool, str]:
        """Unlocked implementation of add_transaction.

        Package staging (Core ``MemPoolAccept`` with a package view, used only
        by :meth:`_accept_package_inner`):

        * *package_coins* -- outputs of earlier package transactions that are
          not in the pool, keyed ``(txid, vout)`` in the validator's
          ``intra_block_utxos`` shape (Core ``CCoinsViewMemPool::
          PackageAddTransaction``).  Inputs resolve from the chain, then the
          pool, then this overlay.
        * *package_feerate* -- the individual fee floors (min relay fee and the
          rolling mempool minimum) are not applied, nor is the size-limit
          eviction: the caller checks the package feerate and trims afterwards
          (Core ``m_package_feerates`` + ``LimitMempoolSize`` at the end of
          ``AcceptPackage``).  The individual ephemeral-dust "must be submitted
          in a package" gate is skipped too: the caller runs the package-level
          ephemeral checks instead.
        * *workspace* -- when given, receives ``fee`` and ``vsize`` as soon as
          they are known (Core ``Workspace::m_base_fees`` / ``m_vsize``), even
          when a later fee gate rejects the transaction.
        * *package_member* -- the tx is evaluated as part of a package (also
          implied by the two package arguments above): a copy of it waiting in
          the orphan pool does not block it, since the package supplies the
          parents the orphan was waiting for (Core's package path never
          consults the orphanage).
        * *allow_replacement* -- with *package_coins*: a member that spends
          an outpoint a pool tx already spends is validated as if the
          conflict were gone, and the direct conflicts go to
          ``workspace["conflicts"]`` (Core PreChecks with
          ``m_allow_replacement``, PackageChildWithParents args).  The caller
          runs the package RBF checks; nothing is replaced here.

        *bypass_limits* (Core ``MemPoolAccept::ATMPArgs::m_bypass_limits``, set
        only by the reorg refill ``update_for_reorg``) skips the fee-rate floor
        (``CheckFeeRate``: min relay fee + rolling mempool min fee) and the
        size-limit eviction; every other check still runs.  *store_orphan*
        False keeps a missing-inputs tx out of the orphan pool (Core's reorg
        refill never touches the orphanage — that is net_processing's).

        When *test_accept* is True every relay/standardness/consensus gate is
        evaluated exactly as on the live path (coinbase, duplicate, IsStandardTx,
        input-standardness, witness-standardness, sigop cost, the full consensus
        validator with STANDARD_SCRIPT_VERIFY_FLAGS, RBF/TRUC/ancestor limits,
        ephemeral-dust, and the min-relay-fee floor) but the transaction is NOT
        inserted into the pool and no orphan is stored — a pure dry-run.  This is
        what ``testmempoolaccept`` calls: routing it through this single code path
        guarantees the RPC's accept/reject decision is byte-for-byte the same as
        an actual relay would make, including the dust / bad-version /
        below-min-relay floor that the bare consensus validator does not enforce.
        """
        txid = tx.get_txid()

        # Coinbase rejection — a coinbase tx is only valid inside a block, never
        # as a loose mempool tx.  Mirrors Bitcoin Core PreChecks (validation.cpp
        # lines 802-804):
        #   if (tx.IsCoinBase())
        #       return state.Invalid(TX_CONSENSUS, "coinbase");
        # Without this gate, a malicious peer could replay block coinbases into
        # the mempool — they would not pass full consensus (no prior UTXO) but
        # could still consume CPU / orphan-pool slots before being rejected
        # downstream.
        # Core's CTransaction::IsCoinBase() (primitives/transaction.h:323):
        #   vin.size() == 1 && vin[0].prevout.IsNull()
        # where COutPoint::IsNull() = (hash.IsNull() && n == 0xFFFFFFFF).  We
        # check both prev_txid == null and prev_vout == 0xFFFFFFFF here rather
        # than relying on Transaction.is_coinbase (which only checks prev_txid;
        # see tests using zero txids that are NOT coinbases for that reason).
        if (
            len(tx.inputs) == 1
            and tx.inputs[0].prev_txid == bytes(32)
            and tx.inputs[0].prev_vout == 0xFFFFFFFF
        ):
            return False, "coinbase"

        # Check if already in mempool — BIP-339 two-step duplicate detection.
        # Core validation.cpp (PreChecks):
        #   if (m_pool.exists(GenTxid::Wtxid(wtxid)))
        #       return state.Invalid(... "txn-already-in-mempool");
        #   else if (m_pool.exists(GenTxid::Txid(txid)))
        #       return state.Invalid(... "txn-same-nonwitness-data-in-mempool");
        # The split matters: same wtxid → same tx already accepted; same txid but
        # different wtxid → a stripped/malleated variant is already in the pool.
        try:
            wtxid = tx.get_wtxid()
        except Exception:
            wtxid = txid
        if wtxid in self.wtxid_to_txid:
            return False, "txn-already-in-mempool"
        if txid in self.transactions:
            return False, "txn-same-nonwitness-data-in-mempool"

        # Already known as orphan — check by wtxid (primary key) so that
        # two malleable variants of the same txid are not conflated.
        in_package = package_member or package_feerate or package_coins is not None
        if not in_package and self.orphan_pool.has_wtxid(wtxid):
            return False, "Already in orphan pool"

        # Standardness checks (policy, not consensus)
        if self.require_standard:
            is_std, reason = _is_standard_tx(tx)
            if not is_std:
                # _is_standard_tx returns the bare Core IsStandardTx token
                # (version / tx-size / tx-size-small / scriptsig-size /
                # scriptsig-not-pushonly / scriptpubkey / datacarrier / dust);
                # surface it verbatim so the mempool RPC reject-reason matches
                # Core (validation.cpp PreChecks passes state.GetRejectReason()
                # through unwrapped).
                return False, reason

        # Ephemeral dust: reject v3 txs with dust when submitted
        # individually (ephemeral dust is only valid inside packages).
        if tx.version == 3 and not package_feerate:
            dust_indices = _has_ephemeral_dust(tx)
            if dust_indices:
                return False, (
                    f"v3 transaction has ephemeral dust output(s) at "
                    f"index(es) {dust_indices} — must be submitted in a package"
                )

        # Check for missing parent transactions — store as orphan
        missing_parents: set[bytes] = set()
        for tx_in in tx.inputs:
            parent_txid = tx_in.prev_txid
            # Parent available if UTXO exists in chain or parent is in mempool
            utxo = self.validator.db.get_utxo(tx_in.prev_txid, tx_in.prev_vout)
            if (utxo is None and parent_txid not in self.transactions
                    and not (package_coins
                             and (tx_in.prev_txid, tx_in.prev_vout) in package_coins)):
                missing_parents.add(parent_txid)
        if missing_parents:
            # Distinguish "already known" from a genuine orphan.  Mirrors Bitcoin
            # Core PreChecks (validation.cpp:857-864): when an input coin is
            # unavailable, Core probes the coins cache for THIS tx's own outputs;
            # a hit means the exact tx is already known/confirmed in the chain and
            # it returns "txn-already-known" (TX_CONFLICT) rather than the
            # missing-inputs orphan path.
            for _vout in range(len(tx.outputs)):
                if self.validator.db.get_utxo(txid, _vout) is not None:
                    return False, "txn-already-known"
            # Dry-run (testmempoolaccept) must not mutate the orphan pool.
            if not test_accept and store_orphan:
                self.orphan_pool.add(tx, missing_parents, peer=peer)
            # Internal control token: node.py's tx handler branches on
            # ``error == "orphan"`` to store the orphan and request its parents.
            # The RPC layer remaps it to Core's "missing-inputs"
            # (rpc/mempool.cpp:400): sendrawtransaction via
            # _map_mempool_error_to_reject_reason, testmempoolaccept via
            # accept_to_memory_pool's boundary normalization.
            return False, "orphan"

        # Build the prevScripts map once — used both by ValidateInputsStandardness
        # and IsWitnessStandard.  Resolve from chain UTXO first, then in-mempool
        # parents.  Must run after the orphan check so all prevScripts are
        # resolvable.
        if self.require_standard:
            prevscripts: dict[int, bytes] = {}
            for idx, tx_in in enumerate(tx.inputs):
                utxo = self.validator.db.get_utxo(tx_in.prev_txid, tx_in.prev_vout)
                if utxo is not None:
                    prevscripts[idx] = utxo["script_pubkey"]
                else:
                    parent_entry = self.transactions.get(tx_in.prev_txid)
                    if parent_entry is not None:
                        try:
                            prevscripts[idx] = parent_entry.tx.outputs[tx_in.prev_vout].script_pubkey
                        except IndexError:
                            pass  # malformed parent; consensus check will catch it
                    elif package_coins:
                        pkg_coin = package_coins.get((tx_in.prev_txid, tx_in.prev_vout))
                        if pkg_coin is not None:
                            prevscripts[idx] = pkg_coin["script_pubkey"]

            # Input-side standardness — every prevout type must be standard
            # and P2SH redeem scripts must respect MAX_P2SH_SIGOPS.  Mirrors
            # Core's ValidateInputsStandardness (validation.cpp:897).
            iv_ok, iv_reason = _validate_inputs_standardness(tx, prevscripts)
            if not iv_ok:
                return False, iv_reason

            # IsWitnessStandard — mirrors Bitcoin Core IsWitnessStandard()
            # (policy/policy.cpp lines 265-352).  Only invoked when the tx has
            # witness data (Core: `tx.HasWitness() && require_standard`).
            if any(tx_in.witness for tx_in in tx.inputs):
                is_ws, ws_reason = _is_witness_standard(tx, prevscripts)
                if not is_ws:
                    # Bare Core token (bad-witness-nonstandard, TX_WITNESS_MUTATED
                    # at validation.cpp:905) — no "Non-standard transaction:" wrap.
                    return False, ws_reason

        # Per-transaction sigop cost limit (mempool policy, not consensus).
        # Reference: Bitcoin Core validation.cpp AcceptToMemoryPoolWorker:908-943
        #   nSigOpsCost = GetTransactionSigOpCost(tx, m_view, STANDARD_SCRIPT_VERIFY_FLAGS)
        #   if (nSigOpsCost > MAX_STANDARD_TX_SIGOPS_COST) → TX_NOT_STANDARD / bad-txns-too-many-sigops
        # MAX_STANDARD_TX_SIGOPS_COST = MAX_BLOCK_SIGOPS_COST / 5 = 80000 / 5 = 16000
        # This is only enforced when standardness checks are active (require_standard).
        # We also save tx_sigop_cost for later use in MempoolEntry (sigop-adjusted vsize).
        # When require_standard is False, default to 0 (no sigop adjustment).
        tx_sigop_cost = 0
        if self.require_standard:
            def _utxo_resolver(prev_txid: bytes, prev_vout: int):
                utxo = self.validator.db.get_utxo(prev_txid, prev_vout)
                if utxo is not None:
                    return utxo
                parent_entry = self.transactions.get(prev_txid)
                if parent_entry is not None and prev_vout < len(parent_entry.tx.outputs):
                    out = parent_entry.tx.outputs[prev_vout]
                    return {"script_pubkey": out.script_pubkey}
                if package_coins:
                    pkg_coin = package_coins.get((prev_txid, prev_vout))
                    if pkg_coin is not None:
                        return {"script_pubkey": pkg_coin["script_pubkey"]}
                return None

            tx_sigop_cost = _compute_tx_sigop_cost(tx, _utxo_resolver)
            if tx_sigop_cost > MAX_STANDARD_TX_SIGOPS_COST:
                return False, (
                    f"bad-txns-too-many-sigops: sigop cost {tx_sigop_cost} exceeds "
                    f"MAX_STANDARD_TX_SIGOPS_COST ({MAX_STANDARD_TX_SIGOPS_COST})"
                )

        # Validate transaction (consensus + standard policy flags).
        #
        # Mempool holds txs for the NEXT block, so locktime / BIP-68 / BIP-65 /
        # BIP-112 must be evaluated at height = tip_height + 1.  Mirrors Core's
        # CheckFinalTxAtTip (validation.cpp:147-167):
        #   const int nBlockHeight = active_chain_tip.nHeight + 1;
        #   const int64_t nBlockTime = active_chain_tip.GetMedianTimePast();
        # The MTP used by BIP-113 is the *tip's* MTP (i.e. the prev block of the
        # next block), not the candidate's MTP.
        #
        # Prior to this fix the caller passed best_height (the tip height) which
        # made every nLockTime / nSequence boundary tx evaluated 1 short.
        # E.g. a tx with nLockTime == tip_height + 1 (i.e. valid in the very
        # next block) was rejected as "not final".
        next_height = height + 1
        try:
            mempool_mtp: int = self.validator.db.get_median_time_past(height) or 0
        except Exception as _mtp_exc:
            if is_system_error(_mtp_exc):
                # Gate 6: a READ FAILURE is not MTP 0 (which made every
                # time-locked tx "non-final" — a reject the relay path then
                # scored against the sender).  Refuse without a verdict.
                return False, f"{INTERNAL_ERROR_MARKER}: mempool MTP read: {_mtp_exc}"
            mempool_mtp = 0

        # STANDARD_SCRIPT_VERIFY_FLAGS — extra policy flags that mempool/relay
        # enforces beyond the per-height consensus flags.  Mirrors Core's
        # PolicyScriptChecks (validation.cpp:1135-1156) which calls
        # CheckInputScripts with STANDARD_SCRIPT_VERIFY_FLAGS.  Block validation
        # uses only the consensus flags via CheckInputScripts in ConnectBlock.
        # Computed as the standard-set minus the consensus-set so we only OR in
        # the policy-only delta (NULLFAIL, LOW_S, CLEANSTACK, SIGPUSHONLY,
        # MINIMALDATA, MINIMALIF, WITNESS_PUBKEYTYPE, CONST_SCRIPTCODE,
        # DISCOURAGE_UPGRADABLE_NOPS, DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM,
        # DISCOURAGE_UPGRADABLE_TAPROOT_VERSION, DISCOURAGE_OP_SUCCESS,
        # DISCOURAGE_UPGRADABLE_PUBKEYTYPE).
        extra_flags = 0
        if self.require_standard:
            try:
                from ouroboros.script import (
                    get_flags_for_height as _consensus_flags,
                    get_standard_script_flags as _standard_flags,
                )
                consensus = _consensus_flags(next_height, None, self.validator.network if hasattr(self.validator, "network") else "mainnet")
                standard = _standard_flags(next_height, None, self.validator.network if hasattr(self.validator, "network") else "mainnet")
                # Bitmask delta — only the standard-only bits.
                extra_flags = (standard & ~consensus)
            except Exception:
                # Test doubles may not implement the script module; fall back
                # to consensus-only verification (current behavior).
                extra_flags = 0

        # CCoinsViewMemPool: outputs of in-mempool parents are spendable
        # coins for this tx (Core validation.cpp PreChecks resolves inputs
        # through m_viewmempool = CCoinsViewMemPool(&CoinsTip(), m_pool)).
        # The orphan gate above already treats a mempool parent as present,
        # so without this view every child of an unconfirmed parent reached
        # the chain-only TransactionValidator and failed "Input not found" —
        # rejected as invalid and its (honest) relayer punished.  A mempool
        # coin carries Core's MEMPOOL_HEIGHT semantics: height = tip + 1 for
        # BIP68 (CalculateLockPointsAtTip), never a coinbase.
        mempool_coins = self._mempool_parent_coins(tx, next_height)
        if package_coins:
            # Package parents not in the pool (CCoinsViewMemPool::
            # PackageAddTransaction): only the outpoints this tx spends, and
            # never one the chain or the pool already resolves.
            for tx_in in tx.inputs:
                op = (tx_in.prev_txid, tx_in.prev_vout)
                if op in package_coins and op not in mempool_coins:
                    mempool_coins[op] = package_coins[op]

        from ouroboros.validation import MissingAncestorHeaderError

        def _validate(skip_scripts: bool) -> tuple[bool, str]:
            kwargs: dict = {"extra_script_flags": extra_flags}
            if mempool_coins:
                kwargs["intra_block_utxos"] = mempool_coins
            if skip_scripts:
                kwargs["skip_scripts"] = True
            return self.validator.validate_transaction(
                tx, next_height, mempool_mtp, **kwargs)

        def _script_reject(error: str) -> tuple[bool, str]:
            if workspace is not None and self._is_script_failure(error):
                # Core names the script error (SCRIPT_ERR_*) in the reject
                # reason; the validator's interpreter recorded it for this
                # thread's verify call, the one that just failed.
                interp = getattr(self.validator, "script_interpreter", None)
                workspace["script_error"] = getattr(interp, "last_error", None)
            return False, error

        # PreChecks without the scripts: structure, finality, input
        # resolution and values, coinbase maturity, BIP68 (Core
        # CheckFinalTxAtTip / CheckSequenceLocks / CheckTxInputs).  The fee
        # floors below need resolved inputs, and in Core they run before any
        # script is verified (MemPoolAccept::PreChecks ends with CheckFeeRate;
        # PolicyScriptChecks comes after), so a below-floor tx never costs a
        # signature check.
        try:
            valid, error = _validate(skip_scripts=True)
        except MissingAncestorHeaderError:
            # BIP68 coin MTP not computable yet (pre-snapshot headers still
            # backfilling): refuse the tx, without a consensus verdict.
            return False, "missing-ancestor-header"
        except TypeError:
            # A test double without skip_scripts: its single call below runs
            # these checks together with the scripts.
            valid, error = True, ""
        if not valid:
            # A validator that ignores skip_scripts can fail a script here.
            return _script_reject(error)

        # tx_sigop_cost was computed above (in the require_standard block); it is
        # 0 when standardness checks are disabled.  Derive the sigop-adjusted
        # vsize for fee-rate and relay-fee checks, matching Core:
        #   ws.m_vsize = ws.m_tx_handle->GetTxSize()
        #              = GetVirtualTransactionSize(weight, sigOpCost, nBytesPerSigOp)
        # Reference: bitcoin-core/src/validation.cpp:932,
        #            bitcoin-core/src/kernel/mempool_entry.h:110-113
        tx_vsize = get_virtual_transaction_size(tx.get_weight(), tx_sigop_cost, DEFAULT_BYTES_PER_SIGOP)

        # Calculate fee
        total_input = 0
        for tx_in in tx.inputs:
            utxo = self.validator.db.get_utxo(tx_in.prev_txid, tx_in.prev_vout)
            if not utxo:
                utxo = mempool_coins.get((tx_in.prev_txid, tx_in.prev_vout))
            if utxo:
                total_input += utxo['value']
            else:
                return False, f"UTXO not found: {tx_in.prev_txid.hex()[:16]}...:{tx_in.prev_vout}"

        total_output = sum(out.value for out in tx.outputs)
        fee = total_input - total_output

        if fee < 0:
            return False, "Negative fee"

        # fee and vsize are known from here on (Core Workspace m_base_fees /
        # m_vsize); the package orchestrator needs them even when a fee
        # floor below rejects the transaction individually.
        if workspace is not None:
            workspace["fee"] = fee
            workspace["vsize"] = tx_vsize
            workspace["sigop_cost"] = tx_sigop_cost

        # PreCheckEphemeralTx — a non-zero-fee transaction may not have dust
        # outputs (the dust output must be CPFP'd by a child in a package).
        # Mirrors Bitcoin Core PreCheckEphemeralTx (policy/ephemeral_policy.cpp:23-31)
        # which is called from PreChecks at validation.cpp:935-938.  Core gates
        # this on require_standard; we match that.  Note that this is in addition
        # to the IsStandardTx gate that already enforces MAX_DUST_OUTPUTS_PER_TX
        # (≤ 1 dust output).  v3 txs with dust have already been rejected above.
        if self.require_standard and fee != 0:
            dust_indices = _has_ephemeral_dust(tx)
            if dust_indices:
                return False, (
                    f"dust: tx with dust output at index(es) {dust_indices} "
                    f"must be 0-fee (got {fee} sat)"
                )

        # fee_rate uses the sigop-adjusted vsize, matching Core's CFeeRate which
        # calls GetTxSize() = GetVirtualTransactionSize(weight, sigopCost, nBytesPerSigOp).
        # Reference: bitcoin-core/src/validation.cpp:993
        #   CFeeRate newFeeRate(ws.m_modified_fees, ws.m_vsize);
        fee_rate = fee / tx_vsize if tx_vsize > 0 else 0

        # Minimum relay fee check uses vsize (same source as fee_rate).
        # DEFAULT_MIN_RELAY_TX_FEE is in sat/kB; convert to sat for this tx.
        min_relay = (tx_vsize * DEFAULT_MIN_RELAY_TX_FEE) // 1000
        if workspace is not None:
            workspace["min_relay_fee"] = min_relay
        if fee < min_relay and not bypass_limits and not package_feerate:
            # Bare Core token (validation.cpp:708 "min relay fee not met").
            return False, "min relay fee not met"

        # Rolling minimum fee check (txmempool.cpp GetMinFee gate).
        # After TrimToSize evicts transactions the rolling min fee rises so
        # that evicted txs cannot immediately re-enter.  Core checks:
        #   if (pool.GetMinFee().GetFeePerK() > minRelayTxFee.GetFeePerK())
        #       if (ws.m_modified_fees < pool.GetMinFee().GetFee(ws.m_vsize))
        #           return state.Invalid(...)
        # Reference: validation.cpp AcceptToMemoryPoolWorker (fee-filter gate).
        rolling_min_kvb = self._get_min_fee_inner()  # sat/kvB
        if (rolling_min_kvb > DEFAULT_MIN_RELAY_TX_FEE and not bypass_limits
                and not package_feerate):
            rolling_min_fee = (tx_vsize * rolling_min_kvb) // 1000
            if workspace is not None:
                workspace["mempool_min_fee"] = rolling_min_fee
            if fee < rolling_min_fee:
                # Bare Core token (validation.cpp:705 "mempool min fee not met")
                # for the dynamic rolling-floor case, distinct from the static
                # "min relay fee not met" above.
                return False, "mempool min fee not met"

        # PolicyScriptChecks: the scripts, with STANDARD flags, only once
        # every cheaper gate above has passed.
        try:
            valid, error = _validate(skip_scripts=False)
        except MissingAncestorHeaderError:
            return False, "missing-ancestor-header"
        except TypeError:
            # Older test doubles do not implement the extra_script_flags
            # parameter — fall back through progressively simpler signatures.
            try:
                valid, error = self.validator.validate_transaction(
                    tx, next_height, mempool_mtp,
                )
            except TypeError:
                valid, error = self.validator.validate_transaction(
                    tx, next_height,
                )
        if not valid:
            return _script_reject(error)

        # Check for conflicts (double spends) — attempt BIP 125 RBF
        has_conflict = any(
            (tx_in.prev_txid, tx_in.prev_vout) in self.spent_outputs
            for tx_in in tx.inputs
        )
        if has_conflict and package_coins is not None and not allow_replacement:
            # Package test accept (testmempoolaccept of several txs): Core's
            # PackageTestAccept args disallow replacement, so a conflicting
            # package member is refused instead of being sent down the
            # single-transaction RBF path, which cannot see the package
            # overlay.
            return False, "bad-txns-spends-conflicting-tx"
        if has_conflict and package_coins is not None:
            # Package submission (Core PackageChildWithParents args,
            # m_allow_replacement): PreChecks only records the direct
            # conflicts (ws.m_conflicts); PackageRBFChecks, run by the
            # caller over the whole package, decides the replacement.
            if workspace is not None:
                workspace["conflicts"] = {
                    self.spender_by_outpoint[(i.prev_txid, i.prev_vout)]
                    for i in tx.inputs
                    if (i.prev_txid, i.prev_vout) in self.spender_by_outpoint
                }
        elif has_conflict:
            # _add_transaction_inner already runs unlocked under the caller's
            # lock; call the unlocked replacement helper directly. In test_accept
            # (dry-run) mode it validates the BIP125 RBF rules without evicting
            # the conflicting tx or inserting the replacement.
            ok, err = self._try_replace_inner(
                tx, height, test_accept=test_accept, workspace=workspace)
            # A replacement is inserted too, so it is trimmed like any other
            # single tx (Core runs LimitMempoolSize after FinalizeSubpackage
            # whether or not the tx replaced anything).  Package members are
            # trimmed at the end of the package instead.
            if ok and not test_accept and not bypass_limits and not in_package:
                if not self._limit_mempool_size(txid):
                    return False, "mempool full"
            return ok, err

        # TRUC (v3 transaction) policy checks — must come before general
        # ancestor/descendant limits. This handles both v3 and non-v3 txs
        # (non-v3 txs are checked for spending from v3 parents).
        # Pass the already-computed sigop_cost so the vsize used for TRUC limits
        # matches Bitcoin Core's sigop-adjusted GetVirtualTransactionSize().
        # Also build a direct_conflicts set (empty here since we handle the
        # conflict path above via try_replace) to match Core's SingleTRUCChecks
        # signature which uses it to avoid double-counting a sibling that is
        # already going to be replaced by the incoming RBF tx.
        # Reference: bitcoin-core/src/policy/truc_policy.cpp:171-261
        #
        # Core skips SingleTRUCChecks entirely under m_bypass_limits (the
        # reorg refill): ``if (!args.m_bypass_limits) { SingleTRUCChecks ... }``
        # (validation.cpp PreChecks), so a refilled tx neither fails TRUC nor
        # evicts a sibling.
        #
        # A sibling the TRUC check names is only *staged* for eviction here
        # (Core ``ws.m_conflicts.insert(sibling)``, ``m_sibling_eviction``).
        # Every remaining check runs with it still in the pool; it is removed
        # just before the insert, once nothing can refuse the tx any more
        # (Core FinalizeSubpackage).  A rejection leaves the pool untouched.
        sibling_to_evict: bytes | None = None
        if not bypass_limits:
            truc_ok, truc_err, sibling_txid = self._check_truc_policy(
                tx, sigop_cost=tx_sigop_cost, direct_conflicts=set()
            )
            if not truc_ok:
                # In dry-run mode report the TRUC violation (pre-existing
                # testmempoolaccept behaviour; Core allows sibling eviction
                # there too).
                if sibling_txid is None or test_accept:
                    return False, truc_err
                sibling_to_evict = sibling_txid

        # Ancestor set — bookkeeping only.  As of Bitcoin Core v31 (cluster
        # mempool) there is NO generic ancestor/descendant count or size
        # admission gate: kernel/mempool_limits.h still carries ancestor_count /
        # descendant_count, but the only consumer left is the WALLET's coin
        # selection via getPackageLimits (node/interfaces.cpp:709-716 →
        # wallet/spend.cpp:879-883).  PreChecks no longer consults them, the
        # ancestor/descendant *size* limits were deleted outright, and the
        # "too-long-mempool-chain" reject token no longer occurs anywhere in
        # bitcoin-core/src.  The cluster count/size gates below replace them;
        # TRUC's 2-ancestor / 2-descendant rule (_check_truc_policy, above) is
        # the only surviving ancestor/descendant enforcement.
        # The set itself is still needed for the entry's ancestor_count /
        # ancestor_size fields and for the descendant bookkeeping after insert.
        # Reference: bitcoin-core/src/validation.cpp:1341-1344.
        ancestors = self._get_ancestors(tx)
        # Stripped non-witness byte count: used for raw byte-budget accounting
        # (mempool max_size, ancestor_size, descendant_size stored on entries).
        # These track actual RAM / disk byte consumption, not fee-rate vsize.
        tx_size = len(tx.serialize())
        # Ancestor byte total — bookkeeping for the entry's ancestor_size field.
        # No longer a gate (see the note on `ancestors` above).
        ancestor_size = sum(self.transactions[a].size for a in ancestors if a in self.transactions)

        # Cluster count + cluster size limits.  These are the ONLY generic
        # topology limits in Core v31, and they subsume the ancestor/descendant
        # count and size gates that used to live here.  Pass the already-computed
        # sigop cost so the incoming transaction contributes the same
        # sigop-adjusted weight that TxGraph would store for it.
        # Reference: bitcoin-core/src/validation.cpp:1341-1344.
        # With a staged sibling eviction the cluster limit is checked on the
        # post-eviction graph, in ReplacementChecks (below), as Core does.
        if sibling_to_evict is None:
            cluster_ok, cluster_err = self._check_cluster_limit(tx, sigop_cost=tx_sigop_cost)
            if not cluster_ok:
                return False, cluster_err

        # The size limit is NOT applied here.  Core checks the fee against the
        # CURRENT pool minimum (below), inserts, and only then trims with
        # LimitMempoolSize (see after the insert).  Evicting before the fee
        # check let a tx that was then rejected for the raised rolling fee push
        # out one that already fit.

        # ReplacementChecks + CheckEphemeralSpends for a staged sibling
        # eviction, after CheckFeeRate (above) as in Core.  Nothing has been
        # removed yet, so a rejection here leaves the sibling where it was.
        if sibling_to_evict is not None:
            sib_ok, sib_err = self._check_sibling_eviction(
                tx, sibling_to_evict, fee, tx_vsize, tx_sigop_cost)
            if not sib_ok:
                return False, sib_err

        # Dry-run (testmempoolaccept): every relay/standardness/consensus gate
        # above has passed (including min-relay fee, ephemeral dust, version,
        # and IsStandardTx). Report would-accept without mutating the pool.
        if test_accept:
            return True, ""

        # Every check has passed: apply the staged sibling eviction (Core
        # FinalizeSubpackage removes the conflicts, then adds the tx).  The
        # sibling's parents stay: they are this tx's parents too, so an
        # ephemeral-dust parent is not orphaned by the swap (Core's
        # RemoveStaged removes the staged set only).  The recount drops the
        # parents' descendant_count / descendant_size before the insert below
        # adds this tx to them.
        if sibling_to_evict is not None:
            logger.info(
                f"TRUC sibling eviction: replacing {sibling_to_evict.hex()[:16]}... "
                f"with {txid.hex()[:16]}..."
            )
            self._remove_transaction_inner(
                sibling_to_evict, _reason="sibling-evicted",
                _evict_ephemeral_parents=False)

        # Compute direct parents (mempool txs this tx spends from)
        direct_parents: set[bytes] = set()
        for tx_in in tx.inputs:
            if tx_in.prev_txid in self.transactions:
                direct_parents.add(tx_in.prev_txid)

        # Add to mempool
        entry = MempoolEntry(
            tx=tx,
            fee=fee,
            fee_rate=fee_rate,
            size=tx_size,
            time_added=_clock.now(),
            height_added=height,
            sigop_cost=tx_sigop_cost,
            ancestor_count=len(ancestors) + 1,
            ancestor_size=ancestor_size + tx_size,
            descendant_size=tx_size,  # Core: includes itself
            parents=direct_parents,
            children=set(),
            # Ephemeral-dust bookkeeping is only reachable through a package
            # (an individual tx with dust is either 0-fee v3, refused above,
            # or refused by PreCheckEphemeralTx), so it is recorded for
            # package members only, as the old package insert did.
            has_ephemeral_dust=bool(package_feerate and _has_ephemeral_dust(tx)),
        )

        self.transactions[txid] = entry
        # BIP 152 / BIP 339 dual index — register wtxid → txid.  For non-
        # segwit txs wtxid == txid and the entry is overwritten harmlessly.
        try:
            wtxid = tx.get_wtxid()
        except Exception:
            wtxid = txid
        entry.wtxid = wtxid
        self.wtxid_to_txid[wtxid] = txid
        self.current_size += tx_size
        self._track_core_usage_added(tx)

        # Track spent outputs
        for tx_in in tx.inputs:
            outpoint: OutPoint = (tx_in.prev_txid, tx_in.prev_vout)
            self.spent_outputs.add(outpoint)
            # Reverse spend-index (Core mapNextTx): this tx is the spender.
            self.spender_by_outpoint[outpoint] = txid

        # Update parent entries to add this txid as a child
        for parent_txid in direct_parents:
            if parent_txid in self.transactions:
                parent_entry = self.transactions[parent_txid]
                parent_entry.children.add(txid)
                if parent_entry.has_ephemeral_dust:
                    parent_entry.ephemeral_child = txid

        # Update ancestor descendant counts
        for a_txid in ancestors:
            if a_txid in self.transactions:
                self.transactions[a_txid].descendant_count += 1
                self.transactions[a_txid].descendant_size += tx_size

        # Insert sorted by fee rate
        self._insert_sorted_by_fee_rate(txid, fee_rate)

        # Update cluster manager
        self._cluster_manager.add_transaction(txid)

        # Core AcceptSingleTransaction: after FinalizeSubpackage,
        # ``if (!m_package_submission && !m_bypass_limits) LimitMempoolSize``,
        # and if the new tx was the one trimmed it is TX_RECONSIDERABLE
        # "mempool full" (validation.cpp).  Package members are trimmed once
        # at the end of the package (_accept_package_inner); reorg refill
        # (bypass_limits) trims after the whole refill.
        if not bypass_limits and not in_package:
            if not self._limit_mempool_size(txid):
                return False, "mempool full"

        # Get sequence number for this add event
        seq = self._next_sequence()

        logger.info(
            f"Added transaction {txid.hex()[:16]}... to mempool "
            f"(fee: {fee}, rate: {fee_rate:.2f} sat/vbyte, seq: {seq})"
        )

        # Emit notification callback for ZMQ sequence topic
        if self._on_tx_added is not None:
            try:
                self._on_tx_added(txid, tx, seq)
            except Exception as e:
                logger.warning(f"on_tx_added callback error: {e}")

        # Try to resolve orphans that were waiting on this transaction.  A
        # package submit defers this until the package has committed (see
        # _accept_package_inner): resolving mid-package could admit a later
        # package tx on the single-tx path, outside the package rollback.
        if not self._defer_orphan_resolution:
            self._resolve_orphans(txid, height)

        return True, ""

    def _limit_mempool_size(self, txid: bytes) -> bool:
        """Core LimitMempoolSize after a single-tx insert: trim the pool to
        max_size, lowest-feerate chunks first.  Returns False when *txid*
        itself was trimmed (Core: ``!m_pool.exists(ws.m_hash)`` -> "mempool
        full")."""
        self._trim_to_size(self.max_size)
        return txid in self.transactions

    def _get_ancestors(self, tx: Transaction) -> set[bytes]:
        """Get all ancestors (transitive parents) of a transaction.

        Uses parent links stored on MempoolEntry for efficient traversal.
        For a tx not yet in the mempool, computes direct parents from inputs.
        """
        result: set[bytes] = set()
        queue: list[bytes] = []

        # Find direct parents from inputs
        for inp in tx.inputs:
            if inp.prev_txid in self.transactions:
                queue.append(inp.prev_txid)
                result.add(inp.prev_txid)

        # BFS through parent links
        while queue:
            parent_txid = queue.pop()
            parent_entry = self.transactions.get(parent_txid)
            if parent_entry is None:
                continue
            # Use stored parent links for efficient traversal
            for grandparent_txid in parent_entry.parents:
                if grandparent_txid not in result and grandparent_txid in self.transactions:
                    result.add(grandparent_txid)
                    queue.append(grandparent_txid)
        return result

    def _check_cluster_limit(self, tx: Transaction, sigop_cost: int = 0) -> tuple[bool, str]:
        """Check whether admitting `tx` would exceed either cluster limit.

        THE LIVE GATE.  Called from `add_transaction` immediately after the TRUC
        checks.  (`ClusterManager.check_cluster_limit` is a near-identical but
        entirely unreferenced duplicate — it is not on any admission path.)

        Core enforces two independent cluster limits.  A transaction that joins
        several existing clusters is evaluated against the MERGED total:

          1. count:  total_count > 64        → reject   (DEFAULT_CLUSTER_LIMIT)
          2. size:   total_weight > 404_000  → reject   (101 kvB × 4)

        Both comparisons are strict `>` (txgraph.cpp:2059), so 64 txs and
        404_000 weight both ACCEPT; 65 and 404_001 reject.

        UNITS.  The size gate runs entirely in WEIGHT units.  Core converts the
        vbyte limit to weight exactly once, when TxGraph is constructed
        (txmempool.cpp:181), and every transaction contributes the UNROUNDED
        `GetSigOpsAdjustedWeight(weight, sigops, bytes_per_sigop)`
        (txmempool.cpp:1017).  There is no per-transaction division and no
        per-transaction rounding anywhere in the sum.  Dividing each member by 4
        first and comparing Σ⌈wᵢ/4⌉ against 101_000 is a DIFFERENT, strictly
        tighter predicate — up to 48 vB tighter across a 64-tx cluster, and
        always in the reject direction.

        Args:
            tx: The transaction being admitted (not yet in the mempool).
            sigop_cost: BIP-141-weighted sigop cost of `tx`, as computed by
                `_compute_tx_sigop_cost`.  0 when standardness checks are off,
                which degrades the max() to plain weight — the same degradation
                Core gets from a zero sigops_cost.

        Returns:
            (ok, reject_reason).  The reason is Core's bare reject TOKEN
            "too-large-cluster" with an EMPTY debug string, for both gates —
            validation.cpp:1024, :1116, :1343, :1521 all pass "" as the debug
            message and do not distinguish count from size.

        Reference: bitcoin-core/src/policy/policy.h:72-74,
                   bitcoin-core/src/kernel/mempool_limits.h:20-22,
                   bitcoin-core/src/policy/policy.cpp:390,
                   bitcoin-core/src/txmempool.cpp:181,1017,
                   bitcoin-core/src/txgraph.cpp:2059,
                   bitcoin-core/src/validation.cpp:1024,1116,1343,1521.
        """
        # Find all clusters that would be merged by this transaction
        neighbor_cluster_ids: set[int] = set()
        for inp in tx.inputs:
            cid = self._cluster_manager.get_cluster_id(inp.prev_txid)
            if cid is not None:
                neighbor_cluster_ids.add(cid)

        if not neighbor_cluster_ids:
            # New singleton cluster — always OK for count/size gates
            return True, ""

        # Gate 1: count — total transactions in the merged cluster
        total_count = 1  # the new transaction itself
        for cid in neighbor_cluster_ids:
            cluster = self._cluster_manager._clusters.get(cid)
            if cluster:
                total_count += cluster.size()

        if total_count > MAX_CLUSTER_COUNT:
            return False, CLUSTER_REJECT_TOKEN

        # Gate 2: size — total sigop-adjusted WEIGHT in the merged cluster.
        # The incoming transaction contributes max(weight, sigops*20); every
        # existing member contributes its own `sigop_adjusted_weight`.  Note
        # this is deliberately NOT `entry.size`: `size` is the stripped,
        # witness-less serialisation used for the mempool RAM budget, which for
        # segwit members is smaller than vsize and would UNDER-count the cluster.
        total_weight = get_sigops_adjusted_weight(
            tx.get_weight(), sigop_cost, DEFAULT_BYTES_PER_SIGOP
        )
        for cid in neighbor_cluster_ids:
            cluster = self._cluster_manager._clusters.get(cid)
            if cluster:
                for txid in cluster.txids:
                    entry = self._cluster_manager.transactions.get(txid)
                    if entry is not None:
                        total_weight += entry.sigop_adjusted_weight

        if total_weight > MAX_CLUSTER_SIZE_WEIGHT:
            return False, CLUSTER_REJECT_TOKEN

        return True, ""

    def _check_cluster_limit_after_replacement(
        self, tx: Transaction, sigop_cost: int, to_evict: set[bytes]
    ) -> tuple[bool, str]:
        """Cluster limits for a replacement, after its evictions are staged.

        The replacement's cluster is the connected component it would join
        once every tx in *to_evict* is gone: evicting a tx can split its old
        cluster, so summing the parents' current clusters (as
        `_check_cluster_limit` does for a plain add) would count members that
        no longer connect to the replacement.  Removals only shrink other
        clusters, so this one component is the only cluster that can grow —
        the same set Core's CheckMemPoolPolicyLimits has to look at.

        The walk stops as soon as either limit is exceeded, so its cost is
        bounded by MAX_CLUSTER_COUNT members, not by the size of the clusters
        being merged.

        Reference: bitcoin-core/src/validation.cpp:1018-1024,
                   bitcoin-core/src/txmempool.cpp CheckMemPoolPolicyLimits.
        """
        total_count = 1
        total_weight = get_sigops_adjusted_weight(
            tx.get_weight(), sigop_cost, DEFAULT_BYTES_PER_SIGOP
        )
        if total_weight > MAX_CLUSTER_SIZE_WEIGHT:
            return False, CLUSTER_REJECT_TOKEN

        stack = [
            inp.prev_txid for inp in tx.inputs
            if inp.prev_txid in self.transactions and inp.prev_txid not in to_evict
        ]
        seen: set[bytes] = set()
        while stack:
            txid = stack.pop()
            if txid in seen:
                continue
            seen.add(txid)
            entry = self.transactions[txid]
            total_count += 1
            total_weight += entry.sigop_adjusted_weight
            if total_count > MAX_CLUSTER_COUNT or total_weight > MAX_CLUSTER_SIZE_WEIGHT:
                return False, CLUSTER_REJECT_TOKEN
            # Parents from the inputs (always exact), children from the
            # entry's link set (maintained on every insert and removal).
            neighbours = {i.prev_txid for i in entry.tx.inputs} | entry.children
            for nb in neighbours:
                if nb not in seen and nb not in to_evict and nb in self.transactions:
                    stack.append(nb)
        return True, ""

    # --- TRUC (v3) helpers ---

    def _is_truc(self, tx: Transaction) -> bool:
        """Check if a transaction is a TRUC (v3) transaction."""
        return tx.version == TRUC_VERSION

    def _check_truc_policy(
        self,
        tx: Transaction,
        sigop_cost: int = 0,
        direct_conflicts: set[bytes] | None = None,
    ) -> tuple[bool, str, bytes | None]:
        """Enforce TRUC policy for a transaction being added.

        This implements Bitcoin Core's SingleTRUCChecks (policy/truc_policy.cpp).

        Args:
            tx: The transaction being submitted.
            sigop_cost: The BIP-141-weighted sigop cost of tx (from
                _compute_tx_sigop_cost).  Used to compute the sigop-adjusted
                virtual size that Core uses for all TRUC size limits.
                Reference: truc_policy.cpp:200, kernel/mempool_entry.h:110-113.
            direct_conflicts: Set of in-mempool txids that this tx conflicts
                with (i.e., transactions that share at least one input with
                tx).  Used to avoid double-counting a sibling that is already
                going to be replaced via RBF.
                Reference: truc_policy.cpp:240-242.

        Returns:
            (ok, error_message, sibling_txid)
            - ok: True if the transaction passes all TRUC checks
            - error_message: Error description if ok is False
            - sibling_txid: If a v3 parent already has a child that can be
                           considered for sibling eviction, returns that
                           child's txid. None otherwise.
        """
        if direct_conflicts is None:
            direct_conflicts = set()

        # Sigop-adjusted virtual size — matches Core's SingleTRUCChecks int64_t vsize
        # parameter which is pre-computed via GetVirtualTransactionSize(weight, sigop_cost).
        # Reference: validation.cpp passes sigop_cost into SingleTRUCChecks.
        tx_vsize = get_virtual_transaction_size(
            tx.get_weight(), sigop_cost, DEFAULT_BYTES_PER_SIGOP
        )

        # Gate 1+2: TRUC/non-TRUC inheritance (both v3 and non-v3 txs).
        # A v3 tx must only have v3 unconfirmed ancestors; a non-v3 tx must
        # only have non-v3 unconfirmed ancestors.
        # Reference: truc_policy.cpp:178-191
        tx_is_v3 = self._is_truc(tx)
        for inp in tx.inputs:
            parent_entry = self.transactions.get(inp.prev_txid)
            if parent_entry is None:
                continue  # confirmed parent — no inheritance constraint

            parent_is_v3 = self._is_truc(parent_entry.tx)

            if tx_is_v3 and not parent_is_v3:
                return False, (
                    f"version=3 tx cannot spend from non-version=3 tx "
                    f"{inp.prev_txid.hex()}"
                ), None

            if not tx_is_v3 and parent_is_v3:
                return False, (
                    f"non-version=3 tx cannot spend from version=3 tx "
                    f"{inp.prev_txid.hex()}"
                ), None

        # Remaining gates only apply to v3 transactions.
        # Reference: truc_policy.cpp:198
        if not tx_is_v3:
            return True, "", None

        # Gate 3: TRUC_MAX_VSIZE — any v3 tx must be <= 10,000 vbytes.
        # Core uses sigop-adjusted vsize here.
        # Reference: truc_policy.cpp:200-204
        if tx_vsize > TRUC_MAX_VSIZE:
            return False, (
                f"version=3 tx is too big: {tx_vsize} > {TRUC_MAX_VSIZE} virtual bytes"
            ), None

        # Gate 4: ancestor count limit — v3 tx may have at most 1 unconfirmed
        # ancestor (TRUC_ANCESTOR_LIMIT=2 includes self).
        # Reference: truc_policy.cpp:207-211
        ancestors = self._get_ancestors(tx)
        if len(ancestors) + 1 > TRUC_ANCESTOR_LIMIT:
            return False, "tx would have too many ancestors", None

        # Gates 5/6 only apply when there is at least one unconfirmed parent.
        if not ancestors:
            return True, "", None

        # Extract the single unconfirmed parent (TRUC allows exactly one).
        # We pick the first one via the ancestor set since the ancestor-limit
        # check above guarantees there is exactly 1.
        parent_entry = None
        for inp in tx.inputs:
            pe = self.transactions.get(inp.prev_txid)
            if pe is not None:
                parent_entry = pe
                break
        if parent_entry is None:
            # Ancestors set is non-empty but no direct parent found — shouldn't happen.
            return True, "", None

        # Gate 4b: the in-mempool parent itself must not already have an
        # unconfirmed ancestor (that would put tx's ancestor count at 3).
        # Core: pool.GetAncestorCount(mempool_parents[0]) + 1 > TRUC_ANCESTOR_LIMIT
        # Reference: truc_policy.cpp:217-220
        if parent_entry.ancestor_count + 1 > TRUC_ANCESTOR_LIMIT:
            return False, "tx would have too many ancestors", None

        # Gate 5: TRUC_CHILD_MAX_VSIZE — a v3 child of an unconfirmed v3
        # parent must be <= 1,000 vbytes (sigop-adjusted).
        # Reference: truc_policy.cpp:223-227
        if tx_vsize > TRUC_CHILD_MAX_VSIZE:
            return False, (
                f"version=3 child tx is too big: {tx_vsize} > "
                f"{TRUC_CHILD_MAX_VSIZE} virtual bytes"
            ), None

        # Gate 6: descendant count limit — the parent may have at most 1
        # unconfirmed child.  Core: pool.GetDescendantCount(parent)+1 > LIMIT.
        # We use parent_entry.children (always up-to-date, even during sibling
        # eviction where _skip_recount=True leaves descendant_count stale)
        # rather than parent_entry.descendant_count for the primary gate.
        # Reference: truc_policy.cpp:243-258
        existing_children = list(parent_entry.children)
        if existing_children:
            # The parent already has a child. Check whether that child is
            # going to be replaced by a direct conflict (RBF) — if so, we
            # don't need sibling eviction.
            # Reference: truc_policy.cpp:240-242 (child_will_be_replaced)
            child_will_be_replaced = bool(
                direct_conflicts.intersection(existing_children)
            )
            if child_will_be_replaced:
                # The sibling conflict will be resolved by RBF; no limit violation.
                return True, "", None

            # Consider sibling eviction when the parent has exactly 1 child
            # and that child has no descendants of its own (i.e., it is a
            # simple 1-parent-1-child cluster).
            # Core: consider_sibling_eviction =
            #   GetDescendantCount(parent) == 2 && GetAncestorCount(sibling) == 2
            # GetDescendantCount(parent)==2 means parent has exactly 1 child; we
            # additionally verify via descendant_count (which may be stale during
            # sibling eviction, but we have the children set as the source of truth).
            # Reference: truc_policy.cpp:249-250
            parent_desc_count = parent_entry.descendant_count  # includes self
            consider_sibling_eviction = (
                len(existing_children) == 1
                and parent_desc_count == 2
            )
            if consider_sibling_eviction:
                sibling_txid = existing_children[0]
                sibling_entry = self.transactions.get(sibling_txid)
                # Sibling must itself have exactly 1 ancestor (parent only) for
                # the simple topology Core requires.
                if sibling_entry and sibling_entry.ancestor_count == 2:
                    return False, "tx would exceed descendant count limit", sibling_txid

            return False, "tx would exceed descendant count limit", None

        return True, "", None

    def _check_package_truc_policy(
        self, txs: list[Transaction]
    ) -> tuple[bool, str]:
        """Check TRUC policy for a package of transactions.

        This implements Bitcoin Core's PackageTRUCChecks (policy/truc_policy.cpp).

        For each transaction in the package:
        - If TRUC: verify parents (in mempool or package) are also TRUC
        - If non-TRUC: verify no TRUC parents (in mempool or package)
        - Check ancestor/descendant limits considering both mempool and package
        - Check child vsize limits (sigop-adjusted, matching Core)

        Args:
            txs: List of transactions in topological order

        Returns:
            (ok, error_message)
        """
        # Build lookup for package txids and their versions
        package_txids = {tx.get_txid(): tx for tx in txs}

        # Build a UTXO resolver that can look up script_pubkeys for sigop
        # counting: checks package outputs first (topological), then mempool
        # parents, then the chain UTXO set.
        # We build package_outputs as we iterate in topological order below.
        package_script_pubkeys: dict[tuple[bytes, int], bytes] = {}

        for tx in txs:
            txid = tx.get_txid()
            tx_is_v3 = self._is_truc(tx)

            # Compute sigop-adjusted vsize for this tx.
            # Core's PackageTRUCChecks receives pre-computed vsize per tx
            # (validation.cpp passes it in); we compute it here inline.
            # Reference: truc_policy.cpp:71-73 (vsize already checked by
            # SingleTRUCChecks before PackageTRUCChecks is called), but
            # PackageTRUCChecks re-checks to be safe.
            def _pkg_utxo_resolver(prev_txid: bytes, prev_vout: int):
                key = (prev_txid, prev_vout)
                spk = package_script_pubkeys.get(key)
                if spk is not None:
                    return {"script_pubkey": spk}
                mp_entry = self.transactions.get(prev_txid)
                if mp_entry is not None and prev_vout < len(mp_entry.tx.outputs):
                    return {"script_pubkey": mp_entry.tx.outputs[prev_vout].script_pubkey}
                utxo = self.validator.db.get_utxo(prev_txid, prev_vout)
                return utxo

            tx_sigop_cost = _compute_tx_sigop_cost(tx, _pkg_utxo_resolver)
            tx_vsize = get_virtual_transaction_size(
                tx.get_weight(), tx_sigop_cost, DEFAULT_BYTES_PER_SIGOP
            )

            # Register this tx's outputs for children later in the package.
            for vout, out in enumerate(tx.outputs):
                package_script_pubkeys[(txid, vout)] = out.script_pubkey

            # Collect in-mempool and in-package parents (use sets to avoid
            # double-counting when multiple inputs spend from the same parent)
            mempool_parents: set[bytes] = set()
            package_parents: set[bytes] = set()

            for inp in tx.inputs:
                if inp.prev_txid in self.transactions:
                    mempool_parents.add(inp.prev_txid)
                elif inp.prev_txid in package_txids and inp.prev_txid != txid:
                    package_parents.add(inp.prev_txid)

            if tx_is_v3:
                # Gate: TRUC_MAX_VSIZE for any v3 tx.
                # Reference: truc_policy.cpp:71-73 (SingleTRUCChecks should have
                # caught this; PackageTRUCChecks re-validates as a safety net).
                if tx_vsize > TRUC_MAX_VSIZE:
                    return False, (
                        f"version=3 tx {txid.hex()} is too big: "
                        f"{tx_vsize} > {TRUC_MAX_VSIZE} virtual bytes"
                    )

                # Gate: ancestor count (mempool_parents + package_parents + self).
                # Reference: truc_policy.cpp:76-79
                total_ancestors = len(mempool_parents) + len(package_parents)
                if total_ancestors + 1 > TRUC_ANCESTOR_LIMIT:
                    return False, f"tx {txid.hex()} would have too many ancestors"

                # Gate: if a mempool parent exists, its own ancestor count must
                # also leave room.
                # Reference: truc_policy.cpp:81-85
                for mp_txid in mempool_parents:
                    mp_entry = self.transactions.get(mp_txid)
                    if mp_entry:
                        # mp_entry.ancestor_count includes the parent itself.
                        # Adding in_package_parents and the child (1) must
                        # not exceed the limit.
                        if mp_entry.ancestor_count + len(package_parents) + 1 > TRUC_ANCESTOR_LIMIT:
                            return False, f"tx {txid.hex()} would have too many ancestors"

                has_parent = total_ancestors > 0
                if has_parent:
                    # Gate: TRUC_CHILD_MAX_VSIZE for a v3 child with an
                    # unconfirmed parent (sigop-adjusted).
                    # Reference: truc_policy.cpp:91-95
                    if tx_vsize > TRUC_CHILD_MAX_VSIZE:
                        return False, (
                            f"version=3 child tx {txid.hex()} is too big: "
                            f"{tx_vsize} > {TRUC_CHILD_MAX_VSIZE} virtual bytes"
                        )

                    # Identify the single parent (exactly 1 per ancestor-limit check).
                    # Core picks the mempool parent first, then the package parent.
                    # Reference: truc_policy.cpp:98-113
                    if mempool_parents:
                        parent_txid = next(iter(mempool_parents))
                        parent_tx: Transaction | None = self.transactions[parent_txid].tx
                    else:
                        parent_txid = next(iter(package_parents))
                        parent_tx = package_txids.get(parent_txid)

                    # Gate: parent must be TRUC.
                    # Reference: truc_policy.cpp:116-119
                    if parent_tx is not None and not self._is_truc(parent_tx):
                        return False, (
                            f"version=3 tx {txid.hex()} cannot spend from "
                            f"non-version=3 tx {parent_txid.hex()}"
                        )

                    # Gate: no sibling allowed — no other tx in the package
                    # may spend from the same parent.
                    # Reference: truc_policy.cpp:122-134
                    for other_tx in txs:
                        other_txid = other_tx.get_txid()
                        if other_txid == txid:
                            continue
                        for inp in other_tx.inputs:
                            if inp.prev_txid == parent_txid:
                                return False, (
                                    f"tx {parent_txid.hex()} would exceed "
                                    f"descendant count limit"
                                )
                            # Gate: this tx cannot itself be a parent of another
                            # tx in the package (no grandchild in package).
                            # Reference: truc_policy.cpp:136-139
                            if inp.prev_txid == txid:
                                return False, (
                                    f"tx {other_txid.hex()} would have too many ancestors"
                                )

                    # Gate: the mempool parent must not already have a descendant
                    # (other than itself), since that would push it to 3.
                    # Reference: truc_policy.cpp:144-147
                    if mempool_parents:
                        mp_txid = next(iter(mempool_parents))
                        mp_entry = self.transactions.get(mp_txid)
                        if mp_entry and mp_entry.descendant_count > 1:
                            return False, (
                                f"tx {mp_txid.hex()} would exceed descendant count limit"
                            )

            else:
                # Non-v3 tx cannot have v3 parents (in mempool or package).
                # Reference: truc_policy.cpp:150-167
                for mp_txid in mempool_parents:
                    mp_entry = self.transactions.get(mp_txid)
                    if mp_entry and self._is_truc(mp_entry.tx):
                        return False, (
                            f"non-version=3 tx {txid.hex()} cannot spend from "
                            f"version=3 tx {mp_txid.hex()}"
                        )
                for pp_txid in package_parents:
                    pp_tx = package_txids.get(pp_txid)
                    if pp_tx and self._is_truc(pp_tx):
                        return False, (
                            f"non-version=3 tx {txid.hex()} cannot spend from "
                            f"version=3 tx {pp_txid.hex()}"
                        )

        return True, ""

    def _get_v3_children(self, parent_txid: bytes) -> list[bytes]:
        """Get direct children of a transaction in the mempool."""
        parent_entry = self.transactions.get(parent_txid)
        if parent_entry is None:
            return []
        return list(parent_entry.children)

    def _check_sibling_eviction(
        self, new_tx: Transaction, sibling_txid: bytes, fee: int,
        vsize: int, sigop_cost: int,
    ) -> tuple[bool, str]:
        """Core ``ReplacementChecks`` for a TRUC sibling eviction, plus the
        single-tx ``CheckEphemeralSpends``; read-only.

        The sibling is the only conflict (``consider_sibling_eviction``
        requires it to have no descendants, so the conflict set is the
        sibling alone and touches one cluster: Rule #5 cannot fail).  In
        Core's order:

        * ``PaysForRBF`` on modified fees and the sigop-adjusted vsize,
          TX_RECONSIDERABLE "insufficient fee (including sibling eviction)";
        * ``CheckMemPoolPolicyLimits`` on the graph without the sibling,
          "too-large-cluster";
        * ``ImprovesFeerateDiagram``: the affected clusters' chunks before,
          against the same clusters without the sibling and with *new_tx*,
          "replacement-failed" / "insufficient feerate: does not improve
          feerate diagram";
        * ``CheckEphemeralSpends`` (``!m_bypass_limits && require_standard``):
          an in-pool parent's ephemeral dust must be spent by *new_tx*.

        Reference: bitcoin-core/src/validation.cpp PreChecks
        (m_sibling_eviction), ReplacementChecks, AcceptSingleTransaction;
        policy/rbf.cpp PaysForRBF, ImprovesFeerateDiagram;
        policy/ephemeral_policy.cpp CheckEphemeralSpends.
        """
        sibling_entry = self.transactions.get(sibling_txid)
        if sibling_entry is None:
            return False, "Sibling transaction not found"
        new_txid = new_tx.get_txid()
        to_evict = self._collect_descendants(sibling_txid) & set(self.transactions)

        new_fee_modified = fee + int(self.map_deltas.get(new_txid, 0))
        conflicting_fees = sum(self.get_modified_fee(t) for t in to_evict)
        pays_err = pays_for_rbf(conflicting_fees, new_fee_modified, vsize,
                                self.INCREMENTAL_RELAY_FEE, new_txid)
        if pays_err is not None:
            return False, f"insufficient fee (including sibling eviction), {pays_err}"

        cluster_ok, cluster_err = self._check_cluster_limit_after_replacement(
            new_tx, sigop_cost, to_evict)
        if not cluster_ok:
            return False, cluster_err

        # Feerate diagram: every cluster the evictees or the new tx's in-pool
        # parents are in, before and after.  The after state is linearized
        # over a staged copy of those entries with the evictees dropped and a
        # provisional entry for new_tx, so the pool itself is not touched.
        in_pool_parents = {
            inp.prev_txid for inp in new_tx.inputs
            if inp.prev_txid in self.transactions and inp.prev_txid not in to_evict
        }
        affected: set[bytes] = set()
        for t in to_evict | in_pool_parents:
            cid = self._cluster_manager.get_cluster_id(t)
            cluster = self._cluster_manager._clusters.get(cid) if cid is not None else None
            affected |= set(cluster.txids) if cluster is not None else {t}
        affected &= set(self.transactions)
        old_chunks = self._fee_vsize_chunks(affected)

        staged = {t: self.transactions[t] for t in affected - to_evict}
        staged[new_txid] = MempoolEntry(
            # Base fee and stripped size, as the pool entries carry: the
            # linearizer orders on entry.fee / entry.size; the chunk sums
            # below use modified fees and sigop-adjusted vsize.
            tx=new_tx, fee=fee,
            fee_rate=fee / vsize if vsize > 0 else 0,
            size=len(new_tx.serialize()), time_added=0.0, height_added=0,
            sigop_cost=sigop_cost,
            parents=set(in_pool_parents),
        )
        _, chunks = ClusterLinearizer(staged).linearize(set(staged))
        new_chunks = [
            (sum(new_fee_modified if t == new_txid else self.get_modified_fee(t)
                 for t in c.txids),
             sum(vsize if t == new_txid else self.transactions[t].vsize
                 for t in c.txids))
            for c in chunks
        ]
        if not improves_feerate_diagram(old_chunks, new_chunks):
            return False, (
                "replacement-failed: "
                "insufficient feerate: does not improve feerate diagram"
            )

        if self.require_standard:
            spent_by_new = {(inp.prev_txid, inp.prev_vout) for inp in new_tx.inputs}
            for parent_txid in in_pool_parents:
                parent_tx = self.transactions[parent_txid].tx
                for dust_vout in _has_ephemeral_dust(parent_tx):
                    if (parent_txid, dust_vout) not in spent_by_new:
                        wtxid = self._tx_wtxid(new_tx)
                        return False, (
                            "missing-ephemeral-spends: tx "
                            f"{new_txid[::-1].hex()} (wtxid={wtxid[::-1].hex()}) "
                            "did not spend parent's ephemeral dust"
                        )
        return True, ""

    def _recalculate_ancestors(self, txid: bytes) -> None:
        entry = self.transactions.get(txid)
        if entry is None:
            return
        ancestors = self._get_ancestors(entry.tx)
        entry.ancestor_count = len(ancestors) + 1
        entry.ancestor_size = (
            sum(self.transactions[a].size for a in ancestors if a in self.transactions)
            + entry.size
        )

    def _update_descendants_after_removal(
        self,
        removed_txid: bytes,
        former_children: set[bytes] | None = None,
        former_parents: set[bytes] | None = None,
    ) -> None:
        """After removing *removed_txid*, fix ancestor/descendant counts.

        Args:
            removed_txid: The txid that was just removed.
            former_children: The children set of the removed entry (if available).
            former_parents: The parents set of the removed entry (if available).
                Required to correctly decrement ancestor descendant_count when
                removing a leaf (no children).  Without it, affected_ancestors
                is populated only from children — which is empty for leaves —
                so the parent's descendant_count is never decremented (W106 G6).
        """
        # Find direct children of removed tx. Use former_children if provided,
        # otherwise scan transactions (slower fallback for compatibility).
        if former_children is not None:
            children = former_children
        else:
            children = set()
            for child_txid, child_entry in self.transactions.items():
                for inp in child_entry.tx.inputs:
                    if inp.prev_txid == removed_txid:
                        children.add(child_txid)
                        break

        # Collect all descendants of removed tx (via children) using children links
        all_desc: set[bytes] = set()
        queue = list(children)
        while queue:
            t = queue.pop()
            if t in all_desc:
                continue
            all_desc.add(t)
            # Use children links for efficient traversal
            entry = self.transactions.get(t)
            if entry:
                for child_txid in entry.children:
                    if child_txid not in all_desc and child_txid in self.transactions:
                        queue.append(child_txid)

        # Recalculate ancestor counts for all affected descendants
        for desc_txid in all_desc:
            self._recalculate_ancestors(desc_txid)
            # Also update the parents set (remove removed_txid if present)
            desc_entry = self.transactions.get(desc_txid)
            if desc_entry:
                desc_entry.parents.discard(removed_txid)

        # Rebuild descendant counts for ancestors of the direct children.
        # These ancestors lost removed_txid (and possibly its descendants) from
        # their descendant sets.
        affected_ancestors: set[bytes] = set()
        for child_txid in children:
            child_entry = self.transactions.get(child_txid)
            if child_entry:
                affected_ancestors |= self._get_ancestors(child_entry.tx)

        # BUG-G6 fix: when removed_txid was a leaf (no children), the loop
        # above never runs and affected_ancestors stays empty, so the parent's
        # descendant_count is never decremented.  Seed affected_ancestors with
        # the direct parents of the removed tx (and their transitive ancestors)
        # so their descendant counts are always recalculated.
        if former_parents:
            for par_txid in former_parents:
                if par_txid in self.transactions:
                    affected_ancestors.add(par_txid)
                    par_entry = self.transactions[par_txid]
                    affected_ancestors |= self._get_ancestors(par_entry.tx)

        for anc_txid in affected_ancestors:
            if anc_txid in self.transactions:
                descs = self._collect_descendants(anc_txid)
                descs.discard(anc_txid)  # don't count self
                anc_entry = self.transactions[anc_txid]
                anc_entry.descendant_count = len(descs) + 1  # +1 for self
                anc_entry.descendant_size = (
                    anc_entry.size
                    + sum(
                        self.transactions[d].size
                        for d in descs
                        if d in self.transactions
                    )
                )

    def _resolve_orphans(self, parent_txid: bytes, height: int) -> int:
        accepted = 0
        work_queue = [parent_txid]

        while work_queue:
            ptxid = work_queue.pop(0)
            candidates = self.orphan_pool.get_orphans_for_parent(ptxid)
            for orphan_tx in candidates:
                orphan_wtxid = orphan_tx.get_wtxid()
                orphan_txid = orphan_tx.get_txid()
                # Remove from orphan pool first (by wtxid, primary key) so
                # add_transaction doesn't see it as "already in orphan pool"
                self.orphan_pool.remove(orphan_wtxid)
                ok, err = self.add_transaction(orphan_tx, height)
                if ok:
                    accepted += 1
                    # This newly-accepted tx may unblock more orphans;
                    # queue by txid since by_parent is indexed by txid
                    work_queue.append(orphan_txid)
                    logger.info(
                        f"Resolved orphan wtxid={orphan_wtxid.hex()[:16]}... "
                        f"txid={orphan_txid.hex()[:16]}... "
                        f"(parent {ptxid.hex()[:16]}...)"
                    )
                # If it fails for a non-orphan reason, it stays removed

        return accepted

    def expire_old_transactions(self, current_time: float | None = None) -> int:
        """Remove transactions that have been in the mempool too long."""
        with self._lock:
            return self._expire_old_transactions_inner(current_time)

    def _expire_old_transactions_inner(self, current_time: float | None = None) -> int:
        now = current_time or _clock.now()
        cutoff = now - (MEMPOOL_EXPIRY_HOURS * 3600)

        # Collect directly-expired transactions (those added before cutoff).
        directly_expired = [
            txid for txid, entry in self.transactions.items()
            if entry.time_added < cutoff
        ]

        # Expand to full descendant closure — mirrors Bitcoin Core Expire()
        # which calls CalculateDescendants on each expired entry before removal
        # (txmempool.cpp:822-825).  Without this, a child of an expired parent
        # would be left orphaned in the pool with a dangling input pointer.
        stage: set[bytes] = set()
        for txid in directly_expired:
            stage |= self._collect_descendants(txid)

        for txid in list(stage):
            self._remove_transaction_inner(txid, _reason="expiry")

        removed_count = len(stage)
        if removed_count > 0:
            logger.info(
                f"Expired {removed_count} mempool transactions "
                f"({len(directly_expired)} direct + {removed_count - len(directly_expired)} descendants)"
            )

        # Also expire old orphans
        self.orphan_pool.expire()

        return removed_count

    def remove_transaction(
        self,
        txid: bytes,
        _skip_recount: bool = False,
        _reason: str = "unknown",
    ):
        """
        Remove transaction from mempool.

        Args:
            txid: Transaction ID to remove
            _skip_recount: Internal flag — skip ancestor/descendant
                recalculation (used during batch removals that do a
                single recalculation pass afterward).
            _reason: Reason for removal (for notification callback)
        """
        with self._lock:
            self._remove_transaction_inner(txid, _skip_recount, _reason)

    def _remove_transaction_inner(
        self, txid: bytes, _skip_recount: bool = False, _reason: str = "unknown",
        _evict_ephemeral_parents: bool = True,
    ):
        if txid not in self.transactions:
            return

        entry = self.transactions[txid]
        self.current_size -= entry.size
        self._track_core_usage_removed(entry.tx)

        # Save children and parents for recounting (before we modify links)
        former_children = set(entry.children)
        former_parents = set(entry.parents)

        # Ephemeral dust policy: if this tx is the child that spends an
        # ephemeral dust parent's output, the parent must also be evicted.
        # Reference: Bitcoin Core policy/ephemeral_policy.cpp
        ephemeral_parents_to_evict: list[bytes] = []
        for parent_txid in (entry.parents if _evict_ephemeral_parents else ()):
            parent_entry = self.transactions.get(parent_txid)
            if parent_entry and parent_entry.has_ephemeral_dust:
                if parent_entry.ephemeral_child == txid:
                    ephemeral_parents_to_evict.append(parent_txid)

        # Remove spent outputs
        for tx_in in entry.tx.inputs:
            outpoint: OutPoint = (tx_in.prev_txid, tx_in.prev_vout)
            self.spent_outputs.discard(outpoint)
            # Reverse spend-index: drop the mapping only if it still points at
            # THIS tx (an RBF replacement inserted before this eviction may have
            # already re-pointed the outpoint to the replacing tx).
            if self.spender_by_outpoint.get(outpoint) == txid:
                self.spender_by_outpoint.pop(outpoint, None)

        # Update parent/child links: remove this txid from parents' children sets
        for parent_txid in entry.parents:
            parent_entry = self.transactions.get(parent_txid)
            if parent_entry:
                parent_entry.children.discard(txid)
                # Clear ephemeral child tracking
                if parent_entry.ephemeral_child == txid:
                    parent_entry.ephemeral_child = None

        # Update parent/child links: remove this txid from children's parents sets
        for child_txid in entry.children:
            child_entry = self.transactions.get(child_txid)
            if child_entry:
                child_entry.parents.discard(txid)

        # Mark fee-rate index dirty (O(1) instead of O(N) list scan/remove).
        self._by_fee_rate_dirty = True

        del self.transactions[txid]
        # Core removeUnchecked -> RemoveUnbroadcastTx.
        self.unbroadcast_txids.discard(txid)
        # BIP 152 / BIP 339 dual index — drop the wtxid mapping using the
        # cached wtxid when available so SegWit txs are not re-serialized on
        # every block-confirm removal.
        wtxid = entry.wtxid
        if not wtxid:
            try:
                wtxid = entry.tx.get_wtxid()
            except Exception:
                wtxid = txid
        # Defensive: only pop if the wtxid maps back to this txid
        # (the table can briefly disagree if two txs share a wtxid because
        # of equal txid/non-witness, which Core forbids but we don't).
        if self.wtxid_to_txid.get(wtxid) == txid:
            self.wtxid_to_txid.pop(wtxid, None)

        # Update cluster manager
        self._cluster_manager.remove_transaction(txid)

        # Get sequence number for this remove event
        seq = self._next_sequence()

        logger.debug(f"Removed transaction {txid.hex()[:16]}... from mempool (seq: {seq})")

        # Emit notification callback with sequence number
        if self._on_tx_removed is not None:
            try:
                self._on_tx_removed(txid, _reason, seq)
            except Exception as e:
                logger.warning(f"on_tx_removed callback error: {e}")

        if not _skip_recount:
            self._update_descendants_after_removal(txid, former_children, former_parents)

        # Evict ephemeral dust parents (after this tx is fully removed)
        # This must happen after the main removal to avoid modifying entry.parents
        # while iterating over it.
        for parent_txid in ephemeral_parents_to_evict:
            if parent_txid in self.transactions:
                logger.info(
                    f"Evicting ephemeral dust parent {parent_txid.hex()[:16]}... "
                    f"because child {txid.hex()[:16]}... was evicted"
                )
                self._remove_transaction_inner(
                    parent_txid,
                    _skip_recount=_skip_recount,
                    _reason="ephemeral-child-evicted"
                )

    def remove_block_transactions(self, block):
        """
        Remove transactions from mempool that are in a block.

        Args:
            block: Block containing transactions to remove
        """
        with self._lock:
            self._remove_block_transactions_inner(block)

    def _remove_block_transactions_inner(self, block):
        removed_ids: list[bytes] = []
        # Links of every removed entry, captured before removal, so the
        # ancestor/descendant recount below touches only the entries whose
        # sets can have changed (Core removeForBlock -> RemoveStaged ->
        # UpdateForRemoveFromMempool) instead of the whole pool (OU-3).
        touched_children: set[bytes] = set()
        touched_parents: set[bytes] = set()

        def _note(tid: bytes) -> None:
            e = self.transactions.get(tid)
            if e is not None:
                touched_children.update(e.children)
                touched_parents.update(e.parents)

        for tx in block.transactions:
            if not tx.is_coinbase:
                txid = tx.get_txid()
                if txid in self.transactions:
                    _note(txid)
                    self._remove_transaction_inner(txid, _skip_recount=True)
                    removed_ids.append(txid)
                # removeConflicts (txmempool.cpp removeForBlock): a pool tx
                # that spends an outpoint THIS block tx spends is a spend of a
                # coin the chain has now consumed — remove it with all its
                # descendants (removeRecursive, CONFLICT) and clear its
                # prioritisation.  Without this the pool kept it and
                # getblocktemplate handed out an invalid block.
                for tx_in in tx.inputs:
                    conflict = self.spender_by_outpoint.get(
                        (tx_in.prev_txid, tx_in.prev_vout)
                    )
                    if conflict is None or conflict == txid:
                        continue
                    for doomed in self._collect_descendants(conflict):
                        if doomed in self.transactions:
                            _note(doomed)
                            self._remove_transaction_inner(
                                doomed, _skip_recount=True, _reason="conflict"
                            )
                            removed_ids.append(doomed)
                    self.map_deltas.pop(conflict, None)
                # ClearPrioritisation on block confirm (matches Core
                # removeForBlock — txmempool.cpp:420). Delta is dropped for
                # every block-included tx whether or not it was in mempool.
                self.map_deltas.pop(txid, None)

        # Single-pass recount over the affected entries only.
        if removed_ids:
            self._recount_after_batch_removal(touched_children, touched_parents)
            logger.info(
                f"Removed {len(removed_ids)} transactions from mempool "
                f"(included in block)"
            )

        # After each block, reset the rolling fee timestamp and allow decay.
        # Mirrors Bitcoin Core CTxMemPool::removeForBlock() lines 426-427:
        #   lastRollingFeeUpdate = GetTime();
        #   blockSinceLastRollingFeeBump = true;
        self._last_rolling_fee_update = _clock.now()
        self._block_since_last_rolling_fee_bump = True

    def _recount_after_batch_removal(
        self, touched_children: set[bytes], touched_parents: set[bytes]
    ) -> None:
        """Recompute ancestor/descendant state after a batch of
        ``_skip_recount`` removals.  Only two groups can have changed: the
        surviving descendants of a removed entry (their ancestor sets shrank)
        and the surviving ancestors of a removed entry (their descendant sets
        shrank).  Every such entry is reachable from the removed entries'
        former children / parents, so nothing else is touched."""
        desc_side: set[bytes] = set()
        for c in touched_children:
            if c in self.transactions:
                desc_side |= self._collect_descendants(c)
        for t in desc_side:
            self._recalculate_ancestors(t)
        anc_side: set[bytes] = set()
        for p in touched_parents:
            e = self.transactions.get(p)
            if e is not None:
                anc_side.add(p)
                anc_side |= self._get_ancestors(e.tx)
        for t in anc_side:
            self._recount_descendants(t)

    def _recount_descendants(self, txid: bytes) -> None:
        entry = self.transactions.get(txid)
        if entry is None:
            return
        descs = self._collect_descendants(txid)
        descs.discard(txid)
        entry.descendant_count = len(descs) + 1
        entry.descendant_size = entry.size + sum(
            self.transactions[d].size for d in descs if d in self.transactions
        )

    def _remove_with_descendants(self, roots, reason: str) -> set[bytes]:
        """Core ``removeRecursive`` / ``RemoveStaged`` over in-pool *roots*:
        the roots and every in-pool descendant leave, links fixed, counts of
        the survivors recomputed once."""
        doomed: set[bytes] = set()
        for r in roots:
            if r in self.transactions and r not in doomed:
                doomed |= self._collect_descendants(r)
        if not doomed:
            return doomed
        touched_children: set[bytes] = set()
        touched_parents: set[bytes] = set()
        for t in doomed:
            e = self.transactions.get(t)
            if e is not None:
                touched_children.update(e.children)
                touched_parents.update(e.parents)
        for t in doomed:
            if t in self.transactions:
                self._remove_transaction_inner(t, _skip_recount=True, _reason=reason)
        self._recount_after_batch_removal(
            touched_children - doomed, touched_parents - doomed
        )
        return doomed

    def _in_pool_spenders(self, tx: Transaction) -> list[bytes]:
        """In-pool transactions spending any output of *tx* (Core mapNextTx
        lookup over ``COutPoint(tx.GetHash(), i)``)."""
        txid = tx.get_txid()
        out: list[bytes] = []
        for i in range(len(tx.outputs)):
            sp = self.spender_by_outpoint.get((txid, i))
            if sp is not None and sp != txid and sp in self.transactions:
                out.append(sp)
        return out

    def _link_existing_children(self, readded: list[bytes]) -> set[bytes]:
        """Core ``UpdateTransactionsFromBlock``: a tx re-added from a
        disconnected block may already have in-pool children (they were
        accepted while it was confirmed).  ATMP inserted it with no children,
        so wire the parent/child links and recompute the affected counts.
        Then enforce the cluster limits the new links can break (Core
        ``m_txgraph->Trim()`` + ``removeUnchecked(SIZELIMIT)``): ATMP's
        cluster gate ran before these children were linked, so it never saw
        them.  Returns the txs the trim removed."""
        new_deps: list[tuple[bytes, bytes]] = []
        for txid in readded:
            entry = self.transactions.get(txid)
            if entry is None:
                continue
            for child in self._in_pool_spenders(entry.tx):
                if child not in entry.children:
                    new_deps.append((txid, child))
        if not new_deps:
            return set()
        # Trim works on the clusters as they were linearized BEFORE the new
        # dependencies: snapshot them while the links are still absent.
        pre = self._snapshot_cluster_linearizations(
            {t for dep in new_deps for t in dep}
        )
        for parent, child in new_deps:
            self.transactions[parent].children.add(child)
            self.transactions[child].parents.add(parent)
        desc_side: set[bytes] = set()
        for txid in readded:
            if txid in self.transactions:
                desc_side |= self._collect_descendants(txid)
        for t in desc_side:
            self._recalculate_ancestors(t)
        anc_side: set[bytes] = set(desc_side)
        for t in desc_side:
            anc_side |= self._get_ancestors(self.transactions[t].tx)
        for t in anc_side:
            self._recount_descendants(t)
        self._cluster_manager.rebuild()
        return self._trim_oversized_clusters(pre, new_deps)

    def _snapshot_cluster_linearizations(self, txids) -> dict:
        """Per tx of every cluster containing one of *txids*: its chunk
        feerate (fee, size) and its predecessor in the cluster's
        linearization (Core TrimTxData + the implicit consecutive-element
        dependency Trim adds per existing cluster)."""
        cm = self._cluster_manager
        info: dict[bytes, tuple[int, int, bytes | None]] = {}
        seen: set[int] = set()
        for t in txids:
            cid = cm.get_cluster_id(t)
            if cid is None or cid in seen:
                continue
            seen.add(cid)
            cluster = cm._clusters.get(cid)
            if cluster is None:
                continue
            lin = cm.get_linearization(cluster)
            feerate: dict[bytes, tuple[int, int]] = {}
            for chunk in cm.get_chunks(cluster):
                for c in chunk.txids:
                    feerate[c] = (chunk.total_fee, chunk.total_size)
            prev = None
            for c in lin:
                fee, size = feerate.get(c, (0, 1))
                info[c] = (fee, size, prev)
                prev = c
        return info

    def _trim_oversized_clusters(self, pre: dict, new_deps) -> set[bytes]:
        """Core ``TxGraphImpl::Trim`` for the clusters the reorg links made:
        a cluster over MAX_CLUSTER_COUNT txs or MAX_CLUSTER_SIZE_WEIGHT is
        rebuilt greedily — repeatedly take the highest chunk-feerate tx whose
        dependencies (the new links plus each old cluster's linearization
        order) are all taken, skip it if the would-be cluster it joins would
        break a limit.  Every tx not taken is removed (reason ``sizelimit``);
        nothing is taken before its parents, so a removed tx's descendants
        are removed with it."""
        import heapq
        from fractions import Fraction

        cm = self._cluster_manager
        doomed: set[bytes] = set()
        for cluster in list(cm._clusters.values()):
            members = set(cluster.txids)
            weight = sum(self.transactions[t].sigop_adjusted_weight
                         for t in members)
            if (len(members) <= MAX_CLUSTER_COUNT
                    and weight <= MAX_CLUSTER_SIZE_WEIGHT):
                continue
            parents_of: dict[bytes, set[bytes]] = {t: set() for t in members}
            for t in members:
                p = pre.get(t, (0, 1, None))[2]
                if p is not None and p in members:
                    parents_of[t].add(p)
            for p, c in new_deps:
                if p in members and c in members:
                    parents_of[c].add(p)
            children_of: dict[bytes, set[bytes]] = {t: set() for t in members}
            for c, ps in parents_of.items():
                for p in ps:
                    children_of[p].add(c)
            left = {t: len(ps) for t, ps in parents_of.items()}

            def _key(t):
                # Same unit as the snapshot's chunk sizes: vsize, witness in.
                fee, size, _ = pre.get(t, (self.transactions[t].fee,
                                           self.transactions[t].vsize, None))
                return -Fraction(fee, size if size > 0 else 1)

            heap: list = []
            seq = 0

            def _push(t):
                nonlocal seq
                if self.transactions[t].sigop_adjusted_weight <= MAX_CLUSTER_SIZE_WEIGHT:
                    heapq.heappush(heap, (_key(t), seq, t))
                    seq += 1

            for t, n in left.items():
                if n == 0:
                    _push(t)
            # Union-find over the would-be clusters of the taken txs.
            uf: dict[bytes, bytes] = {}
            uf_count: dict[bytes, int] = {}
            uf_weight: dict[bytes, int] = {}

            def _find(t):
                while uf[t] != t:
                    uf[t] = uf[uf[t]]
                    t = uf[t]
                return t

            taken: set[bytes] = set()
            while heap:
                _, _, t = heapq.heappop(heap)
                roots = {_find(p) for p in parents_of[t]}
                w = self.transactions[t].sigop_adjusted_weight
                count = 1 + sum(uf_count[r] for r in roots)
                size = w + sum(uf_weight[r] for r in roots)
                if count > MAX_CLUSTER_COUNT or size > MAX_CLUSTER_SIZE_WEIGHT:
                    continue
                uf[t] = t
                uf_count[t] = count
                uf_weight[t] = size
                for r in roots:
                    uf[r] = t
                taken.add(t)
                for c in children_of[t]:
                    left[c] -= 1
                    if left[c] == 0:
                        _push(c)
            doomed |= members - taken
        if doomed:
            self._remove_with_descendants(doomed, "sizelimit")
            logger.info(
                f"reorg cluster trim: removed {len(doomed)} txs to keep "
                f"clusters within {MAX_CLUSTER_COUNT} txs / "
                f"{MAX_CLUSTER_SIZE_WEIGHT} weight"
            )
        return doomed

    def _remove_for_reorg_inner(self, tip_height: int) -> set[bytes]:
        """Core ``CTxMemPool::removeForReorg`` with ``check_final_and_mature``
        (validation.cpp MaybeUpdateMempoolForReorg): every entry that at
        tip+1 is non-final (CheckFinalTxAtTip, BIP113 MTP of the tip),
        sequence-locked (CheckSequenceLocksAtTip, BIP68; in-pool parents count
        at tip+1 like Core's MEMPOOL_HEIGHT), spends a coinbase immature at
        tip+1, or spends a coin that is in neither the chain nor the pool,
        leaves with all its descendants.  Applies to EVERY entry, not only the
        re-added ones: a tx accepted at the old tip may not be valid at the
        new, lower one."""
        db = self.validator.db
        next_h = tip_height + 1
        try:
            mtp = db.get_median_time_past(tip_height)
        except Exception as e:
            if is_system_error(e):
                raise
            # Without the tip's MTP no nLockTime / BIP68 verdict is possible.
            # Fail closed: every entry those rules constrain is dropped below
            # (keeping one that is non-final at tip+1 would hand it to
            # getblocktemplate); a valid one dropped only loses its fee.
            logger.error(
                f"removeForReorg: median-time-past of tip {tip_height} "
                f"unavailable ({e}); dropping every lock-constrained entry"
            )
            mtp = None
        network = getattr(self.validator, "network", "mainnet")
        is_final = getattr(self.validator, "_is_final_tx", None)
        seq_locks = getattr(self.validator, "check_sequence_locks", None)
        bad_roots: list[bytes] = []
        for txid, entry in list(self.transactions.items()):
            tx = entry.tx
            bad = False
            coins: list = []
            for tx_in in tx.inputs:
                parent = self.transactions.get(tx_in.prev_txid)
                if parent is not None:
                    if tx_in.prev_vout >= len(parent.tx.outputs):
                        bad = True
                        break
                    coins.append({"height": next_h, "is_coinbase": False})
                    continue
                coin = db.get_utxo(tx_in.prev_txid, tx_in.prev_vout)
                if coin is None:
                    bad = True
                    break
                if coin.get("is_coinbase") and (
                    next_h - int(coin.get("height", 0)) < COINBASE_MATURITY
                ):
                    bad = True
                    break
                coins.append(coin)
            if not bad and mtp is None and _lock_constrained(tx):
                bad = True
            if not bad and mtp is not None and is_final is not None:
                if not is_final(tx, next_h, int(mtp)):
                    bad = True
            if not bad and mtp is not None and seq_locks is not None:
                try:
                    if not seq_locks(tx, next_h, int(mtp), network=network,
                                     input_utxos=coins):
                        bad = True
                except MissingAncestorHeaderError:
                    # A coin's MTP is below the header floor: no verdict.
                    # ATMP refuses such a tx ("missing-ancestor-header"), so
                    # removeForReorg does too — fail closed.
                    bad = True
            if bad:
                bad_roots.append(txid)
        return self._remove_with_descendants(bad_roots, "reorg")

    def update_for_reorg(
        self, disconnected_txs, tip_height: int, add_to_mempool: bool = True,
        not_readded_txs=(),
        entry_heights: dict[bytes, int] | None = None,
    ) -> dict:
        """Core ``MaybeUpdateMempoolForReorg`` (validation.cpp), run after the
        chain has moved (DisconnectTip/ConnectTip done, removeForBlock already
        applied to every connected block).

        *disconnected_txs*: the disconnected blocks' transactions EARLIEST
        FIRST (lowest block first, block order within it) — Core iterates
        DisconnectedBlockTransactions in reverse so parents precede children.
        Each non-coinbase tx is re-submitted to ATMP at the new tip with
        bypass_limits; one that fails is removeRecursive'd: its in-pool
        spenders leave with their descendants.  Re-added txs get their
        existing in-pool children linked (UpdateTransactionsFromBlock).  Then
        removeForReorg, then LimitMempoolSize.

        *not_readded_txs*: transactions of disconnected blocks that are NOT
        re-submitted (InvalidateBlock's blocks below the top 10, Core's
        fAddToMempool=false).  They are removeRecursive'd first, before any
        re-add, and removeForReorg runs once, after the re-adds: Core runs
        removeForReorg per DisconnectTip only once that block's txs are back,
        so an in-pool spender of a re-added tx keeps its parent.

        *entry_heights*: txid -> the tip height Core re-adds that tx at
        (InvalidateBlock re-adds per DisconnectTip, so a tx from block h gets
        entry height h - 1); a re-added tx's ``height_added`` is set to it.
        Absent, the entry height is *tip_height*.  All under
        the mempool lock;
        callers hold the chain lock, so no reader sees the pool disagree
        with the tip."""
        readded: list[bytes] = []
        failed = 0
        dropped: set[bytes] = set()
        with self._lock:
            work = [(tx, False) for tx in not_readded_txs]
            work += [(tx, add_to_mempool) for tx in disconnected_txs]
            for tx, readd in work:
                if getattr(tx, "is_coinbase", False):
                    continue
                txid = tx.get_txid()
                ok = False
                if readd:
                    try:
                        wtxid = tx.get_wtxid()
                    except Exception:
                        wtxid = txid
                    if self.orphan_pool.has_wtxid(wtxid):
                        self.orphan_pool.remove_by_txid(txid)
                    try:
                        ok, _reason = self._add_transaction_inner(
                            tx, tip_height, bypass_limits=True,
                            store_orphan=False,
                        )
                    except Exception as e:
                        if is_system_error(e):
                            raise
                        logger.debug(f"reorg refill: {txid.hex()[:16]} raised {e}")
                        ok = False
                if ok:
                    readded.append(txid)
                    if entry_heights and txid in entry_heights:
                        self.transactions[txid].height_added = entry_heights[txid]
                elif txid not in self.transactions:
                    failed += 1
                    # removeRecursive(tx): its in-pool spenders lose their
                    # input.  Core never gets here for a tx the new branch
                    # re-confirmed (ConnectTip took it out of the disconnect
                    # pool); here such a tx fails ATMP as already-known, and
                    # its outputs are in the chain view — a spender of one of
                    # those is fine and stays.
                    spenders = []
                    db = self.validator.db
                    for i in range(len(tx.outputs)):
                        sp = self.spender_by_outpoint.get((txid, i))
                        if (sp is None or sp not in self.transactions
                                or db.get_utxo(txid, i) is not None):
                            continue
                        spenders.append(sp)
                    dropped |= self._remove_with_descendants(spenders, "reorg")
            if readded:
                dropped |= self._link_existing_children(readded)
            dropped |= self._remove_for_reorg_inner(tip_height)
            self._trim_to_size(self.max_size)
        logger.info(
            f"mempool reorg update: re-added {len(readded)}, "
            f"not re-added {failed}, removed {len(dropped)} "
            f"(removeRecursive + removeForReorg) at tip {tip_height}"
        )
        return {"readded": readded, "failed": failed, "removed": dropped}

    def get_transaction(self, txid: bytes) -> Transaction | None:
        """
        Get transaction from mempool.

        Args:
            txid: Transaction ID

        Returns:
            Transaction or None if not found
        """
        entry = self.transactions.get(txid)
        return entry.tx if entry else None

    def get_conflict_tx(self, outpoint: OutPoint) -> Transaction | None:
        """Return the in-mempool tx that spends *outpoint*, or ``None``.

        Mirrors Bitcoin Core ``CTxMemPool::GetConflictTx`` (txmempool.h): a
        single O(1) lookup in the reverse spend-index (``mapNextTx``).  Used by
        the gettxspendingprevout RPC's mempool-spend path.  *outpoint* is a
        ``(prev_txid, prev_vout)`` tuple in internal byte order.
        """
        with self._lock:
            spender_txid = self.spender_by_outpoint.get(outpoint)
            if spender_txid is None:
                return None
            entry = self.transactions.get(spender_txid)
            return entry.tx if entry else None

    def get_all_transactions(self) -> list[Transaction]:
        """
        Get all transactions in mempool.

        Returns:
            List of all transactions
        """
        with self._lock:
            txs = [entry.tx for entry in self.transactions.values()]
        return txs

    def get_transactions_by_fee_rate(self, limit: int | None = None) -> list[Transaction]:
        """
        Get transactions sorted by fee rate (highest first).

        Args:
            limit: Maximum number of transactions to return

        Returns:
            List of transactions sorted by fee rate (highest first)
        """
        # by_fee_rate is sorted lowest to highest, so we reverse it
        with self._lock:
            txids = self.by_fee_rate[-limit:] if limit else self.by_fee_rate
            return [self.transactions[txid].tx for txid in reversed(txids)]

    def get_total_tx_size(self) -> int:
        """Sum of every entry's sigop-adjusted vsize: Core's GetTotalTxSize().

        Core txmempool.cpp ``addNewTransaction`` adds ``entry.GetTxSize()``
        (GetVirtualTransactionSize(weight, sigop cost, nBytesPerSigOp),
        kernel/mempool_entry.h) to ``totalTxSize`` and ``removeUnchecked``
        subtracts it; rpc/mempool.cpp MempoolInfoToJSON reports it as
        getmempoolinfo ``bytes``.  ``current_size`` is a different number:
        the STRIPPED (witness-less) byte count this mempool budgets RAM and
        eviction with, smaller than vsize for any segwit spend and blind to
        the sigop adjustment, so it must not be reported as ``bytes``.
        """
        with self._lock:
            return sum(entry.vsize for entry in self.transactions.values())

    def get_memory_usage(self) -> int:
        """getmempoolinfo ``usage``: Core's DynamicMemoryUsage(), the same
        figure -maxmempool bounds (rpc/mempool.cpp MempoolInfoToJSON)."""
        return self.dynamic_memory_usage()

    def get_mempool_info(self) -> dict:
        """
        Get mempool statistics.

        Returns:
            Dictionary with mempool statistics
        """
        with self._lock:
            if not self.transactions:
                return {
                    'size': 0,
                    'bytes': 0,
                    'max_size': self.max_size,
                    'min_fee_rate': 0,
                    'max_fee_rate': 0,
                    'avg_fee_rate': 0,
                }

            fee_rates = [entry.fee_rate for entry in self.transactions.values()]

            return {
                'size': len(self.transactions),
                'bytes': self.get_total_tx_size(),
                'max_size': self.max_size,
                'min_fee_rate': min(fee_rates),
                'max_fee_rate': max(fee_rates),
                'avg_fee_rate': sum(fee_rates) / len(fee_rates),
                'orphan_count': self.orphan_pool.size(),
                'cluster_count': len(self._cluster_manager._clusters),
            }

    # ── Cluster Mempool Mining Interface ─────────────────────────────────

    def get_mining_chunks(self) -> list[tuple[Chunk, list[bytes]]]:
        """Get chunks for block template construction, sorted by feerate.

        Returns a list of (chunk, txids) tuples, where txids are in
        topological order (parents before children) within each chunk.
        Chunks are sorted by fee rate, highest first.

        Reference: Bitcoin Core txgraph.h - GetBlockBuilder()
        """
        with self._lock:
            result: list[tuple[Chunk, list[bytes]]] = []

            for chunk, _cluster_id in self._cluster_manager.get_mining_chunks():
                # Get topologically sorted txids within chunk
                linearizer = ClusterLinearizer(self.transactions)
                sorted_txids = linearizer._topo_sort(chunk.txids)
                result.append((chunk, sorted_txids))

            return result

    def get_block_template_txs(
        self, max_weight: int = 4_000_000
    ) -> tuple[list[Transaction], int]:
        """Select transactions for a block template using cluster linearization.

        Selects chunks in decreasing feerate order until the weight limit
        is reached. Returns transactions in mining order (topologically
        sorted within each chunk, chunks sorted by fee rate).

        Args:
            max_weight: Maximum block weight (default 4M = 1M vbytes)

        Returns:
            (transactions, total_fee) - list of transactions to include and
            their total fee
        """
        with self._lock:
            selected_txs: list[Transaction] = []
            total_fee = 0
            total_weight = 0

            for chunk, txids in self.get_mining_chunks():
                # Approximate weight as 4 * size (conservative)
                chunk_weight = chunk.total_size * 4

                if total_weight + chunk_weight > max_weight:
                    # Can't fit this chunk, skip it
                    # In a more sophisticated impl, we could try smaller chunks
                    continue

                # Add all transactions in this chunk
                for txid in txids:
                    entry = self.transactions.get(txid)
                    if entry:
                        selected_txs.append(entry.tx)

                total_fee += chunk.total_fee
                total_weight += chunk_weight

            return selected_txs, total_fee

    def get_cluster_info(self, txid: bytes) -> dict | None:
        """Get cluster information for a transaction.

        Returns dict with cluster_id, cluster_size, linearization position,
        and chunk info for the transaction.
        """
        with self._lock:
            cluster = self._cluster_manager.get_cluster(txid)
            if cluster is None:
                return None

            cluster_id = self._cluster_manager.get_cluster_id(txid)
            linearization = self._cluster_manager.get_linearization(cluster)
            chunks = self._cluster_manager.get_chunks(cluster)

            # Find which chunk this tx is in and its position
            chunk_index = None
            chunk_fee_rate = None
            for i, chunk in enumerate(chunks):
                if txid in chunk.txids:
                    chunk_index = i
                    chunk_fee_rate = chunk.fee_rate
                    break

            lin_position = linearization.index(txid) if txid in linearization else None

            return {
                'cluster_id': cluster_id,
                'cluster_size': cluster.size(),
                'linearization_position': lin_position,
                'chunk_index': chunk_index,
                'chunk_fee_rate': chunk_fee_rate,
                'num_chunks': len(chunks),
            }

    # BIP 125 Replace-By-Fee #

    INCREMENTAL_RELAY_FEE = DEFAULT_INCREMENTAL_RELAY_FEE  # 100 sat/kvB (Core DEFAULT_INCREMENTAL_RELAY_FEE)
    MAX_REPLACEMENT_EVICTIONS = 100

    def _check_cluster_rbf(
        self, new_tx: Transaction, to_evict: set[bytes], new_fee: int,
        new_vsize: int | None = None,
    ) -> tuple[bool, str]:
        """Check if replacement improves the cluster linearization.

        For cluster mempool, we require that the new linearization be strictly
        better than the old one. This is checked by comparing feerate diagrams.

        The feerate diagram is a cumulative plot of (size, fee) for each chunk
        in order. A diagram A is better than B if A is always above B.

        Sizes are sigop-adjusted vsize (Core GetTxSize), witness included,
        on both sides: *new_vsize* is the replacement's, computed by the
        caller with its sigop cost (falls back to the plain vsize).  The
        stripped size would make a witness-heavy transaction look far
        higher-feerate than it is, in either role.

        Reference: Bitcoin Core txgraph.h - GetMainStagingDiagrams()
        """
        if new_vsize is None:
            new_vsize = new_tx.get_vsize()
        # Find clusters affected by the eviction
        affected_cluster_ids: set[int] = set()
        for txid in to_evict:
            cid = self._cluster_manager.get_cluster_id(txid)
            if cid is not None:
                affected_cluster_ids.add(cid)

        if not affected_cluster_ids:
            # No clusters affected - OK
            return True, ""

        # Get old feerate diagrams for affected clusters
        old_diagrams: list[list[tuple[int, int]]] = []  # List of [(size, fee), ...]
        for cid in affected_cluster_ids:
            cluster = self._cluster_manager._clusters.get(cid)
            if cluster:
                chunks = self._cluster_manager.get_chunks(cluster)
                diagram = []
                cumul_size = 0
                cumul_fee = 0
                for chunk in chunks:
                    cumul_size += chunk.total_size
                    cumul_fee += chunk.total_fee
                    diagram.append((cumul_size, cumul_fee))
                old_diagrams.append(diagram)

        # Compute what the new diagram would look like after replacement
        # This is approximate: we simulate adding the new tx after eviction
        new_size = new_vsize

        # Calculate total old MODIFIED fee/size from affected clusters
        # (FIX-72) — diagram comparisons must honour prioritisetransaction so
        # that a user-prioritised victim looks expensive to the RBF gate.
        old_total_fee = 0
        old_total_size = 0
        for cid in affected_cluster_ids:
            cluster = self._cluster_manager._clusters.get(cid)
            if cluster:
                for txid in cluster.txids:
                    entry = self.transactions.get(txid)
                    if entry:
                        old_total_fee += self.get_modified_fee(entry)
                        old_total_size += entry.vsize

        # Calculate new total after eviction + addition (use MODIFIED fee on
        # the evicted side; new_fee already includes the replacement's delta).
        evicted_fee = sum(
            self.get_modified_fee(t)
            for t in to_evict
            if t in self.transactions
        )
        evicted_size = sum(self.transactions[t].vsize for t in to_evict if t in self.transactions)

        new_total_fee = old_total_fee - evicted_fee + new_fee
        new_total_size = old_total_size - evicted_size + new_size

        # Simple check: the new fee rate must be >= old fee rate
        # This is a simplified version of the full diagram comparison
        old_rate = old_total_fee / old_total_size if old_total_size > 0 else 0
        new_rate = new_total_fee / new_total_size if new_total_size > 0 else 0

        if new_rate < old_rate:
            # Core MemPoolAccept::ReplacementChecks (validation.cpp): a failed
            # ImprovesFeerateDiagram is TX_RECONSIDERABLE "replacement-failed"
            # with policy/rbf.cpp's debug string.  "<token>: <debug>" is the
            # shape the RPC layer splits into reject-reason / reject-details.
            return False, (
                "replacement-failed: "
                "insufficient feerate: does not improve feerate diagram"
            )

        # Additional check: the new tx's feerate should be at least as good as
        # the worst chunk it would displace.  Chunk feerates are over vsize
        # (witness included), so this side is too.
        new_tx_rate = new_fee / new_vsize if new_vsize > 0 else 0
        for cid in affected_cluster_ids:
            cluster = self._cluster_manager._clusters.get(cid)
            if cluster:
                chunks = self._cluster_manager.get_chunks(cluster)
                if chunks:
                    # Check against chunks containing evicted txs
                    for chunk in chunks:
                        if chunk.txids & to_evict:
                            # This chunk contains evicted txs
                            # New tx should have at least this feerate
                            if new_tx_rate < chunk.fee_rate * 0.99:  # 1% tolerance
                                return False, (
                                    f"Replacement tx feerate {new_tx_rate:.2f} is worse "
                                    f"than chunk feerate {chunk.fee_rate:.2f}"
                                )

        return True, ""

    def _find_conflicts(self, tx: Transaction) -> set[bytes]:
        """Txids of in-mempool transactions that spend any of *tx*'s inputs.

        Mirrors Core's PreChecks loop over ``m_pool.GetConflictTx(prevout)``
        (src/validation.cpp, src/txmempool.cpp): one lookup per input in the
        reverse spend-index (``mapNextTx`` there, ``spender_by_outpoint``
        here), not a walk over every mempool entry per conflicting input.
        """
        conflicts: set[bytes] = set()
        for tx_in in tx.inputs:
            spender = self.spender_by_outpoint.get(
                (tx_in.prev_txid, tx_in.prev_vout)
            )
            if spender is not None and spender in self.transactions:
                conflicts.add(spender)
        return conflicts

    def _collect_descendants(self, txid: bytes) -> set[bytes]:
        """Get all descendants (transitive children) of a transaction.

        Uses children links stored on MempoolEntry for efficient traversal.
        """
        result: set[bytes] = {txid}
        queue: list[bytes] = [txid]
        while queue:
            parent_txid = queue.pop()
            parent_entry = self.transactions.get(parent_txid)
            if parent_entry is None:
                continue
            # Use stored children links for efficient traversal
            for child_txid in parent_entry.children:
                if child_txid not in result and child_txid in self.transactions:
                    result.add(child_txid)
                    queue.append(child_txid)
        return result

    def signals_rbf(self, tx: Transaction) -> bool:
        """Check if a transaction signals opt-in RBF per BIP125.

        A transaction signals RBF if any input has nSequence <= MAX_BIP125_RBF_SEQUENCE
        (0xFFFFFFFD).  Inputs with nSequence 0xFFFFFFFE or 0xFFFFFFFF do NOT signal.
        This allows opt-out of replacement while still using nLockTime
        (nSequence = 0xFFFFFFFE).

        Reference: bitcoin/src/util/rbf.cpp SignalsOptInRBF()
                   bitcoin/src/util/rbf.h MAX_BIP125_RBF_SEQUENCE = 0xFFFFFFFD
        """
        MAX_BIP125_RBF_SEQUENCE = 0xFFFFFFFD
        return any(inp.sequence <= MAX_BIP125_RBF_SEQUENCE for inp in tx.inputs)

    def is_rbf_opt_in(self, txid: bytes) -> bool:
        """Check if a mempool transaction is replaceable.

        A tx is replaceable if:
        1. The transaction is a TRUC (v3) transaction (always replaceable), OR
        2. The transaction itself signals RBF (any input sequence <= 0xFFFFFFFD), OR
        3. Any of its unconfirmed ancestors signal RBF, OR
        4. Any of its unconfirmed ancestors is a TRUC (v3) transaction

        Reference: bitcoin/src/policy/rbf.cpp IsRBFOptIn()
        """
        entry = self.transactions.get(txid)
        if entry is None:
            return False

        # TRUC (v3) transactions are always replaceable
        if self._is_truc(entry.tx):
            return True

        # Check if this tx signals
        if self.signals_rbf(entry.tx):
            return True

        # Check if any ancestor signals or is TRUC
        ancestors = self._get_ancestors(entry.tx)
        for anc_txid in ancestors:
            anc_entry = self.transactions.get(anc_txid)
            if anc_entry:
                if self.signals_rbf(anc_entry.tx):
                    return True
                if self._is_truc(anc_entry.tx):
                    return True

        return False

    def try_replace(
        self, new_tx: Transaction, height: int
    ) -> tuple[bool, str]:
        """
        BIP 125 Replace-By-Fee.

        BIP 125 rules enforced (bitcoin/src/policy/rbf.cpp):
        Gate 1 — SignalsOptInRBF: every directly-conflicting tx must signal
          replaceability (any input nSequence <= 0xFFFFFFFD), or a mempool
          ancestor must signal; unless full_rbf is enabled.
        Gate 2 — Ancestor inheritance: is_rbf_opt_in() walks mempool ancestors.
        Gate 3 — Rule #5 MAX_REPLACEMENT_CANDIDATES=100: the eviction set
          (direct conflicts + all descendants) must not exceed 100 entries.
        Gate 4 — Rule #2 HasNoNewUnconfirmed: the replacement must not spend
          any unconfirmed inputs that were not already spent by the eviction set.
        Gate 5 — EntriesAndTxidsDisjoint: the replacement's mempool ancestors
          must not include any directly-conflicting transactions.
        Gate 6 — Rule #3 PaysForRBF (absolute): replacement_fees >= original_fees.
        Gate 7 — Rule #4 PaysForRBF (incremental): additional_fees >=
          incrementalrelayfee * replacement_vsize.

        Returns (success, error_message).  On success the conflicts
        (and their descendants) are removed and the new tx is added.
        """
        with self._lock:
            ok, err = self._try_replace_inner(new_tx, height)
            # Wallet bumpfee / psbtbumpfee submit here; Core sends the bumped
            # tx through AcceptToMemoryPool, which trims (LimitMempoolSize).
            if ok and not self._limit_mempool_size(new_tx.get_txid()):
                return False, "mempool full"
            return ok, err

    def _try_replace_inner(
        self, new_tx: Transaction, height: int, test_accept: bool = False,
        workspace: dict | None = None,
    ) -> tuple[bool, str]:
        """Unlocked implementation of try_replace.

        When *test_accept* is True all BIP125 RBF rules are validated but the
        conflicting transactions are NOT evicted and the replacement is NOT
        inserted — a pure dry-run for testmempoolaccept.
        """
        conflicts = self._find_conflicts(new_tx)
        if not conflicts:
            return False, "No conflicts to replace"

        # Rule 1: all direct conflicts must signal replaceability
        # UNLESS full_rbf (mempoolfullrbf) is enabled
        if not self.full_rbf:
            for c_txid in conflicts:
                self.transactions[c_txid]
                if not self.is_rbf_opt_in(c_txid):
                    return False, "Conflicting tx does not signal replaceability (BIP125)"

        # Sigop-adjusted virtual size of the replacement — this is the
        # ``replacement_vsize`` Core feeds to SingleTRUCChecks and PaysForRBF
        # (Rule #4). Core uses
        # ws.m_vsize = GetVirtualTransactionSize(weight, sigOpCost, nBytesPerSigOp)
        # (validation.cpp:932, kernel/mempool_entry.h), NOT the stripped
        # non-witness serialized byte count. Using len(serialize()) here (the
        # no-witness size) UNDER-charges Rule #4 for segwit txs — a replacement
        # whose fee delta lies between the stripped-size cost and the true
        # vsize cost would be ACCEPTED by us but REJECTED by Core (a false-
        # accept relay-policy hole). Compute the sigop cost the same way the
        # primary acceptance path does (see _add_transaction_inner) so the
        # vsize matches byte-for-byte.
        # Reference: bitcoin-core/src/policy/rbf.cpp PaysForRBF (replacement_vsize);
        #            bitcoin-core/src/validation.cpp:1010 (passes ws.m_vsize).
        new_sigop_cost = 0
        if self.require_standard:
            def _rbf_utxo_resolver(prev_txid: bytes, prev_vout: int):
                utxo = self.validator.db.get_utxo(prev_txid, prev_vout)
                if utxo is not None:
                    return utxo
                parent_entry = self.transactions.get(prev_txid)
                if parent_entry is not None and prev_vout < len(parent_entry.tx.outputs):
                    out = parent_entry.tx.outputs[prev_vout]
                    return {"script_pubkey": out.script_pubkey}
                return None
            try:
                new_sigop_cost = _compute_tx_sigop_cost(new_tx, _rbf_utxo_resolver)
            except Exception:
                new_sigop_cost = 0
        new_vsize = get_virtual_transaction_size(
            new_tx.get_weight(), new_sigop_cost, DEFAULT_BYTES_PER_SIGOP
        )

        # TRUC rules apply to a replacement exactly as to any other tx: Core
        # runs SingleTRUCChecks(..., ws.m_conflicts, ws.m_vsize) in PreChecks
        # for every single-tx accept, so a replacement must respect TRUC
        # inheritance (v3 <-> non-v3 parents), the 10,000 vB TRUC cap, the
        # 1,000 vB cap for a v3 child of an unconfirmed v3 parent and the
        # ancestor/descendant limits.  The direct conflicts are passed so a
        # child that is itself being replaced does not count as a sibling.
        # When the parent's only other child is a sibling that can be evicted,
        # Core adds it to the conflicts and lets the RBF rules below decide
        # (validation.cpp:956-969; SingleAccept allows sibling eviction for
        # testmempoolaccept too).
        truc_ok, truc_err, sibling_txid = self._check_truc_policy(
            new_tx, sigop_cost=new_sigop_cost, direct_conflicts=conflicts
        )
        if not truc_ok:
            if sibling_txid is None:
                return False, truc_err
            conflicts = conflicts | {sibling_txid}

        # Gather full eviction set (conflicts + descendants)
        to_evict: set[bytes] = set()
        for c_txid in conflicts:
            to_evict |= self._collect_descendants(c_txid)

        # Gate 3 — Rule #5 MAX_REPLACEMENT_CANDIDATES: the direct conflicts
        # may touch at most 100 distinct clusters.  Core v31 counts clusters,
        # not evictees: pool.GetUniqueClusterCount(iters_conflicting) in
        # bitcoin/src/policy/rbf.cpp GetEntriesForConflicts().
        cluster_ids = set()
        for c_txid in conflicts:
            cid = self._cluster_manager.get_cluster_id(c_txid)
            # A conflict the manager does not know counts as its own cluster.
            cluster_ids.add(cid if cid is not None else c_txid)
        num_clusters = len(cluster_ids)
        if num_clusters > self.MAX_REPLACEMENT_EVICTIONS:
            return False, (
                f"rejecting replacement {new_tx.get_txid()[::-1].hex()}; "
                f"too many conflicting clusters "
                f"({num_clusters} > {self.MAX_REPLACEMENT_EVICTIONS})"
            )

        # Rule #2 (HasNoNewUnconfirmed): The replacement must not introduce any
        # new unconfirmed inputs that were not already spent by the to-be-evicted
        # transactions.  A "new unconfirmed input" is any input whose prev_txid is
        # still in the mempool (i.e. unconfirmed) and is not an output being freed
        # by the eviction set.
        #
        # Reference: BIP 125 Rule #2; bitcoin/src/validation.cpp ReplacementChecks()
        old_unconfirmed: set[OutPoint] = set()
        for evict_txid in to_evict:
            evict_entry = self.transactions[evict_txid]
            for inp in evict_entry.tx.inputs:
                op: OutPoint = (inp.prev_txid, inp.prev_vout)
                # An input is "unconfirmed" if its parent is still in the mempool
                # (and therefore not yet confirmed).  Note: if the parent is also
                # in to_evict, it is being freed — those outputs become available.
                if inp.prev_txid in self.transactions:
                    old_unconfirmed.add(op)
        for inp in new_tx.inputs:
            op = (inp.prev_txid, inp.prev_vout)
            if inp.prev_txid in self.transactions and op not in old_unconfirmed:
                return False, (
                    f"Replacement {new_tx.get_txid().hex()[:16]}... introduces "
                    f"new unconfirmed input ({inp.prev_txid.hex()[:16]}...:{inp.prev_vout})"
                )

        # EntriesAndTxidsDisjoint: the replacement tx must not spend an output of
        # any transaction it is replacing (that would be a self-spending loop).
        # Equivalently: the new tx's mempool ancestors must not include any of the
        # direct conflicts.
        #
        # Reference: bitcoin/src/policy/rbf.cpp EntriesAndTxidsDisjoint()
        #            bitcoin/src/validation.cpp:1356
        new_tx_ancestors = self._get_ancestors(new_tx)
        for anc_txid in new_tx_ancestors:
            if anc_txid in conflicts:
                anc_hex = anc_txid.hex()[:16]
                return False, (
                    f"Replacement {new_tx.get_txid().hex()[:16]}... spends "
                    f"conflicting transaction {anc_hex}..."
                )

        # Calculate new tx fee
        new_size = len(new_tx.serialize())
        total_input = 0
        for inp in new_tx.inputs:
            utxo = self.validator.db.get_utxo(inp.prev_txid, inp.prev_vout)
            if utxo:
                total_input += utxo['value']
            else:
                # Input from an in-mempool parent (CCoinsViewMemPool) — was
                # silently counted as 0, under-stating the replacement fee.
                parent_entry = self.transactions.get(inp.prev_txid)
                if parent_entry is not None and inp.prev_vout < len(parent_entry.tx.outputs):
                    total_input += parent_entry.tx.outputs[inp.prev_vout].value
        total_output = sum(out.value for out in new_tx.outputs)
        new_fee = total_input - total_output

        # Modified-fee accounting (FIX-72): Core ReplacementChecks uses
        # CTxMemPoolEntry::GetModifiedFee() = nFee + nFeeDelta everywhere
        # (rbf.cpp:74, 107-111, 117-122).  Apply pending prioritisetransaction
        # delta to the replacement and to each evicted entry so that operator
        # priority is honoured on both sides of the comparison.
        # Reference: bitcoin-core/src/policy/rbf.cpp PaysForRBF;
        #            bitcoin-core/src/kernel/mempool_entry.h GetModifiedFee.
        new_txid_for_delta = new_tx.get_txid()
        new_fee_modified = new_fee + int(self.map_deltas.get(new_txid_for_delta, 0))
        # Sum of MODIFIED fees from all evicted transactions
        old_fees = sum(
            self.get_modified_fee(t) for t in to_evict
        )

        # Rule #3 (PaysForRBF, part 1): The replacement fees must be greater than
        # or equal to fees of the transactions it replaces.
        # Core: reject if replacement_fees < original_fees (i.e. allow equal fees).
        # Reference: bitcoin/src/policy/rbf.cpp PaysForRBF() lines 107-111
        # Uses MODIFIED fees on both sides (Core: GetModifiedFee()).
        # The reject string leads with Core's reject-reason TOKEN ("insufficient
        # fee" — the strprintf prefix at validation.cpp:1014) so the reason
        # surfaced through testmempoolaccept / sendrawtransaction normalizes to
        # the SAME category as Core; the verbose tail mirrors PaysForRBF's
        # "less fees than conflicting txs" detail string.
        pays_err = pays_for_rbf(old_fees, new_fee_modified, new_vsize,
                                self.INCREMENTAL_RELAY_FEE, new_tx.get_txid())
        if new_fee_modified < old_fees:
            return False, f"insufficient fee, {pays_err}"

        # Rule #4 (PaysForRBF, part 2): The additional fees must pay for the
        # replacement's own bandwidth at or above the incremental relay feerate.
        # additional_fees = replacement_fees - original_fees
        # additional_fees >= relay_fee.GetFee(replacement_vsize)
        # Reference: bitcoin/src/policy/rbf.cpp PaysForRBF() lines 117-122
        # Uses MODIFIED fees on both sides.
        #
        # Core's CFeeRate::GetFee(vsize) is CeilDiv(feerate_per_kvb * vsize,
        # 1000) over the SIGOP-ADJUSTED vsize (util/feefrac.h EvaluateFeeUp +
        # policy/feerate.cpp). We must (a) use new_vsize, not the stripped
        # serialized size, and (b) round UP. Flooring the stripped size (the
        # prior behaviour) under-charged Rule #4 and let a replacement with a
        # too-small fee bump through that Core rejects.
        incremental_fee_needed = (
            (new_vsize * self.INCREMENTAL_RELAY_FEE) + 999
        ) // 1000
        additional_fee = new_fee_modified - old_fees
        if additional_fee < incremental_fee_needed:
            return False, f"insufficient fee, {pays_err}"

        # Cluster count/size limits on the post-replacement graph.  Core
        # stages the removals and runs m_changeset->CheckMemPoolPolicyLimits()
        # before the feerate-diagram check, rejecting "too-large-cluster" with
        # an empty debug string (validation.cpp:1018-1024).  Without it a
        # replacement spending the tips of many clusters merged them into one
        # cluster of any size.
        cluster_ok, cluster_err = self._check_cluster_limit_after_replacement(
            new_tx, new_sigop_cost, to_evict
        )
        if not cluster_ok:
            return False, cluster_err

        # Rule 6 (cluster mempool): new linearization must be strictly better
        # The new tx must improve the feerate diagram of the affected cluster(s).
        # Reference: Bitcoin Core txgraph.h - GetMainStagingDiagrams()
        # Pass the MODIFIED fee so diagram comparisons honour prioritisation.
        cluster_ok, cluster_err = self._check_cluster_rbf(
            new_tx, to_evict, new_fee_modified, new_vsize
        )
        if not cluster_ok:
            return False, cluster_err

        # All BIP125 rules satisfied. In dry-run mode stop here without mutating
        # the pool (no eviction, no insertion) — testmempoolaccept only needs the
        # would-accept verdict.
        if test_accept:
            if workspace is not None:
                workspace["fee"] = new_fee
                workspace["vsize"] = new_vsize
            return True, ""

        # All checks passed — evict and add (skip per-removal recount)
        evicted_ids = set(to_evict)
        for txid in to_evict:
            self.remove_transaction(txid, _skip_recount=True, _reason="replaced")

        new_fee_rate = new_fee / new_size if new_size > 0 else 0
        new_txid = new_tx.get_txid()

        # Compute direct parents and ancestors for the replacement tx
        direct_parents: set[bytes] = set()
        for inp in new_tx.inputs:
            if inp.prev_txid in self.transactions:
                direct_parents.add(inp.prev_txid)

        ancestors = self._get_ancestors(new_tx)
        ancestor_size = sum(
            self.transactions[a].size for a in ancestors if a in self.transactions
        )
        entry = MempoolEntry(
            tx=new_tx, fee=new_fee, fee_rate=new_fee_rate,
            size=new_size, time_added=_clock.now(), height_added=height,
            ancestor_count=len(ancestors) + 1,
            ancestor_size=ancestor_size + new_size,
            descendant_size=new_size,
            parents=direct_parents,
            children=set(),
        )
        self.transactions[new_txid] = entry
        try:
            new_wtxid = new_tx.get_wtxid()
        except Exception:
            new_wtxid = new_txid
        entry.wtxid = new_wtxid
        self.wtxid_to_txid[new_wtxid] = new_txid
        self.current_size += new_size
        self._track_core_usage_added(new_tx)
        for inp in new_tx.inputs:
            op_in = (inp.prev_txid, inp.prev_vout)
            self.spent_outputs.add(op_in)
            self.spender_by_outpoint[op_in] = new_txid
        self._insert_sorted_by_fee_rate(new_txid, new_fee_rate)

        # Update parent entries to add this txid as a child
        for parent_txid in direct_parents:
            if parent_txid in self.transactions:
                self.transactions[parent_txid].children.add(new_txid)

        # Update ancestor descendant counts for the new tx's ancestors
        for a_txid in ancestors:
            if a_txid in self.transactions:
                self.transactions[a_txid].descendant_count += 1
                self.transactions[a_txid].descendant_size += new_size

        # Register the replacement with the cluster manager, as the non-RBF
        # insert does.  Size-limit trimming picks its victims from the cluster
        # manager (get_worst_chunk); a replacement missing from it could never
        # be trimmed, so an oversized replacement stayed above the cap.
        self._cluster_manager.add_transaction(new_txid)

        # Single-pass recount for all remaining txs affected by evictions
        for evicted_id in evicted_ids:
            self._update_descendants_after_removal(evicted_id)

        logger.info(
            f"RBF: replaced {len(to_evict)} tx(s) with "
            f"{new_txid.hex()[:16]}... (fee {new_fee}, "
            f"rate {new_fee_rate:.2f} sat/vB)"
        )
        return True, ""

    @property
    def by_fee_rate(self) -> list[bytes]:
        """Txids sorted by fee rate (lowest first), rebuilt lazily when dirty."""
        with self._lock:
            if self._by_fee_rate_dirty:
                txs = self.transactions
                self._by_fee_rate_cache = sorted(txs, key=lambda tid: txs[tid].fee_rate)
                self._by_fee_rate_dirty = False
            return self._by_fee_rate_cache

    @by_fee_rate.setter
    def by_fee_rate(self, value: list[bytes]) -> None:
        with self._lock:
            self._by_fee_rate_cache = list(value)
            self._by_fee_rate_dirty = False

    def is_loaded(self) -> bool:
        """Return True once startup mempool.dat loading has completed."""
        return bool(self._loaded)

    def set_loaded(self, loaded: bool) -> None:
        """Set whether startup mempool.dat loading has completed."""
        self._loaded = bool(loaded)

    def _insert_sorted_by_fee_rate(self, txid: bytes, fee_rate: float):
        # Mark sorted view dirty (O(1)); rebuilt lazily on by_fee_rate read.
        self._by_fee_rate_dirty = True

    def _track_core_usage_added(self, tx: Transaction) -> None:
        """Account for an entry entering the pool (Core addNewTransaction)."""
        self._core_usage += core_entry_usage(tx)
        # txns_randomized.emplace_back: libstdc++ doubles a full vector.
        if self._txns_randomized_size == self._txns_randomized_capacity:
            self._txns_randomized_capacity = max(1, self._txns_randomized_capacity * 2)
        self._txns_randomized_size += 1

    def _track_core_usage_removed(self, tx: Transaction) -> None:
        """Account for an entry leaving the pool (Core removeUnchecked)."""
        self._core_usage -= core_entry_usage(tx)
        if self._txns_randomized_size > 1:
            self._txns_randomized_size -= 1
            if self._txns_randomized_size * 2 < self._txns_randomized_capacity:
                self._txns_randomized_capacity = self._txns_randomized_size  # shrink_to_fit
        else:
            self._txns_randomized_size = 0  # clear() keeps the capacity

    def _dynamic_memory_usage_inner(self) -> int:
        """Unlocked Core CTxMemPool::DynamicMemoryUsage() (txmempool.cpp:778):
        the per-entry figures, the txns_randomized allocation, and the TxGraph
        term of every cluster of more than one transaction."""
        return (self._core_usage
                + core_malloc_usage(CORE_TXNS_RANDOMIZED_ELEM * self._txns_randomized_capacity)
                + self._cluster_usage_term())

    def _cluster_usage_term(self) -> int:
        """Sum of core_cluster_usage_correction over multi-transaction
        clusters, refreshed for the clusters changed since the last call."""
        cm = self._cluster_manager
        if cm.usage_reset:
            cm.usage_reset = False
            cm.usage_dirty.clear()
            self._cluster_usage_corr.clear()
            self._cluster_usage_total = 0
            dirty = [cid for cid, c in cm._clusters.items() if len(c.txids) > 1]
        else:
            dirty, cm.usage_dirty = cm.usage_dirty, set()
        for cid in dirty:
            self._cluster_usage_total -= self._cluster_usage_corr.pop(cid, 0)
            cluster = cm._clusters.get(cid)
            if cluster is not None and len(cluster.txids) > 1:
                corr = core_cluster_usage_correction(
                    len(cluster.txids), self._txgraph_chunk_count(cluster.txids))
                self._cluster_usage_corr[cid] = corr
                self._cluster_usage_total += corr
        return self._cluster_usage_total

    def _txgraph_chunk_count(self, txids: set[bytes]) -> int:
        """Number of chunks Core's TxGraph holds for this cluster, one
        m_main_chunkindex node each (txgraph.cpp GetMainMemoryUsage).

        TxGraph chunks the cluster's optimal linearization of MODIFIED fee
        and sigop-adjusted WEIGHT (txmempool.cpp StageAddition /
        PrioritiseTransaction), the same chunking getmempoolentry reports
        (main_chunk_feerate).  ClusterManager.get_chunks is a greedy
        ancestor-set chunking of base fee and vsize, which can merge chunks
        Core keeps apart, so it does not give Core's count."""
        cluster = {t for t in txids if t in self.transactions}
        if len(cluster) <= 1:
            return len(cluster)
        fee = {t: int(self.transactions[t].fee) + int(self.map_deltas.get(t, 0))
               for t in cluster}
        size = {t: int(self.transactions[t].sigop_adjusted_weight) for t in cluster}
        parents = {t: set(self.transactions[t].parents) & cluster for t in cluster}
        return len(optimal_chunks(cluster, fee, size, parents))

    def dynamic_memory_usage(self) -> int:
        """Core's CTxMemPool::DynamicMemoryUsage(): what -maxmempool bounds
        and what getmempoolinfo reports as ``usage``."""
        with self._lock:
            return self._dynamic_memory_usage_inner()

    def _evict_worst_chunk(self) -> tuple[int, int, float] | None:
        """Remove the lowest-feerate chunk (Core TrimToSize loop body).

        Core sets the rolling minimum to the removed chunk's feerate plus the
        incremental relay feerate, in whole sat/kvB: ``CFeeRate removed{fee,
        vsize}; removed += incremental_relay_feerate; trackPackageRemoved``,
        where the vsize comes from the chunk's sigop-adjusted weight
        (ToFeePerVSize: ceil(weight / 4)) and ``+=`` adds GetFeePerK() values,
        i.e. floor(fee * 1000 / vsize) (policy/feerate.h).

        Returns (txs removed, vbytes freed, removed sat/kvB), or None
        when the pool has no chunk.
        """
        worst = self._cluster_manager.get_worst_chunk()
        if worst is None:
            return None
        chunk, _cluster_id = worst
        members = [t for t in chunk.txids if t in self.transactions]
        fee = sum(int(self.get_modified_fee(self.transactions[t])) for t in members)
        weight = sum(self.transactions[t].sigop_adjusted_weight for t in members)
        vsize = (weight + 3) // 4
        removed_per_kvb = (fee * 1000 // vsize if vsize > 0 else 0) + DEFAULT_INCREMENTAL_RELAY_FEE
        self._track_package_removed(float(removed_per_kvb))

        # Remove children before parents so nothing is orphaned mid-chunk.
        members.sort(key=lambda t: self.transactions[t].descendant_count, reverse=True)
        removed = 0
        for txid in members:
            if txid in self.transactions:
                self._remove_transaction_inner(txid, _reason="evicted")
                removed += 1
        return removed, chunk.total_size, float(removed_per_kvb)

    def _trim_to_size(self, size_limit: int) -> None:
        """Core CTxMemPool::TrimToSize (txmempool.cpp:861): evict whole
        lowest-feerate chunks while DynamicMemoryUsage() exceeds the limit."""
        evicted = 0
        max_removed = 0.0
        while self.transactions and self._dynamic_memory_usage_inner() > size_limit:
            res = self._evict_worst_chunk()
            if res is None or res[0] == 0:
                break
            evicted += res[0]
            max_removed = max(max_removed, res[2])
        if evicted:
            logger.info(
                f"TrimToSize: evicted {evicted} transactions (chunk-based) to "
                f"bring usage to {self._dynamic_memory_usage_inner()} <= {size_limit}; "
                f"rolling min fee bumped to {max_removed:.0f} sat/kvB"
            )

    def _evict_low_fee_txs(self, needed_space: int):
        """Evict lowest-feerate chunks until *needed_space* vbytes
        are freed.  No node path calls this any more (the -maxmempool limit
        is enforced by _trim_to_size, on Core's DynamicMemoryUsage()); it is
        the chunk-eviction entry point tests/test_mempool_eviction.py drives
        directly on hand-injected entries.
        """
        freed = 0
        while self.transactions and freed < needed_space:
            res = self._evict_worst_chunk()
            if res is None or res[0] == 0:
                break
            freed += res[1]

    def clear(self) -> None:
        """Clear all transactions from the mempool."""
        with self._lock:
            count = len(self.transactions)
            self.transactions.clear()
            self.wtxid_to_txid.clear()
            self.spent_outputs.clear()
            self.spender_by_outpoint.clear()
            self._by_fee_rate_cache.clear()
            self._by_fee_rate_dirty = False
            self.unbroadcast_txids.clear()
            self._cluster_manager.rebuild()  # Clear cluster data
            self.current_size = 0
            # txns_randomized.clear() keeps its capacity, as in Core.
            self._core_usage = 0
            self._txns_randomized_size = 0
            logger.info(f"Cleared mempool ({count} transactions removed)")

    # Persistence
    # ──────────────────────────────────────────────────────────────────────────
    # mempool.dat format — Bitcoin Core compatible (kernel/mempool_persist.cpp)
    #
    # Reference: Bitcoin Core src/node/mempool_persist.cpp DumpMempool/LoadMempool.
    #
    # Layout (all little-endian, no padding):
    #   uint64 version              = 1 (no XOR) or 2 (XOR-obfuscated)
    #   if version == 2:
    #       compact_size key_len    = 8
    #       byte[8]    xor_key      (random; first 8 bytes that follow are XORed
    #                                with this key, repeating)
    #   uint64 tx_count
    #   per tx:
    #       CTransaction (TX_WITH_WITNESS — segwit-marker form)
    #       int64  nTime            (seconds since UNIX epoch)
    #       int64  nFeeDelta
    #   compact_size mapDeltas_count
    #     per mapDeltas entry:
    #       byte[32] txid           (Core's Txid, internal byte order)
    #       int64    delta          (CAmount)
    #   compact_size unbroadcast_count
    #     per unbroadcast entry:
    #       byte[32] txid
    #
    # The XOR key is applied byte-wise starting AFTER the obfuscation header
    # (i.e. the version + key bytes are stored in plaintext; everything that
    # follows is XOR-obfuscated).  Position-aware: byte[i_after_header] ^=
    # xor_key[i_after_header % 8].
    # ──────────────────────────────────────────────────────────────────────────

    MEMPOOL_DUMP_VERSION_NO_XOR_KEY = 1
    MEMPOOL_DUMP_VERSION = 2  # default: XOR-obfuscated (Core ≥ v25)

    @staticmethod
    def _write_compact_size(buf: bytearray, n: int) -> None:
        """Append a CompactSize-encoded uint to *buf* (Bitcoin serialize.h)."""
        if n < 253:
            buf.append(n)
        elif n <= 0xFFFF:
            buf.append(253)
            buf.extend(struct.pack("<H", n))
        elif n <= 0xFFFFFFFF:
            buf.append(254)
            buf.extend(struct.pack("<I", n))
        else:
            buf.append(255)
            buf.extend(struct.pack("<Q", n))

    @staticmethod
    def _read_compact_size(data: bytes, offset: int) -> tuple[int, int]:
        """Decode a CompactSize-encoded uint at *offset*; returns (value, new_offset)."""
        if offset >= len(data):
            raise ValueError("Truncated CompactSize")
        first = data[offset]
        offset += 1
        if first < 253:
            return first, offset
        if first == 253:
            if offset + 2 > len(data):
                raise ValueError("Truncated CompactSize<u16>")
            return struct.unpack_from("<H", data, offset)[0], offset + 2
        if first == 254:
            if offset + 4 > len(data):
                raise ValueError("Truncated CompactSize<u32>")
            return struct.unpack_from("<I", data, offset)[0], offset + 4
        if offset + 8 > len(data):
            raise ValueError("Truncated CompactSize<u64>")
        return struct.unpack_from("<Q", data, offset)[0], offset + 8

    @staticmethod
    def _xor_obfuscate(payload: bytearray, key: bytes) -> None:
        """Apply Core's position-aware XOR-obfuscation to *payload* in place.

        Each byte at index ``i`` in the payload is XORed with ``key[i % 8]``,
        matching ``util/obfuscation.h`` Obfuscation::operator() with
        ``key_offset = 0``.  This is symmetric, so the same routine handles
        both serialization and deserialization.
        """
        if not key or all(b == 0 for b in key):
            return
        klen = len(key)
        for i in range(len(payload)):
            payload[i] ^= key[i % klen]

    def dump_to_file(self, filepath: str, *, use_xor: bool = True) -> int:
        """Persist mempool to *filepath* in Bitcoin Core's mempool.dat format.

        ``use_xor=True`` (the default) writes version 2 with a random 8-byte
        XOR-obfuscation key, matching ``persist_v1_dat = false`` in Core.
        ``use_xor=False`` writes version 1 (plaintext); useful for tests.

        Returns the number of transactions written (0 if mempool is empty
        AND no standalone deltas exist, in which case any stale file at
        *filepath* is removed).  Note: when ``map_deltas`` is non-empty even
        if ``transactions`` is empty, the file IS written so deltas persist
        across restart (FIX-76, Core parity).
        """
        # Snapshot entries and map_deltas atomically under _lock so concurrent
        # background load_from_file or relay mutations cannot raise
        # RuntimeError or write a mismatched tx_count header.
        with self._lock:
            entries_snap = list(self.transactions.values())
            map_deltas_remaining = dict(self.map_deltas)

        count = len(entries_snap)
        if count == 0 and not map_deltas_remaining:
            # Remove stale file
            try:
                os.remove(filepath)
            except FileNotFoundError:
                pass
            return 0

        # Build the obfuscated payload first; the version + xor-key header
        # is written in plaintext after the payload is XORed.
        #
        # FIX-76 (W120 brief-error closure for FIX-72): mapDeltas is now
        # persisted across restart, matching Core
        # (node/mempool_persist.cpp:101+166-203).  In-mempool entries write
        # their delta in the per-tx nFeeDelta field.  Remaining standalone
        # deltas (for txids NOT currently in the mempool) ride along in the
        # mapDeltas tail block, exactly as Core does (deltas erased from the
        # working set after the per-tx loop, see line 200 in
        # mempool_persist.cpp).
        body = bytearray()
        body.extend(struct.pack("<Q", count))  # uint64 mempool_transactions_to_write
        for entry in entries_snap:
            raw = entry.tx.serialize_with_witness()
            body.extend(raw)
            body.extend(struct.pack("<q", int(entry.time_added)))  # int64 nTime
            # nFeeDelta for in-mempool entry — pulled from map_deltas.
            txid = entry.tx.get_txid()
            n_fee_delta = int(map_deltas_remaining.pop(txid, 0))
            body.extend(struct.pack("<q", n_fee_delta))  # int64 nFeeDelta
        # mapDeltas tail — standalone deltas for txids NOT in mempool entries.
        # Core layout: compact_size count, then per entry: byte[32] txid + int64.
        self._write_compact_size(body, len(map_deltas_remaining))
        for txid, delta in map_deltas_remaining.items():
            if len(txid) != 32:
                # Defensive: skip malformed entries rather than corrupt the file.
                continue
            body.extend(txid)
            body.extend(struct.pack("<q", int(delta)))
        # unbroadcast_txids — empty (we don't track unbroadcast set yet)
        self._write_compact_size(body, 0)

        if use_xor:
            xor_key = os.urandom(8)
            self._xor_obfuscate(body, xor_key)
            version = self.MEMPOOL_DUMP_VERSION
        else:
            xor_key = b""
            version = self.MEMPOOL_DUMP_VERSION_NO_XOR_KEY

        tmp = filepath + ".new"  # match Core's ".new" temp name
        try:
            with open(tmp, "wb") as f:
                f.write(struct.pack("<Q", version))
                if use_xor:
                    # compact_size(8) prefix + 8-byte key (Vec<byte>)
                    header = bytearray()
                    self._write_compact_size(header, len(xor_key))
                    header.extend(xor_key)
                    f.write(bytes(header))
                f.write(bytes(body))
            os.replace(tmp, filepath)
            logger.info(
                f"Saved {count} mempool transactions to {filepath} "
                f"(format=v{version})"
            )
            return count
        except Exception as e:
            logger.warning(f"Failed to dump mempool: {e}")
            try:
                os.remove(tmp)
            except FileNotFoundError:
                pass
            return 0

    def _load_legacy_format(
        self,
        raw: bytes,
        height: int,
        *,
        cancel_event: threading.Event | None = None,
        height_provider=None,
        yield_every: int = 0,
        yield_sleep: float = 0.0,
    ) -> tuple[int, int, bool]:
        """Best-effort load from the pre-Core ``v1 byte`` dump format.

        Returns ``(loaded, skipped, cancelled)``.  Old format:
            uint8 version=1, uint32 count, repeat[uint32 raw_len, raw,
            int64 fee, double time_added].
        """
        from ouroboros.p2p_messages import TxMessage

        loaded = 0
        skipped = 0
        offset = 0
        if len(raw) < 5:
            return 0, 0, False
        # Skip 1-byte version + 4-byte count
        count = struct.unpack_from("<I", raw, 1)[0]
        offset = 5
        cur_height = height
        for idx in range(count):
            if cancel_event is not None and cancel_event.is_set():
                return loaded, skipped, True
            if offset + 4 > len(raw):
                break
            raw_len = struct.unpack_from("<I", raw, offset)[0]
            offset += 4
            if offset + raw_len + 16 > len(raw):
                break
            tx_bytes = raw[offset:offset + raw_len]
            offset += raw_len
            time_added = struct.unpack_from("<d", raw, offset + 8)[0]
            offset += 16
            try:
                tx = TxMessage.from_payload(tx_bytes).transaction
            except Exception:
                skipped += 1
                continue
            if height_provider is not None and (idx == 0 or (idx & 31) == 0):
                try:
                    cur_height = int(height_provider())
                except Exception:
                    pass
            ok, _err = self.add_transaction(tx, cur_height)
            if ok:
                txid = tx.get_txid()
                with self._lock:
                    entry = self.transactions.get(txid)
                    if entry is not None:
                        entry.time_added = time_added
                loaded += 1
            else:
                skipped += 1
            if yield_every > 0 and (idx + 1) % yield_every == 0:
                time.sleep(yield_sleep)
        return loaded, skipped, False

    def load_from_file(
        self,
        filepath: str,
        height: int,
        *,
        cancel_event: threading.Event | None = None,
        height_provider=None,
        yield_every: int = 0,
        yield_sleep: float = 0.0,
    ) -> int:
        """Reload mempool from a Bitcoin Core compatible ``mempool.dat``.

        Each transaction is re-validated before being accepted (UTXOs may
        have changed since the dump was written).  Transactions that fail
        validation are silently skipped.

        When invoked asynchronously at startup, callers may pass:
        - ``cancel_event``: cooperative cancellation signal checked before each
          transaction; if triggered mid-load, loading stops promptly and the
          on-disk ``mempool.dat`` is left intact.
        - ``height_provider``: callable returning the current chain tip height
          so transactions loaded concurrently with new tip blocks validate
          against the latest tip.
        - ``yield_every`` / ``yield_sleep``: periodically yield the GIL so RPC
          and P2P tip-block traffic are never starved during large loads.

        The legacy custom format produced by ouroboros < 2026-04-29 is
        auto-detected and converted: txs are re-loaded from the old layout
        and the file is rewritten in Core format on next dump.

        FIX-76: prioritisation deltas (mapDeltas) are restored on load,
        both per-entry (nFeeDelta in tx record) and standalone (tail block
        for txids not currently in the mempool).  Matches Core
        node/mempool_persist.cpp:99-102 + 125-132.

        Returns the number of transactions successfully loaded.
        """
        from ouroboros.p2p_messages import TxMessage

        self._last_load_cancelled = False
        if not os.path.exists(filepath):
            return 0
        if cancel_event is not None and cancel_event.is_set():
            self._last_load_cancelled = True
            return 0

        loaded = 0
        skipped = 0
        cancelled = False
        try:
            with open(filepath, "rb") as f:
                raw = f.read()

            if len(raw) < 8:
                return 0

            # Auto-detect format. Core writes uint64 version in [1, 2].
            # Legacy ouroboros wrote uint8 version=1, so the first 8 bytes
            # interpreted as uint64 LE will almost always exceed 2.
            version = struct.unpack_from("<Q", raw, 0)[0]
            if version not in (
                self.MEMPOOL_DUMP_VERSION_NO_XOR_KEY,
                self.MEMPOOL_DUMP_VERSION,
            ):
                # Fall back to legacy custom format.
                logger.info(
                    f"mempool.dat at {filepath} is in legacy ouroboros "
                    "format; converting on next dump"
                )
                loaded, skipped, cancelled = self._load_legacy_format(
                    raw,
                    height,
                    cancel_event=cancel_event,
                    height_provider=height_provider,
                    yield_every=yield_every,
                    yield_sleep=yield_sleep,
                )
                if cancelled or (cancel_event is not None and cancel_event.is_set()):
                    self._last_load_cancelled = True
                    logger.info(
                        f"Mempool load from {filepath} cancelled after {loaded} txs "
                        "(preserving file)"
                    )
                    return loaded
                logger.info(
                    f"Loaded {loaded} mempool transactions from {filepath}"
                    + (f" ({skipped} skipped)" if skipped else "")
                )
                # Remove old-format file so the next dump writes Core format
                try:
                    os.remove(filepath)
                except FileNotFoundError:
                    pass
                return loaded

            offset = 8
            xor_key = b""
            if version == self.MEMPOOL_DUMP_VERSION:
                # Read xor_key (Vec<byte> = compact_size + bytes)
                key_len, offset = self._read_compact_size(raw, offset)
                if key_len != 8:
                    logger.warning(
                        f"mempool.dat XOR key has unexpected length "
                        f"{key_len}, expected 8"
                    )
                    return 0
                xor_key = raw[offset:offset + key_len]
                offset += key_len

            # XOR-deobfuscate the rest of the file in place
            body = bytearray(raw[offset:])
            self._xor_obfuscate(body, xor_key)
            body = bytes(body)
            offset = 0

            if len(body) < 8:
                return 0
            tx_count = struct.unpack_from("<Q", body, offset)[0]
            offset += 8

            cur_height = height
            for idx in range(tx_count):
                if cancel_event is not None and cancel_event.is_set():
                    cancelled = True
                    break
                # Parse one CTransaction-with-witness from `body[offset:]`.
                # TxMessage.from_payload sets bytes_consumed for us.
                try:
                    tx_msg = TxMessage.from_payload(body[offset:])
                    consumed = getattr(tx_msg, "bytes_consumed", 0)
                except Exception as e:
                    logger.warning(f"Failed to parse tx in mempool.dat: {e}")
                    skipped += 1
                    break
                offset += consumed

                # int64 nTime + int64 nFeeDelta
                if offset + 16 > len(body):
                    break
                n_time = struct.unpack_from("<q", body, offset)[0]
                offset += 8
                n_fee_delta = struct.unpack_from("<q", body, offset)[0]
                offset += 8

                if height_provider is not None and (idx == 0 or (idx & 31) == 0):
                    try:
                        cur_height = int(height_provider())
                    except Exception:
                        pass

                tx = tx_msg.transaction
                ok, _err = self.add_transaction(tx, cur_height)
                if ok:
                    txid = tx.get_txid()
                    with self._lock:
                        entry = self.transactions.get(txid)
                        if entry is not None:
                            entry.time_added = float(n_time)
                    # FIX-76: restore per-tx nFeeDelta into map_deltas (Core
                    # parity: mempool_persist.cpp:99-102 PrioritiseTransaction
                    # for every recovered entry with non-zero delta).
                    if n_fee_delta != 0:
                        self.prioritise_transaction(tx.get_txid(), int(n_fee_delta))
                    loaded += 1
                else:
                    skipped += 1
                    # Even on validation failure, Core honours the on-disk
                    # delta for that txid (so if the tx is later re-broadcast
                    # it picks up its prioritisation).  Mirror that here.
                    if n_fee_delta != 0:
                        self.prioritise_transaction(tx.get_txid(), int(n_fee_delta))

                if yield_every > 0 and (idx + 1) % yield_every == 0:
                    time.sleep(yield_sleep)

            if cancelled or (cancel_event is not None and cancel_event.is_set()):
                self._last_load_cancelled = True
                logger.info(
                    f"Mempool load from {filepath} cancelled after {loaded} txs "
                    "(preserving file)"
                )
                return loaded

            # mapDeltas tail + unbroadcast_txids.
            # FIX-76 (W120 brief-error closure for FIX-72): standalone deltas
            # — i.e. txids in mapDeltas that are NOT in the dumped tx set —
            # are restored.  Matches Core (mempool_persist.cpp:125-132).
            try:
                if offset < len(body):
                    map_count, offset = self._read_compact_size(body, offset)
                    for _ in range(map_count):
                        if offset + 32 + 8 > len(body):
                            break
                        txid_bytes = body[offset:offset + 32]
                        offset += 32
                        delta = struct.unpack_from("<q", body, offset)[0]
                        offset += 8
                        if int(delta) != 0:
                            self.prioritise_transaction(bytes(txid_bytes), int(delta))
                if offset < len(body):
                    ub_count, offset = self._read_compact_size(body, offset)
                    for _ in range(ub_count):
                        if offset + 32 > len(body):
                            break
                        offset += 32
            except Exception as e:
                logger.debug(f"Trailing mempool.dat sections skipped: {e}")

            logger.info(
                f"Loaded {loaded} mempool transactions from {filepath} "
                f"(format=v{version})"
                + (f" ({skipped} skipped)" if skipped else "")
            )
        except Exception as e:
            logger.warning(f"Failed to load mempool from {filepath}: {e}")

        # Remove the file after loading (one-shot) — re-check cancel_event
        # immediately before unlinking so shutdown never races past here.
        if cancel_event is not None and cancel_event.is_set():
            cancelled = True
            self._last_load_cancelled = True
        if not cancelled:
            try:
                os.remove(filepath)
            except FileNotFoundError:
                pass

        return loaded

    def has_transaction(self, txid: bytes) -> bool:
        """
        Check if transaction is in mempool.

        Args:
            txid: Transaction ID to check

        Returns:
            True if transaction is in mempool
        """
        return txid in self.transactions

    def get_transaction_entry(self, txid: bytes) -> MempoolEntry | None:
        """
        Get mempool entry for a transaction.

        Args:
            txid: Transaction ID

        Returns:
            MempoolEntry or None if not found
        """
        return self.transactions.get(txid)

    # --- entryToJSON support (rpc/mempool.cpp) ---

    def add_unbroadcast(self, txid: bytes) -> None:
        """Core AddUnbroadcastTx: only a txid that is in the pool."""
        with self._lock:
            if txid in self.transactions:
                self.unbroadcast_txids.add(txid)

    def remove_unbroadcast(self, txid: bytes) -> None:
        """Core RemoveUnbroadcastTx: a peer fetched it (ProcessGetData)."""
        with self._lock:
            self.unbroadcast_txids.discard(txid)

    def is_unbroadcast(self, txid: bytes) -> bool:
        return txid in self.unbroadcast_txids

    def is_bip125_replaceable(self, txid: bytes) -> bool:
        """entryToJSON "bip125-replaceable": Core IsRBFOptIn (policy/rbf.cpp)
        for a tx in the pool -- it, or any in-pool ancestor, has an input
        with nSequence <= 0xfffffffd.  Signalling only: unlike
        :meth:`is_rbf_opt_in` (replacement policy), TRUC does not count."""
        with self._lock:
            entry = self.transactions.get(txid)
            if entry is None:
                return False
            if self.signals_rbf(entry.tx):
                return True
            for a in self._get_ancestors(entry.tx):
                a_entry = self.transactions.get(a)
                if a_entry is not None and self.signals_rbf(a_entry.tx):
                    return True
            return False

    def main_chunk_feerate(self, txid: bytes) -> tuple[int, int] | None:
        """Core GetMainChunkFeerate: (fee, weight) of the chunk holding
        *txid* in its cluster's optimal linearization.

        TxGraph is fed the MODIFIED fee and the sigop-adjusted WEIGHT
        (txmempool.cpp StageAddition / PrioritiseTransaction), so that is
        what is chunked here.  None when the tx is not in the pool.
        """
        with self._lock:
            if txid not in self.transactions:
                return None
            key = (
                self._mempool_sequence,
                len(self.transactions),
                sum(len(e.children) for e in self.transactions.values()),
                tuple(sorted(self.map_deltas.items())),
            )
            if key != self._chunk_cache_key:
                self._chunk_cache_key = key
                self._chunk_cache = {}
            hit = self._chunk_cache.get(txid)
            if hit is not None:
                return hit
            cluster: set[bytes] = set()
            stack = [txid]
            while stack:
                t = stack.pop()
                if t in cluster or t not in self.transactions:
                    continue
                cluster.add(t)
                e = self.transactions[t]
                stack.extend(e.parents)
                stack.extend(e.children)
            fee = {t: int(self.transactions[t].fee) + int(self.map_deltas.get(t, 0))
                   for t in cluster}
            size = {t: int(self.transactions[t].sigop_adjusted_weight) for t in cluster}
            parents = {t: set(self.transactions[t].parents) & cluster for t in cluster}
            for chunk, f, s in optimal_chunks(cluster, fee, size, parents):
                for t in chunk:
                    self._chunk_cache[t] = (f, s)
            return self._chunk_cache[txid]

    # --- BIP 152 Compact Block Support ---

    def get_transaction_by_wtxid(self, wtxid: bytes) -> Transaction | None:
        """O(1) wtxid → Transaction lookup via the dual index.

        Used by BIP 331 (getpkgtxns) and the cmpctblock path.  Returns None
        if no mempool entry has the given wtxid.
        """
        txid = self.wtxid_to_txid.get(wtxid)
        if txid is None:
            return None
        entry = self.transactions.get(txid)
        return entry.tx if entry is not None else None

    def build_short_txid_map(
        self, siphash_key: bytes
    ) -> dict[int, Transaction]:
        """
        Build a map of short txid -> transaction for compact block reconstruction.

        This is called when we receive a cmpctblock message and need to match
        the 6-byte short txids against our mempool.  Iterates the dual
        ``wtxid_to_txid`` index so the inner loop is a single dict lookup
        per entry — no on-demand wtxid recomputation.

        Args:
            siphash_key: 16-byte SipHash key derived from block header + nonce

        Returns:
            Dict mapping 48-bit short txid -> Transaction.
            If two transactions collide to the same short id, the later one wins
            (Bitcoin Core handles this by nulling the entry on collision).
        """
        from ouroboros.compact_blocks import short_txid

        result: dict[int, Transaction] = {}
        for wtxid, txid in self.wtxid_to_txid.items():
            entry = self.transactions.get(txid)
            if entry is None:
                continue
            sid = short_txid(siphash_key, wtxid)
            # On collision, we could null out the entry like Bitcoin Core,
            # but for simplicity we just overwrite (caller handles missing txs)
            result[sid] = entry.tx
        return result

    def match_compact_block(
        self, short_ids: list[int], siphash_key: bytes
    ) -> tuple[list[Transaction | None], list[int]]:
        """
        Match a list of short txids against the mempool.

        Used during compact block reconstruction to find which transactions
        we already have in our mempool.  Drives the inner loop off the
        ``wtxid_to_txid`` dual index so the wtxid is read directly instead
        of being recomputed from the transaction body.

        Args:
            short_ids: List of 48-bit short txids from the cmpctblock
            siphash_key: 16-byte SipHash key

        Returns:
            (matched_txs, missing_indices) where:
            - matched_txs[i] is the Transaction for short_ids[i], or None if missing
            - missing_indices lists the indices of short_ids we couldn't find
        """
        from ouroboros.compact_blocks import short_txid

        # Snapshot (wtxid, tx) pairs under self._lock so compact-block
        # reconstruction can run off the event loop (asyncio.to_thread) without
        # racing concurrent ATMP mutations on wtxid_to_txid / transactions.
        with self._lock:
            snapshot = [
                (wtxid, entry.tx)
                for wtxid, txid in self.wtxid_to_txid.items()
                if (entry := self.transactions.get(txid)) is not None
            ]

        # Build short_id -> tx via the wtxid snapshot (no per-call wtxid hash).
        wtxid_to_tx: dict[int, Transaction] = {}
        collisions: set[int] = set()

        for wtxid, tx in snapshot:
            sid = short_txid(siphash_key, wtxid)
            if sid in wtxid_to_tx:
                # Collision - mark both as unavailable
                collisions.add(sid)
            else:
                wtxid_to_tx[sid] = tx

        # Remove collisions (like Bitcoin Core's duplicate detection)
        for sid in collisions:
            wtxid_to_tx.pop(sid, None)

        # Match each short id
        matched: list[Transaction | None] = []
        missing: list[int] = []

        for i, sid in enumerate(short_ids):
            tx = wtxid_to_tx.get(sid)
            matched.append(tx)
            if tx is None:
                missing.append(i)

        return matched, missing

    # --- Package Validation / CPFP ---

    @staticmethod
    def is_child_with_parents(txs: list[Transaction]) -> bool:
        """
        Check if the package has child-with-parents topology.

        For a valid child-with-parents package:
        - The package must have at least 2 transactions
        - The last transaction is the "child"
        - All other transactions must be direct parents of the child
          (i.e., the child must spend at least one output from each parent)

        Reference: Bitcoin Core policy/packages.cpp IsChildWithParents()
        """
        if len(txs) < 2:
            return False

        # The child is the last transaction
        child = txs[-1]

        # Collect all txids that the child spends from
        child_parent_txids: set[bytes] = set()
        for inp in child.inputs:
            child_parent_txids.add(inp.prev_txid)

        # Every transaction except the child must be a parent of the child
        for tx in txs[:-1]:
            txid = tx.get_txid()
            if txid not in child_parent_txids:
                return False

        return True

    @staticmethod
    def is_child_with_parents_tree(txs: list[Transaction]) -> bool:
        """
        Check if the package is a child-with-parents tree (no inter-parent deps).

        For a valid child-with-parents tree:
        - Must satisfy is_child_with_parents()
        - Parents cannot depend on each other (no parent spends from another parent)

        Reference: Bitcoin Core policy/packages.cpp IsChildWithParentsTree()
        """
        if not Mempool.is_child_with_parents(txs):
            return False

        # Collect all parent txids (all except the last one)
        parent_txids: set[bytes] = {tx.get_txid() for tx in txs[:-1]}

        # Check that no parent spends from another parent
        for tx in txs[:-1]:
            for inp in tx.inputs:
                if inp.prev_txid in parent_txids:
                    # This parent depends on another parent — not a tree
                    return False

        return True

    # ------------------------------------------------------------------
    # Package acceptance (Core MemPoolAccept::AcceptPackage /
    # AcceptSubPackage / AcceptMultipleTransactionsInternal)
    # ------------------------------------------------------------------

    # Individual failures that package evaluation can still turn around:
    # Core retries a tx "as a package" only when it failed for its feerate
    # (TX_RECONSIDERABLE, CheckFeeRate) or for missing inputs (its parent is
    # an earlier package tx that failed for its feerate).  A 0-fee v3 parent
    # with ephemeral dust is the same case: Core rejects it individually at
    # CheckFeeRate, this node at its "must be submitted in a package" gate.
    _RECONSIDERABLE_REASONS = frozenset({
        "min relay fee not met", "mempool min fee not met", "orphan",
    })

    @classmethod
    def _is_reconsiderable(cls, reason: str) -> bool:
        return (
            reason in cls._RECONSIDERABLE_REASONS
            or reason.startswith("v3 transaction has ephemeral dust")
        )

    @staticmethod
    def _is_script_failure(reason: str) -> bool:
        """A failure of the script checks (Core PolicyScriptChecks), as
        opposed to the PreChecks gates that run before them."""
        return (
            reason.startswith("Invalid signature for input")
            or "script-verify-flag-failed" in reason
        )

    @staticmethod
    def _feerate_per_kvb(fee: int, vsize: int) -> int:
        """Core ``CFeeRate(fee, vsize).GetFeePerK()``: sat/kvB, rounded down."""
        return (fee * 1000) // vsize if vsize > 0 else 0

    @staticmethod
    def _tx_wtxid(tx: Transaction) -> bytes:
        try:
            return tx.get_wtxid()
        except Exception:
            return tx.get_txid()

    @staticmethod
    def package_well_formed_error(txs: list[Transaction]) -> str | None:
        """Core ``IsWellFormedPackage`` (policy/packages.cpp): the reject
        token for a malformed package, or ``None``.  Order matches Core."""
        if len(txs) > MAX_PACKAGE_COUNT:
            return "package-too-many-transactions"
        if len(txs) > 1 and sum(tx.get_weight() for tx in txs) > MAX_PACKAGE_WEIGHT:
            return "package-too-large"
        txids = [tx.get_txid() for tx in txs]
        if len(set(txids)) != len(txids):
            return "package-contains-duplicates"
        later = set(txids)
        for tx in txs:
            later.discard(tx.get_txid())
            if any(inp.prev_txid in later for inp in tx.inputs):
                return "package-not-sorted"
        spent: set[OutPoint] = set()
        for tx in txs:
            for inp in tx.inputs:
                op: OutPoint = (inp.prev_txid, inp.prev_vout)
                if op in spent:
                    return "conflict-in-package"
                spent.add(op)
        return None

    def _package_failure(
        self, tx: Transaction, reason: str, ws: dict | None = None,
    ) -> "PackageTxResult":
        ws = ws or {}
        details = reason
        if reason == "min relay fee not met" and "min_relay_fee" in ws:
            # Core CheckFeeRate debug string: "<fee> < <required fee>".
            details = f"{reason}, {ws['fee']} < {self._min_fee_ceil(ws['vsize'], DEFAULT_MIN_RELAY_TX_FEE)}"
        elif reason == "mempool min fee not met" and "mempool_min_fee" in ws:
            details = f"{reason}, {ws['fee']} < {ws['mempool_min_fee']}"
        elif self._is_script_failure(reason):
            reason, details = self._core_script_failure(tx, reason, ws)
        return PackageTxResult(
            kind="invalid", txid=tx.get_txid(), wtxid=self._tx_wtxid(tx),
            reject_reason=reason, reject_details=details,
            missing_inputs=(reason == "orphan"),
        )

    _SCRIPT_INPUT_PREFIX = "Invalid signature for input "

    def _core_script_failure(
        self, tx: Transaction, reason: str, ws: dict,
    ) -> tuple[str, str]:
        """Core's reject reason and ``TxValidationState::ToString()`` for a
        script failure (validation.cpp PolicyScriptChecks / CheckInputScripts):
        ``mempool-script-verify-flag-failed (<ScriptErrorString>)``, then
        ``, input <n> of <txid> (wtxid <wtxid>), spending <prevtxid>:<vout>``.
        Without a recorded script error, or an input index, the node's own
        reason is kept for both."""
        from ouroboros.script import SCRIPT_ERROR_STRINGS

        text = SCRIPT_ERROR_STRINGS.get(ws.get("script_error") or "")
        if text is None or not reason.startswith(self._SCRIPT_INPUT_PREFIX):
            return reason, reason
        try:
            n = int(reason[len(self._SCRIPT_INPUT_PREFIX):])
            prevout = tx.inputs[n]
        except (ValueError, IndexError):
            return reason, reason
        core_reason = f"mempool-script-verify-flag-failed ({text})"
        details = (
            f"{core_reason}, input {n} of {tx.get_txid()[::-1].hex()} "
            f"(wtxid {self._tx_wtxid(tx)[::-1].hex()}), "
            f"spending {prevout.prev_txid[::-1].hex()}:{prevout.prev_vout}"
        )
        return core_reason, details

    @staticmethod
    def _min_fee_ceil(vsize: int, rate_kvb: int) -> int:
        """Core ``CFeeRate::GetFee`` (rounds up)."""
        return -((-vsize * rate_kvb) // 1000)

    def accept_package(
        self, txs: list[Transaction], height: int, test_accept: bool = False,
    ) -> "PackageAcceptResult":
        """Staged package acceptance (Core ``ProcessNewPackage``).

        *height* is the tip height, as for :meth:`add_transaction`.

        * ``test_accept=True`` -- Core ``AcceptMultipleTransactions`` with
          ``PackageTestAccept`` args (the testmempoolaccept path for more than
          one tx): every tx is checked in order against the chain, the pool
          and the outputs of the earlier package txs, each at its OWN feerate,
          and the first failure ends the evaluation (later txs get no result).
          The pool is not changed.
        * ``test_accept=False`` -- Core ``AcceptPackage`` (submitpackage):
          txs already in the pool are de-duplicated, the rest are first tried
          one at a time (and stay in the pool if they pass), and only those
          that failed for their feerate or for missing inputs are evaluated
          again together at the package feerate.

        Returns one :class:`PackageTxResult` per evaluated tx, keyed by wtxid.
        """
        with self._lock:
            return self._accept_package_inner(txs, height, test_accept)

    def _accept_package_inner(
        self, txs: list[Transaction], height: int, test_accept: bool,
    ) -> "PackageAcceptResult":
        if not txs:
            return PackageAcceptResult(state="policy", message="Empty package")
        malformed = self.package_well_formed_error(txs)
        if malformed is not None:
            return PackageAcceptResult(state="policy", message=malformed)
        if test_accept:
            return self._accept_multiple(txs, height, test_accept=True,
                                         package_feerates=False)
        if len(txs) > 1 and not self.is_child_with_parents(txs):
            return PackageAcceptResult(
                state="policy", message="package-not-child-with-parents")
        if len(txs) > 1 and not self.is_child_with_parents_tree(txs):
            # Parents spending each other.  Core's submitpackage RPC refuses
            # this topology before validation; this path also serves BIP 331
            # pkgtxns, which has no such RPC gate in front of it, so the
            # refusal lives here (the package path before #145 refused it).
            return PackageAcceptResult(
                state="policy", message="package-not-child-with-parents-tree")

        prev_defer = self._defer_orphan_resolution
        self._defer_orphan_resolution = True
        try:
            result = self._submit_package_inner(txs, height)
        finally:
            self._defer_orphan_resolution = prev_defer
        if not prev_defer:
            # Core ProcessPackageResult: accepted package txs leave the
            # orphan pool, then orphans waiting on them are reconsidered --
            # only now, with the package committed or fully rolled back.
            for tx in txs:
                txid = tx.get_txid()
                if txid not in self.transactions:
                    continue
                wtxid = self._tx_wtxid(tx)
                if self.orphan_pool.has_wtxid(wtxid):
                    self.orphan_pool.remove(wtxid)
                self._resolve_orphans(txid, height)
        return result

    def _submit_package_inner(
        self, txs: list[Transaction], height: int,
    ) -> "PackageAcceptResult":
        """Core ``AcceptPackage`` body for a well-formed child-with-parents
        tree; orphan resolution is deferred by the caller."""
        results_final: dict[bytes, PackageTxResult] = {}
        individual_nonfinal: dict[bytes, PackageTxResult] = {}
        quit_early = False
        eval_txs: list[Transaction] = []
        for tx in txs:
            txid = tx.get_txid()
            wtxid = self._tx_wtxid(tx)
            if wtxid in self.wtxid_to_txid and txid in self.transactions:
                # Exact tx already in the pool: reported, not re-validated,
                # and its fee is not counted again (Core MempoolTx).
                entry = self.transactions[txid]
                results_final[wtxid] = PackageTxResult(
                    kind="mempool", txid=txid, wtxid=wtxid,
                    vsize=entry.vsize, fee=int(entry.fee),
                )
            elif txid in self.transactions:
                # Same txid, different witness: swap in the pool's tx (Core
                # MempoolTxDifferentWitness).
                entry = self.transactions[txid]
                results_final[wtxid] = PackageTxResult(
                    kind="different-witness", txid=txid, wtxid=wtxid,
                    other_wtxid=self._tx_wtxid(entry.tx),
                )
            else:
                res = self._accept_single_in_package(tx, height)
                reason = res.reject_reason or ""
                if res.kind == "valid":
                    results_final[wtxid] = res
                elif len(txs) == 1 or not (
                        self._is_reconsiderable(reason)
                        or self._needs_package_rbf(tx, reason)):
                    # A failure package evaluation cannot change (consensus,
                    # standardness, ...).  Keep validating the rest
                    # individually: some may still be valid.
                    quit_early = True
                    individual_nonfinal[wtxid] = res
                else:
                    individual_nonfinal[wtxid] = res
                    eval_txs.append(tx)

        if quit_early:
            multi = PackageAcceptResult(state="tx", message="transaction failed")
        elif not eval_txs:
            multi = PackageAcceptResult(state="valid", message="")
        elif len(eval_txs) == 1:
            res = self._accept_single_in_package(eval_txs[0], height)
            multi = PackageAcceptResult(
                state="valid" if res.kind == "valid" else "tx",
                message="" if res.kind == "valid" else "transaction failed",
                results={res.wtxid: res},
            )
        else:
            multi = self._accept_multiple(eval_txs, height, test_accept=False,
                                          package_feerates=True)

        # Core LimitMempoolSize at the end of AcceptPackage: package txs may be
        # evicted, and are then reported "mempool full".
        self._trim_to_size(self.max_size)

        for tx in txs:
            txid = tx.get_txid()
            wtxid = self._tx_wtxid(tx)
            if wtxid in multi.results:
                res = multi.results[wtxid]
                if res.kind == "valid" and txid not in self.transactions:
                    multi.state, multi.message = "tx", "transaction failed"
                    res = PackageTxResult(
                        kind="invalid", txid=txid, wtxid=wtxid,
                        reject_reason="mempool full", reject_details="mempool full")
                results_final[wtxid] = res
            elif wtxid in results_final:
                if txid not in self.transactions:
                    multi.state, multi.message = "tx", "transaction failed"
                    results_final[wtxid] = PackageTxResult(
                        kind="invalid", txid=txid, wtxid=wtxid,
                        reject_reason="mempool full", reject_details="mempool full")
            elif wtxid in individual_nonfinal:
                results_final[wtxid] = individual_nonfinal[wtxid]
        multi.failed_wtxids = [
            w for w, r in results_final.items()
            if r.kind == "invalid"
            and (w in multi.results or r.reject_reason == "mempool full")]
        multi.results = {self._tx_wtxid(tx): results_final[self._tx_wtxid(tx)]
                         for tx in txs if self._tx_wtxid(tx) in results_final}
        return multi

    def _needs_package_rbf(self, tx: Transaction, reason: str) -> bool:
        """*tx* failed single-tx RBF on its fee against in-pool conflicts.

        Core's PaysForRBF and feerate-diagram failures are
        TX_RECONSIDERABLE (validation.cpp ReplacementChecks): AcceptPackage
        retries such a tx with the rest of the package, where
        AcceptMultipleTransactions runs ``PackageRBFChecks``."""
        if not any((inp.prev_txid, inp.prev_vout) in self.spender_by_outpoint
                   for inp in tx.inputs):
            return False
        return (reason.startswith("insufficient fee")
                or reason.startswith("replacement-failed"))

    def _replacement_candidates(self, tx: Transaction) -> set[bytes]:
        """In-pool spenders of *tx*'s inputs and their descendants: the txs a
        successful single-tx RBF of *tx* removes."""
        out: set[bytes] = set()
        stack = [
            self.spender_by_outpoint[(inp.prev_txid, inp.prev_vout)]
            for inp in tx.inputs
            if (inp.prev_txid, inp.prev_vout) in self.spender_by_outpoint
        ]
        while stack:
            t = stack.pop()
            if t in out or t not in self.transactions:
                continue
            out.add(t)
            stack.extend(self.transactions[t].children)
        return out

    def _accept_single_in_package(
        self, tx: Transaction, height: int,
    ) -> "PackageTxResult":
        """Core ``AcceptSubPackage({tx})``: the normal single-tx accept (which
        inserts on success), minus the orphan pool."""
        txid = tx.get_txid()
        wtxid = self._tx_wtxid(tx)
        candidates = self._replacement_candidates(tx)
        ws: dict = {}
        ok, reason = self._add_transaction_inner(
            tx, height, store_orphan=False, workspace=ws, package_member=True)
        if not ok:
            return self._package_failure(tx, reason, ws)
        entry = self.transactions[txid]
        fee, vsize = int(entry.fee), entry.vsize
        return PackageTxResult(
            kind="valid", txid=txid, wtxid=wtxid, vsize=vsize, fee=fee,
            effective_feerate=self._feerate_per_kvb(fee, vsize),
            effective_includes=[wtxid],
            replaced=sorted(t for t in candidates if t not in self.transactions),
        )

    def _accept_multiple(
        self, txs: list[Transaction], height: int, test_accept: bool,
        package_feerates: bool,
    ) -> "PackageAcceptResult":
        """Core ``AcceptMultipleTransactionsInternal``.

        Every tx is validated in order with the outputs of the earlier ones
        as a coin overlay (``PackageAddTransaction``) and nothing inserted;
        the first failure ends the evaluation.  Then the package-wide checks:
        TRUC, the package feerate (when *package_feerates*), and ephemeral
        dust spends.  Unless *test_accept*, the txs are then inserted in
        order; an insert that fails (a limit only visible once the parents
        are in the pool) undoes the earlier inserts.
        """
        results: dict[bytes, PackageTxResult] = {}
        package_coins: dict = {}
        workspaces: list[dict] = []
        # Core runs PreChecks for every tx first and the script checks only
        # afterwards.  This node validates each tx in one pass, so a script
        # failure is held while the later txs are still checked: a later
        # non-script failure is what Core reports instead.
        script_failure: tuple[int, PackageTxResult] | None = None
        for i, tx in enumerate(txs):
            ws: dict = {}
            ok, reason = self._add_transaction_inner(
                tx, height, test_accept=True, store_orphan=False,
                package_coins=package_coins, package_feerate=package_feerates,
                workspace=ws, allow_replacement=not test_accept,
            )
            if not ok and not (script_failure is None
                               and self._is_script_failure(reason)):
                res = self._package_failure(tx, reason, ws)
                return PackageAcceptResult(
                    state="tx", message="transaction failed",
                    results={res.wtxid: res})
            if not ok:
                script_failure = (i, self._package_failure(tx, reason, ws))
            workspaces.append(ws)
            txid = tx.get_txid()
            for vout, out in enumerate(tx.outputs):
                package_coins[(txid, vout)] = {
                    'txid': txid, 'vout': vout, 'value': out.value,
                    'script_pubkey': out.script_pubkey,
                    'height': height + 1, 'is_coinbase': False,
                }
        if script_failure is not None:
            # Core PolicyScriptChecks loop: in a test accept the txs before
            # the failing one have already been given their result.
            fail_at, failed = script_failure
            if test_accept:
                for tx, ws in zip(txs[:fail_at], workspaces[:fail_at], strict=True):
                    w = self._tx_wtxid(tx)
                    results[w] = PackageTxResult(
                        kind="valid", txid=tx.get_txid(), wtxid=w,
                        vsize=ws["vsize"], fee=ws["fee"],
                        effective_feerate=self._feerate_per_kvb(ws["fee"], ws["vsize"]),
                        effective_includes=[w],
                    )
            results[failed.wtxid] = failed
            return PackageAcceptResult(
                state="tx", message="transaction failed", results=results)

        truc_ok, truc_err = self._check_package_truc_policy(txs)
        if not truc_ok:
            return PackageAcceptResult(
                state="policy", message=f"TRUC-violation, {truc_err}")

        wtxids = [self._tx_wtxid(tx) for tx in txs]
        total_fee = sum(ws["fee"] for ws in workspaces)
        total_vsize = sum(ws["vsize"] for ws in workspaces)
        if package_feerates:
            min_relay = (total_vsize * DEFAULT_MIN_RELAY_TX_FEE) // 1000
            reason = None
            if total_fee < min_relay:
                reason = "min relay fee not met"
                need = self._min_fee_ceil(total_vsize, DEFAULT_MIN_RELAY_TX_FEE)
            else:
                rolling_kvb = self._get_min_fee_inner()
                if rolling_kvb > DEFAULT_MIN_RELAY_TX_FEE:
                    need = (total_vsize * rolling_kvb) // 1000
                    if total_fee < need:
                        reason = "mempool min fee not met"
            if reason is not None:
                last = txs[-1]
                results[wtxids[-1]] = PackageTxResult(
                    kind="invalid", txid=last.get_txid(), wtxid=wtxids[-1],
                    reject_reason=reason,
                    reject_details=f"{reason}, {total_fee} < {need}",
                )
                return PackageAcceptResult(
                    state="tx", message="transaction failed", results=results)

        # Core: "Apply package mempool RBF checks" (PackageRBFChecks) when a
        # member conflicts with the pool, after the package feerate check.
        replaced: set[bytes] = set()
        if any(ws.get("conflicts") for ws in workspaces):
            rbf = self._package_rbf_checks(txs, workspaces)
            if isinstance(rbf, PackageAcceptResult):
                return rbf
            replaced = rbf

        # Ephemeral dust (Core PreCheckEphemeralTx per tx + CheckEphemeralSpends
        # for the package).  Core gates both on require_standard; this node
        # has always enforced them on every package (the previous
        # validate_package did), so they stay unconditional here.
        spent = {(inp.prev_txid, inp.prev_vout) for tx in txs for inp in tx.inputs}
        for tx, ws in zip(txs, workspaces, strict=True):
            dust = _has_ephemeral_dust(tx)
            if not dust:
                continue
            ok, err = _check_ephemeral_dust(tx, ws["fee"])
            if not ok:
                res = PackageTxResult(
                    kind="invalid", txid=tx.get_txid(), wtxid=self._tx_wtxid(tx),
                    reject_reason="dust", reject_details=f"dust, {err}")
                results[res.wtxid] = res
                return PackageAcceptResult(
                    state="tx", message="transaction failed", results=results)
            for dust_vout in dust:
                if (tx.get_txid(), dust_vout) not in spent:
                    child = txs[-1]
                    cw = self._tx_wtxid(child)
                    results[cw] = PackageTxResult(
                        kind="invalid", txid=child.get_txid(), wtxid=cw,
                        reject_reason="missing-ephemeral-spends",
                        reject_details=(
                            "missing-ephemeral-spends, tx "
                            f"{child.get_txid()[::-1].hex()} (wtxid={cw[::-1].hex()}) "
                            "did not spend parent's ephemeral dust"),
                    )
                    return PackageAcceptResult(
                        state="tx", message="unspent-dust", results=results)

        package_rate = self._feerate_per_kvb(total_fee, total_vsize)
        for tx, w, ws in zip(txs, wtxids, workspaces, strict=True):
            results[w] = PackageTxResult(
                kind="valid", txid=tx.get_txid(), wtxid=w,
                vsize=ws["vsize"], fee=ws["fee"],
                effective_feerate=(package_rate if package_feerates
                                   else self._feerate_per_kvb(ws["fee"], ws["vsize"])),
                effective_includes=list(wtxids) if package_feerates else [w],
                replaced=sorted(replaced),
            )
        if test_accept:
            return PackageAcceptResult(state="valid", message="", results=results)

        # Core SubmitPackage applies the changeset: the replaced txs leave
        # the pool before the package txs enter it.
        evicted = self._evict_for_package_rbf(replaced)
        inserted: list[bytes] = []
        for tx in txs:
            ok, reason = self._add_transaction_inner(
                tx, height, store_orphan=False, package_feerate=True)
            if not ok:
                # Undo every insert, and anything that came to depend on one
                # (nothing should: orphan resolution is deferred, but a tx
                # left spending a removed parent would be a dangling spend).
                extra: set[bytes] = set()
                for t in inserted:
                    extra |= self._collect_descendants(t)
                extra.difference_update(inserted)
                for t in [*extra, *reversed(inserted)]:
                    self._remove_transaction_inner(t, _reason="package-rollback")
                self._restore_after_package_rbf(evicted, height)
                if reason == "too-large-cluster":
                    return PackageAcceptResult(state="policy", message=reason)
                res = self._package_failure(tx, reason)
                return PackageAcceptResult(
                    state="tx", message="transaction failed",
                    results={res.wtxid: res})
            inserted.append(tx.get_txid())
        logger.info(
            f"Accepted package of {len(inserted)} txs "
            f"(total fee {total_fee}, package rate {package_rate} sat/kvB)"
        )
        return PackageAcceptResult(state="valid", message="", results=results)

    def _package_rbf_checks(
        self, txs: list[Transaction], workspaces: list[dict],
    ) -> "PackageAcceptResult | set[bytes]":
        """Core ``MemPoolAccept::PackageRBFChecks`` (validation.cpp): the
        txids the package replaces, or the package-level failure.

        Checks, in Core's order: the package is one parent and one child;
        neither has an in-pool parent; the conflicts touch at most 100
        clusters (GetEntriesForConflicts); the package pays for what it
        replaces and for its own relay (PaysForRBF over the package's
        modified fees and vsize, attributed to the child); the package
        feerate is above the parent's own; the new cluster fits the cluster
        limits; and the replacement strictly improves the feerate diagram
        (ImprovesFeerateDiagram).  Messages are Core's
        ``PackageValidationState::ToString()``: reject reason, then
        ``", " + debug`` when there is one."""
        def fail(reason: str, debug: str = "") -> PackageAcceptResult:
            return PackageAcceptResult(
                state="policy", message=f"{reason}, {debug}" if debug else reason)

        if len(txs) != 2 or not self.is_child_with_parents(txs):
            return fail("package RBF failed: package must be 1-parent-1-child")
        for tx in txs:
            if any(inp.prev_txid in self.transactions for inp in tx.inputs):
                return fail("package RBF failed: new transaction cannot have "
                            "mempool ancestors")

        direct: set[bytes] = set()
        for ws in workspaces:
            direct |= ws.get("conflicts") or set()
        child = txs[1]
        cluster_ids = set()
        for c in direct:
            cid = self._cluster_manager.get_cluster_id(c)
            cluster_ids.add(cid if cid is not None else c)
        if len(cluster_ids) > self.MAX_REPLACEMENT_EVICTIONS:
            return fail("package RBF failed: too many potential replacements",
                        f"rejecting replacement {child.get_txid()[::-1].hex()}; "
                        f"too many conflicting clusters ({len(cluster_ids)} > "
                        f"{self.MAX_REPLACEMENT_EVICTIONS})")
        all_conflicts: set[bytes] = set()
        for c in direct:
            all_conflicts |= self._collect_descendants(c)
        all_conflicts &= set(self.transactions)

        mod_fees = [ws["fee"] + int(self.map_deltas.get(tx.get_txid(), 0))
                    for tx, ws in zip(txs, workspaces, strict=True)]
        vsizes = [ws["vsize"] for ws in workspaces]
        total_fee, total_vsize = sum(mod_fees), sum(vsizes)
        conflicting_fees = sum(self.get_modified_fee(t) for t in all_conflicts)
        err = pays_for_rbf(conflicting_fees, total_fee, total_vsize,
                           self.INCREMENTAL_RELAY_FEE, child.get_txid())
        if err is not None:
            return fail("package RBF failed: insufficient anti-DoS fees", err)

        # CFeeRate in v31 holds the exact fee/vsize fraction and compares it
        # with FeeRateCompare (policy/feerate.h), so compare cross-products;
        # the rounded-down sat/kvB values are only for the ToString() text.
        parent_rate = self._feerate_per_kvb(mod_fees[0], vsizes[0])
        package_rate = self._feerate_per_kvb(total_fee, total_vsize)
        if total_fee * vsizes[0] <= mod_fees[0] * total_vsize:
            return fail("package RBF failed: package feerate is less than or "
                        "equal to parent feerate",
                        f"package feerate {_core_feerate_str(package_rate)} <= "
                        f"parent feerate is {_core_feerate_str(parent_rate)}")

        # CheckMemPoolPolicyLimits on the staged changeset.  With no in-pool
        # parents (checked above) and nothing in the pool spending a package
        # tx, the new cluster is the two package txs alone.
        new_weight = sum(
            get_sigops_adjusted_weight(tx.get_weight(), ws.get("sigop_cost", 0),
                                       DEFAULT_BYTES_PER_SIGOP)
            for tx, ws in zip(txs, workspaces, strict=True))
        if len(txs) > MAX_CLUSTER_COUNT or new_weight > MAX_CLUSTER_SIZE_WEIGHT:
            return fail(CLUSTER_REJECT_TOKEN)

        # ImprovesFeerateDiagram: the chunks of every cluster the conflicts
        # are in, before, against the same clusters without the conflicts
        # plus the package, after.
        affected: set[bytes] = set()
        for t in all_conflicts:
            cid = self._cluster_manager.get_cluster_id(t)
            cluster = self._cluster_manager._clusters.get(cid) if cid is not None else None
            affected |= set(cluster.txids) if cluster is not None else {t}
        affected &= set(self.transactions)
        old_chunks = self._fee_vsize_chunks(affected)
        new_chunks = self._fee_vsize_chunks(affected - all_conflicts)
        if mod_fees[1] * vsizes[0] > mod_fees[0] * vsizes[1]:
            new_chunks.append((total_fee, total_vsize))      # child pays for parent
        else:
            new_chunks += [(mod_fees[0], vsizes[0]), (mod_fees[1], vsizes[1])]
        if not improves_feerate_diagram(old_chunks, new_chunks):
            return fail("package RBF failed: insufficient feerate: does not "
                        "improve feerate diagram")
        return all_conflicts

    def _fee_vsize_chunks(self, txids: set[bytes]) -> list[tuple[int, int]]:
        """Chunks of the pool txs *txids*, as ``(modified fee, vsize)``, from
        the node's cluster linearization."""
        if not txids:
            return []
        _, chunks = ClusterLinearizer(self.transactions).linearize(set(txids))
        return [(sum(self.get_modified_fee(t) for t in c.txids),
                 sum(self.transactions[t].vsize for t in c.txids))
                for c in chunks]

    def _evict_for_package_rbf(self, replaced: set[bytes]) -> list[Transaction]:
        """Remove the txs a package RBF replaces; returns them parents first
        so a failed submit can put them back."""
        if not replaced:
            return []
        evicted = sorted((self.transactions[t] for t in replaced if t in self.transactions),
                         key=lambda e: e.ancestor_count)
        for e in evicted:
            self._remove_transaction_inner(e.tx.get_txid(), _skip_recount=True,
                                           _reason="replaced")
        for e in evicted:
            self._update_descendants_after_removal(e.tx.get_txid())
        return [e.tx for e in evicted]

    def _restore_after_package_rbf(self, evicted: list[Transaction], height: int) -> None:
        """Put back the txs a package RBF evicted when the package itself
        could not be inserted (Core applies its changeset atomically, so the
        conflicts are never lost there)."""
        for tx in evicted:
            ok, reason = self._add_transaction_inner(
                tx, height, store_orphan=False, bypass_limits=True,
                package_member=True)
            if not ok:
                logger.warning(
                    f"package RBF rollback could not restore "
                    f"{tx.get_txid()[::-1].hex()}: {reason}")

    def validate_package(
        self, txs: list[Transaction], height: int
    ) -> tuple[bool, str]:
        """Submit a package and collapse the result to ``(ok, message)``.

        Thin wrapper over :meth:`accept_package` (``test_accept=False``) for
        callers that only need a verdict (BIP 331 ``pkgtxns``).  *height* is
        the tip height.  ``ok`` is True when every package tx is in the pool
        afterwards; the message is the package message, followed by the first
        per-tx error.
        """
        res = self.accept_package(txs, height)
        if res.state == "valid":
            return True, ""
        # The failure that decided the package first, then any other.
        decisive = [res.results[w] for w in res.failed_wtxids if w in res.results]
        for r in [*decisive, *res.results.values()]:
            if r.kind == "invalid":
                return False, f"{res.message}: {r.reject_details or r.reject_reason}"
        return False, res.message
