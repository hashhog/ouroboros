"""
Peer-to-peer networking module.

This module implements peer discovery, connection management, and peer scoring
for the Bitcoin P2P network. Includes eclipse attack mitigations:

  - Connection diversification: outbound connections span multiple /16 network groups
  - Anchor connections: persist 2 block-relay-only connections across restarts
  - Feeler connections: periodically probe new addresses to verify them
  - Reserved inbound slots: keep 2 slots for connections from new networks

Reference: Bitcoin Core net.cpp, net_processing.cpp
"""

import asyncio
import base64
import copy
import gc
import json
import logging
import os
import random
import socket
import struct
import time
from collections import OrderedDict, defaultdict, deque
from dataclasses import dataclass, field

from ouroboros.addrman import NET_IPV4, NET_IPV6, AddressManager, get_network_group
from ouroboros.localaddr import (
    LOCAL_ADDR_CHECK_INTERVAL,
    LocalAddrTable,
    build_self_announcement,
    is_routable_ip,
    local_addr_for_peer,
    next_local_addr_delay,
    normalize_ip,
)
from ouroboros.banman import (
    BanManager,
    ban_key,
)
from ouroboros.minisketch import (
    Minisketch,
    ReconciliationSet,
    estimate_sketch_capacity,
)
from ouroboros.p2p_messages import (
    INV_TYPE_TX,
    MSG_WTX,
    NODE_NETWORK,
    NODE_WITNESS,
    MAX_ADDR_TO_SEND,
    AddrCountExceeded,
    AddrMessage,
    AddrV2Message,
    BlockTxnMessage,
    GetAddrMessage,
    GetBlockTxnMessage,
    GetPkgTxnsMessage,
    InvMessage,
    NetworkMessage,
    PkgTxnsMessage,
    ReconcilDiffMessage,
    ReqTxRcnclMessage,
    SendCmpctMessage,
    SendPackagesMessage,
    SendTxRcnclMessage,
    SketchMessage,
    get_magic,
)
from ouroboros.peer import Peer, is_local_addr, is_onion_host
from ouroboros.tor import (
    I2PSession,
    TorController,
    i2p_destination_to_address,
    is_i2p_host,
)

logger = logging.getLogger(__name__)


# BIP 133 Fee Filter constants (Bitcoin Core net_processing.cpp)
# Average delay between feefilter broadcasts
AVG_FEEFILTER_BROADCAST_INTERVAL = 600.0  # 10 minutes
# Maximum delay after significant change
MAX_FEEFILTER_CHANGE_DELAY = 300.0  # 5 minutes
# Fee filter spacing for bucketing (1.1x between buckets)
FEE_FILTER_SPACING = 1.1
# Maximum fee rate for filter
MAX_FILTER_FEERATE = 1e7
# Minimum relay fee rate (sat/kvB)
# Floor for the BIP-133 feefilter we advertise, in sat/kvB. MUST match what the
# mempool actually enforces: mempool.DEFAULT_MIN_RELAY_TX_FEE = 100
# (Core policy/policy.h:70, lowered from the historical 1000). Core builds the
# advertisement the same way we do — max(rounded mempool min fee,
# min_relay_feerate) — from the SAME symbol the mempool reads
# (net_processing.cpp:5550/5565-5567).
#
# This was 1000, i.e. 10x the value our own mempool applies, so under BIP-133
# peers withheld transactions we would happily have accepted. Kept as a literal
# rather than importing mempool.py to avoid a p2p<->mempool import cycle; keep
# the two in step.
MIN_RELAY_FEE_RATE = 100


# BIP 324 v2 fall-back TTL.  An address that fails the v2 ElligatorSwift
# handshake is recorded with the current unix timestamp; subsequent
# outbound connections to the same address within this window dial v1
# directly instead of probing v2 again.  24 h matches Bitcoin Core's
# typical behaviour of remembering v1-only peers across the dialer's
# lifetime; we use a TTL so eventual v2-upgraded peers are re-probed.
V2_FALLBACK_TTL = 86400.0  # seconds


class FeeFilterRounder:
    """Quantize fee rates for privacy before broadcasting.

    Creates discrete fee buckets spaced at 1.1x intervals and rounds
    incoming fees to these buckets with randomization to prevent
    fee-rate fingerprinting.

    Reference: Bitcoin Core policy/fees/block_policy_estimator.cpp
    """

    def __init__(self, min_incremental_fee: int = MIN_RELAY_FEE_RATE):
        """Initialize fee filter rounder.

        Args:
            min_incremental_fee: Minimum fee rate in sat/kvB
        """
        self._fee_set = self._make_fee_set(min_incremental_fee)

    def _make_fee_set(self, min_incremental_fee: int) -> list:
        """Build the set of fee bucket boundaries.

        Creates buckets from min_fee_limit to MAX_FILTER_FEERATE
        with FEE_FILTER_SPACING (1.1x) between each.
        """
        fee_set = [0]
        min_fee_limit = max(1, min_incremental_fee // 2)
        bucket_boundary = float(min_fee_limit)
        while bucket_boundary <= MAX_FILTER_FEERATE:
            fee_set.append(bucket_boundary)
            bucket_boundary *= FEE_FILTER_SPACING
        return sorted(fee_set)

    def round(self, current_min_fee: int) -> int:
        """Quantize a minimum fee for privacy before broadcast.

        Uses randomization: 2/3 of the time rounds down to the previous
        bucket, 1/3 of the time uses the current or higher bucket.
        This adds noise to prevent fee-rate fingerprinting.

        Args:
            current_min_fee: Current minimum fee rate in sat/kvB

        Returns:
            Rounded fee rate in sat/kvB
        """
        if current_min_fee <= 0:
            return 0

        # Find lower_bound (first element >= current_min_fee)
        idx = 0
        for i, fee in enumerate(self._fee_set):
            if fee >= current_min_fee:
                idx = i
                break
        else:
            # current_min_fee exceeds all buckets
            idx = len(self._fee_set)

        # Randomization: 2/3 chance to round down to previous bucket
        if idx == len(self._fee_set) or (idx > 0 and random.randint(0, 2) != 0):
            idx -= 1

        if idx < 0:
            return 0

        return int(self._fee_set[idx])


# Transaction trickling constants (Bitcoin Core net_processing.cpp)
# Average delay between trickled inventory transmissions
INBOUND_INVENTORY_BROADCAST_INTERVAL = 5.0   # seconds (inbound peers)
OUTBOUND_INVENTORY_BROADCAST_INTERVAL = 2.0  # seconds (outbound peers)

# Maximum rate of inventory items per second (limits low-fee tx floods)
INVENTORY_BROADCAST_PER_SECOND = 14

# Target number of tx inventory items per transmission
INVENTORY_BROADCAST_TARGET = int(
    INVENTORY_BROADCAST_PER_SECOND * INBOUND_INVENTORY_BROADCAST_INTERVAL
)  # 70 items

# Maximum inventory items per transmission
INVENTORY_BROADCAST_MAX = 1000

# Bounded cap on the per-peer "already-known" inv filter.  Bitcoin Core uses
# a CRollingBloomFilter sized for INVENTORY_RELAY_MAX (50 000) entries to
# remember which txids/wtxids it has already announced to or received from
# a given peer; ours is an exact set with FIFO eviction so we keep the same
# 50 000-entry working set without the false-positive bloom mechanics.
#
# Without this cap the set grew unbounded for the peer's lifetime — on
# mainnet at ~5 tx/s sustained that is ~432 000 entries/day/peer × 32 bytes
# + Python set overhead (~110 B/entry effective).  Across 10 peers that is
# ~475 MB/day of net retained RSS, and is the leading suspect behind the
# 2026-05-27 ouroboros wedge (PID 1771536: RSS 58 GB / swap 89 GB / load 99
# after a multi-day run).  See ouroboros task #146.
KNOWN_FILTER_MAX_ENTRIES = 50_000

# In-flight BIP-152 partial-compact-block bounds.
#
# ``PeerManager._partial_cmpct_blocks`` retains a full block's worth of
# deserialized Transaction objects for every cmpctblock whose
# getblocktxn→blocktxn round-trip has not yet completed.  Bitcoin Core's
# analogous ``PartiallyDownloadedBlock`` is PER-PEER state (CNodeState /
# mapBlocksInFlight), torn down by FinalizeNode on disconnect and bounded by
# MAX_BLOCKS_IN_TRANSIT_PER_PEER.  ouroboros's port made it a global
# hash-keyed dict with no owner, no cap and no TTL — the 2026-06-02 OOM
# driver (RSS 93.8 GB after a multi-day at-tip run).  These two constants
# restore the per-peer cap and the never-answered TTL sweep; the
# per-peer-attribution + disconnect cleanup restores the FinalizeNode bound.
#
# MAX_CMPCT_IN_FLIGHT_PER_PEER mirrors Core's MAX_BLOCKS_IN_TRANSIT_PER_PEER
# (net_processing.cpp = 16).  PARTIAL_CMPCT_TTL is well past a normal
# round-trip (Core's getblocktxn round-trips complete in well under a
# second on the at-tip HB path); an entry older than this is treated as a
# never-answered orphan and reclaimed (the existing getdata fallback
# re-fetches the block as a full block if it is still wanted).
MAX_CMPCT_IN_FLIGHT_PER_PEER = 16
PARTIAL_CMPCT_TTL = 60.0  # seconds (GETBLOCKTXN_TIMEOUT)
# Bitcoin Core net_processing.cpp: MAX_HIGH_BANDWIDTH_COMPACT_BLOCK_PEERS = 3.
MAX_HB_COMPACT_PEERS = 3
# Per-peer cap on TrickleQueue pending entries so a peer with a high BIP-133
# feefilter cannot cause unbounded memory growth across unannounced txs.
MAX_TRICKLE_PENDING = 10_000
# TTL for stale failed-dial retry bookkeeping entries swept in maintain_connections.
RETRY_RECORD_TTL = 3600.0

# Bound on ``PeerManager.known_addrs``.  addrman itself is hard-bounded by
# its fixed bucket count, but this parallel "every host:port ever gossiped"
# set has no cap and grows even when addrman dedupes/rejects an address
# (the ``.add()`` calls sit OUTSIDE the ``addrman.add()`` guard).  Capped as
# a FIFO (insertion-ordered dict) so a long-lived node cannot accrete the
# full cardinality of all addresses ever seen (~125 k unique/day on mainnet).
KNOWN_ADDRS_MAX_ENTRIES = 100_000

# INBOUND addr token-bucket rate limiting (Core net_processing.cpp:193-197).
# The per-peer bucket refills at MAX_ADDR_RATE_PER_SECOND tokens/sec, soft-capped
# at MAX_ADDR_PROCESSING_TOKEN_BUCKET; each processed address costs one token and
# addresses are dropped once the bucket runs dry.  Genuine Core constants.
MAX_ADDR_RATE_PER_SECOND = 0.1          # Core MAX_ADDR_RATE_PER_SECOND
MAX_ADDR_PROCESSING_TOKEN_BUCKET = 1000  # Core MAX_ADDR_PROCESSING_TOKEN_BUCKET (= MAX_ADDR_TO_SEND)
# Bound on how long an awaited addr-relay send may block on a target peer's
# writer.drain() before the target is treated as wedged and disconnected. Keeps
# _relay_addr inline-awaited (no unbounded fire-and-forget send Tasks) without
# letting one non-draining peer stall addr processing indefinitely.
ADDR_RELAY_SEND_TIMEOUT = 5.0  # seconds

# Bound on BanManager misbehaviour-score retention.  A score record whose
# last event is older than this is reclaimed by the periodic sweep, and each
# record's ``events`` list is capped to a small ring.  Mirrors the spirit of
# Core's DEFAULT_MISBEHAVING_BANTIME — a long-idle below-threshold misbehaver
# should not retain state forever.
SCORE_RECORD_TTL = 86_400.0      # seconds (24 h) — see banman.SCORE_RECORD_TTL
SCORE_EVENTS_MAX = 20            # cap per-record events ring


@dataclass
class TrickleEntry:
    """Entry in the per-peer trickle queue."""
    txid: bytes               # 32-byte txid
    wtxid: bytes              # 32-byte wtxid (may be same as txid for legacy)
    fee: int = 0              # Transaction fee in satoshis
    vsize: int = 0            # Virtual size in vbytes
    added_time: float = field(default_factory=time.time)

    @property
    def fee_rate_kvb(self) -> int:
        """Fee rate in sat/kvB (sat per 1000 virtual bytes)."""
        if self.vsize <= 0:
            return 0
        return (self.fee * 1000) // self.vsize


class TrickleQueue:
    """Per-peer transaction inventory queue with Poisson-delayed sending.

    Instead of immediately announcing new transactions to all peers, we queue
    INV messages and send them on a randomized schedule. This prevents network
    observers from mapping transactions to their originating IP addresses.

    Bitcoin Core reference: net_processing.cpp
    - INBOUND_INVENTORY_BROADCAST_INTERVAL = 5s
    - OUTBOUND_INVENTORY_BROADCAST_INTERVAL = 2s
    - Uses Poisson distribution via rand_exp_duration()
    - Batches up to INVENTORY_BROADCAST_MAX per message
    - Prefers wtxid for BIP339 peers
    """

    def __init__(self, is_inbound: bool = False, wtxid_relay: bool = False):
        """Initialize trickle queue.

        Args:
            is_inbound: True if this is an inbound peer (uses 5s interval)
            wtxid_relay: True if peer supports BIP339 wtxid relay
        """
        self.is_inbound = is_inbound
        self.wtxid_relay = wtxid_relay

        # Set of wtxids pending announcement (like m_tx_inventory_to_send)
        self.pending_wtxids: set[bytes] = set()

        # Map wtxid -> txid for peers that don't support wtxid relay
        self.wtxid_to_txid: dict[bytes, bytes] = {}

        # Map wtxid -> TrickleEntry for fee information (BIP133 feefilter)
        self.wtxid_to_entry: dict[bytes, TrickleEntry] = {}
        self._max_pending: int = MAX_TRICKLE_PENDING

        # Filter to track already-announced txs (like Core m_tx_inventory_known_filter).
        # Core uses a CRollingBloomFilter; we use an OrderedDict as a bounded
        # FIFO set — same semantics for the duplicate-suppression use case,
        # capped at KNOWN_FILTER_MAX_ENTRIES so a long-lived peer cannot grow
        # the set unbounded (ouroboros #146 memleak root cause: this set was a
        # plain `set[bytes]` and was the dominant source of RSS growth on the
        # mainnet wedge).  Access goes through `known_filter_contains` /
        # `known_filter_add` so the eviction is enforced consistently; legacy
        # readers can still iterate `.known_filter` for diagnostic prints.
        self.known_filter: OrderedDict[bytes, None] = OrderedDict()
        self._known_filter_max = KNOWN_FILTER_MAX_ENTRIES

        # Next scheduled send time
        self.next_send_time: float = 0.0

        # Average interval for Poisson delay
        self.avg_interval = (
            INBOUND_INVENTORY_BROADCAST_INTERVAL if is_inbound
            else OUTBOUND_INVENTORY_BROADCAST_INTERVAL
        )

    def _known_filter_add(self, inv_hash: bytes) -> None:
        """Insert *inv_hash* into the bounded known-filter, evicting the
        oldest entry once the FIFO is full.  Re-inserting an existing entry
        refreshes its position (LRU-on-touch), which keeps the most-recently
        seen txids around the longest — matching the intent of Core's
        rolling bloom filter without the FP rate.
        """
        if inv_hash in self.known_filter:
            self.known_filter.move_to_end(inv_hash)
            return
        if len(self.known_filter) >= self._known_filter_max:
            # FIFO eviction: drop the oldest inserted entry.
            self.known_filter.popitem(last=False)
        self.known_filter[inv_hash] = None

    def add_tx(
        self,
        txid: bytes,
        wtxid: bytes,
        fee: int = 0,
        vsize: int = 0,
    ) -> bool:
        """Queue a transaction for trickled announcement.

        Args:
            txid: 32-byte transaction id
            wtxid: 32-byte witness transaction id
            fee: Transaction fee in satoshis (for BIP133 feefilter)
            vsize: Virtual size in vbytes (for BIP133 feefilter)

        Returns:
            True if added, False if already known/pending
        """
        # Check if already known to this peer
        inv_hash = wtxid if self.wtxid_relay else txid
        if inv_hash in self.known_filter:
            return False

        if wtxid in self.pending_wtxids:
            return False

        # Bound pending queue size (FIFO via dict insertion order) so a peer
        # with a high BIP-133 feefilter cannot grow pending maps unboundedly.
        while len(self.pending_wtxids) >= self._max_pending and self.wtxid_to_entry:
            oldest_wtxid = next(iter(self.wtxid_to_entry))
            self.wtxid_to_entry.pop(oldest_wtxid, None)
            self.wtxid_to_txid.pop(oldest_wtxid, None)
            self.pending_wtxids.discard(oldest_wtxid)

        self.pending_wtxids.add(wtxid)
        self.wtxid_to_txid[wtxid] = txid
        self.wtxid_to_entry[wtxid] = TrickleEntry(
            txid=txid, wtxid=wtxid, fee=fee, vsize=vsize
        )
        return True

    def remove_txids(self, txids: set[bytes]) -> int:
        """Remove confirmed/evicted transactions (by txid) from the pending queue."""
        if not txids or not self.pending_wtxids:
            return 0
        to_drop = [
            wtxid for wtxid, tid in self.wtxid_to_txid.items()
            if tid in txids or wtxid in txids
        ]
        for wtxid in to_drop:
            self.pending_wtxids.discard(wtxid)
            self.wtxid_to_txid.pop(wtxid, None)
            self.wtxid_to_entry.pop(wtxid, None)
        return len(to_drop)

    def mark_known(self, txid: bytes, wtxid: bytes) -> None:
        """Mark a transaction as known to this peer (received from them)."""
        inv_hash = wtxid if self.wtxid_relay else txid
        self._known_filter_add(inv_hash)
        # Remove from pending if queued
        self.pending_wtxids.discard(wtxid)
        self.wtxid_to_txid.pop(wtxid, None)
        self.wtxid_to_entry.pop(wtxid, None)

    def should_send(self, current_time: float) -> bool:
        """Check if it's time to send trickled INVs."""
        return current_time >= self.next_send_time and len(self.pending_wtxids) > 0

    def schedule_next_send(self, current_time: float) -> None:
        """Schedule the next send using Poisson-distributed delay.

        Uses random.expovariate() which produces exponentially distributed
        random values, implementing Poisson process timing.
        """
        # Poisson delay: exponential distribution with rate = 1/avg_interval
        delay = random.expovariate(1.0 / self.avg_interval)
        self.next_send_time = current_time + delay

    def get_invs_to_send(
        self,
        max_count: int = INVENTORY_BROADCAST_MAX,
        feefilter: int = 0,
    ) -> list[tuple[int, bytes]]:
        """Get INV items ready to send and remove them from the queue.

        BIP133: Transactions with fee rate below the peer's feefilter
        are skipped (not announced to that peer).

        Args:
            max_count: Maximum number of items to return
            feefilter: Peer's minimum fee rate in sat/kvB (BIP133)

        Returns:
            List of (inv_type, hash) tuples for InvMessage
        """
        # Adaptively scale the broadcast limit based on queue size
        # (Bitcoin Core: INVENTORY_BROADCAST_TARGET + (size/1000)*5)
        broadcast_max = min(
            INVENTORY_BROADCAST_TARGET + (len(self.pending_wtxids) // 1000) * 5,
            max_count,
        )
        broadcast_max = min(broadcast_max, INVENTORY_BROADCAST_MAX)

        # Randomize order for privacy
        pending_list = list(self.pending_wtxids)
        random.shuffle(pending_list)

        inv_items: list[tuple[int, bytes]] = []
        to_remove: list[bytes] = []

        for wtxid in pending_list[:broadcast_max]:
            txid = self.wtxid_to_txid.get(wtxid, wtxid)
            entry = self.wtxid_to_entry.get(wtxid)

            # BIP133: Skip transactions below peer's feefilter threshold
            # Only filter INV announcements, not responses to GETDATA
            # Only filter if we have valid fee info (vsize > 0)
            if feefilter > 0 and entry is not None and entry.vsize > 0:
                if entry.fee_rate_kvb < feefilter:
                    # Don't announce to this peer, but keep in queue
                    # (may be announced later if feefilter drops)
                    continue

            # Choose INV type based on peer's wtxid relay preference
            if self.wtxid_relay:
                inv_type = MSG_WTX  # BIP339: type 5 (wtxid)
                inv_hash = wtxid
            else:
                inv_type = INV_TYPE_TX  # type 1 (txid)
                inv_hash = txid

            # Skip if already known
            if inv_hash in self.known_filter:
                to_remove.append(wtxid)
                continue

            inv_items.append((inv_type, inv_hash))
            self._known_filter_add(inv_hash)
            to_remove.append(wtxid)

        # Remove sent items from pending set
        for wtxid in to_remove:
            self.pending_wtxids.discard(wtxid)
            self.wtxid_to_txid.pop(wtxid, None)
            self.wtxid_to_entry.pop(wtxid, None)

        return inv_items

    @property
    def pending_count(self) -> int:
        """Number of transactions pending announcement."""
        return len(self.pending_wtxids)

    def clear(self) -> None:
        """Clear all pending announcements."""
        self.pending_wtxids.clear()
        self.wtxid_to_txid.clear()
        self.wtxid_to_entry.clear()


# DNS seeds for mainnet
DNS_SEEDS_MAINNET = [
    "seed.bitcoin.sipa.be",
    "dnsseed.bluematt.me",
    "dnsseed.bitcoin.dashjr.org",
    "seed.bitcoinstats.com",
    "seed.bitcoin.jonasschnelli.ch",
    "seed.btc.petertodd.org",
]

# DNS seeds for testnet3
DNS_SEEDS_TESTNET = [
    "testnet-seed.bitcoin.jonasschnelli.ch",
    "seed.tbtc.petertodd.org",
    "seed.testnet.bitcoin.sprovoost.nl",
    "testnet-seed.bluematt.me",
]

# DNS seeds for testnet4 (BIP-94)
DNS_SEEDS_TESTNET4 = [
    "seed.testnet4.bitcoin.sprovoost.nl",
    "seed.testnet4.wiz.biz",
]

# Hard-coded fixed seeds for mainnet (Core src/chainparamsseeds.h, surfaced via
# CChainParams::FixedSeeds()).  This is the LAST-RESORT fallback dialed only when
# every other peer source has produced nothing — see ``maybe_add_fixed_seeds``.
# It is layered strictly AFTER the normal DNS bootstrap and never replaces or
# bypasses it.  Curated IPv4 :8333 entries only.  Non-mainnet networks
# (testnet/testnet4/signet/regtest) deliberately carry no fixed seeds, mirroring
# Core clearing vFixedSeeds for those chains.
FIXED_SEEDS_MAINNET = [
    "2.121.116.198:8333",
    "3.86.179.235:8333",
    "4.2.51.251:8333",
    "5.2.23.226:8333",
    "12.11.29.34:8333",
    "14.49.142.41:8333",
    "18.27.125.103:8333",
    "23.93.18.82:8333",
    "24.16.202.74:8333",
    "27.83.109.113:8333",
    "31.41.23.249:8333",
    "34.65.45.157:8333",
    "35.78.97.86:8333",
    "37.15.61.236:8333",
    "38.52.3.192:8333",
    "40.160.1.232:8333",
    "44.223.26.178:8333",
    "45.19.130.200:8333",
    "46.126.216.3:8333",
    "47.90.137.13:8333",
    "50.4.123.66:8333",
    "51.154.0.142:8333",
    "52.182.185.242:8333",
    "60.241.1.72:8333",
    "62.34.57.141:8333",
    "63.247.147.166:8333",
    "64.23.97.128:8333",
    "65.94.134.253:8333",
    "66.35.84.14:8333",
    "67.4.139.122:8333",
    "68.61.69.53:8333",
    "69.4.94.226:8333",
    "70.44.20.24:8333",
    "71.56.178.136:8333",
    "72.88.192.74:8333",
    "73.42.33.255:8333",
    "74.48.195.218:8333",
    "75.80.3.4:8333",
    "76.124.35.108:8333",
    "77.38.72.37:8333",
]


MAX_INBOUND = 117  # Bitcoin Core default max inbound connections
# Cap on PeerManager.stop()'s wait for the listening servers to finish
# closing once every peer is disconnected (shutdown must not hang there).
SERVER_CLOSE_TIMEOUT = 5.0
# Core net.h: DEFAULT_MAX_PEER_CONNECTIONS=125, MAX_OUTBOUND_FULL_RELAY=8
# so inbound = 125 - 8 = 117.  Outbound full-relay slots are reserved so an
# inbound flood cannot starve sync (net.cpp nMaxInbound = nMaxConnections -
# nMaxOutbound).
DEFAULT_MAX_OUTBOUND_FULL_RELAY = 8
# Core net.cpp InitBinds: when -bind is omitted, bind IPv4 any (0.0.0.0) and
# IPv6 any (::) with IPV6_V6ONLY=1.  Loopback is a restriction (--bind), not
# the default.
DEFAULT_BIND_HOSTS: tuple[str, ...] = ("0.0.0.0", "::")


def parse_bind_spec(spec: str, default_port: int) -> tuple[str, int]:
    """Parse a Bitcoin Core ``-bind=<addr>[:port]`` spec into ``(host, port)``.

    Accepts ``0.0.0.0``, ``127.0.0.1:8334``, ``::``, ``[::]``, ``[::1]``,
    ``[::]:8333``.  Bare IPv6 without brackets is accepted when it contains
    more than one colon (so ``::1`` is not confused with ``host:port``).
    """
    spec = (spec or "").strip()
    if not spec:
        raise ValueError("empty bind spec")
    if spec.startswith("["):
        end = spec.find("]")
        if end < 0:
            raise ValueError(f"invalid IPv6 bind spec: {spec!r}")
        host = spec[1:end]
        rest = spec[end + 1:]
        if rest.startswith(":") and rest[1:]:
            return host, int(rest[1:])
        return host, default_port
    if spec.count(":") == 1:
        host, port_s = spec.rsplit(":", 1)
        if port_s.isdigit():
            return host, int(port_s)
    return spec, default_port


def _is_ipv6_host(host: str) -> bool:
    return ":" in host.strip("[]")


def _format_sockname(sa) -> str:
    host, port = sa[0], sa[1]
    if ":" in str(host):
        return f"[{host}]:{port}"
    return f"{host}:{port}"

# Bitcoin Core maintains 2 additional outbound connections that relay only
# blocks (no transactions, no addr gossip).  These protect against eclipse
# attacks by increasing the number of independent peers that can announce
# new blocks to us.
MAX_BLOCK_RELAY_ONLY_CONNECTIONS = 2

# Eclipse attack mitigation constants (Bitcoin Core net.h)
MAX_BLOCK_RELAY_ONLY_ANCHORS = 2  # persistent anchor connections across restarts
FEELER_INTERVAL = 120.0  # seconds between feeler connections (2 minutes)
FEELER_SLEEP_WINDOW = 1.0  # jitter window for feeler timing
MAX_FEELER_CONNECTIONS = 1  # only one feeler at a time

# Reserved inbound slots for connections from new /16 groups
# This ensures diverse inbound connections and resists eclipse attacks
RESERVED_INBOUND_SLOTS_FOR_NEW_GROUPS = 2


class PeerManager:
    """Manages peer connections and discovery"""

    def __init__(
        self,
        network: str = "mainnet",
        max_peers: int = 8,
        max_block_relay_only: int = MAX_BLOCK_RELAY_ONLY_CONNECTIONS,
        data_dir: str | None = None,
        transport_version: int = 1,
        listen: bool = True,
        proxy: str | None = None,
        onion: str | None = None,
        i2psam: str | None = None,
        torcontrol: str | None = None,
        torpassword: str | None = None,
        peer_bloom_filters: bool = False,
        node_compact_filters: "bool | Callable[[], bool]" = False,
        node_network_limited: bool = False,
        connect_addrs: "list[tuple[str, int]] | None" = None,
        dns_seed: bool = True,
        max_inbound: int | None = None,
        bind: "list[str] | tuple[str, ...] | None" = None,
        external_ips: "list[tuple[str, int]] | None" = None,
        discover: bool = True,
        is_ibd: "Callable[[], bool] | None" = None,
    ):
        """Initialize peer manager.

        Args (Core-parity peer-pinning, mirrors clearbit peer.zig:7009/7050):
            connect_addrs: when non-empty, ``-connect`` semantics apply — the
                manager dials ONLY these pinned peers and disables DNS-seed
                resolution, addrman/auto-outbound dialing (full-relay +
                block-relay-only + anchor + feeler).  Independent of the older
                peer-rotation behaviour.
            dns_seed: independent ``-dnsseed``/``-nodnsseed`` control.  When
                False, DNS-seed resolution is suppressed even without
                ``-connect`` (mirrors clearbit ``--nodnsseed``).  ``-connect``
                forces this off regardless (Core's implied ``-dnsseed=0``).
            max_inbound: inbound connection cap (Core nMaxInbound).  Default
                ``MAX_INBOUND`` (117).  Independent of ``max_peers`` so an
                inbound flood cannot consume outbound sync slots.
            bind: P2P listen addresses (Core ``-bind``).  Empty/None binds
                ``DEFAULT_BIND_HOSTS`` (0.0.0.0 and ::).  Pass
                ``["127.0.0.1"]`` to restrict to IPv4 loopback.
            external_ips: Core ``-externalip`` as ``[(ip, port)]``; port 0
                means "our P2P listen port" (resolved once listening).
            discover: Core ``-discover`` -- learn our address from outbound
                peers' VERSION addr_recv.
            is_ibd: Core ``IsInitialBlockDownload``; self-advertisement is
                suppressed while it returns True.
        """
        self.network = network
        self.max_peers = max_peers
        self.max_block_relay_only = max_block_relay_only
        self.max_inbound = (
            MAX_INBOUND if max_inbound is None else max(0, int(max_inbound))
        )
        self.transport_version = transport_version
        self._listen_enabled = listen
        if bind:
            self._bind_hosts = [str(b) for b in bind if str(b).strip()]
            self._bind_explicit = True
        else:
            self._bind_hosts = list(DEFAULT_BIND_HOSTS)
            self._bind_explicit = False
        self.proxy = proxy    # global SOCKS5 proxy for all outbound
        self.onion = onion    # SOCKS5 proxy specifically for .onion peers
        self.i2psam = i2psam  # I2P SAM bridge (host:port)
        self.torcontrol = torcontrol  # Tor control port (host:port)
        self.torpassword = torpassword  # Tor control password
        # BIP 111 NODE_BLOOM advertisement (Core parity: -peerbloomfilters,
        # default false).  Forwarded to every Peer constructed here so the
        # version handshakes (inbound + outbound) and BIP-35 MEMPOOL gate
        # see a consistent value.
        self.peer_bloom_filters = peer_bloom_filters
        # BIP 157 NODE_COMPACT_FILTERS advertisement gate (Core parity:
        # ``-blockfilterindex AND BaseIndex::IsSynced``).  FIX-71 / W121
        # BUG-5: accept either a static bool (legacy callers) OR a
        # callable ``() -> bool`` re-evaluated on every handshake.  The
        # node.py constructor passes a closure that consults
        # ``block_filter_index.is_synced(active_chain_tip_height())``
        # so a mid-IBD peer correctly observes the flipped state once
        # the index catches up.
        self.node_compact_filters = node_compact_filters
        # BIP-159 NODE_NETWORK_LIMITED advertisement (Core parity:
        # `IsPruneMode()` gate in init.cpp).  Set when prune mode is on
        # (`prune > 0` in node config).  Forwarded to every Peer so the
        # version handshakes advertise the bit only when we actually
        # serve only the recent ~288-block window.
        self.node_network_limited = node_network_limited

        self.peers: dict[str, Peer] = {}  # addr -> Peer (full-relay outbound)
        self.block_relay_peers: dict[str, Peer] = {}  # addr -> Peer (block-relay-only outbound)
        self.inbound_peers: dict[str, Peer] = {}  # addr -> Peer (inbound)
        # Inbound connections still in their handshake.  Each holds an
        # inbound slot from accept until it is registered in inbound_peers or
        # fails, as Core counts an accepted socket against nMaxInbound at
        # once (CConnman::CreateNodeFromAcceptedSocket).
        self._pending_inbound = 0
        # Parallel "every host:port ever gossiped" set.  Kept as a set so
        # the existing set-difference / membership / discard call sites are
        # untouched, but bounded as a FIFO via the companion insertion-order
        # deque ``_known_addrs_order`` (see ``_add_known_addr``).  Without the
        # cap this grew unbounded toward the cardinality of all addresses
        # ever seen — a slow contributor to the at-tip RSS climb (it grows
        # even when addrman dedupes, because the .add() sites sit outside the
        # addrman.add() guard).
        self.known_addrs: set[str] = set()
        self._known_addrs_order: deque[str] = deque()

        self.ban_manager = BanManager(
            data_dir=data_dir,
            on_ban=self._on_peer_banned,
        )

        # Connection retry tracking (addr -> retry_count)
        self.retry_counts: dict[str, int] = defaultdict(int)
        self.last_retry_time: dict[str, float] = {}

        # BIP 324 v2 fall-back state.  When an outbound v2 handshake
        # fails for an address we record a unix-timestamp here so
        # subsequent connection attempts within ``V2_FALLBACK_TTL``
        # seconds skip the v2 probe and dial directly with v1.  This
        # mirrors Bitcoin Core's m_reconnections queue (net.cpp:1949)
        # except as a TTL cache rather than a one-shot list — ouroboros
        # does not have Core's 1:1 reconnect-pump architecture.
        self._v1_only_addrs: dict[str, float] = {}

        self.running = False
        self._maintenance_task: asyncio.Task | None = None
        self._server: asyncio.AbstractServer | None = None
        self._servers: list[asyncio.AbstractServer] = []
        self._start_height: int = 0

        # Node-global "P2P network active" flag (Core CConnman.fNetworkActive,
        # net.h:1164 / SetNetworkActive net.cpp:3361, default true).  Toggled by
        # the ``setnetworkactive`` RPC and surfaced read-only as
        # ``networkactive`` in getnetworkinfo.  When false we suppress NEW
        # connection establishment ONLY — existing peers are NOT force-dropped
        # (Core's contract): (a) inbound accepts are refused
        # (_handle_inbound_connection), (b) the outbound auto-dial refill and
        # (c) DNS-seed / fixed-seed re-seeding are skipped in
        # maintain_connections.  Not persisted; resets to enabled on restart.
        self.network_active: bool = True

        # Callback for registering handlers on newly accepted inbound peers
        self._on_inbound_peer: asyncio.coroutines | None = None

        # Callback for registering handlers on newly dialed outbound peers.
        # Invoked from every outbound success site (full-relay, block-relay,
        # anchor, feeler, addnode) so the node can wire up tx / getdata /
        # getheaders handlers symmetrically to inbound peers.  Without this
        # hook, post-startup outbound peers silently drop those messages —
        # the node could IBD but could not serve the remote side's queries.
        self._on_outbound_peer: asyncio.coroutines | None = None

        # Address manager for peer gossip
        self.addrman = AddressManager(data_dir=data_dir)

        # Per-peer rate limiting for addr relay (addr -> last relay epoch)
        self._addr_relay_counts: dict[str, int] = defaultdict(int)
        self._addr_relay_day: dict[str, float] = {}

        # BIP 152 compact-block state
        self.compact_block_version: int = 2
        self.cmpct_peers: set[str] = set()
        # High-bandwidth compact-block peers (Core MAX_HIGH_BANDWIDTH_COMPACT_BLOCK_PEERS=3):
        # peers we have sent sendcmpct(announce=True, version=2) to post-IBD.
        self._hb_compact_peers: list[str] = []
        self._mempool = None
        self._on_compact_block = None
        self._database = None  # database for block lookups (getblocktxn)
        # In-flight partial compact blocks:
        #   block_hash -> (addr, CompactBlock, partial_txs, monotonic_ts)
        # where partial_txs is a list with None slots for missing transactions,
        # ``addr`` is the announcing peer (for per-peer attribution + cleanup)
        # and ``monotonic_ts`` is the insertion time (for the TTL sweep).
        # Populated by on_cmpctblock when some txs are absent from mempool;
        # consumed and cleared by on_blocktxn after the round-trip completes.
        #
        # Mirrors Bitcoin Core's PartiallyDownloadedBlock — which is PER-PEER
        # state (CNodeState / mapBlocksInFlight), torn down by FinalizeNode on
        # disconnect and bounded by MAX_BLOCKS_IN_TRANSIT_PER_PEER.  The three
        # Core bounds the original port dropped are restored here:
        #   1. per-peer attribution + drop-on-disconnect (_cleanup_peer_state),
        #   2. per-peer in-flight cap (MAX_CMPCT_IN_FLIGHT_PER_PEER) on insert,
        #   3. TTL sweep of never-answered entries (_sweep_partial_cmpct_blocks,
        #      driven from maintain_connections).
        # Without these the dict leaked a full block of Transaction objects per
        # orphaned cmpctblock round-trip — the 2026-06-02 93.8 GB OOM driver.
        self._partial_cmpct_blocks: dict = {}  # bytes -> (str, CompactBlock, list, float)

        # BIP 330 Erlay reconciliation state.
        # Core-parity default is OFF: Bitcoin Core ships
        # DEFAULT_TXRECONCILIATION_ENABLE{false} (net_processing.h:40) and only
        # constructs its TxReconciliationTracker when the DEBUG_ONLY
        # -txreconciliation arg is passed (net_processing.cpp:2018-2022), so a
        # default Core node never sends sendtxrcncl and silently ignores any
        # inbound sendtxrcncl (net_processing.cpp:3957-3961 — debug log only,
        # no disconnect). Set OUROBOROS_ERLAY=1 to opt back in to the full
        # reconciliation implementation (negotiation + 2s reconciliation loop);
        # every downstream site is conditioned on this attribute.
        self.erlay_enabled: bool = (
            os.environ.get("OUROBOROS_ERLAY", "0") == "1"
        )  # whether we initiate/accept Erlay reconciliation
        self._erlay_peers: dict[str, ReconciliationSet] = {}  # addr -> recon set
        self._erlay_local_salts: dict[str, int] = {}  # addr -> our salt
        self._erlay_pending_recon: dict[str, bool] = {}  # addr -> recon in progress
        # addr -> monotonic time we sent reqtxrcncl (pending rounds only)
        self._erlay_recon_started: dict[str, float] = {}
        self._reconciliation_task: asyncio.Task | None = None
        self._reconciliation_interval: float = 2.0  # seconds between rounds
        # A peer that has not answered our reqtxrcncl within this many
        # seconds is given up on for the round: its pending set is flooded
        # via INV (the BIP 330 fallback) and it becomes eligible again.
        self._reconciliation_timeout: float = 30.0

        # BIP 331 package relay state.
        # ``package_relay_enabled`` is the local advertisement flag — when
        # True we send ``sendpackages`` post-handshake.  ``_package_peers``
        # is the set of addrs that completed the bidirectional handshake
        # (both sides sent sendpackages).
        #
        # Core-parity default is OFF: Bitcoin Core v31.99.0 has no
        # package-relay wire protocol — there is no SENDPACKAGES NetMsgType
        # in protocol.h and net_processing.cpp neither sends nor handles
        # sendpackages, so a default Core node never emits one.  BIP 331 is
        # still an open/draft P2P proposal, not merged to Core's wire.  To
        # keep an out-of-the-box ouroboros node speaking only Core's wire
        # (honest-wire, same spirit as the Erlay default-OFF above), the
        # full BIP 331 implementation stays but is gated behind an opt-in
        # env flag.  Every send/dispatch/handler-registration site is already
        # conditioned on this single attribute, so flipping the default to
        # env-gated OFF disables the send end-to-end.  Set
        # OUROBOROS_PACKAGE_RELAY=1 to opt back in.
        self.package_relay_enabled: bool = (
            os.environ.get("OUROBOROS_PACKAGE_RELAY", "0") == "1"
        )
        self.package_relay_version: int = 1
        self.package_max_count: int = 25       # MAX_PACKAGE_COUNT
        self.package_max_weight: int = 404_000  # MAX_PACKAGE_WEIGHT
        self._package_peers: set[str] = set()

        # Transaction trickling state (privacy-preserving relay)
        # Per-peer trickle queues: addr -> TrickleQueue
        self._trickle_queues: dict[str, TrickleQueue] = {}
        self._trickle_task: asyncio.Task | None = None
        self._trickle_interval: float = 1.0  # check interval in seconds
        # addr -> the in-flight trickle INV send for that peer.  Each send
        # runs as its own task so one slow-reading peer cannot park relay
        # for the rest (Core: SocketSendData is non-blocking, so a peer that
        # reads slowly never holds SendMessages for the other peers).
        self._trickle_send_tasks: dict[str, asyncio.Task] = {}

        # Eclipse attack mitigation state
        # Anchor connections: persistent block-relay-only peers across restarts
        self._anchors: list[str] = []  # list of anchor addresses
        self._anchors_filepath: str | None = None
        if data_dir:
            self._anchors_filepath = os.path.join(data_dir, "anchors.dat")
            self._load_anchors()

        # Feeler connections: probe new addresses periodically
        self._feeler_task: asyncio.Task | None = None
        self._feeler_peer: Peer | None = None
        self._next_feeler_time: float = 0.0

        # ASMap health-check periodic task (FIX-52)
        self._asmap_health_task: asyncio.Task | None = None
        self._asmap_health_interval: int = 3600  # seconds (configurable)

        # Track outbound /16 groups for connection diversification
        self._outbound_netgroups: set[str] = set()

        # Track outbound ASNs for ASN-diversity enforcement (FIX-51).
        # Populated when addrman has an asmap loaded; empty otherwise.
        self._outbound_asns: set[int] = set()

        # Track inbound /16 groups for reserved slot enforcement
        self._inbound_netgroups: dict[str, int] = {}  # group -> count

        # Tor hidden service support
        self._tor_controller: TorController | None = None
        self._tor_onion_address: str | None = None
        self._data_dir = data_dir

        # I2P SAM session
        self._i2p_session: I2PSession | None = None
        self._i2p_address: str | None = None
        self._i2p_accept_task: asyncio.Task | None = None

        # Persistent --connect peers that should be reconnected when lost.
        # Seeded from the constructor (Core/clearbit -connect parity) so the
        # gating decision in start()/maintain_connections() can see the pins
        # BEFORE the auto-discover/auto-fill paths run.  node.py also appends
        # to this list, so we copy rather than alias the caller's list.
        self._connect_addrs: list[tuple[str, int]] = list(connect_addrs or [])

        # Self-address advertisement (Core mapLocalHost / MaybeSendAddr; see
        # ouroboros.localaddr).  -externalip entries are added in start() once
        # the listen port is known.
        self.local_addrs = LocalAddrTable()
        self._external_ips: list[tuple[str, int]] = list(external_ips or [])
        self._discover: bool = bool(discover)
        self._is_ibd_func = is_ibd
        self._local_addr_task: asyncio.Task | None = None
        # getaddr response cache, keyed by the local bind of the requesting
        # inbound connection: key -> [addresses, expiry_unix_time].  Core
        # ``CConnman::m_addr_response_caches`` (net.cpp:3702-3737).
        self._addr_response_caches: dict = {}

        # -connect mode: a non-empty pin list disables DNS-seed resolution
        # and all addrman/auto-outbound dialing.  Latched once at construction
        # (the pins are fixed for the node's lifetime).  Mirrors clearbit
        # peer.zig:7009 (connect branch skips dnsSeeds) + :7050 (outbound-fill
        # gated on connect_address == null).
        self._connect_only: bool = bool(self._connect_addrs)

        # -dnsseed / -nodnsseed.  -connect implies -dnsseed=0 (Core init.cpp);
        # otherwise honour the independent flag.
        self._dns_seed_enabled: bool = bool(dns_seed) and not self._connect_only

        # Fixed-seed last-resort fallback (Core net.cpp:2607-2643
        # ThreadOpenConnections fixed-seed trigger).  One-shot: once we have
        # injected the curated IPv4 seeds we never re-inject (Core's
        # ``add_fixed_seeds = false`` latch).  ``_start_ts`` anchors the 60 s
        # grace window that gives DNS / addnode / seednode a chance to populate
        # the address pool first; it is set at the top of ``start()``.
        self._fixed_seeds_added: bool = False
        self._start_ts: float = 0.0

    async def start(self, start_height: int = 0, p2p_port: int = 0):
        """
        Start peer manager.

        Args:
            start_height: Our blockchain height for version messages
            p2p_port: Port to listen on for inbound connections (0 = ephemeral)
        """
        if self.running:
            logger.warning("PeerManager already running")
            return

        self.running = True
        self._start_height = start_height
        # Anchor the fixed-seed grace window (Core: ``start`` in
        # ThreadOpenConnections — fixed seeds fire once GetTime() > start + 1min
        # if addrman is still empty).
        self._start_ts = time.time()
        logger.info(f"Starting PeerManager for {self.network} (max_peers={self.max_peers})")

        # Start listening for inbound connections.  Port 0 is an OS-assigned
        # ephemeral port (tests; Core-style "any free port"), not "don't
        # listen" — ``--nolisten`` is the flag that skips this.  Dual-stack
        # default is 0.0.0.0 + ::; ``bind`` restricts it.
        if self._listen_enabled:
            await self._start_listening(p2p_port)
            listen_port = self.listen_port if self.listen_port is not None else p2p_port

            # Start Tor hidden service for inbound .onion connections
            if self.torcontrol and listen_port:
                await self._start_tor_hidden_service(listen_port)

            # Start I2P SAM session for inbound/outbound I2P connections
            if self.i2psam and listen_port:
                await self._start_i2p_session(listen_port)

            # -externalip: bare IPs take the REAL listen port (Core AddLocal
            # with GetListenPort()), never a chain default.
            self._add_external_ips()

        if self._connect_only:
            # Core/clearbit -connect: dial ONLY the pinned peers.  No DNS
            # seeding, no anchors, no addrman-driven auto-outbound fill, no
            # block-relay-only or feeler dialing (clearbit peer.zig:7009 takes
            # the dedicated connect branch that skips dnsSeeds(); :7050 gates
            # maintainOutbound() on connect_address == null).  The pinned
            # peers stay reconnected via the _connect_addrs loop in
            # maintain_connections().
            logger.info(
                "-connect mode: pinning to %d peer(s); DNS seeding + "
                "auto-outbound disabled",
                len(self._connect_addrs),
            )
            for host, port in self._connect_addrs:
                try:
                    logger.info(f"Connecting to pinned peer {host}:{port}")
                    await self.connect_to_node(host, port)
                except Exception as e:
                    logger.warning(
                        f"Failed to connect to pinned peer {host}:{port}: {e}"
                    )
        else:
            # Discover peers from DNS seeds (suppressed when -nodnsseed; the
            # gate lives inside discover_peers()).
            await self.discover_peers()

            # Fixed-seed last-resort fallback: fires THROUGH after DNS, never
            # replacing it.  The immediate-fire case here covers the DNS-off
            # path (-nodnsseed / proxy) where there is nothing to wait for; the
            # 60 s-grace empty-book case is handled in maintain_connections().
            await self.maybe_add_fixed_seeds()

            # Connect to anchor peers first (eclipse protection)
            await self._connect_anchor_peers(start_height)

            # Connect to full-relay outbound peers
            await self.connect_to_peers(start_height)

            # Connect to block-relay-only outbound peers
            await self._connect_block_relay_peers(start_height)

        # Start maintenance task
        self._maintenance_task = asyncio.create_task(
            self.maintain_connections(start_height)
        )

        # Start Erlay reconciliation loop
        if self.erlay_enabled:
            self._reconciliation_task = asyncio.create_task(
                self._reconciliation_loop()
            )

        # Start transaction trickle loop
        self._trickle_task = asyncio.create_task(self._trickle_loop())

        # Self-address re-announcement timer (Core MaybeSendAddr, 24h Poisson
        # per peer).  Also delivers the first announcement to peers whose
        # handshake-time send was suppressed by IBD.
        if self._self_listen_port():
            self._local_addr_task = asyncio.create_task(self._local_addr_loop())

        # Start feeler connection loop (eclipse protection).  Feelers dial
        # addrman-selected addresses, which is exactly the auto-outbound
        # behaviour -connect disables — skip the loop entirely when pinned.
        if not self._connect_only:
            self._feeler_task = asyncio.create_task(self._feeler_loop())

        # Log initial ASMap health and start periodic health-check task (FIX-52)
        if self.addrman.using_asmap():
            hc = self.addrman.asmap_health_check()
            logger.info(
                "[asmap] Loaded: %d addrs, %d mapped, %d unmapped, %d unique ASNs. "
                "Top ASNs: %s",
                hc["total_addrs"],
                hc["mapped"],
                hc["unmapped"],
                hc["unique_asns"],
                hc["top_asns"],
            )
        self._asmap_health_task = asyncio.create_task(self._asmap_health_loop())

    async def stop(self):
        """Stop peer manager and disconnect all peers"""
        if not self.running:
            return

        logger.info("Stopping PeerManager...")
        self.running = False

        # Stop accepting (IPv4 + IPv6).  Do NOT await wait_closed() here: on
        # Python >= 3.12.1 it waits for every accepted connection to close,
        # and the inbound peers are only disconnected further down, so one
        # live inbound peer would hang stop() before _save_anchors() and
        # addrman.save() ran.  The servers are waited on after the peers are
        # gone (see _wait_servers_closed), as Core's CConnman::Stop closes
        # every socket before Shutdown() dumps peers.dat / anchors.dat.
        servers = list(self._servers)
        for server in servers:
            server.close()
        self._servers = []
        self._server = None

        # Cancel maintenance task
        if self._maintenance_task:
            self._maintenance_task.cancel()
            try:
                await self._maintenance_task
            except asyncio.CancelledError:
                pass

        # Cancel reconciliation task
        if self._reconciliation_task:
            self._reconciliation_task.cancel()
            try:
                await self._reconciliation_task
            except asyncio.CancelledError:
                pass

        # Cancel trickle task
        if self._trickle_task:
            self._trickle_task.cancel()
            try:
                await self._trickle_task
            except asyncio.CancelledError:
                pass
        send_tasks = list(self._trickle_send_tasks.values())
        self._trickle_send_tasks.clear()
        for send_task in send_tasks:
            send_task.cancel()
        if send_tasks:
            await asyncio.gather(*send_tasks, return_exceptions=True)

        # Cancel self-address announcement task
        if self._local_addr_task:
            self._local_addr_task.cancel()
            try:
                await self._local_addr_task
            except asyncio.CancelledError:
                pass
            self._local_addr_task = None

        # Cancel feeler task
        if self._feeler_task:
            self._feeler_task.cancel()
            try:
                await self._feeler_task
            except asyncio.CancelledError:
                pass

        # Cancel ASMap health-check task (FIX-52)
        if self._asmap_health_task:
            self._asmap_health_task.cancel()
            try:
                await self._asmap_health_task
            except asyncio.CancelledError:
                pass

        # Disconnect feeler peer if active
        if self._feeler_peer and self._feeler_peer.is_connected():
            await self._feeler_peer.disconnect()
            self._feeler_peer = None

        # Cancel I2P accept task
        if self._i2p_accept_task:
            self._i2p_accept_task.cancel()
            try:
                await self._i2p_accept_task
            except asyncio.CancelledError:
                pass

        # Stop Tor hidden service
        if self._tor_controller:
            await self._tor_controller.remove_hidden_service()
            await self._tor_controller.disconnect()
            self._tor_controller = None
            self._tor_onion_address = None

        # Stop I2P session
        if self._i2p_session:
            await self._i2p_session.disconnect()
            self._i2p_session = None
            self._i2p_address = None

        # Save anchor connections before shutting down
        self._save_anchors()

        # Disconnect all peers (full-relay + block-relay-only + inbound)
        all_peers = (
            list(self.peers.values())
            + list(self.block_relay_peers.values())
            + list(self.inbound_peers.values())
        )
        disconnect_tasks = [peer.disconnect() for peer in all_peers]
        if disconnect_tasks:
            await asyncio.gather(*disconnect_tasks, return_exceptions=True)

        self.peers.clear()
        self.block_relay_peers.clear()
        self.inbound_peers.clear()

        # Persist address manager
        self.addrman.save()

        await self._wait_servers_closed(servers)

        logger.info("PeerManager stopped")

    async def _wait_servers_closed(self, servers, timeout: float = SERVER_CLOSE_TIMEOUT) -> None:
        """Wait, bounded, for closed listening servers to finish closing.

        By now every registered peer has been disconnected.  An accepted
        connection that never registered (still in its handshake) would
        still hold ``wait_closed()`` open, so the remaining client transports
        are force-closed (``Server.close_clients``, Python >= 3.13) and the
        wait is capped at *timeout* so shutdown can never hang here.
        """
        for server in servers:
            close_clients = getattr(server, "close_clients", None)
            if close_clients is not None:
                close_clients()
        for server in servers:
            try:
                await asyncio.wait_for(server.wait_closed(), timeout=timeout)
            except TimeoutError:
                logger.warning(
                    "Listening server did not close within %.1fs; continuing shutdown",
                    timeout,
                )

    def set_network_active(self, state: bool) -> bool:
        """Enable/disable all NEW P2P network activity (Core CConnman::SetNetworkActive).

        Mirrors Bitcoin Core net.cpp:3361: idempotent (logs + early-returns when
        the flag already equals *state*, no notification), otherwise flips the
        atomic flag.  Does NOT disconnect existing/established peers — only
        suppresses establishing new connections (inbound accept, outbound
        auto-dial refill, DNS/fixed-seed re-seeding).  Returns the read-back
        value (``GetNetworkActive()`` equivalent), which absent a race equals
        *state*.  Not persisted; resets to enabled on restart.
        """
        state = bool(state)
        if self.network_active == state:
            logger.info("SetNetworkActive: %s (unchanged)", state)
            return self.network_active
        self.network_active = state
        logger.info("SetNetworkActive: %s", state)
        return self.network_active

    # Inbound eviction logic

    @staticmethod
    def _netgroup(host: str) -> str:
        """Get /16 network group for connection diversity."""
        return get_network_group(host)

    def _select_eviction_candidate(self) -> str | None:
        """Select the worst inbound peer for eviction."""
        # Build candidate list: [(addr, peer), ...]
        candidates = [
            (addr, peer) for addr, peer in self.inbound_peers.items()
            if peer.is_connected()
        ]

        if not candidates:
            return None

        # Step 2 — Protect 4 with lowest latency
        # Peers with latency == 0 haven't been measured yet; sort them last.
        candidates.sort(
            key=lambda ap: ap[1].latency if ap[1].latency > 0 else float("inf")
        )
        candidates = candidates[4:]  # remove the 4 best-latency peers

        if not candidates:
            return None

        # Step 3 — Protect 4 with highest score (proxy for upload volume)
        candidates.sort(key=lambda ap: ap[1].score, reverse=True)
        candidates = candidates[4:]

        if not candidates:
            return None

        # Step 4 — Protect 4 with most recent block relay activity
        candidates.sort(key=lambda ap: ap[1].last_block_time, reverse=True)
        candidates = candidates[4:]

        if not candidates:
            return None

        # Step 5 — Protect up to 4 from unique /16 netgroups
        seen_groups: set = set()
        protected_netgroup: list = []
        for addr, peer in candidates:
            group = self._netgroup(peer.host)
            if group not in seen_groups and len(protected_netgroup) < 4:
                seen_groups.add(group)
                protected_netgroup.append(addr)
        candidates = [
            (a, p) for a, p in candidates if a not in protected_netgroup
        ]

        if not candidates:
            return None

        # Step 6 — Protect 4 most recently connected
        candidates.sort(key=lambda ap: ap[1].connected_at, reverse=True)
        candidates = candidates[4:]

        if not candidates:
            return None

        # Core SelectNodeToEvict: after every protection, if any remaining
        # candidate is prefer_evict (accepted while discouraged), consider
        # only those.
        if any(getattr(p, "prefer_evict", False) for _a, p in candidates):
            candidates = [
                (a, p) for a, p in candidates
                if getattr(p, "prefer_evict", False)
            ]

        # Step 7 — From remaining, evict the one connected longest
        candidates.sort(key=lambda ap: ap[1].connected_at)
        return candidates[0][0]

    async def _evict_inbound_peer(self) -> bool:
        victim_addr = self._select_eviction_candidate()
        if victim_addr is None:
            return False

        # Pop through the accounting helper: the slot must be free before
        # the caller accepts the new inbound, and disconnect()'s callback
        # will no longer find the entry to release its netgroup.
        victim = self._remove_peer_from_bucket(victim_addr)
        if victim is not None:
            logger.info(f"Evicting inbound peer {victim_addr} to make room")
            await victim.disconnect()
            return True
        return False

    # Inbound connection handling

    def listening_sockets(self) -> list:
        """Sockets currently bound by the P2P listener (IPv4 and/or IPv6)."""
        socks = []
        for srv in self._servers:
            if srv.sockets:
                socks.extend(srv.sockets)
        return socks

    @property
    def listen_port(self) -> int | None:
        socks = self.listening_sockets()
        if not socks:
            return None
        return socks[0].getsockname()[1]

    # ------------------------------------------------------------------
    # Self-address advertisement (Core AddLocal / SeenLocal /
    # GetLocalAddrForPeer / MaybeSendAddr).  Pure logic in
    # ouroboros.localaddr; this is the wiring.
    # ------------------------------------------------------------------

    def _self_listen_port(self) -> int:
        """Core GetListenPort() when fListen, else 0 (not listening)."""
        if not self._listen_enabled:
            return 0
        port = self.listen_port
        return int(port) if port else 0

    def _add_external_ips(self) -> None:
        port = self._self_listen_port()
        if not port:
            if self._external_ips:
                logger.warning("-externalip ignored: not listening")
            return
        for ip, ext_port in self._external_ips:
            use_port = ext_port or port
            if self.local_addrs.add_manual(ip, use_port):
                logger.info(f"AddLocal({ip}:{use_port}, score=4) [-externalip]")
            else:
                logger.warning(f"-externalip {ip} ignored: not a routable address")

    @property
    def local_addresses(self) -> list[dict]:
        """getnetworkinfo.localaddresses: ``[{address, port, score}]``."""
        return [a.to_dict() for a in self.local_addrs.list()]

    def _in_initial_block_download(self) -> bool:
        if self._is_ibd_func is not None:
            try:
                return bool(self._is_ibd_func())
            except Exception as e:
                logger.debug(f"is_ibd callback failed ({e}); assuming IBD")
                return True
        return bool(getattr(self, "_in_ibd", False))

    @staticmethod
    def _ip_netgroup(ip: str) -> str:
        norm = normalize_ip(ip) or ip
        return get_network_group(norm, NET_IPV6 if ":" in norm else NET_IPV4)

    def _note_version_addr_recv(self, peer: Peer) -> None:
        """Discovery from a peer's VERSION addr_recv (Core SeenLocal +
        IsPeerAddrLocalGood).  Outbound peers may create an entry; inbound
        peers only score an existing one.  Both the peer and the reported
        address must be publicly routable.  Stored with OUR listen port."""
        try:
            if not self._discover:
                return
            port = self._self_listen_port()
            if not port or not peer.addr_local:
                return
            seen_ip = peer.addr_local[0]
            if not is_routable_ip(peer.host) or not is_routable_ip(seen_ip):
                return
            self.local_addrs.confirm(
                seen_ip, port, self._ip_netgroup(peer.host),
                create=not peer.inbound,
            )
        except Exception as e:
            logger.debug(f"addr_recv discovery failed for {peer.host}: {e}")

    def _self_adv_relay_peer(self, peer: Peer) -> bool:
        """Core ``peer.m_addr_relay_enabled``: inbound peers and full-relay
        outbound peers only -- never block-relay-only or feeler connections."""
        if peer.inbound:
            return True
        if not peer.relay_txs or peer is self._feeler_peer:
            return False
        return any(p is peer for p in self.peers.values())

    async def _maybe_send_local_addr(self, peer: Peer, now: float | None = None) -> bool:
        """Core MaybeSendAddr self-announcement block.  Returns True when an
        addr/addrv2 carrying our address was sent to ``peer``."""
        try:
            if peer is None or not peer.is_connected():
                return False
            listen_port = self._self_listen_port()
            if not listen_port or not self._self_adv_relay_peer(peer):
                return False
            if self._in_initial_block_download():
                # Timer untouched: the first send happens once out of IBD.
                return False
            mono = time.monotonic() if now is None else now
            if peer.next_local_addr_send and mono < peer.next_local_addr_send:
                return False
            peer.next_local_addr_send = mono + next_local_addr_delay()
            choice = local_addr_for_peer(
                self.local_addrs,
                peer_ip=peer.host,
                peer_inbound=peer.inbound,
                addr_local=peer.addr_local,
                listen_port=listen_port,
                discover=self._discover,
            )
            if choice is None:
                return False
            ip, port = choice
            msg = build_self_announcement(
                ip, port, peer.our_services, int(time.time()),
                addrv2=peer.addrv2, network=self.network,
            )
            await asyncio.wait_for(
                peer.send_message(msg), timeout=ADDR_RELAY_SEND_TIMEOUT
            )
            logger.debug(
                f"Advertising address {ip}:{port} to peer "
                f"{peer.host}:{peer.port} ({msg.command})"
            )
            return True
        except Exception as e:
            logger.debug(f"self-announcement to {getattr(peer, 'host', '?')} failed: {e}")
            return False

    async def _local_addr_loop(self) -> None:
        """Re-announce our address to each peer on its Poisson timer."""
        try:
            while self.running:
                await asyncio.sleep(LOCAL_ADDR_CHECK_INTERVAL)
                for peer in list(self.peers.values()) + list(self.inbound_peers.values()):
                    await self._maybe_send_local_addr(peer)
        except asyncio.CancelledError:
            pass

    async def _bind_one(self, host: str, port: int) -> asyncio.AbstractServer:
        """Bind a single listen socket.  IPv6 sockets get IPV6_V6ONLY=1 so
        they do not steal IPv4 (Core net.cpp BindListenPort)."""
        family = socket.AF_INET6 if _is_ipv6_host(host) else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_STREAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if family == socket.AF_INET6:
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            sock.bind((host.strip("[]"), port))
            sock.setblocking(False)
            return await asyncio.start_server(
                self._handle_inbound_connection,
                sock=sock,
            )
        except Exception:
            sock.close()
            raise

    async def _start_listening(self, port: int):
        """Bind the P2P listener.

        Default (no ``--bind``): 0.0.0.0 and :: on *port* (port 0 = ephemeral).
        An IPv6-any failure is non-fatal when the operator did not ask for it
        (Core InitBinds BF_NONE on ::).  IPv4-any failure is logged; if nothing
        bound we warn and continue as an outbound-only node.
        """
        specs: list[tuple[str, int]] = []
        for raw in self._bind_hosts:
            try:
                specs.append(parse_bind_spec(raw, port))
            except ValueError as e:
                logger.warning(f"Ignoring malformed --bind {raw!r}: {e}")
        if not specs:
            logger.warning("No valid P2P bind addresses; inbound listen disabled")
            return

        bound_port = port
        self._servers = []
        for host, spec_port in specs:
            use_port = spec_port if spec_port else bound_port
            try:
                server = await self._bind_one(host, use_port)
            except OSError as e:
                # Core: failure to bind :: is not fatal unless the operator
                # explicitly passed -bind.
                if host == "::" and not self._bind_explicit:
                    logger.warning(
                        f"Failed to listen on [::]:{use_port}: {e} "
                        "(continuing without IPv6 inbound)"
                    )
                    continue
                logger.warning(f"Failed to listen on {host}:{use_port}: {e}")
                continue
            self._servers.append(server)
            if bound_port == 0:
                socks = server.sockets or []
                if socks:
                    bound_port = socks[0].getsockname()[1]
            addrs = ", ".join(
                _format_sockname(s.getsockname()) for s in (server.sockets or [])
            )
            logger.info(f"Listening for inbound connections on {addrs}")

        self._server = self._servers[0] if self._servers else None
        if not self._servers:
            logger.warning(f"Failed to bind any P2P listen address on port {port}")

    async def _handle_inbound_connection(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ):
        """Callback for each new inbound TCP connection."""
        peername = writer.get_extra_info("peername")
        if not peername:
            writer.close()
            return
        host, port = peername[0], peername[1]
        addr = f"{host}:{port}"

        # Core net.cpp AcceptConnection: a banned address is always dropped.
        if self.ban_manager.is_banned(host) or self.ban_manager.is_banned(addr):
            logger.debug(f"Rejected banned inbound peer {addr}")
            writer.close()
            return

        # A discouraged address is dropped only when inbound is (almost)
        # full (``nInbound + 1 >= m_max_inbound``); otherwise it is accepted
        # and marked prefer_evict, so eviction takes it first.
        discouraged = (self.ban_manager.is_discouraged(host)
                       or self.ban_manager.is_discouraged(addr))
        if discouraged and (
            len(self.inbound_peers) + self._pending_inbound + 1
            >= self.max_inbound
        ):
            logger.debug(f"Rejected discouraged inbound peer {addr}: inbound almost full")
            writer.close()
            return

        # Network-active gate (Core net.cpp:1786): while networking is disabled
        # (`setnetworkactive false`) refuse NEW inbound connections.  Existing
        # peers are untouched — only new establishment is suppressed.
        if not self.network_active:
            logger.debug(f"Rejected inbound peer {addr}: networking inactive")
            writer.close()
            return

        # Eclipse protection: reserved slots for new network groups
        peer_group = self._netgroup(host)
        is_new_group = peer_group not in self._inbound_netgroups

        # Calculate effective limit (reserve slots for new groups)
        effective_limit = self.max_inbound
        if not is_new_group:
            # Not a new group - reduce limit by reserved slots
            effective_limit = max(
                0, self.max_inbound - RESERVED_INBOUND_SLOTS_FOR_NEW_GROUPS
            )

        # Check inbound limit — try to evict the worst peer first.  Pending
        # handshakes count: otherwise any number of sockets can sit in the
        # handshake unseen (audit H1).
        if len(self.inbound_peers) + self._pending_inbound >= effective_limit:
            if not await self._evict_inbound_peer():
                logger.debug(f"Rejected inbound peer {addr}: max inbound reached, no eviction candidate")
                writer.close()
                return

        logger.info(f"New inbound connection from {addr} (netgroup={peer_group})")

        # Inbound peers honour the manager's configured transport_version
        # so that BIP 324 v2 detection runs in accept_inbound.  When the
        # manager is v1-only (transport_version == 1), this short-circuits
        # the peek+classify path and the legacy v1 handshake runs unchanged.
        peer = Peer(host, port, self.network,
                    transport_version=self.transport_version,
                    inbound=True,
                    ban_manager=self.ban_manager,
                    peer_bloom_filters=self.peer_bloom_filters,
                    node_compact_filters=self.node_compact_filters,
                    node_network_limited=self.node_network_limited,
                    on_disconnect=self._handle_peer_disconnected)
        peer.prefer_evict = discouraged
        sockname = writer.get_extra_info("sockname")
        if sockname:
            peer.addr_bind = (str(sockname[0]), int(sockname[1]))
        # Reserve the slot before the first read; give it back however the
        # handshake ends (success moves it into inbound_peers below).
        self._pending_inbound += 1
        try:
            accepted = await peer.accept_inbound(
                reader, writer, self._start_height
            )
        finally:
            self._pending_inbound -= 1
        if accepted:
            self.inbound_peers[addr] = peer
            self._register_compact_handlers(peer, addr)
            self._register_bloom_handlers(peer, addr)
            self._register_addr_handlers(peer, addr)
            self._note_version_addr_recv(peer)
            asyncio.ensure_future(self._maybe_send_local_addr(peer))
            asyncio.ensure_future(self.negotiate_compact_blocks(peer))
            # Negotiate Erlay for inbound peers
            if self.erlay_enabled:
                self._register_erlay_handlers(peer, addr)
                asyncio.ensure_future(self._negotiate_erlay(peer, addr))
            # Negotiate BIP 331 package relay for inbound peers
            if self.package_relay_enabled:
                self._register_package_relay_handlers(peer, addr)
                asyncio.ensure_future(self._negotiate_package_relay(peer))
            # Initialize trickle queue for inbound peer (5s avg delay)
            self._trickle_queues[addr] = TrickleQueue(
                is_inbound=True, wtxid_relay=peer.wtxid_relay
            )

            # Track inbound netgroup for eclipse protection
            self._inbound_netgroups[peer_group] = self._inbound_netgroups.get(peer_group, 0) + 1

            # Notify node so it can register tx/getdata handlers
            if self._on_inbound_peer:
                try:
                    await self._on_inbound_peer(peer)
                except Exception as e:
                    logger.error(f"Error in inbound peer callback: {e}")

            logger.info(
                f"Inbound peer {addr} ready "
                f"({len(self.inbound_peers)} inbound, {len(self._inbound_netgroups)} groups)"
            )

    def set_inbound_peer_handler(self, handler) -> None:
        """Register an async callback invoked when an inbound peer completes
        its handshake.  ``handler(peer: Peer) -> None``."""
        self._on_inbound_peer = handler

    def set_outbound_peer_handler(self, handler) -> None:
        """Register an async callback invoked when an outbound peer completes
        its handshake.  ``handler(peer: Peer) -> None``.

        Mirrors :meth:`set_inbound_peer_handler` for outbound dials.  Used
        by ``Node`` to register tx / getdata / getheaders handlers on every
        outbound peer (full-relay, block-relay-only, anchor, feeler) so we
        actually serve the peer's queries instead of silently ignoring them.
        """
        self._on_outbound_peer = handler

    async def _fire_outbound_peer_callback(self, peer: "Peer") -> None:
        """Invoke the outbound-peer handler if one is registered.

        Best-effort: a callback exception is logged but does not fail the
        connection (the peer is already past handshake at this point).
        """
        if self._on_outbound_peer is None:
            return
        try:
            await self._on_outbound_peer(peer)
        except Exception as e:
            logger.error(f"Error in outbound peer callback: {e}")

    # Eclipse protection: anchor connections

    def _load_anchors(self) -> None:
        """Load anchor addresses from disk."""
        if not self._anchors_filepath or not os.path.exists(self._anchors_filepath):
            return
        try:
            with open(self._anchors_filepath) as f:
                data = json.load(f)
            self._anchors = data.get("anchors", [])[:MAX_BLOCK_RELAY_ONLY_ANCHORS]
            logger.info(f"Loaded {len(self._anchors)} anchor connections")
        except Exception as e:
            logger.warning(f"Failed to load anchors: {e}")

    def _save_anchors(self) -> None:
        """Save current block-relay-only peers as anchors for next restart."""
        if not self._anchors_filepath:
            return
        try:
            # Use current block-relay-only peers as anchors
            anchors = list(self.block_relay_peers.keys())[:MAX_BLOCK_RELAY_ONLY_ANCHORS]
            data = {"anchors": anchors, "saved_at": time.time()}
            tmp = self._anchors_filepath + ".tmp"
            with open(tmp, "w") as f:
                json.dump(data, f)
            os.replace(tmp, self._anchors_filepath)
            logger.debug(f"Saved {len(anchors)} anchor connections")
        except Exception as e:
            logger.warning(f"Failed to save anchors: {e}")

    async def _connect_anchor_peers(self, start_height: int) -> None:
        """Connect to anchor peers from previous session.

        Anchor connections are block-relay-only peers that persist across
        restarts, providing continuity against eclipse attacks.
        """
        if not self._anchors:
            return

        logger.info(f"Connecting to {len(self._anchors)} anchor peers...")
        for addr in self._anchors:
            if len(self.block_relay_peers) >= self.max_block_relay_only:
                break
            if addr in self._all_outbound_addrs():
                continue
            if self.ban_manager.is_banned_or_discouraged(addr):
                continue

            try:
                host, port = addr.split(":")
                port = int(port)
            except ValueError:
                continue

            peer_proxy = self._proxy_for_host(host)
            if is_onion_host(host) and not peer_proxy:
                continue

            peer = await self._dial_outbound(
                host, port,
                relay_txs=False,  # block-relay-only
                start_height=start_height,
                retry=True,
            )

            if peer is not None:
                self.block_relay_peers[addr] = peer
                self.addrman.mark_good(host, port)
                group = self._netgroup(host)
                self._outbound_netgroups.add(group)
                self._register_compact_handlers(peer, addr)
                self._register_bloom_handlers(peer, addr)
                # Fire outbound-peer hook so the node can attach tx /
                # getdata / getheaders handlers to this anchor peer.
                asyncio.ensure_future(self._fire_outbound_peer_callback(peer))
                logger.info(f"Connected to anchor peer {addr}")
            else:
                self.addrman.mark_attempt(host, port)

    # Eclipse protection: feeler connections

    async def _asmap_health_loop(self) -> None:
        """Background loop that logs ASMap health statistics every hour (FIX-52).

        Runs every ``self._asmap_health_interval`` seconds (default 3600).
        When no asmap is loaded the loop sleeps but remains alive so it can
        start reporting if an asmap is loaded at runtime in the future.

        Mirrors the kind of periodic diagnostics Bitcoin Core would emit
        for addrman / ASMap health monitoring.
        """
        try:
            while self.running:
                await asyncio.sleep(self._asmap_health_interval)
                if not self.running:
                    break
                try:
                    hc = self.addrman.asmap_health_check()
                    if hc["asmap_active"]:
                        logger.info(
                            "[asmap] Health: %d addrs, %d mapped (%.1f%%), "
                            "%d unmapped, %d unique ASNs. Top ASNs: %s",
                            hc["total_addrs"],
                            hc["mapped"],
                            100.0 * hc["mapped"] / max(hc["total_addrs"], 1),
                            hc["unmapped"],
                            hc["unique_asns"],
                            hc["top_asns"],
                        )
                    else:
                        logger.debug("[asmap] No asmap loaded — health check skipped")
                except Exception as e:
                    logger.warning("[asmap] Health check error: %s", e)
        except asyncio.CancelledError:
            logger.debug("ASMap health loop cancelled")
        except Exception as e:
            logger.error("Error in ASMap health loop: %s", e)

    async def _feeler_loop(self) -> None:
        """Background loop that makes feeler connections to verify new addresses.

        Feelers are short-lived connections that probe addresses from the new
        table to verify they're real and reachable. This helps detect bad
        addresses before they're moved to the tried table.
        """
        try:
            # Initial delay with jitter
            self._next_feeler_time = time.time() + random.expovariate(1.0 / FEELER_INTERVAL)

            while self.running:
                await asyncio.sleep(1.0)
                if not self.running:
                    break

                now = time.time()
                if now < self._next_feeler_time:
                    continue

                # Schedule next feeler with exponential random interval
                self._next_feeler_time = now + random.expovariate(1.0 / FEELER_INTERVAL)
                self._next_feeler_time += random.uniform(0, FEELER_SLEEP_WINDOW)

                # Make feeler connection
                await self._make_feeler_connection()

        except asyncio.CancelledError:
            logger.debug("Feeler loop cancelled")
        except Exception as e:
            logger.error(f"Error in feeler loop: {e}")

    async def _make_feeler_connection(self) -> None:
        """Make a single feeler connection to probe a new address."""
        # Don't make multiple feelers simultaneously
        if self._feeler_peer and self._feeler_peer.is_connected():
            return

        # Select address from new table for probing
        exclude = self._all_outbound_addrs() | set(self.inbound_peers.keys())
        addr = self.addrman.select_for_feeler(exclude=exclude)
        if not addr:
            return

        try:
            host, port = addr.split(":")
            port = int(port)
        except ValueError:
            return

        peer_proxy = self._proxy_for_host(host)
        if is_onion_host(host) and not peer_proxy:
            return

        logger.debug(f"Making feeler connection to {addr}")

        self.addrman.mark_attempt(host, port)
        # _dial_outbound handles v2-first + v1 fall-back transparently.
        # We pre-set _feeler_peer to a sentinel so concurrent feeler
        # calls see "in flight" via is_connected() check at entry.
        peer = await self._dial_outbound(
            host, port,
            relay_txs=False,  # feelers don't relay
            start_height=self._start_height,
            retry=False,
            expect_services=False,  # Core: FEELER is not ExpectServicesFromConn
        )
        self._feeler_peer = peer

        if peer is not None:
            # Successful - mark as good and disconnect
            self.addrman.mark_good(host, port)
            logger.debug(f"Feeler to {addr} succeeded, moving to tried table")
            await peer.disconnect()
        else:
            # Failed - mark as failed
            self.addrman.mark_failed(host, port)
            logger.debug(f"Feeler to {addr} failed")

        self._feeler_peer = None

    # --- Tor Hidden Service Support ---

    async def _start_tor_hidden_service(self, p2p_port: int) -> None:
        """Start Tor hidden service for accepting inbound .onion connections.

        Creates an ephemeral hidden service via Tor control protocol that
        forwards incoming connections to our P2P port.
        """
        if not self.torcontrol:
            return

        try:
            # Parse control address
            parts = self.torcontrol.rsplit(":", 1)
            if len(parts) == 2:
                control_host, control_port = parts[0], int(parts[1])
            else:
                control_host, control_port = self.torcontrol, 9051

            self._tor_controller = TorController(
                control_host=control_host,
                control_port=control_port,
                password=self.torpassword,
                data_dir=self._data_dir,
            )

            if await self._tor_controller.connect():
                self._tor_onion_address = await self._tor_controller.create_hidden_service(
                    target_port=p2p_port
                )
                if self._tor_onion_address:
                    logger.info(f"Tor hidden service ready: {self._tor_onion_address}:{p2p_port}")
                else:
                    logger.warning("Failed to create Tor hidden service")
            else:
                logger.warning("Failed to connect to Tor control port")
                self._tor_controller = None

        except Exception as e:
            logger.error(f"Error starting Tor hidden service: {e}")
            self._tor_controller = None

    # --- I2P SAM Support ---

    async def _start_i2p_session(self, p2p_port: int) -> None:
        """Start I2P SAM session for anonymous P2P connections.

        Creates a streaming session that can both make outbound connections
        and accept inbound connections via I2P.
        """
        if not self.i2psam:
            return

        try:
            # Parse SAM address
            parts = self.i2psam.rsplit(":", 1)
            if len(parts) == 2:
                sam_host, sam_port = parts[0], int(parts[1])
            else:
                sam_host, sam_port = self.i2psam, 7656

            self._i2p_session = I2PSession(
                sam_host=sam_host,
                sam_port=sam_port,
                data_dir=self._data_dir,
                persistent=True,
            )

            if await self._i2p_session.connect():
                self._i2p_address = self._i2p_session.address
                logger.info(f"I2P session ready: {self._i2p_address}")

                # Start accepting inbound I2P connections
                self._i2p_accept_task = asyncio.create_task(
                    self._i2p_accept_loop(p2p_port)
                )
            else:
                logger.warning("Failed to connect to I2P SAM bridge")
                self._i2p_session = None

        except Exception as e:
            logger.error(f"Error starting I2P session: {e}")
            self._i2p_session = None

    async def _i2p_accept_loop(self, p2p_port: int) -> None:
        """Background loop accepting incoming I2P connections."""
        try:
            while self.running and self._i2p_session:
                try:
                    result = await self._i2p_session.stream_accept(timeout=60.0)
                    if result is None:
                        continue

                    reader, writer, peer_dest = result
                    # Convert destination to .b32.i2p address for identification
                    peer_addr = i2p_destination_to_address(
                        __import__('base64').b64decode(
                            peer_dest.replace("-", "+").replace("~", "/")
                        )
                    ) if peer_dest != "unknown" else "unknown.b32.i2p"

                    addr = f"{peer_addr}:{p2p_port}"
                    logger.info(f"Accepted I2P connection from {addr}")

                    # Handle like a normal inbound connection
                    await self._handle_i2p_inbound(reader, writer, peer_addr, p2p_port)

                except asyncio.CancelledError:
                    break
                except Exception as e:
                    logger.warning(f"I2P accept error: {e}")
                    await asyncio.sleep(1.0)

        except asyncio.CancelledError:
            logger.debug("I2P accept loop cancelled")
        except Exception as e:
            logger.error(f"I2P accept loop error: {e}")

    async def _handle_i2p_inbound(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        host: str,
        port: int,
    ) -> None:
        """Handle an incoming I2P connection."""
        addr = f"{host}:{port}"

        # Check inbound limit
        if len(self.inbound_peers) >= self.max_inbound:
            if not await self._evict_inbound_peer():
                logger.debug(f"Rejected I2P peer {addr}: max inbound reached")
                writer.close()
                return

        peer = Peer(host, port, self.network,
                    transport_version=self.transport_version,
                    inbound=True,
                    ban_manager=self.ban_manager,
                    peer_bloom_filters=self.peer_bloom_filters,
                    node_compact_filters=self.node_compact_filters,
                    node_network_limited=self.node_network_limited,
                    on_disconnect=self._handle_peer_disconnected)
        if await peer.accept_inbound(reader, writer, self._start_height):
            self.inbound_peers[addr] = peer
            self._register_compact_handlers(peer, addr)
            self._register_bloom_handlers(peer, addr)
            self._register_addr_handlers(peer, addr)
            self._note_version_addr_recv(peer)
            asyncio.ensure_future(self._maybe_send_local_addr(peer))
            asyncio.ensure_future(self.negotiate_compact_blocks(peer))

            if self.erlay_enabled:
                self._register_erlay_handlers(peer, addr)
                asyncio.ensure_future(self._negotiate_erlay(peer, addr))

            if self.package_relay_enabled:
                self._register_package_relay_handlers(peer, addr)
                asyncio.ensure_future(self._negotiate_package_relay(peer))

            self._trickle_queues[addr] = TrickleQueue(
                is_inbound=True, wtxid_relay=peer.wtxid_relay
            )

            # Track I2P as its own network group
            peer_group = "i2p"
            self._inbound_netgroups[peer_group] = self._inbound_netgroups.get(peer_group, 0) + 1

            if self._on_inbound_peer:
                try:
                    await self._on_inbound_peer(peer)
                except Exception as e:
                    logger.error(f"Error in inbound peer callback: {e}")

            logger.info(f"I2P peer {addr} ready ({len(self.inbound_peers)} inbound)")

    async def _connect_via_i2p(
        self,
        host: str,
        port: int,
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter] | None:
        """Connect to an I2P peer via SAM session."""
        if not self._i2p_session or not self._i2p_session.is_connected:
            return None

        try:
            reader, writer = await self._i2p_session.stream_connect(
                dest_address=host,
                timeout=180.0,
            )
            return reader, writer
        except Exception as e:
            logger.debug(f"I2P connect to {host} failed: {e}")
            return None

    async def discover_peers(self):
        """Discover peers from DNS seeds"""
        # -connect / -nodnsseed: never resolve DNS seeds.  Guarding here (not
        # only at the call sites) makes the suppression robust against any
        # future re-seed path — e.g. the addrman-empty re-seed in
        # maintain_connections().  Mirrors clearbit's dnsSeeds() being skipped
        # on the connect branch (peer.zig:7009) and the independent
        # --nodnsseed setting dns_seed=false.
        if not self._dns_seed_enabled:
            logger.info(
                "DNS seed discovery disabled (%s)",
                "-connect mode" if self._connect_only else "-nodnsseed",
            )
            return
        logger.info("Discovering peers from DNS seeds...")

        seeds = (
            DNS_SEEDS_MAINNET if self.network == "mainnet"
            else DNS_SEEDS_TESTNET4 if self.network == "testnet4"
            else DNS_SEEDS_TESTNET if self.network in ("testnet", "testnet3")
            else []
        )

        if not seeds:
            logger.warning(f"No DNS seeds configured for {self.network}")
            return

        port = (
            8333 if self.network == "mainnet"
            else 48333 if self.network == "testnet4"
            else 18333
        )

        # Resolve DNS seeds in parallel
        tasks = [self._resolve_dns_seed(seed, port) for seed in seeds]
        results = await asyncio.gather(*tasks, return_exceptions=True)

        total_discovered = 0
        for seed, result in zip(seeds, results, strict=False):
            if isinstance(result, Exception):
                logger.warning(f"Failed to resolve {seed}: {result}")
            else:
                count = result
                total_discovered += count
                logger.info(f"Discovered {count} peers from {seed}")

        logger.info(f"Total known peers: {len(self.known_addrs)}")

    async def _resolve_dns_seed(self, seed: str, port: int) -> int:
        """Resolve DNS seed and add addresses to known_addrs."""
        try:
            # Use asyncio to resolve DNS (non-blocking)
            loop = asyncio.get_event_loop()
            addrs = await loop.getaddrinfo(
                seed,
                port,
                family=socket.AF_INET,
                type=socket.SOCK_STREAM
            )

            count = 0
            for addr_info in addrs:
                ip = addr_info[4][0]
                addr = f"{ip}:{port}"
                if not self.ban_manager.is_banned_or_discouraged(addr):
                    self._add_known_addr(addr)
                    self.addrman.add(ip, port, source=seed)
                    count += 1

            return count

        except Exception as e:
            logger.debug(f"Error resolving {seed}: {e}")
            return 0

    async def add_fixed_seeds(self) -> int:
        """Inject the curated mainnet fixed seeds into the address pool.

        Mirrors ``_resolve_dns_seed``'s add path (banlist filter +
        ``_add_known_addr`` + ``addrman.add``), but with the static
        ``FIXED_SEEDS_MAINNET`` list instead of a DNS lookup.  Each entry
        carries the ``"fixedseeds"`` source tag (Core CNetAddr::SetInternal
        "fixedseeds") and passes the normal routable / dedup / ban filter on
        add — non-routable or banned entries are silently dropped, exactly as
        addrman would for any other source.

        Returns the number of entries added.  No-op on non-mainnet networks
        (Core clears vFixedSeeds for testnet/signet/regtest).
        """
        if self.network != "mainnet":
            return 0

        count = 0
        for entry in FIXED_SEEDS_MAINNET:
            # Split host:port on the last ':' so future IPv6 literals would not
            # be mangled (current list is IPv4 only).
            ip, _, port_str = entry.rpartition(":")
            if not ip or not port_str:
                continue
            try:
                port = int(port_str)
            except ValueError:
                continue
            addr = f"{ip}:{port}"
            if self.ban_manager.is_banned_or_discouraged(addr) or self.ban_manager.is_banned_or_discouraged(ip):
                continue
            self._add_known_addr(addr)
            # addrman.add drops non-routable + dedups; only routable entries
            # actually land in the table.
            if self.addrman.add(ip, port, source="fixedseeds"):
                count += 1
        return count

    async def maybe_add_fixed_seeds(self) -> bool:
        """Fire the one-shot fixed-seed injection iff the Core predicate holds.

        Implements Core net.cpp:2607-2643 (ThreadOpenConnections fixed-seed
        trigger).  Fires ONLY when ALL hold:

          (1) ENABLED: fixed seeds are configured for this network (mainnet
              only; non-empty list) AND we are not in -connect mode (Core folds
              both into add_fixed_seeds; -connect implies the fixed-seed path is
              off).
          (2) BOOK EMPTY: ``known_addrs`` is empty — the impl-local proxy for
              Core's ``!GetReachableEmptyNetworks().empty()`` over this
              IPv4-only set.
          (3) EITHER (a) >60 s elapsed since ``start()`` anchored ``_start_ts``
              (Core: GetTime() > start + 1min — gives DNS / addnode / seednode
              time to populate addrman first), OR (b) DNS seeding is disabled
              (Core's cheap ``!dnsseed && !use_seednodes`` shortcut — nothing to
              wait for, fire immediately).

        After firing, the one-shot guard (``_fixed_seeds_added``) latches so
        every subsequent tick is a no-op (Core: ``add_fixed_seeds = false``).
        This is a LAST-RESORT fallback layered AFTER the untouched normal DNS
        bootstrap; it never replaces DNS and never bypasses it.

        Returns True iff the injection fired on this call.
        """
        # One-shot guard (Core add_fixed_seeds latch).
        if self._fixed_seeds_added:
            return False

        # (1) ENABLED.  -connect disables the fallback entirely; the configured
        # fixed-seed list must be non-empty (mainnet only).
        if self._connect_only:
            return False
        if self.network != "mainnet" or not FIXED_SEEDS_MAINNET:
            return False

        # (2) BOOK EMPTY.
        if self.known_addrs:
            return False

        # (3) timing: 60 s grace elapsed OR DNS seeding disabled (fire now).
        grace_elapsed = (time.time() - self._start_ts) > 60.0
        dns_disabled = not self._dns_seed_enabled
        if not (grace_elapsed or dns_disabled):
            return False

        if dns_disabled:
            logger.info(
                "Adding fixed seeds: DNS seeding disabled and address pool is "
                "empty (last-resort fallback)"
            )
        else:
            logger.info(
                "Adding fixed seeds: 60 s elapsed and address pool is still "
                "empty (last-resort fallback)"
            )

        # Latch BEFORE the await so a concurrent maintain_connections tick
        # cannot double-fire while this coroutine is suspended.
        self._fixed_seeds_added = True
        added = await self.add_fixed_seeds()
        logger.info("Added %d fixed seeds to the address pool", added)
        return True

    def _proxy_for_host(self, host: str) -> str | None:
        """Get SOCKS5 proxy for a host, if any.

        - .onion addresses use the onion proxy (or global proxy)
        - .i2p addresses return None (use I2P SAM instead)
        - Other addresses use the global proxy
        """
        if is_onion_host(host):
            return self.onion or self.proxy
        if is_i2p_host(host):
            return None  # I2P uses SAM, not SOCKS5
        return self.proxy

    def _can_connect_to(self, host: str) -> bool:
        """Check if we can connect to a host.

        For .onion: need a SOCKS5 proxy
        For .i2p: need an I2P SAM session
        For clearnet: always possible (direct or via proxy)
        """
        if is_onion_host(host):
            return bool(self.onion or self.proxy)
        if is_i2p_host(host):
            return self._i2p_session is not None and self._i2p_session.is_connected
        return True

    def _all_outbound_addrs(self) -> set[str]:
        return set(self.peers.keys()) | set(self.block_relay_peers.keys())

    def _update_outbound_netgroups(self) -> None:
        """Rebuild the set of outbound network groups (and ASNs) from current peers."""
        self._outbound_netgroups = set()
        self._outbound_asns = set()
        for peer in self.peers.values():
            self._outbound_netgroups.add(self._netgroup(peer.host))
            if self.addrman.using_asmap():
                asn = self.addrman.get_mapped_as(
                    peer.host, getattr(peer, 'network_id', 1)
                )
                if asn > 0:
                    self._outbound_asns.add(asn)
        for peer in self.block_relay_peers.values():
            self._outbound_netgroups.add(self._netgroup(peer.host))
            if self.addrman.using_asmap():
                asn = self.addrman.get_mapped_as(
                    peer.host, getattr(peer, 'network_id', 1)
                )
                if asn > 0:
                    self._outbound_asns.add(asn)

    # BIP 324 v2 transport fall-back tracking
    # See V2_FALLBACK_TTL.  A peer that failed the outbound v2
    # ElligatorSwift handshake is dialed v1 directly until the TTL
    # expires.

    def _is_v1_only_addr(self, addr: str) -> bool:
        """Return True if *addr* is currently flagged as v1-only.

        Removes stale entries (older than ``V2_FALLBACK_TTL``) lazily.
        """
        ts = self._v1_only_addrs.get(addr)
        if ts is None:
            return False
        if time.time() - ts > V2_FALLBACK_TTL:
            self._v1_only_addrs.pop(addr, None)
            return False
        return True

    def _mark_v1_only(self, addr: str) -> None:
        """Record that *addr* failed v2 negotiation; subsequent retries
        within ``V2_FALLBACK_TTL`` will dial v1 directly."""
        self._v1_only_addrs[addr] = time.time()
        logger.info(
            f"BIP 324: marking {addr} v1-only for {V2_FALLBACK_TTL:.0f}s"
        )

    def _transport_for(self, addr: str) -> int:
        """Return the transport version we should use to dial *addr*.

        Honours the per-address v1-only fall-back cache so we don't
        re-probe v2 against peers we already know speak v1.
        """
        if self.transport_version == 2 and self._is_v1_only_addr(addr):
            return 1
        return self.transport_version

    async def _dial_outbound(
        self,
        host: str,
        port: int,
        *,
        relay_txs: bool,
        start_height: int,
        retry: bool = False,
        expect_services: bool = True,
    ) -> Peer | None:
        """Dial an outbound peer with BIP 324 v2-first + v1 fall-back.

        Returns the connected ``Peer`` on success, or ``None`` on
        failure.  When the v2 ElligatorSwift handshake fails (peer is
        v1-only or the TCP stream got out of sync) the address is
        recorded in ``_v1_only_addrs`` and an immediate fresh-socket
        retry is performed with ``transport_version=1``.

        Centralises the transport-negotiation policy so all outbound
        construction sites (full-relay, block-relay-only, anchor,
        feeler, manual addnode) get identical behaviour.

        ``expect_services`` is Core's ``ExpectServicesFromConn``: automatic
        outbound connections (full-relay, block-relay-only, anchors) must
        offer NODE_WITNESS; manual (addnode / -connect) and feeler
        connections pass False and are not held to it.
        """
        addr = f"{host}:{port}"
        peer_proxy = self._proxy_for_host(host)
        attempt_v2 = self._transport_for(addr) == 2

        # First attempt: v2 if configured-and-not-fallback-flagged,
        # otherwise v1.
        peer = Peer(
            host, port, self.network,
            transport_version=2 if attempt_v2 else 1,
            relay_txs=relay_txs,
            proxy=peer_proxy,
            ban_manager=self.ban_manager,
            peer_bloom_filters=self.peer_bloom_filters,
            node_compact_filters=self.node_compact_filters,
            node_network_limited=self.node_network_limited,
            on_disconnect=self._handle_peer_disconnected,
        )
        peer.expect_services = expect_services
        ok = await peer.connect(start_height, retry=retry)
        if ok:
            self._note_version_addr_recv(peer)
            return peer

        # If the failure was specifically a v2-handshake failure, mark
        # the address v1-only and immediately retry with v1 on a fresh
        # socket.  This matches Bitcoin Core's m_reconnections flow
        # (net.cpp:1949) at a per-dial granularity.
        if attempt_v2 and getattr(peer, "v2_negotiation_failed", False):
            self._mark_v1_only(addr)
            v1_peer = Peer(
                host, port, self.network,
                transport_version=1,
                relay_txs=relay_txs,
                proxy=peer_proxy,
                ban_manager=self.ban_manager,
                peer_bloom_filters=self.peer_bloom_filters,
                node_compact_filters=self.node_compact_filters,
                node_network_limited=self.node_network_limited,
                on_disconnect=self._handle_peer_disconnected,
            )
            v1_peer.expect_services = expect_services
            if await v1_peer.connect(start_height, retry=retry):
                self._note_version_addr_recv(v1_peer)
                return v1_peer
        return None

    async def connect_to_peers(self, start_height: int = 0):
        """Connect to full-relay peers up to max_peers.

        Enforces /16 network group diversification to resist eclipse attacks.
        Each outbound connection must be from a unique network group.

        During the initial call (few peers), limits attempts to avoid
        blocking startup.  maintain_connections() fills remaining slots.
        """
        attempts = 0
        # Limit attempts so we don't block startup.  Stop early once we
        # have 8 peers (Bitcoin Core's default outbound count) — the
        # maintain_connections loop will fill remaining slots in the
        # background without blocking the sync startup.
        min_peers = 8
        max_attempts = min(len(self.known_addrs) + 10, 40)

        while len(self.peers) < self.max_peers and attempts < max_attempts and \
              len(self.peers) < min_peers:
            attempts += 1

            # Use address manager with network group + ASN exclusion for diversity.
            # Core parity (HasAllDesirableServiceFlags, net.cpp:2852): full-relay
            # outbound connections should go to NODE_NETWORK | NODE_WITNESS peers.
            # addrman treats this as a strong preference with an unfiltered
            # fallback, so slots are never starved.
            exclude = self._all_outbound_addrs() | set(self.inbound_peers.keys())
            addr = self.addrman.select_for_connection(
                exclude=exclude,
                exclude_groups=self._outbound_netgroups,
                exclude_asns=self._outbound_asns,
                require_services=NODE_NETWORK | NODE_WITNESS,
            )

            # Fall back to known_addrs if addrman is empty
            if not addr:
                available = (
                    self.known_addrs
                    - self._all_outbound_addrs()
                    - {a for a in self.known_addrs if self.ban_manager.is_banned_or_discouraged(a)}
                )
                # Filter by network group
                available = {
                    a for a in available
                    if self._netgroup(a.split(":")[0]) not in self._outbound_netgroups
                }
                if not available:
                    break
                addr = random.choice(list(available))

            # Check exponential backoff
            if not self._should_retry(addr):
                continue

            # Try to connect (full-relay: relay_txs=True)
            host, port = addr.split(':')
            port = int(port)

            # Eclipse protection: enforce /16 network group diversity
            group = self._netgroup(host)
            if group in self._outbound_netgroups:
                continue  # skip duplicate network group

            # Determine proxy — .onion peers require a SOCKS5 proxy
            peer_proxy = self._proxy_for_host(host)
            if is_onion_host(host) and not peer_proxy:
                logger.debug(f"Skipping .onion peer {addr}: no proxy configured")
                continue

            peer = await self._dial_outbound(
                host, port,
                relay_txs=True,
                start_height=start_height,
                retry=False,
            )

            if peer is not None:
                self.peers[addr] = peer
                self.retry_counts[addr] = 0  # Reset retry count on success
                self.addrman.mark_good(host, port)
                self._outbound_netgroups.add(group)  # track /16 diversity
                # ASN-diversity tracking (FIX-51)
                if self.addrman.using_asmap():
                    asn = self.addrman.get_mapped_as(host, 1)  # default NET_IPV4
                    if asn > 0:
                        self._outbound_asns.add(asn)
                self._register_compact_handlers(peer, addr)
                self._register_bloom_handlers(peer, addr)
                self._register_addr_handlers(peer, addr)
                asyncio.ensure_future(self.negotiate_compact_blocks(peer))
                # Request addresses from new outbound peers
                asyncio.ensure_future(self._send_getaddr(peer))
                # Advertise our own address (Core MaybeSendAddr)
                asyncio.ensure_future(self._maybe_send_local_addr(peer))
                # Negotiate Erlay reconciliation for full-relay peers
                if self.erlay_enabled:
                    self._register_erlay_handlers(peer, addr)
                    asyncio.ensure_future(self._negotiate_erlay(peer, addr))
                # Negotiate BIP 331 package relay for full-relay peers
                if self.package_relay_enabled:
                    self._register_package_relay_handlers(peer, addr)
                    asyncio.ensure_future(self._negotiate_package_relay(peer))
                # Fire outbound-peer hook so the node attaches tx /
                # getdata / getheaders serving handlers to this peer.
                asyncio.ensure_future(self._fire_outbound_peer_callback(peer))
                # Initialize trickle queue for outbound peer (2s avg delay)
                self._trickle_queues[addr] = TrickleQueue(
                    is_inbound=False, wtxid_relay=peer.wtxid_relay
                )
                logger.info(
                    f"Connected to full-relay peer {addr} "
                    f"({len(self.peers)}/{self.max_peers}, group={group})"
                )
            else:
                # Failed to connect
                self.retry_counts[addr] += 1
                self.last_retry_time[addr] = time.time()
                self.addrman.mark_attempt(host, port)

                # Remove from known if too many failures
                if self.retry_counts[addr] >= 3:
                    self.known_addrs.discard(addr)
                    failures = self.retry_counts.pop(addr, 0)
                    self.last_retry_time.pop(addr, None)
                    logger.debug(f"Removed {addr} from known addresses after {failures} failures")

    async def connect_to_node(self, host: str, port: int) -> bool:
        """Connect to a specific peer by host and port (for addnode RPC).

        Returns True on success, False on failure.
        """
        addr = f"{host}:{port}"
        if addr in self.peers or addr in self.block_relay_peers:
            logger.info(f"Already connected to {addr}")
            return True
        if self.ban_manager.is_banned_or_discouraged(addr) or self.ban_manager.is_banned_or_discouraged(host):
            logger.warning(f"Cannot connect to banned peer {addr}")
            return False

        peer = await self._dial_outbound(
            host, port,
            relay_txs=True,
            start_height=self._start_height,
            retry=False,
            expect_services=False,  # Core: MANUAL is not ExpectServicesFromConn
        )

        if peer is not None:
            # W99 G2: mark as manual so _on_peer_banned skips it.
            peer.is_manual = True
            self.peers[addr] = peer
            self.retry_counts[addr] = 0
            self.addrman.mark_good(host, port)
            group = self._netgroup(host)
            self._outbound_netgroups.add(group)
            self._register_compact_handlers(peer, addr)
            self._register_bloom_handlers(peer, addr)
            self._register_addr_handlers(peer, addr)
            asyncio.ensure_future(self.negotiate_compact_blocks(peer))
            asyncio.ensure_future(self._send_getaddr(peer))
            # Advertise our own address (Core MaybeSendAddr)
            asyncio.ensure_future(self._maybe_send_local_addr(peer))
            if self.erlay_enabled:
                self._register_erlay_handlers(peer, addr)
                asyncio.ensure_future(self._negotiate_erlay(peer, addr))
            if self.package_relay_enabled:
                self._register_package_relay_handlers(peer, addr)
                asyncio.ensure_future(self._negotiate_package_relay(peer))
            # Fire outbound-peer hook for handler attachment.
            asyncio.ensure_future(self._fire_outbound_peer_callback(peer))
            self._trickle_queues[addr] = TrickleQueue(
                is_inbound=False, wtxid_relay=peer.wtxid_relay
            )
            logger.info(f"Connected to manually added peer {addr}")
            return True
        else:
            self.addrman.mark_attempt(host, port)
            logger.warning(f"Failed to connect to {addr}")
            return False

    async def _connect_block_relay_peers(self, start_height: int = 0):
        """Connect block-relay-only outbound peers up to max_block_relay_only.

        Enforces /16 network group diversification for eclipse resistance.
        """
        attempts = 0
        max_attempts = len(self.known_addrs) + 100

        while len(self.block_relay_peers) < self.max_block_relay_only and attempts < max_attempts:
            attempts += 1

            # Use address manager with network group + ASN exclusion.
            # Core parity: block-relay-only outbound also wants NODE_WITNESS
            # (and NODE_NETWORK / near-tip NODE_NETWORK_LIMITED) so block
            # bodies arrive with witnesses. Strong preference with unfiltered
            # fallback (see select_for_connection) — never starves slots.
            exclude = self._all_outbound_addrs() | set(self.inbound_peers.keys())
            addr = self.addrman.select_for_connection(
                exclude=exclude,
                exclude_groups=self._outbound_netgroups,
                exclude_asns=self._outbound_asns,
                require_services=NODE_NETWORK | NODE_WITNESS,
            )

            # Fall back to known_addrs
            if not addr:
                available = (
                    self.known_addrs
                    - self._all_outbound_addrs()
                    - {a for a in self.known_addrs if self.ban_manager.is_banned_or_discouraged(a)}
                )
                available = {
                    a for a in available
                    if self._netgroup(a.split(":")[0]) not in self._outbound_netgroups
                }
                if not available:
                    break
                addr = random.choice(list(available))

            if not self._should_retry(addr):
                continue

            host, port = addr.split(':')
            port = int(port)

            # Eclipse protection: enforce network group diversity
            group = self._netgroup(host)
            if group in self._outbound_netgroups:
                continue

            # Determine proxy — .onion peers require a SOCKS5 proxy
            peer_proxy = self._proxy_for_host(host)
            if is_onion_host(host) and not peer_proxy:
                logger.debug(f"Skipping .onion block-relay peer {addr}: no proxy configured")
                continue

            peer = await self._dial_outbound(
                host, port,
                relay_txs=False,
                start_height=start_height,
                retry=False,
            )

            if peer is not None:
                self.block_relay_peers[addr] = peer
                self.retry_counts[addr] = 0
                self.addrman.mark_good(host, port)
                self._outbound_netgroups.add(group)  # track /16 diversity
                # ASN-diversity tracking (FIX-51)
                if self.addrman.using_asmap():
                    asn = self.addrman.get_mapped_as(host, 1)  # default NET_IPV4
                    if asn > 0:
                        self._outbound_asns.add(asn)
                # Register only the compact-block *receive* handlers (for
                # unsolicited cmpctblock messages) but do NOT send sendcmpct
                # and do NOT register addr handlers or request addresses.
                self._register_compact_handlers(peer, addr)
                self._register_bloom_handlers(peer, addr)
                # Explicitly skip: negotiate_compact_blocks, _register_addr_handlers, _send_getaddr
                # Block-relay-only peers still benefit from the outbound
                # callback so that getheaders/getdata for blocks works.
                asyncio.ensure_future(self._fire_outbound_peer_callback(peer))
                logger.info(
                    f"Connected to block-relay-only peer {addr} "
                    f"({len(self.block_relay_peers)}/{self.max_block_relay_only}, group={group})"
                )
            else:
                self.retry_counts[addr] += 1
                self.last_retry_time[addr] = time.time()
                self.addrman.mark_attempt(host, port)
                if self.retry_counts[addr] >= 3:
                    self.known_addrs.discard(addr)
                    failures = self.retry_counts.pop(addr, 0)
                    self.last_retry_time.pop(addr, None)
                    logger.debug(
                        f"Removed {addr} from known addresses after "
                        f"{failures} failures"
                    )

    def _should_retry(self, addr: str) -> bool:
        retry_count = self.retry_counts.get(addr, 0)
        if retry_count == 0:
            return True

        last_retry = self.last_retry_time.get(addr, 0)
        elapsed = time.time() - last_retry

        # Exponential backoff: 2^retry_count seconds
        backoff_time = min(2 ** retry_count, 300)  # Max 5 minutes

        return elapsed >= backoff_time

    def _remove_peer_from_bucket(self, addr: str) -> "Peer | None":
        """Pop ``addr`` from its bucket and release its netgroup accounting.

        The single place a live peer leaves ``peers`` / ``block_relay_peers``
        / ``inbound_peers`` ahead of (or at) its disconnect.  Every pop must
        come through here: ``_handle_peer_disconnected`` only does the
        accounting for an entry it still finds, so a caller that popped the
        bucket itself before ``disconnect()`` (eviction, ban) used to leak one
        ``_inbound_netgroups`` count per peer and leave a stale entry in
        ``_outbound_netgroups``.  A leaked inbound count makes the group look
        already-present forever (``is_new_group`` in the accept path).

        Core keeps no such counter: node/eviction.cpp ``SelectNodeToEvict``
        recomputes netgroups from the live peer set on every call.  The
        counter here must therefore track the live ``inbound_peers`` set
        exactly, which is what doing the decrement at the pop guarantees.

        Returns the popped peer, or None if ``addr`` was in no bucket (so a
        second call for the same addr, e.g. the disconnect callback after an
        eviction, is a no-op).
        """
        popped_peer = None
        if addr in self.peers:
            popped_peer = self.peers.pop(addr)
            try:
                self._update_outbound_netgroups()
            except Exception:
                logger.debug(
                    "_update_outbound_netgroups raised on full-relay disconnect of %s",
                    addr, exc_info=True,
                )
        elif addr in self.block_relay_peers:
            popped_peer = self.block_relay_peers.pop(addr)
            try:
                self._update_outbound_netgroups()
            except Exception:
                logger.debug(
                    "_update_outbound_netgroups raised on block-relay disconnect of %s",
                    addr, exc_info=True,
                )
        elif addr in self.inbound_peers:
            popped_peer = self.inbound_peers.pop(addr)
            try:
                host = addr.rsplit(":", 1)[0]
                group = self._netgroup(host)
                if group in self._inbound_netgroups:
                    self._inbound_netgroups[group] -= 1
                    if self._inbound_netgroups[group] <= 0:
                        del self._inbound_netgroups[group]
            except Exception:
                logger.debug(
                    "inbound netgroup decrement raised on disconnect of %s",
                    addr, exc_info=True,
                )
        return popped_peer

    def _handle_peer_disconnected(self, addr: str) -> None:
        """Event-driven cleanup hook wired into :meth:`Peer.disconnect`.

        Fires exactly once per Peer instance, at the disconnect event,
        and drives the same cleanup that ``maintain_connections`` runs
        on its 30 s poll — except now it runs *every* disconnect, not
        the ~0.07 % the poll happens to catch.

        Background — 2026-05-28 incident
        --------------------------------
        Pre-fix, ``_cleanup_peer_state`` was only invoked from inside
        the ``maintain_connections`` loop, which polls every 30 s and
        scans for peers whose ``is_connected()`` returns False.  In
        practice the vast majority of disconnects clear the peer from
        the bucket faster than the next poll tick (socket close →
        ``self.state = DISCONNECTED`` is immediate; the bucket entry
        survives only if some other code path leaves it dangling).  The
        wedge of PID 1252927 captured 1497 ``Disconnecting from`` log
        events against just 1 ``Removed disconnected`` event in the
        same 16 h window — a 0.07 % cleanup hit rate.  The result was
        191 zombie Peer instances (~6-10 GB of transport state + recv
        buffers + ``block_sync._peer_handlers`` closure retentions)
        that drove the 65 GB RSS leak and required an operator restart.

        Forwarding it through a synchronous callback on the Peer means
        the cleanup is deterministic per disconnect and independent of
        the poll cadence.  The poll path in ``maintain_connections`` is
        kept as a safety-net for any rare path that closes a socket
        without going through ``Peer.disconnect`` (e.g. ``connect``
        failures that leave a half-initialised Peer in a bucket); it
        becomes a slow GC instead of the primary trigger.

        ``addr`` is the same ``host:port`` string the buckets are
        keyed on.  We pop the peer from whichever bucket holds it
        (a Peer lives in at most one of full-relay / block-relay /
        inbound) so the addr key is removed in lockstep with the
        cleanup; otherwise the per-addr cleanup would race with the
        poll and risk a re-add by a reconnect under the same addr.
        """
        # Pop from whichever bucket holds the addr.  At most one will
        # match in practice — Peer instances are never multi-bucket —
        # but checking all three is cheap and resilient to future
        # bucketing changes.
        popped_peer = self._remove_peer_from_bucket(addr)

        # Always drop the per-addr caches.  Safe to call even when the
        # peer was not in any bucket (the maps tolerate unknown keys).
        self._cleanup_peer_state(addr)

        if popped_peer is not None:
            logger.info(
                "Removed disconnected peer %s (event-driven cleanup)", addr
            )

    def _add_known_addr(self, addr: str) -> None:
        """Insert *addr* into ``known_addrs`` with a FIFO cap.

        ``known_addrs`` is a parallel record of every host:port ever
        gossiped; addrman is bucket-bounded but this set was not.  Capped at
        ``KNOWN_ADDRS_MAX_ENTRIES`` via the companion insertion-order deque,
        evicting the oldest still-resident entry when full.  Idempotent —
        re-adding an existing addr does not change ordering or grow the set.
        """
        if addr in self.known_addrs:
            return
        self.known_addrs.add(addr)
        self._known_addrs_order.append(addr)
        while len(self.known_addrs) > KNOWN_ADDRS_MAX_ENTRIES:
            oldest = self._known_addrs_order.popleft()
            # Only discard if it is still resident — a .discard() elsewhere
            # (ban / connect-failure) may have already removed it, leaving a
            # stale order entry that we skip here.
            self.known_addrs.discard(oldest)

    def _cleanup_peer_state(self, addr: str) -> None:
        """Drop all per-addr state we accumulated for *addr*.

        Called from :meth:`_handle_peer_disconnected` (event-driven, fires
        at the moment ``Peer.disconnect`` completes) and from
        ``maintain_connections`` (poll-based safety net for any rare path
        that bypasses ``Peer.disconnect``).  Pre-#146 these caches were
        never cleaned and grew unbounded over the process lifetime; on a
        multi-week mainnet run this contributed (with the much-larger
        ``TrickleQueue.known_filter`` leak) to the wedge of PID 1771536.

        Notes per-bucket:
          - ``_trickle_queues``: per-peer inv announcement queue (the
            largest single retention item; its ``known_filter`` is the #146
            primary leak).  Already dropped at the dict pop sites above —
            keeping the explicit cleanup here too so this helper is the
            single source of truth.
          - ``_erlay_*``: BIP 330 reconciliation state (set + Minisketch
            instance per peer).
          - ``cmpct_peers`` / ``_package_peers``: capability flags.
          - ``_addr_relay_counts`` / ``_addr_relay_day``: per-peer addr
            relay rate-limit accounting.
          - ``retry_counts`` / ``last_retry_time``: outbound dialer
            back-off counters.  Kept across short disconnect/reconnect
            windows by design (we want repeated failures to apply
            exponential back-off) but a peer we have NOT seen for the
            full back-off window is no different from an unknown one;
            dropping the entry on disconnect simply resets the back-off.
            That is a behaviour change from the pre-fix code, but the
            previous behaviour was a leak (the dict grew once per
            unique addr we ever attempted) and the actual eviction
            criterion lives in ``known_addrs.discard`` above this anyway.
          - ``_v1_only_addrs``: BIP 324 v1-fallback TTL is checked in
            ``_addr_is_v1_only``; we leave it intact across disconnects
            so a v2-negotiation failure latches for ``V2_FALLBACK_TTL``
            even if the peer briefly reconnects on v1.
          - ``sync_manager._peer_sync_states`` / ``_peer_block_times``:
            cleaned via ``sync_manager.cleanup_peer`` (a no-op when
            sync_manager is not wired in).
          - ``block_sync._unconnecting_headers_count`` /
            ``_presync_states`` / ``_peer_handlers``: cleaned via
            ``block_sync.cleanup_peer`` (also a no-op if absent).
          - ``_partial_cmpct_blocks``: in-flight BIP-152 partial blocks
            announced by this peer.  A disconnected peer can no longer send
            the awaited ``blocktxn``, so the entries would leak forever.
            Dropping them here restores Bitcoin Core's FinalizeNode teardown
            (the entry was hash-keyed in the original port, so we filter by
            the announcing addr stored in the tuple).
        """
        self._trickle_queues.pop(addr, None)
        send_task = self._trickle_send_tasks.pop(addr, None)
        if send_task is not None:
            send_task.cancel()
        self._erlay_peers.pop(addr, None)
        self._erlay_local_salts.pop(addr, None)
        self._erlay_pending_recon.pop(addr, None)
        self._erlay_recon_started.pop(addr, None)
        self.cmpct_peers.discard(addr)
        if addr in self._hb_compact_peers:
            self._hb_compact_peers = [a for a in self._hb_compact_peers if a != addr]
        self._package_peers.discard(addr)
        self._addr_relay_counts.pop(addr, None)
        self._addr_relay_day.pop(addr, None)
        self.retry_counts.pop(addr, None)
        self.last_retry_time.pop(addr, None)

        # Drop every in-flight partial compact block this peer announced —
        # it can no longer answer the getblocktxn, so the retained block of
        # Transaction objects would leak forever (Core's FinalizeNode bound).
        stale_cmpct = [
            h for h, entry in self._partial_cmpct_blocks.items()
            if entry[0] == addr
        ]
        for h in stale_cmpct:
            self._partial_cmpct_blocks.pop(h, None)
        if stale_cmpct:
            logger.debug(
                "Dropped %d in-flight partial cmpctblock(s) for disconnected "
                "peer %s", len(stale_cmpct), addr,
            )

        # Sync manager: present on the node-level wiring; absent in unit tests
        # that construct a bare PeerManager.  cleanup_peer is the dedicated
        # entry point and is a documented no-op for unknown addrs.
        sync_mgr = getattr(self, "sync_manager", None)
        if sync_mgr is not None and hasattr(sync_mgr, "cleanup_peer"):
            try:
                sync_mgr.cleanup_peer(addr)
            except Exception:
                logger.debug("sync_manager.cleanup_peer raised for %s", addr, exc_info=True)

        # Block sync: same pattern.
        blk_sync = getattr(self, "block_sync", None)
        if blk_sync is not None and hasattr(blk_sync, "cleanup_peer"):
            try:
                blk_sync.cleanup_peer(addr)
            except Exception:
                logger.debug("block_sync.cleanup_peer raised for %s", addr, exc_info=True)

        # Orphan pool: drop every orphan this peer announced (Bitcoin Core
        # txorphanage EraseForPeer, driven from net_processing FinalizeNode).
        # Without this a peer can fill its orphan slots and disconnect, leaving
        # the entries pinned until the 20-min TTL sweep — an orphan-pool DoS.
        # OrphanPool has no lock of its own; the live tx handler mutates it
        # under the mempool's RLock (add_transaction -> orphan_pool.add), so we
        # take that same lock here to avoid racing a concurrent orphan add.
        mp = getattr(self, "_mempool", None)
        if mp is not None and hasattr(mp, "orphan_pool"):
            try:
                lock = getattr(mp, "_lock", None)
                if lock is not None:
                    with lock:
                        mp.orphan_pool.erase_for_peer(addr)
                else:
                    mp.orphan_pool.erase_for_peer(addr)
            except Exception:
                logger.debug(
                    "orphan_pool.erase_for_peer raised for %s", addr, exc_info=True
                )

    async def _sweep_partial_cmpct_blocks(self) -> int:
        """Reclaim never-answered in-flight partial compact blocks.

        A peer that announces a cmpctblock and never sends the matching
        ``blocktxn`` (without disconnecting) would otherwise leak its full
        block of Transaction objects forever — disconnect-cleanup never
        fires for it.  This sweep, driven from :meth:`maintain_connections`,
        drops any entry older than ``PARTIAL_CMPCT_TTL`` and — to preserve
        liveness — re-requests the block as a plain full block via getdata
        (the same fallback :meth:`on_blocktxn` already uses).  Reclaiming a
        timed-out entry never changes which block connects; the getdata
        re-fetch supersedes it if the block is still wanted.

        Returns the number of entries swept (useful for tests / telemetry).
        """
        if not self._partial_cmpct_blocks:
            return 0
        now = time.monotonic()
        expired = [
            (h, entry[0], entry[1])  # (block_hash, announcing addr, CompactBlock)
            for h, entry in self._partial_cmpct_blocks.items()
            if now - entry[3] > PARTIAL_CMPCT_TTL
        ]
        for h, _addr, _cb in expired:
            self._partial_cmpct_blocks.pop(h, None)
        if not expired:
            return 0
        logger.debug(
            "TTL-swept %d never-answered partial cmpctblock(s) (> %.0fs)",
            len(expired), PARTIAL_CMPCT_TTL,
        )
        # Liveness: re-request each swept block as a full block from any
        # ready peer so a stuck round-trip still resolves.  Best-effort —
        # a failed send just means the next inv/announce re-triggers it.
        try:
            from ouroboros.p2p_messages import MSG_WITNESS_BLOCK, GetDataMessage
            # Only a NODE_WITNESS peer can serve MSG_WITNESS_BLOCK (Core
            # CanServeWitnesses) -- never pick a pre-segwit inbound peer.
            ready = [
                p for p in self.get_all_ready_peers()
                if getattr(p, "services", 0) & NODE_WITNESS
            ]
            if ready:
                target = ready[0]
                for h, _addr, _cb in expired:
                    if self._is_cmpct_failed_in_sync(h, _cb):
                        continue
                    try:
                        # MSG_WITNESS_BLOCK: a witness-stripped segwit block
                        # would fail validation and poison the hash.
                        getdata = GetDataMessage(inventory=[(MSG_WITNESS_BLOCK, h)])
                        self._note_block_requested(h)
                        await target.send_message(
                            getdata.to_network_message(self.network))
                    except Exception:
                        logger.debug(
                            "getdata fallback for TTL-swept cmpctblock %s "
                            "failed", h.hex()[:16], exc_info=True,
                        )
        except Exception:
            logger.debug("partial-cmpct TTL getdata fallback raised",
                         exc_info=True)
        return len(expired)

    async def maintain_connections(self, start_height: int):
        """Maintain peer connections and eclipse protections.

        The disconnected-peer sweeps below are a *safety net* — the
        primary cleanup path is the event-driven
        :meth:`_handle_peer_disconnected` hook wired into
        :meth:`Peer.disconnect` (2026-05-28 fix; see
        CORE-PARITY-AUDIT/_ouroboros-down-20260528-2026-05-28.md).  Pre-fix
        this loop was the only cleanup trigger and caught only 1 of 1497
        disconnects in the wedge of PID 1252927 (~0.07 % hit rate).

        These sweeps are retained to catch any peer that ends up in a
        bucket without ever passing through ``Peer.disconnect`` — e.g.
        partially-initialised peers from a half-completed connect that
        crash before the disconnect path runs, or future code paths that
        synchronously drop the socket.  They run every 30 s and SHOULD
        normally find an empty list; observability of "stale entries
        cleaned by the poll sweep" is a regression signal that some new
        code path is bypassing ``Peer.disconnect``.
        """
        while self.running:
            try:
                # Remove disconnected full-relay outbound peers (SAFETY NET)
                disconnected = [
                    a for a, p in list(self.peers.items())
                    if not p.is_connected()
                ]
                for addr in disconnected:
                    peer = self.peers.pop(addr)
                    self._cleanup_peer_state(addr)
                    # Update outbound netgroups tracking
                    group = self._netgroup(peer.host)
                    self._update_outbound_netgroups()
                    logger.warning(
                        "Poll sweep cleaned stale full-relay peer %s — "
                        "event-driven disconnect path was bypassed",
                        addr,
                    )

                # Remove disconnected block-relay-only outbound peers (SAFETY NET)
                disconnected_bro = [
                    a for a, p in list(self.block_relay_peers.items())
                    if not p.is_connected()
                ]
                for addr in disconnected_bro:
                    peer = self.block_relay_peers.pop(addr)
                    self._cleanup_peer_state(addr)
                    # Update outbound netgroups tracking
                    self._update_outbound_netgroups()
                    logger.warning(
                        "Poll sweep cleaned stale block-relay peer %s — "
                        "event-driven disconnect path was bypassed",
                        addr,
                    )

                # Remove disconnected inbound peers (SAFETY NET)
                disconnected_in = [
                    a for a, p in list(self.inbound_peers.items())
                    if not p.is_connected()
                ]
                for addr in disconnected_in:
                    peer = self.inbound_peers.pop(addr)
                    self._cleanup_peer_state(addr)
                    # Update inbound netgroups tracking
                    group = self._netgroup(peer.host)
                    if group in self._inbound_netgroups:
                        self._inbound_netgroups[group] -= 1
                        if self._inbound_netgroups[group] <= 0:
                            del self._inbound_netgroups[group]
                    logger.warning(
                        "Poll sweep cleaned stale inbound peer %s — "
                        "event-driven disconnect path was bypassed",
                        addr,
                    )

                # Re-seed from DNS when we have no peers and no known
                # addresses — mirrors Bitcoin Core's ThreadDNSAddressSeed
                # which re-queries seeds when the address manager is empty.
                # Skipped under -connect (discover_peers() also self-gates, but
                # we short-circuit here to avoid the misleading "re-seeding"
                # log line every 30 s while pinned).
                total_outbound = len(self.peers) + len(self.block_relay_peers)
                if (
                    self.network_active
                    and not self._connect_only
                    and total_outbound == 0
                    and not self.known_addrs
                ):
                    logger.info(
                        "No connected peers and address pool is empty, "
                        "re-seeding from DNS..."
                    )
                    await self.discover_peers()

                    # Last-resort fixed-seed fallback once the 60 s grace has
                    # elapsed and DNS still produced nothing.  Layered AFTER the
                    # DNS re-seed above so the curated IPs only fall through when
                    # DNS has had its chance — never a bypass.
                    await self.maybe_add_fixed_seeds()

                # Network-active gate (Core net.cpp:2351/3022/3219): while
                # networking is disabled the outbound connect loop holds off
                # establishing ANY new connection — pinned --connect reconnects
                # AND addrman auto-outbound refill alike.  Existing peers stay
                # up (handled by the safety-net + health sweeps above, which run
                # unconditionally); only NEW establishment is suppressed.
                if self.network_active:
                    # Reconnect to --connect peers that have dropped
                    for host, port in self._connect_addrs:
                        addr = f"{host}:{port}"
                        if addr not in self.peers and addr not in self.block_relay_peers:
                            # --connect peers are always allowed; unban if needed
                            if self.ban_manager.is_banned(addr):
                                self.ban_manager.unban(addr)
                            if self.ban_manager.is_banned(host):
                                self.ban_manager.unban(host)
                            self.ban_manager.undiscourage(host)
                            try:
                                logger.info(f"Reconnecting to --connect peer {addr}")
                                await self.connect_to_node(host, port)
                            except Exception as e:
                                logger.warning(f"Failed to reconnect to {addr}: {e}")

                    # Refill outbound slots from addrman — the auto-outbound
                    # behaviour -connect disables (clearbit peer.zig:7050 gates
                    # maintainOutbound on connect_address == null).  Under -connect
                    # the only reconnection is the pinned-peer loop above.
                    if not self._connect_only:
                        # Refill full-relay outbound slots
                        if len(self.peers) < self.max_peers:
                            await self.connect_to_peers(start_height)

                        # Refill block-relay-only outbound slots
                        if len(self.block_relay_peers) < self.max_block_relay_only:
                            await self._connect_block_relay_peers(start_height)

                # Health check all peers (outbound + block-relay-only + inbound)
                all_peers = (
                    list(self.peers.values())
                    + list(self.block_relay_peers.values())
                    + list(self.inbound_peers.values())
                )
                for peer in all_peers:
                    if not peer.is_connected():
                        continue
                    if peer.latency > 5.0:
                        peer.adjust_score(-1)
                    elif peer.latency > 0 and peer.latency < 0.5:
                        peer.adjust_score(1)

                # Coarse per-connection inactivity sweep (Core parity:
                # CConnman::InactivityCheck @bitcoin-core/src/net.cpp:2013, run
                # once per socket-handler pass — never per packet).  The receive
                # path (Peer._read_exactly) arms NO per-read asyncio.timeout —
                # that per-read timer was the v2-recv RSS-burst leak (cancelled
                # TimerHandles piling up in loop._scheduled, 1.42M = ~750 MB at
                # the knee).  Instead each successful read stamps
                # ``peer._last_recv_monotonic``; here we disconnect any peer that
                # has received nothing within its stall timeout.  This is the
                # SINGLE place a genuine stall is now caught — a stalled peer is
                # still disconnected, just coarsely (bounded, O(peers) per 30 s
                # pass) instead of via an O(messages) per-read timer.  Runs over
                # the same ``all_peers`` snapshot taken above; ``disconnect()``
                # is awaited so its event-driven cleanup hook fires and the next
                # safety-net sweep finds the bucket already drained.
                stalled = [
                    p for p in all_peers
                    if p.is_connected() and p.is_recv_stalled()
                ]
                for peer in stalled:
                    logger.info(
                        "Inactivity sweep: disconnecting stalled peer "
                        "%s:%s (no wire bytes within %.0fs)",
                        peer.host, peer.port, peer._read_timeout,
                    )
                    try:
                        await peer.disconnect()
                    except Exception:
                        logger.debug(
                            "stalled-peer disconnect raised for %s:%s",
                            peer.host, peer.port, exc_info=True,
                        )

                # Update feefilter for full-relay peers only (skip block-relay-only)
                await self._broadcast_feefilter()

                # Reclaim never-answered in-flight partial compact blocks
                # (TTL sweep) — closes the 2026-06-02 RSS-leak driver for the
                # case where a peer announces a cmpctblock and silently never
                # sends the matching blocktxn without disconnecting.
                try:
                    await self._sweep_partial_cmpct_blocks()
                except Exception:
                    logger.debug("partial-cmpct sweep raised", exc_info=True)

                # Maintain up to MAX_HB_COMPACT_PEERS high-bandwidth compact-block
                # peers once out of IBD (replaces disconnected HB peers and
                # promotes initial HB peers when IBD finishes).
                try:
                    await self._maybe_promote_hb_compact_peers()
                except Exception:
                    logger.debug("hb-compact promotion raised", exc_info=True)

                # Prune stale ban/misbehaviour state.  sweep_expired drops
                # expired bans AND idle below-threshold score records (and
                # caps their per-record events ring) — it had NO periodic
                # caller before this, so scores grew unbounded under inbound
                # misbehaviour churn.
                try:
                    self.ban_manager.sweep_expired()
                except Exception:
                    logger.debug("ban_manager.sweep_expired raised",
                                 exc_info=True)

                # Sweep expired BIP 324 v1-fallback records.  ``_v1_only_addrs``
                # is lazily evicted on read (``_is_v1_only_addr``), but entries
                # for addresses never re-probed would accumulate indefinitely
                # on a long-running node that sees many unique v2-failing peers
                # (e.g. scan traffic).  This periodic bulk sweep caps retention
                # to at most one maintenance cycle (30 s) past V2_FALLBACK_TTL.
                try:
                    _now = time.time()
                    _stale_v1 = [
                        _a for _a, _ts in list(self._v1_only_addrs.items())
                        if _now - _ts > V2_FALLBACK_TTL
                    ]
                    for _a in _stale_v1:
                        self._v1_only_addrs.pop(_a, None)
                    if _stale_v1:
                        logger.debug(
                            "BIP 324 v1-fallback sweep: evicted %d expired "
                            "entries (%d remain)",
                            len(_stale_v1),
                            len(self._v1_only_addrs),
                        )
                    # Sweep stale failed-dial retry bookkeeping entries so
                    # addresses that failed 1-2 times and were never retried
                    # do not accumulate indefinitely.
                    _stale_retry = [
                        _a for _a, _ts in list(self.last_retry_time.items())
                        if _now - _ts > RETRY_RECORD_TTL
                    ]
                    for _a in _stale_retry:
                        self.last_retry_time.pop(_a, None)
                        self.retry_counts.pop(_a, None)
                except Exception:
                    logger.debug("v1_only_addrs sweep raised", exc_info=True)

                # RSS-leak backstop (2026-07-06, ouroboros OOM-loop root-cause).
                # The v2 receive path can leave coroutine frames the generational
                # GC under-collects between its own passes (~1 retained frame/msg
                # -> climbs to the 16G cgroup cap -> OOM ~every 7h, self-heals via
                # systemd Restart). A periodic FULL collection reclaims them when
                # the retention is a reference cycle; it is harmless (no behaviour
                # change) otherwise. Gated to every 10th sweep (~5 min) so it never
                # sits on the hot path, and self-limiting: kept from reaching the
                # multi-GB knee, each collection stays cheap. If RSS still climbs
                # after this lands, the root is a strong ref (not a cycle) and
                # needs the live referrer dump (_ouroboros-leak-hunt-2026-06-21.md
                # "NEXT STEP") for a targeted frame-retention fix.
                self._gc_sweep_count = getattr(self, "_gc_sweep_count", 0) + 1
                if self._gc_sweep_count >= 10:
                    self._gc_sweep_count = 0
                    try:
                        _freed = gc.collect()
                        if _freed:
                            logger.debug(
                                "periodic gc.collect reclaimed %d objects", _freed
                            )
                    except Exception:
                        logger.debug("periodic gc.collect raised", exc_info=True)

                # Wait before next maintenance
                await asyncio.sleep(30)

            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error(f"Error in maintain_connections: {e}")
                await asyncio.sleep(30)

    # BIP 133 Fee Filter

    def _init_feefilter_rounder(self) -> None:
        """Initialize the fee filter rounder (lazy initialization)."""
        if not hasattr(self, '_fee_filter_rounder'):
            self._fee_filter_rounder = FeeFilterRounder()

    def _get_current_feefilter(self) -> int:
        """Get the current fee filter rate from the mempool.

        Returns the minimum fee rate for transaction relay in sat/kvB.
        During IBD or if mempool is unavailable, returns MAX_MONEY to
        suppress all transaction announcements.
        """
        MAX_MONEY = 21_000_000 * 100_000_000  # 21 million BTC in satoshis

        if self._mempool is None:
            return MIN_RELAY_FEE_RATE

        # Check if we're in initial block download (IBD)
        # During IBD, set filter to MAX_MONEY to suppress tx announcements
        if hasattr(self, '_in_ibd') and self._in_ibd:
            return MAX_MONEY

        try:
            # Use get_mempool_info() which returns min_fee_rate in sat/vB
            info = self._mempool.get_mempool_info()
            min_rate_satvb = info.get("min_fee_rate", 0)
            # Convert sat/vB to sat/kvB
            return max(int(min_rate_satvb * 1000), MIN_RELAY_FEE_RATE)
        except Exception:
            return MIN_RELAY_FEE_RATE

    async def _broadcast_feefilter(self) -> None:
        """Send feefilter messages to peers with hysteresis.

        Implements BIP 133 with Bitcoin Core's timing and privacy behavior:
        - Exponentially distributed broadcast intervals (~10 min average)
        - Hysteresis: only expedite update if fee changed significantly
          (dropped below 75% or rose above 133% of last sent)
        - Random noise via FeeFilterRounder to prevent fingerprinting
        """
        self._init_feefilter_rounder()

        current_filter = self._get_current_feefilter()
        current_time = time.time()


        for p in self.get_all_ready_peers():
            # Skip block-relay-only peers (they don't relay transactions)
            if not p.relay_txs:
                continue
            # Core MaybeSendFeefilter (net_processing.cpp:5543): only peers
            # at FEEFILTER_VERSION (70013) or newer understand feefilter.
            if getattr(p, "common_version", 70016) < 70013:
                continue

            await self._maybe_send_feefilter(p, current_filter, current_time)

    async def _maybe_send_feefilter(
        self,
        peer: Peer,
        current_filter: int,
        current_time: float,
    ) -> None:
        """Send feefilter to a peer if conditions are met.

        Implements Bitcoin Core's MaybeSendFeefilter() logic:
        1. If scheduled time has passed, round and send if changed
        2. If fee changed significantly (3/4 to 4/3) and >5min until
           next scheduled send, expedite to within 5 minutes

        Args:
            peer: The peer to potentially send feefilter to
            current_filter: Current mempool minimum fee in sat/kvB
            current_time: Current timestamp
        """
        from ouroboros.p2p_messages import FeeFilterMessage

        # Check if it's time for scheduled broadcast
        if current_time > peer.next_feefilter_time:
            # Round with noise for privacy
            filter_to_send = self._fee_filter_rounder.round(current_filter)
            # Ensure minimum relay fee floor
            filter_to_send = max(filter_to_send, MIN_RELAY_FEE_RATE)

            # Only send if value changed
            if filter_to_send != peer.feefilter_sent:
                try:
                    msg = FeeFilterMessage(feerate=filter_to_send).to_network_message(
                        self.network
                    )
                    await peer.send_message(msg)
                    peer.feefilter_sent = filter_to_send
                    logger.debug(
                        f"Sent feefilter {filter_to_send} sat/kvB to "
                        f"{peer.host}:{peer.port}"
                    )
                except Exception as e:
                    logger.debug(f"Failed to send feefilter to {peer.host}:{peer.port}: {e}")

            # Schedule next broadcast with exponential distribution
            # Average interval is AVG_FEEFILTER_BROADCAST_INTERVAL (10 min)
            delay = random.expovariate(1.0 / AVG_FEEFILTER_BROADCAST_INTERVAL)
            peer.next_feefilter_time = current_time + delay

        # Check hysteresis: if fee changed substantially and next broadcast
        # is more than MAX_FEEFILTER_CHANGE_DELAY away, expedite it
        elif (
            current_time + MAX_FEEFILTER_CHANGE_DELAY < peer.next_feefilter_time
            and peer.feefilter_sent > 0
        ):
            # Hysteresis thresholds: 3/4 (75%) and 4/3 (133%)
            # current_filter < 3/4 * sent  OR  current_filter > 4/3 * sent
            if (
                current_filter < (3 * peer.feefilter_sent) // 4
                or current_filter > (4 * peer.feefilter_sent) // 3
            ):
                # Expedite: schedule within MAX_FEEFILTER_CHANGE_DELAY
                peer.next_feefilter_time = current_time + random.uniform(
                    0, MAX_FEEFILTER_CHANGE_DELAY
                )
                logger.debug(
                    f"Expedited feefilter for {peer.host}:{peer.port} "
                    f"(current={current_filter}, sent={peer.feefilter_sent})"
                )

    def set_ibd_state(self, in_ibd: bool) -> None:
        """Set the initial block download state.

        During IBD, feefilter is set to MAX_MONEY to suppress all
        transaction relay.

        Args:
            in_ibd: True if currently in initial block download
        """
        self._in_ibd = in_ibd

    # BIP 152 Compact Blocks #

    def set_mempool(self, mempool) -> None:
        """Provide the mempool for compact block reconstruction."""
        self._mempool = mempool

    def set_database(self, database) -> None:
        """Provide the database for block lookups (getblocktxn responses)."""
        self._database = database

    def set_compact_block_handler(self, handler) -> None:
        """Register a callback for fully-reconstructed compact blocks.

        handler(block_hash: bytes, header: bytes, txs: List[Transaction]) -> None

        ``header`` is the 80-byte block header from the cmpctblock message.
        ``txs`` is the complete ordered transaction list.

        Called once the full transaction list is assembled — either
        immediately when all short IDs matched the mempool, or after the
        getblocktxn/blocktxn round-trip fills in the missing slots.
        The handler should serialize header+txs into wire format and submit
        the resulting bytes to the block sync pipeline.
        """
        self._on_compact_block = handler

    async def negotiate_compact_blocks(self, peer: Peer) -> None:
        """Send ``sendcmpct`` to a newly-connected peer."""
        # Core net_processing.cpp:3864: only if the common version is at
        # least SHORT_IDS_BLOCKS_VERSION (70014).
        if getattr(peer, "common_version", 70016) < 70014:
            return
        msg = SendCmpctMessage(announce=False, version=self.compact_block_version)
        try:
            await peer.send_message(msg.to_network_message(self.network))
            logger.debug(f"Sent sendcmpct (v{self.compact_block_version}) to "
                         f"{peer.host}:{peer.port}")
        except Exception as e:
            logger.warning(f"Failed to send sendcmpct to {peer.host}:{peer.port}: {e}")

    def _invoke_compact_block_handler(
        self, block_hash: bytes, header: bytes, txs: list, peer: Peer
    ) -> None:
        """Invoke the registered compact-block handler, passing *peer* if accepted."""
        handler = self._on_compact_block
        if not handler:
            return
        try:
            handler(block_hash, header, txs, peer)
        except TypeError:
            # Backward compatibility with 3-arg handlers in tests/callers.
            handler(block_hash, header, txs)

    async def _maybe_promote_hb_compact_peers(self) -> int:
        """Promote up to MAX_HB_COMPACT_PEERS ready witness peers to BIP-152
        high-bandwidth compact-block relay (sendcmpct announce=True, version=2)
        once out of IBD.  Mirrors Core MaybeSetPeerAsAnnouncingHeaderAndIDs."""
        if self._in_initial_block_download():
            return 0

        # Prune disconnected/non-cmpct entries and deduplicate preserving order.
        live_hb: list[str] = []
        seen_hb: set[str] = set()
        for a in self._hb_compact_peers:
            if a in seen_hb:
                continue
            p = self.get_peer_by_addr(a)
            if p is not None and p.is_connected() and a in self.cmpct_peers:
                live_hb.append(a)
                seen_hb.add(a)
        self._hb_compact_peers = live_hb

        if len(self._hb_compact_peers) >= MAX_HB_COMPACT_PEERS:
            return 0

        # Prefer outbound full-relay peers, then inbound, ordered by best latency
        # and most recent block delivery.
        candidates: list[tuple[int, float, float, str, Peer]] = []
        for is_inbound, pool in ((0, self.peers), (1, self.inbound_peers)):
            for a, p in list(pool.items()):
                if a in seen_hb or a not in self.cmpct_peers:
                    continue
                if not p.is_connected():
                    continue
                if not (getattr(p, "services", 0) & NODE_WITNESS):
                    continue
                if getattr(p, "common_version", 70016) < 70014:
                    continue
                lat = p.min_ping if p.min_ping is not None else (p.latency or 999.0)
                last_blk = getattr(p, "last_block_time", 0.0) or 0.0
                candidates.append((is_inbound, -last_blk, lat, a, p))

        candidates.sort()
        promoted = 0
        for _, _, _, a, p in candidates:
            if len(self._hb_compact_peers) >= MAX_HB_COMPACT_PEERS:
                break
            if a in self._hb_compact_peers:
                continue
            # Reserve slot BEFORE awaiting send_message so concurrent on_sendcmpct
            # / maintain_connections coroutines cannot double-select the same peer.
            self._hb_compact_peers.append(a)
            msg = SendCmpctMessage(announce=True, version=self.compact_block_version)
            try:
                await p.send_message(msg.to_network_message(self.network))
                promoted += 1
                logger.info(
                    f"Promoted {a} to high-bandwidth compact-block peer "
                    f"({len(self._hb_compact_peers)}/{MAX_HB_COMPACT_PEERS})"
                )
            except Exception as e:
                self._hb_compact_peers = [x for x in self._hb_compact_peers if x != a]
                logger.debug(f"Failed to promote HB compact peer {a}: {e}")
        return promoted

    def _register_compact_handlers(self, peer: Peer, addr: str) -> None:
        """Wire up compact-block message handlers on a peer."""
        async def on_sendcmpct(msg: NetworkMessage):
            sc = SendCmpctMessage.from_payload(msg.payload)
            # Bitcoin Core net_processing.cpp line 3907:
            #   if (sendcmpct_version != CMPCTBLOCKS_VERSION) return;
            # Only version 2 (witness-based) is supported.  Ignore v1 entirely.
            from ouroboros.compact_blocks import CMPCTBLOCKS_VERSION
            if sc.version != CMPCTBLOCKS_VERSION:
                logger.debug(
                    f"Peer {addr} sent sendcmpct with unsupported version "
                    f"{sc.version} (expected {CMPCTBLOCKS_VERSION}); ignoring"
                )
                return
            self.cmpct_peers.add(addr)
            if sc.announce:
                peer.wants_cmpctblock = True
            logger.info(f"Peer {addr} supports compact blocks v{sc.version}"
                        f"{' (announce)' if sc.announce else ''}")
            await self._maybe_promote_hb_compact_peers()

        async def on_cmpctblock(msg: NetworkMessage):
            from ouroboros.compact_blocks import (
                MAX_CMPCTBLOCK_DEPTH,
                CompactBlock,
                ReadStatus,
            )
            # Block data is only ever requested from peers that can serve
            # witnesses (Core CanServeWitnesses, net_processing.cpp:1166).
            # Completing a cmpctblock means a getblocktxn / full-block getdata
            # to THIS peer, and a pre-segwit peer's prefilled txs carry no
            # witness (the reconstructed block would fail the witness
            # commitment and be perm-rejected).  Non-witness peers are now
            # accepted inbound (MIN_PEER_VERSION 31800), so ignore theirs.
            if not (getattr(peer, "services", 0) & NODE_WITNESS):
                logger.debug(f"Ignoring cmpctblock from non-NODE_WITNESS peer {addr}")
                return
            try:
                # Off the event loop: a 4 MB cmpctblock is ~65k txs of
                # pure-Python parsing, and every peer and the RPC wait
                # behind the loop (Core parses on its message thread).
                cb = await asyncio.to_thread(
                    CompactBlock.deserialize, msg.payload)
            except (ValueError, Exception) as exc:
                logger.warning(f"Malformed cmpctblock from {addr}: {exc}")
                return

            if self._is_cmpct_failed_in_sync(cb.block_hash, cb):
                logger.debug(
                    f"Ignoring cmpctblock {cb.block_hash.hex()[:16]}... from {addr}: "
                    f"block or parent is marked failed"
                )
                return

            # Skip blocks we already have stored/connected so duplicate or
            # unsolicited compact blocks never allocate partial state or leak
            # into BlockSync._ibd_block_buffer.
            if self._database is not None:
                try:
                    if self._database.has_block_hash(cb.block_hash):
                        logger.debug(
                            f"Ignoring already-known cmpctblock "
                            f"{cb.block_hash.hex()[:16]}... from {addr}"
                        )
                        return
                except Exception:
                    pass

            # Bitcoin Core net_processing.cpp line 4576 depth gate:
            #   if (pindex->nHeight <= m_chainman.ActiveChain().Height() + 2)
            # Only process compact blocks that are within MAX_CMPCTBLOCK_DEPTH
            # of our tip.  We look up the prev-block in our chain to derive
            # the announced height; fall through (best-effort) if unknown.
            if self._database is not None:
                try:
                    _, our_height = self._database.get_best_block()
                    # prev-block hash is at bytes [4:36] of an 80-byte header
                    prev_hash = cb.header[4:36]
                    prev_block = self._database.get_block(prev_hash)
                    if prev_block is not None:
                        prev_height = getattr(prev_block, 'height', None)
                        if prev_height is not None:
                            announced_height = prev_height + 1
                            if announced_height < our_height - MAX_CMPCTBLOCK_DEPTH:
                                logger.debug(
                                    f"Ignoring cmpctblock from {addr}: "
                                    f"height {announced_height} is more than "
                                    f"{MAX_CMPCTBLOCK_DEPTH} below our tip "
                                    f"{our_height}"
                                )
                                return
                except Exception:
                    pass  # height check is best-effort; proceed if unavailable

            # Validate structure before reconstruction (InitData gates)
            status = cb.validate()
            if status == ReadStatus.INVALID:
                logger.warning(
                    f"Invalid cmpctblock structure from {addr} "
                    f"(READ_STATUS_INVALID); ignoring"
                )
                return
            if status == ReadStatus.FAILED:
                logger.debug(
                    f"cmpctblock from {addr} failed structural check "
                    f"(short-ID collision / bucket overflow); ignoring"
                )
                return

            if self._mempool is not None:
                # Off the event loop: SipHash matching walks all mempool wtxids
                # (match_compact_block snapshots under mempool._lock first).
                partial_txs, missing = await asyncio.to_thread(
                    cb.reconstruct_partial, self._mempool
                )
            else:
                # No mempool — all txs are missing; allocate empty slots
                total = len(cb.short_ids) + len(cb.prefilled_txs)
                partial_txs = [None] * total
                # Pre-fill any prefilled txs even without a mempool
                for pf in cb.prefilled_txs:
                    partial_txs[pf.index] = pf.tx
                missing = [i for i in range(total) if partial_txs[i] is None]

            peer.last_block_time = time.time()
            if not missing:
                # All txs resolved immediately — fire the handler now.
                self._invoke_compact_block_handler(
                    cb.block_hash, cb.header, partial_txs, peer
                )
            else:
                # Per-peer in-flight cap (Core MAX_BLOCKS_IN_TRANSIT_PER_PEER):
                # before storing a new partial block, count this peer's
                # existing in-flight entries.  At/over the cap, evict THIS
                # peer's oldest entry (by insertion time) so a single peer can
                # never retain more than MAX_CMPCT_IN_FLIGHT_PER_PEER blocks
                # of Transaction objects.  The evicted block is not lost — it
                # is re-requested as a full block via getdata below, mirroring
                # on_blocktxn's existing fallback.
                peer_entries = [
                    (h, e[3]) for h, e in self._partial_cmpct_blocks.items()
                    if e[0] == addr
                ]
                if len(peer_entries) >= MAX_CMPCT_IN_FLIGHT_PER_PEER:
                    oldest_hash = min(peer_entries, key=lambda x: x[1])[0]
                    oldest_entry = self._partial_cmpct_blocks.pop(oldest_hash, None)
                    oldest_cb = oldest_entry[1] if oldest_entry else None
                    logger.debug(
                        "Peer %s at compact-block in-flight cap (%d); evicted "
                        "oldest %s, falling back to full-block getdata",
                        addr, MAX_CMPCT_IN_FLIGHT_PER_PEER,
                        oldest_hash.hex()[:16],
                    )
                    if not self._is_cmpct_failed_in_sync(oldest_hash, oldest_cb):
                        try:
                            from ouroboros.p2p_messages import (
                                MSG_WITNESS_BLOCK, GetDataMessage,
                            )
                            # MSG_WITNESS_BLOCK (0x40000002), never bare
                            # INV_TYPE_BLOCK: a witness-stripped segwit block fails
                            # the witness-commitment check and gets perm-rejected.
                            getdata = GetDataMessage(
                                inventory=[(MSG_WITNESS_BLOCK, oldest_hash)])
                            self._note_block_requested(oldest_hash)
                            await peer.send_message(
                                getdata.to_network_message(self.network))
                        except Exception as e:
                            logger.debug(
                                "getdata fallback for evicted cmpctblock failed: "
                                "%s", e,
                            )

                # Store partial state for the getblocktxn round-trip.
                # Keyed by block_hash; on_blocktxn will merge + fire handler.
                # BUG-2 fix: mirrors Core's PartiallyDownloadedBlock (blockencodings.h)
                # The entry is (announcing addr, CompactBlock, partial_txs,
                # monotonic insertion-time) so it can be attributed for
                # disconnect cleanup + the per-peer cap + the TTL sweep.
                self._partial_cmpct_blocks[cb.block_hash] = (
                    addr, cb, partial_txs, time.monotonic(),
                )
                from ouroboros.compact_blocks import BlockTransactionsRequest
                req = BlockTransactionsRequest(
                    block_hash=cb.block_hash, indices=missing)
                gbt = GetBlockTxnMessage(payload_bytes=req.serialize())
                try:
                    await peer.send_message(
                        gbt.to_network_message(self.network))
                except Exception as e:
                    logger.warning(f"Failed to send getblocktxn to {addr}: {e}")

        async def on_blocktxn(msg: NetworkMessage):
            from ouroboros.compact_blocks import BlockTransactions
            # Look the 32-byte block hash up before parsing the body: an
            # unsolicited blocktxn is a cheap miss in Core
            # (ProcessCompactBlockTxns, mapBlocksInFlight), not a 4 MB parse.
            block_hash = bytes(msg.payload[:32])
            if (len(block_hash) < 32
                    or block_hash not in self._partial_cmpct_blocks):
                logger.debug(
                    f"blocktxn from {addr}: no matching in-flight cmpctblock "
                    f"for {block_hash.hex()[:16]}...; ignoring"
                )
                return
            try:
                bt = await asyncio.to_thread(
                    BlockTransactions.deserialize, msg.payload)
            except (ValueError, Exception) as exc:
                logger.warning(f"Malformed blocktxn from {addr}: {exc}")
                return

            # Pop after the parse: the entry may have been completed, swept
            # or dropped on disconnect while the parse ran in its thread.
            partial_entry = self._partial_cmpct_blocks.pop(bt.block_hash, None)
            if partial_entry is None:
                logger.debug(
                    f"blocktxn from {addr}: in-flight cmpctblock "
                    f"{bt.block_hash.hex()[:16]}... gone during parse; ignoring"
                )
                return

            # Entry is (announcing addr, CompactBlock, partial_txs, ts).
            _entry_addr, _cb, partial_txs, _ts = partial_entry

            # Merge: fill None slots (in ascending index order) with the
            # transactions from the blocktxn response.  Bitcoin Core
            # PartiallyDownloadedBlock::FillBlock works the same way —
            # missing indices were sent in order, so responses arrive
            # in the same order.
            received_iter = iter(bt.transactions)
            try:
                for i, tx in enumerate(partial_txs):
                    if tx is None:
                        partial_txs[i] = next(received_iter)
            except StopIteration:
                logger.warning(
                    f"blocktxn from {addr}: fewer txs than expected for "
                    f"{bt.block_hash.hex()[:16]}...; falling back to getdata"
                )
                # Fall back: request the full block via getdata
                if not self._is_cmpct_failed_in_sync(bt.block_hash, _cb):
                    try:
                        from ouroboros.p2p_messages import MSG_WITNESS_BLOCK, GetDataMessage
                        getdata = GetDataMessage(inventory=[(MSG_WITNESS_BLOCK, bt.block_hash)])
                        self._note_block_requested(bt.block_hash)
                        await peer.send_message(getdata.to_network_message(self.network))
                    except Exception as e:
                        logger.warning(f"Failed to send getdata fallback: {e}")
                return

            # Verify all slots are filled
            if any(tx is None for tx in partial_txs):
                logger.warning(
                    f"blocktxn from {addr}: unfilled tx slots after merge for "
                    f"{bt.block_hash.hex()[:16]}...; falling back to getdata"
                )
                if not self._is_cmpct_failed_in_sync(bt.block_hash, _cb):
                    try:
                        from ouroboros.p2p_messages import MSG_WITNESS_BLOCK, GetDataMessage
                        getdata = GetDataMessage(inventory=[(MSG_WITNESS_BLOCK, bt.block_hash)])
                        self._note_block_requested(bt.block_hash)
                        await peer.send_message(getdata.to_network_message(self.network))
                    except Exception as e:
                        logger.warning(f"Failed to send getdata fallback: {e}")
                return

            # All txs assembled — fire the registered block handler unless the
            # block (or its parent) was marked failed in the meantime.
            if self._is_cmpct_failed_in_sync(bt.block_hash, _cb):
                return
            peer.last_block_time = time.time()
            self._invoke_compact_block_handler(
                bt.block_hash, _cb.header, partial_txs, peer
            )

        async def on_getblocktxn(msg: NetworkMessage):
            """Handle getblocktxn: respond with requested transactions.

            Bitcoin Core net_processing.cpp lines 4245-4303:
            - Silently ignore requests for blocks we don't have.
            - Only serve blocks within MAX_BLOCKTXN_DEPTH (10) of tip;
              for older blocks send a full block (MSG_WITNESS_BLOCK) instead.
            - Misbehave on out-of-bounds tx indices.
            """
            from ouroboros.compact_blocks import (
                MAX_BLOCKTXN_DEPTH,
                BlockTransactionsRequest,
                build_blocktxn_payload,
            )
            try:
                req = BlockTransactionsRequest.deserialize(msg.payload)
                logger.debug(
                    f"Received getblocktxn from {addr}: "
                    f"{req.block_hash.hex()} ({len(req.indices)} indices)")
                # Look up the full block in our database
                if self._database is not None:
                    # Raw bytes, not get_block(): the parsed Block drops
                    # witnesses, and blocktxn must carry them (BIP 144).
                    raw = await asyncio.to_thread(
                        self._database.get_block_bytes, req.block_hash)
                    if raw is None:
                        logger.debug(
                            f"getblocktxn: block not found "
                            f"{req.block_hash.hex()}")
                        return

                    # Core SendBlockTransactions: within MAX_BLOCKTXN_DEPTH of
                    # the tip answer blocktxn; deeper, send the full witness
                    # block instead (the requester is on a stale branch).
                    block_height = self._database.get_block_height_by_hash(
                        req.block_hash)
                    _, tip_height = self._database.get_best_block()
                    if (block_height is not None and tip_height is not None
                            and block_height < tip_height - MAX_BLOCKTXN_DEPTH):
                        logger.debug(
                            f"getblocktxn: {req.block_hash.hex()} at height "
                            f"{block_height} is > {MAX_BLOCKTXN_DEPTH} below "
                            f"tip {tip_height}; sending full block")
                        await peer.send_message(NetworkMessage(
                            command="block", payload=bytes(raw),
                            magic=get_magic(self.network)))
                        return

                    payload = build_blocktxn_payload(
                        raw, req.block_hash, list(req.indices))
                    out_of_bounds = payload is None
                    if out_of_bounds:
                        # Core: Misbehaving "getblocktxn with out-of-bounds
                        # tx indices"; nothing is sent.
                        logger.warning(
                            f"getblocktxn from {addr}: out-of-bounds "
                            "index; dropping response")
                        return
                    await peer.send_message(
                        BlockTxnMessage(payload_bytes=payload)
                        .to_network_message(self.network))
            except Exception as e:
                logger.warning(f"Error handling getblocktxn from {addr}: {e}")

        async def on_sendheaders(msg: NetworkMessage):
            peer.wants_headers = True
            logger.debug(f"Peer {addr} wants headers announcements")

        async def on_feefilter(msg: NetworkMessage):
            from ouroboros.p2p_messages import FeeFilterMessage
            ff = FeeFilterMessage.from_payload(msg.payload)
            peer.peer_feefilter = ff.feerate
            logger.debug(f"Peer {addr} feefilter: {ff.feerate} sat/kB")

        async def on_wtxidrelay(msg: NetworkMessage):
            logger.debug(f"Peer {addr} supports wtxid relay")

        async def on_sendaddrv2(msg: NetworkMessage):
            # W117 BUG-2 FIX: must set peer.addrv2 = True so subsequent address
            # gossip can use the addrv2 wire format.  The handshake-time path
            # (peer.py:775/1322) already does this, but BIP-155 permits
            # sendaddrv2 anywhere before the first addr/addrv2 message and
            # some peer implementations send it post-handshake.  Prior to the
            # fix the handler just logged and left peer.addrv2 = False, so
            # Tor v3 / I2P / CJDNS peers were silently downgraded to the
            # legacy addr format.
            peer.addrv2 = True
            logger.debug(f"Peer {addr} supports addrv2")

        async def on_notfound(msg: NetworkMessage):
            from ouroboros.p2p_messages import (
                INV_TYPE_BLOCK,
                INV_TYPE_COMPACT_BLOCK,
                MSG_WITNESS_BLOCK,
                MSG_WITNESS_TX,
                NotFoundMessage,
            )
            nf = NotFoundMessage.from_payload(msg.payload)
            logger.debug(f"Peer {addr} notfound: {len(nf.inventory)} items")
            # A notfound answers the tx requests it names (Core
            # ReceivedResponse): free their per-peer in-flight slots.
            blk_sync = getattr(self, "block_sync", None)
            if blk_sync is not None and hasattr(blk_sync, "on_tx_answered"):
                tx_hashes = [
                    h for t, h in nf.inventory
                    if t in (INV_TYPE_TX, MSG_WITNESS_TX, MSG_WTX)
                ]
                if tx_hashes:
                    await blk_sync.on_tx_answered(peer, tx_hashes)
            # For block hashes, immediately clear the stalled peer and rotate
            # the request to another peer instead of waiting out HEAD_TIMEOUT.
            if blk_sync is not None and hasattr(blk_sync, "on_block_notfound"):
                blk_hashes = [
                    h for t, h in nf.inventory
                    if t in (INV_TYPE_BLOCK, MSG_WITNESS_BLOCK, INV_TYPE_COMPACT_BLOCK)
                ]
                if blk_hashes:
                    await blk_sync.on_block_notfound(peer, blk_hashes)

        async def on_mempool(msg: NetworkMessage):
            # BIP-35: gate the MEMPOOL handler on whether *we* advertised
            # NODE_BLOOM in our version message. This mirrors Bitcoin
            # Core net_processing.cpp ~4855:
            #     if (!(peer.m_our_services & NODE_BLOOM) &&
            #         !pfrom.HasPermission(NetPermissionFlags::Mempool))
            # The BIP-37 fRelay (peer.relay_txs) check is independent —
            # it gates outbound tx-INV relay, not mempool dump requests.
            from ouroboros.p2p_messages import (
                INV_TYPE_TX,
                MSG_WTX,
                NODE_BLOOM,
                NODE_WITNESS,
                InvMessage,
            )
            if not (peer.our_services & NODE_BLOOM):
                logger.debug(
                    f"Ignoring mempool request from {addr}: "
                    "NODE_BLOOM not advertised"
                )
                return
            if self._mempool is None:
                return
            mp_lock = getattr(self._mempool, "_lock", None)
            if mp_lock is not None:
                with mp_lock:
                    all_txids = list(self._mempool.transactions.keys())
            else:
                all_txids = list(self._mempool.transactions.keys())
            if not all_txids:
                return
            # Use wtxid (MSG_WTX) inv type for peers that advertised
            # NODE_WITNESS; otherwise fall back to MSG_TX (legacy txid).
            # Chunk at MAX_INV_SZ = 50_000 (Bitcoin Core protocol.h).
            MAX_INV_SZ = 50000
            inv_type = MSG_WTX if (peer.services & NODE_WITNESS) else INV_TYPE_TX
            for chunk_start in range(0, len(all_txids), MAX_INV_SZ):
                chunk = all_txids[chunk_start:chunk_start + MAX_INV_SZ]
                inv = InvMessage([(inv_type, txid) for txid in chunk])
                try:
                    await peer.send_message(inv.to_network_message(self.network))
                except Exception as e:
                    logger.warning(f"Failed to send mempool inv to {addr}: {e}")
                    return

        peer.register_handler("sendcmpct", on_sendcmpct)
        peer.register_handler("cmpctblock", on_cmpctblock)
        # A sendcmpct received between VERSION and VERACK was recorded on the
        # Peer (Core processes SENDCMPCT pre-verack, net_processing.cpp:3901);
        # replay it now that the handler is wired so cmpct_peers is updated.
        pending_sc = getattr(peer, "_pending_sendcmpct_payload", None)
        if pending_sc is not None:
            peer._pending_sendcmpct_payload = None
            asyncio.ensure_future(on_sendcmpct(NetworkMessage(
                command="sendcmpct", payload=pending_sc,
                magic=get_magic(self.network),
            )))
        peer.register_handler("blocktxn", on_blocktxn)
        peer.register_handler("getblocktxn", on_getblocktxn)
        peer.register_handler("sendheaders", on_sendheaders)
        peer.register_handler("feefilter", on_feefilter)
        peer.register_handler("wtxidrelay", on_wtxidrelay)
        peer.register_handler("sendaddrv2", on_sendaddrv2)
        peer.register_handler("notfound", on_notfound)
        peer.register_handler("mempool", on_mempool)

    # BIP-111 bloom filter disconnect handlers

    def _register_bloom_handlers(self, peer: Peer, addr: str) -> None:
        """Register BIP-111 disconnect handlers for bloom filter messages.

        Per BIP-111 and bitcoin-core/src/net_processing.cpp:4964-4990, when a
        peer sends filterload, filteradd, or filterclear and we have NOT
        advertised NODE_BLOOM, we MUST disconnect the peer.  We never
        advertise NODE_BLOOM unless peer_bloom_filters=True (config default:
        False) because we have no CBloomFilter implementation — advertising it
        would be a protocol violation.

        merkleblock is server→client (unusual as an inbound message); we log
        and drop it without disconnecting, matching Core's ignore path for
        unexpected server-side messages.
        """
        from ouroboros.p2p_messages import NODE_BLOOM

        async def on_filterload(msg: NetworkMessage):
            # BIP-111 / Core net_processing.cpp:4965:
            #   if (!(peer.m_our_services & NODE_BLOOM)) { pfrom.fDisconnect = true; return; }
            if not (peer.our_services & NODE_BLOOM):
                logger.warning(
                    f"BIP-111: disconnecting {addr} — sent filterload but "
                    "NODE_BLOOM not advertised"
                )
                asyncio.ensure_future(peer.disconnect())
                return
            # NODE_BLOOM is advertised (peer_bloom_filters=True in config) but
            # we have no CBloomFilter implementation.  Log and drop rather
            # than crashing; this path is unreachable with the default config.
            logger.warning(
                f"filterload from {addr}: BIP-37 not implemented; "
                "disconnecting (no CBloomFilter)"
            )
            asyncio.ensure_future(peer.disconnect())

        async def on_filteradd(msg: NetworkMessage):
            # BIP-111 / Core net_processing.cpp:4988-4990: same NODE_BLOOM gate.
            if not (peer.our_services & NODE_BLOOM):
                logger.warning(
                    f"BIP-111: disconnecting {addr} — sent filteradd but "
                    "NODE_BLOOM not advertised"
                )
                asyncio.ensure_future(peer.disconnect())
                return
            logger.warning(
                f"filteradd from {addr}: BIP-37 not implemented; "
                "disconnecting (no CBloomFilter)"
            )
            asyncio.ensure_future(peer.disconnect())

        async def on_filterclear(msg: NetworkMessage):
            # BIP-111 / Core net_processing.cpp:5016-5018: same NODE_BLOOM gate.
            if not (peer.our_services & NODE_BLOOM):
                logger.warning(
                    f"BIP-111: disconnecting {addr} — sent filterclear but "
                    "NODE_BLOOM not advertised"
                )
                asyncio.ensure_future(peer.disconnect())
                return
            logger.warning(
                f"filterclear from {addr}: BIP-37 not implemented; "
                "disconnecting (no CBloomFilter)"
            )
            asyncio.ensure_future(peer.disconnect())

        async def on_merkleblock(msg: NetworkMessage):
            # merkleblock is an outbound server→client message; receiving it
            # inbound is unusual (e.g. a misbehaving peer or test harness).
            # Core ignores it silently; we log at debug and drop.
            logger.debug(
                f"Received unexpected merkleblock from {addr}; dropping "
                "(merkleblock is a server→client message)"
            )

        peer.register_handler("filterload", on_filterload)
        peer.register_handler("filteradd", on_filteradd)
        peer.register_handler("filterclear", on_filterclear)
        peer.register_handler("merkleblock", on_merkleblock)

    # Address gossip (addr / addrv2 / getaddr)

    def _register_addr_handlers(self, peer: Peer, addr: str) -> None:
        """Wire up addr/addrv2/getaddr handlers on a peer."""

        async def on_addr(msg: NetworkMessage):
            try:
                am = AddrMessage.from_payload(msg.payload)
            except AddrCountExceeded as e:
                self._misbehave_oversize_addr(peer, e)
                return
            except Exception as e:
                logger.debug(f"Error parsing addr from {addr}: {e}")
                return
            try:
                if not self._rate_limit_addr_relay(addr, len(am.addresses)):
                    return
                # INBOUND-addr token bucket (Core ProcessAddrs:5644-5671): cap how
                # many of this message's addresses we actually process; excess is
                # dropped (rate-limited).  Shared per-peer bucket across addr/addrv2.
                admit = self._admit_addrs_token_bucket(peer, len(am.addresses))
                added = 0
                relay: list = []
                _now = time.time()
                for ts, net_addr in am.addresses[:admit]:
                    # Core net_processing.cpp:5678-5680: clamp timestamps that
                    # are either pre-2001 (nTime <= 100_000_000) or more than
                    # 10 minutes in the future (> now + 10min).  Clamped to
                    # (now - 5 days) so the entry is treated as stale but
                    # still stored.  Core does NOT drop stale-but-clamped addrs.
                    ts_f = float(ts)
                    if ts_f <= 100_000_000 or ts_f > _now + 600:
                        ts_f = _now - 5 * 24 * 3600
                    host_str = self._netaddr_to_host(net_addr)
                    if host_str and not self.ban_manager.is_banned_or_discouraged(host_str):
                        if self.addrman.add(
                            host_str, net_addr.port,
                            services=net_addr.services,
                            timestamp=ts_f,
                            source=addr,
                        ):
                            added += 1
                        self._add_known_addr(f"{host_str}:{net_addr.port}")
                        relay.append((ts, net_addr))
                if added:
                    logger.debug(f"Learned {added} new addresses from {addr}")
                    # Relay to 1-2 random peers: a fresh message holding only
                    # the entries we admitted and processed, never the raw
                    # inbound bytes (which carry everything the bucket dropped).
                    await self._relay_addr(
                        AddrMessage(addresses=relay).to_network_message(
                            self.network),
                        exclude=addr,
                    )
            except Exception as e:
                logger.debug(f"Error handling addr from {addr}: {e}")

        async def on_addrv2(msg: NetworkMessage):
            try:
                try:
                    am = AddrV2Message.from_payload(msg.payload)
                except AddrCountExceeded as e:
                    self._misbehave_oversize_addr(peer, e)
                    return
                if not self._rate_limit_addr_relay(addr, len(am.addresses)):
                    return
                # INBOUND-addr token bucket (Core ProcessAddrs:5644-5671): same
                # per-peer bucket as on_addr — both addr and addrv2 spend tokens
                # from ``peer.addr_token_bucket``.
                admit = self._admit_addrs_token_bucket(peer, len(am.addresses))
                added = 0
                relay = []
                _now = time.time()
                for entry in am.addresses[:admit]:
                    # AddrV2Entry is a @dataclass — use attribute access, not
                    # dict-style .get().  Prior to W117 FIX-57 this was
                    # entry.get("network_id", 0) which raised AttributeError
                    # and was silently swallowed by the broad ``except`` below,
                    # making every received addrv2 entry a no-op.
                    net_id = entry.network_id
                    if net_id not in (1, 2, 4):
                        continue  # skip I2P/CJDNS for now (1=IPv4, 2=IPv6, 4=Tor v3)
                    addr_bytes = entry.addr
                    port = entry.port
                    services = entry.services
                    ts = entry.time
                    # Core net_processing.cpp:5678-5680: same clamp as addr.
                    ts_f = float(ts)
                    if ts_f <= 100_000_000 or ts_f > _now + 600:
                        ts_f = _now - 5 * 24 * 3600
                    host_str = self._addr_bytes_to_host(net_id, addr_bytes)
                    if host_str and not self.ban_manager.is_banned_or_discouraged(host_str):
                        if self.addrman.add(
                            host_str, port,
                            services=services,
                            timestamp=ts_f,
                            source=addr,
                        ):
                            added += 1
                        self._add_known_addr(f"{host_str}:{port}")
                        relay.append(entry)
                if added:
                    logger.debug(f"Learned {added} new addresses (v2) from {addr}")
                    # Same as on_addr: relay re-serialized admitted entries only.
                    await self._relay_addr(
                        AddrV2Message(addresses=relay).to_network_message(
                            self.network),
                        exclude=addr,
                    )
            except (ValueError, struct.error) as e:
                # Expected for malformed wire payloads (truncated, bad varint,
                # oversize address).  ``AddrV2Message.from_payload`` raises
                # ValueError; varint/struct unpacking can raise struct.error.
                logger.debug(f"Error parsing addrv2 from {addr}: {e}")
            except (AttributeError, KeyError, TypeError) as e:
                # Programming-error class: must NOT be silently swallowed at
                # debug level.  W117 BUG-1 was an AttributeError hidden by the
                # previous broad ``except Exception`` clause.  Re-raising would
                # tear down the peer handler; logging at error keeps the node
                # alive but ensures these surface in production logs.
                logger.error(
                    f"on_addrv2 internal error from {addr}: {e}", exc_info=True
                )

        async def on_getaddr(msg: NetworkMessage):
            try:
                # (a) Ignore getaddr from OUTBOUND connections.  Core
                # net_processing.cpp:4822 — a node that can only make outgoing
                # connections (e.g. behind NAT) answering getaddr is an
                # eclipse-amplification vector; only inbound peers are answered.
                if not peer.inbound:
                    logger.debug(
                        f"Ignoring getaddr from outbound peer {addr}"
                    )
                    return
                # (a) GETADDR-once per connection.  Core net_processing.cpp:4833
                # (peer.m_getaddr_recvd): only the first getaddr per connection is
                # answered; later ones are ignored to discourage addr stamping and
                # repeated full-addrman draining.
                if peer.getaddr_recvd:
                    logger.debug(f"Ignoring repeated getaddr from {addr}")
                    return
                peer.getaddr_recvd = True
                # (b) 23%-cap: min(1000, floor(23 * size / 100)).  Core
                # net_processing.cpp:4842/4844 -> addrman GetAddr_ (addrman.cpp:797),
                # served from the per-network response cache (net.cpp:3702).
                infos = self._get_addr_response(peer)
                if not infos:
                    return
                from ouroboros.p2p_messages import NetworkAddress
                addresses = []
                for info in infos:
                    try:
                        net_addr = NetworkAddress.from_ipv4(
                            info.host, info.port, services=info.services,
                        )
                        addresses.append((int(info.last_seen), net_addr))
                    except (ValueError, AttributeError):
                        continue
                if addresses:
                    resp = AddrMessage(addresses=addresses)
                    await peer.send_message(
                        resp.to_network_message(self.network)
                    )
                    logger.debug(
                        f"Sent {len(addresses)} addresses to {addr}"
                    )
            except Exception as e:
                logger.debug(f"Error handling getaddr from {addr}: {e}")

        peer.register_handler("addr", on_addr)
        peer.register_handler("addrv2", on_addrv2)
        peer.register_handler("getaddr", on_getaddr)

    def _get_addr_response(self, peer: Peer) -> list:
        """Addresses to answer *peer*'s getaddr with, from a per-network cache.

        Core ``CConnman::GetAddresses(CNode& requestor, ...)`` (net.cpp:3702-3737):
        one cached reply per ``m_network_key`` (derived from the local address the
        connection was accepted on), redrawn only after 21 h + rand(6 h).  Without
        it every reconnect yields a fresh 23% sample, so a peer can enumerate the
        whole addrman and correlate the timestamps it sees across our onion and
        clearnet listeners.
        """
        key = peer.addr_bind
        now = time.time()
        entry = self._addr_response_caches.get(key)
        if entry is None or entry[1] < now:
            # Snapshot the entries (Core caches CAddress values): later addrman
            # updates to last_seen/services must not show through the cache.
            addrs = [
                copy.copy(info)
                for info in self.addrman.get_addresses_for_sharing(
                    max_addresses=1000, max_pct=23,
                )
            ]
            expiry = now + 21 * 3600 + random.uniform(0, 6 * 3600)
            entry = [addrs, expiry]
            self._addr_response_caches[key] = entry
        return entry[0]

    async def _send_getaddr(self, peer: Peer) -> None:
        try:
            msg = GetAddrMessage().to_network_message(self.network)
            await peer.send_message(msg)
            logger.debug(f"Sent getaddr to {peer.host}:{peer.port}")
        except Exception as e:
            logger.debug(f"Failed to send getaddr to {peer.host}:{peer.port}: {e}")

    def _misbehave_oversize_addr(self, peer: Peer, err: AddrCountExceeded) -> None:
        """Core ProcessAddrs (net_processing.cpp:5635-5638): an addr/addrv2
        with more than MAX_ADDR_TO_SEND entries is ``Misbehaving`` and is
        neither processed nor relayed.  Core v31 Misbehaving always
        discourages + disconnects, so score at the instant-ban level; the
        ban manager's callback does the disconnect (honouring noban/manual)."""
        logger.warning(
            f"{err.command} message size = {err.count} from "
            f"{peer.host}:{peer.port} (> {MAX_ADDR_TO_SEND}) "
            "— misbehaving"
        )
        # The connection key, not the bare host: the noban/manual/local
        # exemptions are decided per connection (_punish).
        self.misbehaving(
            f"{peer.host}:{peer.port}", 100,
            f"{err.command} message size = {err.count}",
        )

    async def _relay_addr(self, msg: NetworkMessage, exclude: str = "") -> None:
        all_items = list(self.peers.items()) + list(self.inbound_peers.items())
        candidates = [
            p for a, p in all_items
            if a != exclude and p.is_connected() and p.relay_txs
        ]
        targets = random.sample(candidates, min(2, len(candidates)))
        for p in targets:
            # AWAIT the relay send (bounded by a timeout) instead of
            # asyncio.ensure_future(p.send_message(msg)). The fire-and-forget
            # form parked a Task on writer.drain() forever against any relay
            # target that stops draining its socket, and each parked Task held
            # the full inbound `msg` (NetworkMessage + its two read buffers)
            # alive — the only un-bounded message-capturing Task in the node.
            # Under load that piled up millions of Tasks: the 2026-06-20 box OOM
            # captured ~2.5M retained messages (tracemalloc at peer.py:1910/1731,
            # 5M read-objects). Awaiting here back-pressures the recv loop (its
            # callers on_addr/on_addrv2 already `await _relay_addr`); a peer that
            # cannot accept the relay within the timeout is dropped, mirroring
            # Bitcoin Core, which disconnects a peer whose send buffer stays full
            # (net.cpp SocketSendData / nSendSize). No Task is left holding `msg`.
            try:
                await asyncio.wait_for(
                    p.send_message(msg), timeout=ADDR_RELAY_SEND_TIMEOUT
                )
            except asyncio.TimeoutError:
                logger.debug(
                    f"addr relay to {p.host}:{p.port} timed out "
                    f"(peer not draining) — disconnecting"
                )
                asyncio.ensure_future(p.disconnect())
            except Exception:
                pass

    def _rate_limit_addr_relay(self, addr: str, count: int) -> bool:
        now = time.time()
        day_start = self._addr_relay_day.get(addr, 0)
        if now - day_start > 86400:
            self._addr_relay_counts[addr] = 0
            self._addr_relay_day[addr] = now
        self._addr_relay_counts[addr] += count
        return self._addr_relay_counts[addr] <= 1000

    @staticmethod
    def _refill_addr_token_bucket(peer: Peer) -> None:
        """Refill ``peer``'s inbound-addr token bucket (Core ProcessAddrs:5644-5652).

        The bucket refills at ``MAX_ADDR_RATE_PER_SECOND`` (0.1 tok/s) since the
        last refill, soft-capped at ``MAX_ADDR_PROCESSING_TOKEN_BUCKET`` (1000),
        and the timestamp is advanced unconditionally.  Uses a MONOTONIC clock
        (Core ``NodeClock`` is monotonic for this purpose) so a wall-clock jump
        cannot mint or freeze tokens.
        """
        now = time.monotonic()
        if peer.addr_token_bucket < MAX_ADDR_PROCESSING_TOKEN_BUCKET:
            # Don't increment if already full (Core: skip the add when at cap).
            time_diff = now - peer.addr_token_timestamp
            increment = max(time_diff, 0.0) * MAX_ADDR_RATE_PER_SECOND
            peer.addr_token_bucket = min(
                peer.addr_token_bucket + increment,
                MAX_ADDR_PROCESSING_TOKEN_BUCKET,
            )
        peer.addr_token_timestamp = now

    def _admit_addrs_token_bucket(self, peer: Peer, total: int) -> int:
        """How many of ``total`` received addresses pass the token bucket.

        Core ProcessAddrs (net_processing.cpp:5654-5671): refill the bucket, then
        for each address spend one token; once the bucket drops below 1.0 the
        remaining addresses are dropped (rate-limited) unless the peer holds the
        Addr net-permission.  We have no permission system, so every inbound peer
        is rate-limited (``rate_limited = True``), exactly Core's default-peer
        behaviour.  Returns the count to actually process; bumps the peer's
        ``addr_processed`` / ``addr_rate_limited`` getpeerinfo counters.
        """
        self._refill_addr_token_bucket(peer)
        admitted = 0
        for _ in range(total):
            if peer.addr_token_bucket < 1.0:
                # rate_limited (no Addr permission) -> drop the rest.
                break
            peer.addr_token_bucket -= 1.0
            admitted += 1
        rate_limited = total - admitted
        peer.addr_processed += admitted
        peer.addr_rate_limited += rate_limited
        return admitted

    @staticmethod
    def _netaddr_to_host(net_addr) -> str | None:
        ip_bytes = net_addr.ip
        # IPv4-mapped IPv6: ::ffff:a.b.c.d
        if ip_bytes[:12] == b"\x00" * 10 + b"\xff\xff":
            return ".".join(str(b) for b in ip_bytes[12:16])
        # Pure IPv4 (shouldn't happen in protocol, but be safe)
        if len(ip_bytes) == 4:
            return ".".join(str(b) for b in ip_bytes)
        return None

    @staticmethod
    def _addr_bytes_to_host(net_id: int, addr_bytes: bytes) -> str | None:
        """Convert BIP155 address bytes to human-readable host string.

        Supports:
        - net_id=1: IPv4 (4 bytes)
        - net_id=2: IPv6 (16 bytes) - currently skipped
        - net_id=4: Tor v3 (32 bytes ed25519 pubkey)
        - net_id=5: I2P (32 bytes SHA256 hash of destination)
        """
        if net_id == 1 and len(addr_bytes) == 4:
            return ".".join(str(b) for b in addr_bytes)
        if net_id == 2 and len(addr_bytes) == 16:
            # IPv6 — skip for outbound connections for now
            return None
        if net_id == 4 and len(addr_bytes) == 32:
            # Tor v3: 32-byte ed25519 pubkey → base32-encode with checksum
            # Onion v3 address = base32(pubkey || checksum || version)
            # checksum = first 2 bytes of SHA3-256(".onion checksum" || pubkey || version)
            import hashlib as _hl
            version_byte = b"\x03"
            checksum_prefix = b".onion checksum"
            h = _hl.sha3_256(checksum_prefix + addr_bytes + version_byte).digest()
            checksum = h[:2]
            onion_body = addr_bytes + checksum + version_byte
            onion_host = base64.b32encode(onion_body).decode("ascii").lower() + ".onion"
            return onion_host
        if net_id == 5 and len(addr_bytes) == 32:
            # I2P: 32-byte SHA256 hash of destination → base32 .b32.i2p address
            # The address is the base32 encoding of the hash (without padding)
            i2p_host = base64.b32encode(addr_bytes).decode("ascii").lower().rstrip("=") + ".b32.i2p"
            return i2p_host
        return None

    # --- BIP 330 Erlay Reconciliation ---

    async def _negotiate_erlay(self, peer: Peer, addr: str) -> None:
        if not peer.relay_txs:
            # Block-relay-only peers don't participate in tx reconciliation
            return
        # BIP 330 requires wtxid relay; Core only offers reconciliation to a
        # peer whose common version is >= WTXID_RELAY_VERSION (70016).
        if getattr(peer, "common_version", 70016) < 70016:
            return
        try:
            salt = random.getrandbits(64)
            self._erlay_local_salts[addr] = salt
            msg = SendTxRcnclMessage(version=1, salt=salt)
            await peer.send_message(msg.to_network_message(self.network))
            logger.debug(
                f"Sent sendtxrcncl (salt={salt:#018x}) to {addr}"
            )
        except Exception as e:
            logger.warning(f"Failed to send sendtxrcncl to {addr}: {e}")

    def _register_erlay_handlers(self, peer: Peer, addr: str) -> None:
        """Wire up BIP 330 Erlay message handlers on a peer."""

        async def on_sendtxrcncl(msg: NetworkMessage):
            """Handle incoming sendtxrcncl — complete Erlay negotiation."""
            try:
                rcncl = SendTxRcnclMessage.from_payload(msg.payload)
                if rcncl.version < 1:
                    logger.debug(
                        f"Peer {addr} sendtxrcncl version {rcncl.version} "
                        "not supported, ignoring"
                    )
                    return

                our_salt = self._erlay_local_salts.get(addr)
                if our_salt is None:
                    # We haven't sent our sendtxrcncl yet — this is the
                    # peer initiating.  Send ours in reply.
                    our_salt = random.getrandbits(64)
                    self._erlay_local_salts[addr] = our_salt
                    reply = SendTxRcnclMessage(version=1, salt=our_salt)
                    await peer.send_message(
                        reply.to_network_message(self.network)
                    )

                # Erlay is now active on this connection
                recon_set = ReconciliationSet(
                    local_salt=our_salt,
                    remote_salt=rcncl.salt,
                )
                self._erlay_peers[addr] = recon_set
                self._erlay_pending_recon[addr] = False
                logger.info(
                    f"Erlay negotiated with {addr} "
                    f"(version={rcncl.version}, "
                    f"remote_salt={rcncl.salt:#018x})"
                )
            except Exception as e:
                logger.warning(
                    f"Error handling sendtxrcncl from {addr}: {e}"
                )

        async def on_reqtxrcncl(msg: NetworkMessage):
            """Handle incoming reconciliation request — respond with a
            sketch of our local reconciliation set."""
            try:
                req = ReqTxRcnclMessage.from_payload(msg.payload)
                recon = self._erlay_peers.get(addr)
                if recon is None:
                    logger.debug(
                        f"Ignoring reqtxrcncl from non-Erlay peer {addr}"
                    )
                    return

                # Estimate capacity from both sides
                local_size = recon.set_size
                q_frac = req.q / (1 << 15)
                capacity = estimate_sketch_capacity(
                    local_size, req.set_size, q=max(q_frac, 0.1)
                )

                # Build and send our sketch
                sketch = recon.build_sketch(capacity)
                sketch_msg = SketchMessage(sketch_data=sketch.serialize())
                await peer.send_message(
                    sketch_msg.to_network_message(self.network)
                )
                logger.debug(
                    f"Sent sketch (cap={capacity}) to {addr} "
                    f"(local_set={local_size}, remote_set={req.set_size})"
                )
            except Exception as e:
                logger.warning(
                    f"Error handling reqtxrcncl from {addr}: {e}"
                )

        async def on_sketch(msg: NetworkMessage):
            """Handle incoming sketch — decode the difference and send
            reconcildiff with the results."""
            try:
                sketch_msg = SketchMessage.from_payload(msg.payload)
                recon = self._erlay_peers.get(addr)
                if recon is None:
                    logger.debug(
                        f"Ignoring sketch from non-Erlay peer {addr}"
                    )
                    return

                # Determine capacity from sketch size
                capacity = len(sketch_msg.sketch_data) // 4
                if capacity == 0:
                    return

                # Build our local sketch with the same capacity
                local_sketch = recon.build_sketch(capacity)

                # Deserialize the remote sketch
                remote_sketch = Minisketch.deserialize(
                    sketch_msg.sketch_data, capacity
                )

                # Merge (XOR) to get the difference sketch
                diff_sketch = local_sketch.merge(remote_sketch)

                # Decode the symmetric difference
                diff_elements = diff_sketch.decode()

                if diff_elements is None:
                    # Decoding failed — fall back to full INV flood
                    logger.debug(
                        f"Sketch decode failed with {addr}, "
                        "falling back to INV"
                    )
                    diff_msg = ReconcilDiffMessage(
                        success=False, ask_shortids=[]
                    )
                    await peer.send_message(
                        diff_msg.to_network_message(self.network)
                    )
                    # Flood our pending txs via INV as fallback
                    await self._flood_pending_invs(peer, addr)
                    self._erlay_pending_recon[addr] = False
                    return

                # Separate: which elements are ours (peer missing) vs
                # theirs (we're missing)
                local_short_ids = recon.get_short_ids()
                sid_to_txid = recon.short_id_to_txid_map()

                # Elements in diff that we have → peer is missing
                peer_missing_sids = diff_elements & local_short_ids
                # Elements in diff that we don't have → we're missing
                we_missing_sids = diff_elements - local_short_ids

                # Send INVs for txids the peer is missing
                inv_items = []
                for sid in peer_missing_sids:
                    txid = sid_to_txid.get(sid)
                    if txid:
                        inv_items.append((INV_TYPE_TX, txid))
                        recon.mark_announced(txid)

                if inv_items:
                    inv_msg = InvMessage(inv_items)
                    await peer.send_message(
                        inv_msg.to_network_message(self.network)
                    )
                    logger.debug(
                        f"Sent {len(inv_items)} INVs to {addr} "
                        "after reconciliation"
                    )

                # Ask peer for txids we're missing
                diff_msg = ReconcilDiffMessage(
                    success=True,
                    ask_shortids=list(we_missing_sids),
                )
                await peer.send_message(
                    diff_msg.to_network_message(self.network)
                )

                # Clear reconciled transactions
                for sid in peer_missing_sids:
                    txid = sid_to_txid.get(sid)
                    if txid:
                        recon.mark_announced(txid)

                self._erlay_pending_recon[addr] = False
                logger.debug(
                    f"Reconciliation with {addr}: "
                    f"peer_missing={len(peer_missing_sids)}, "
                    f"we_missing={len(we_missing_sids)}, "
                    f"diff_size={len(diff_elements)}"
                )
            except Exception as e:
                logger.warning(
                    f"Error handling sketch from {addr}: {e}"
                )
                self._erlay_pending_recon[addr] = False

        async def on_reconcildiff(msg: NetworkMessage):
            """Handle incoming reconcildiff — the initiator tells us
            what short IDs it wants (txids we have that it lacks)."""
            try:
                diff = ReconcilDiffMessage.from_payload(msg.payload)
                recon = self._erlay_peers.get(addr)
                if recon is None:
                    return

                if not diff.success:
                    # Reconciliation failed on their side — fall back to INV
                    logger.debug(
                        f"Peer {addr} reports reconciliation failure"
                    )
                    await self._flood_pending_invs(peer, addr)
                    return

                # The peer wants us to send INVs for these short IDs
                if diff.ask_shortids:
                    sid_to_txid = recon.short_id_to_txid_map()
                    inv_items = []
                    for sid in diff.ask_shortids:
                        txid = sid_to_txid.get(sid)
                        if txid:
                            inv_items.append((INV_TYPE_TX, txid))
                            recon.mark_announced(txid)
                    if inv_items:
                        inv_msg = InvMessage(inv_items)
                        await peer.send_message(
                            inv_msg.to_network_message(self.network)
                        )
                        logger.debug(
                            f"Sent {len(inv_items)} INVs to {addr} "
                            "in response to reconcildiff"
                        )
            except Exception as e:
                logger.warning(
                    f"Error handling reconcildiff from {addr}: {e}"
                )

        peer.register_handler("sendtxrcncl", on_sendtxrcncl)
        peer.register_handler("reqtxrcncl", on_reqtxrcncl)
        peer.register_handler("sketch", on_sketch)
        peer.register_handler("reconcildiff", on_reconcildiff)

        # If the peer sent sendtxrcncl during the pre-verack window the
        # raw payload was stashed on the Peer; replay it now that the
        # handler is wired (BIP 330 / bitcoin-core net_processing.cpp).
        pending = getattr(peer, "_pending_sendtxrcncl_payload", None)
        if pending is not None:
            peer._pending_sendtxrcncl_payload = None
            replay = NetworkMessage(
                command="sendtxrcncl",
                payload=pending,
                magic=get_magic(self.network),
            )
            asyncio.create_task(on_sendtxrcncl(replay))

    # --- BIP 331 Package Relay ---

    async def _negotiate_package_relay(self, peer: Peer) -> None:
        """Send our ``sendpackages`` to *peer*.

        Bitcoin Core sends sendpackages immediately after verack — we do the
        same.  Block-relay-only peers don't do tx relay so we skip them.
        """
        if not peer.relay_txs:
            return
        # BIP 331 builds on wtxid relay (BIP 339, protocol 70016); never send
        # it to a peer that predates that version.
        if getattr(peer, "common_version", 70016) < 70016:
            return
        try:
            msg = SendPackagesMessage(
                version=self.package_relay_version,
                max_count=self.package_max_count,
                max_weight=self.package_max_weight,
            )
            await peer.send_message(msg.to_network_message(self.network))
            peer._sendpackages_sent = True
            logger.debug(
                f"Sent sendpackages (v{self.package_relay_version}, "
                f"max_count={self.package_max_count}, "
                f"max_weight={self.package_max_weight}) to "
                f"{peer.host}:{peer.port}"
            )
        except Exception as e:
            logger.warning(
                f"Failed to send sendpackages to {peer.host}:{peer.port}: {e}"
            )

    def _register_package_relay_handlers(
        self, peer: Peer, addr: str
    ) -> None:
        """Wire up BIP 331 ``sendpackages`` / ``getpkgtxns`` / ``pkgtxns``
        handlers for *peer*.

        Reference: Bitcoin Core net_processing.cpp ProcessMessage handlers
        for ``sendpackages`` / ``getpkgtxns`` / ``pkgtxns``.
        """

        async def on_sendpackages(msg: NetworkMessage):
            try:
                sp = SendPackagesMessage.from_payload(msg.payload)
            except Exception as e:
                logger.debug(
                    f"Bad sendpackages from {addr}: {e}"
                )
                return
            if sp.version < 1:
                logger.debug(
                    f"Peer {addr} sendpackages version {sp.version} "
                    "not supported, ignoring"
                )
                return
            peer.package_relay_version = sp.version
            peer.package_max_count = sp.max_count
            peer.package_max_weight = sp.max_weight
            peer._sendpackages_received = True
            # Both sides have agreed → mark the connection as package-relay.
            if peer._sendpackages_sent:
                self._package_peers.add(addr)
            logger.info(
                f"Package relay negotiated with {addr} "
                f"(version={sp.version}, max_count={sp.max_count}, "
                f"max_weight={sp.max_weight})"
            )

        async def on_getpkgtxns(msg: NetworkMessage):
            """Respond to a ``getpkgtxns`` request with the matching package.

            The payload is a single 32-byte child wtxid.  Look up the child
            in the mempool, then assemble its ancestor package (parents
            first, child last) and ship it back as ``pkgtxns``.  If we don't
            have the child locally we silently drop the request (Core does
            the same; nothing to send).
            """
            try:
                req = GetPkgTxnsMessage.from_payload(msg.payload)
            except Exception as e:
                logger.debug(f"Bad getpkgtxns from {addr}: {e}")
                return
            if self._mempool is None:
                return
            child = self._mempool.get_transaction_by_wtxid(req.child_wtxid)
            if child is None:
                logger.debug(
                    f"getpkgtxns from {addr}: unknown child wtxid "
                    f"{req.child_wtxid.hex()[:16]}..."
                )
                return

            # Walk ancestors in the mempool to assemble the package in
            # topological order.  Use the per-entry ``parents`` set written
            # by the cluster manager.  Cap the package at our advertised
            # max_count to stay within the negotiated envelope.
            order: list = []
            seen: set[bytes] = set()

            def visit(tx_obj):
                txid = tx_obj.get_txid()
                if txid in seen:
                    return
                seen.add(txid)
                entry = self._mempool.transactions.get(txid)
                if entry is not None:
                    for parent_txid in entry.parents:
                        parent_entry = self._mempool.transactions.get(
                            parent_txid
                        )
                        if parent_entry is not None:
                            visit(parent_entry.tx)
                order.append(tx_obj)

            visit(child)
            if len(order) > self.package_max_count:
                # Drop oldest ancestors so we keep within the limit (child
                # is always the last element).
                order = order[-self.package_max_count:]

            tx_bytes = [tx.serialize_with_witness() for tx in order]
            try:
                resp = PkgTxnsMessage(transactions=tx_bytes)
                await peer.send_message(resp.to_network_message(self.network))
                logger.debug(
                    f"Sent pkgtxns to {addr}: {len(tx_bytes)} txs for "
                    f"child wtxid {req.child_wtxid.hex()[:16]}..."
                )
            except Exception as e:
                logger.warning(f"Failed to send pkgtxns to {addr}: {e}")

        async def on_pkgtxns(msg: NetworkMessage):
            """Accept an inbound package: parse and submit to mempool.

            We only accept packages from peers we negotiated with; Core
            enforces the same gate.  Each transaction is parsed via
            ``TxMessage.from_payload`` (witness-format) then handed to
            ``Mempool.accept_to_memory_pool`` so RBF / fee policy / package
            limits apply.  Failures are logged but not punished.
            """
            if addr not in self._package_peers:
                logger.debug(
                    f"Ignoring pkgtxns from {addr}: package relay "
                    "not negotiated"
                )
                return
            if self._mempool is None:
                return
            try:
                pkg = PkgTxnsMessage.from_payload(msg.payload)
            except Exception as e:
                logger.debug(f"Bad pkgtxns from {addr}: {e}")
                return

            from ouroboros.p2p_messages import TxMessage

            txs = []
            for raw in pkg.transactions:
                try:
                    txs.append(TxMessage.from_payload(raw).transaction)
                except Exception as e:
                    logger.debug(f"Bad tx in pkgtxns from {addr}: {e}")
                    return

            # Submit each tx to the mempool individually; the existing
            # validate_package + add path handles topological order.  A
            # production implementation would call accept_to_memory_pool
            # with package semantics; here we delegate to the mempool's
            # validate_package so the BIP 331 path uses the same code that
            # already exists for local package acceptance.
            try:
                height = self._start_height
                if hasattr(self._mempool, "validate_package"):
                    self._mempool.validate_package(txs, height=height)
                for tx in txs:
                    try:
                        self._mempool.add_transaction(tx, height=height)
                    except Exception as e:
                        logger.debug(
                            f"pkgtxns: failed to add tx from {addr}: {e}"
                        )
            except Exception as e:
                logger.debug(f"Error processing pkgtxns from {addr}: {e}")

        async def on_ancpkginfo(msg: NetworkMessage):
            # ``ancpkginfo`` is only used by the ancestor-package extension
            # of BIP 331; we accept and parse it for forward-compatibility
            # but don't act on it yet.  Logged at DEBUG so it doesn't spam
            # production logs.
            try:
                from ouroboros.p2p_messages import AncPkgInfoMessage
                info = AncPkgInfoMessage.from_payload(msg.payload)
                logger.debug(
                    f"ancpkginfo from {addr}: child={info.child_wtxid.hex()[:16]}..., "
                    f"{len(info.parent_wtxids)} parents"
                )
            except Exception as e:
                logger.debug(f"Bad ancpkginfo from {addr}: {e}")

        peer.register_handler("sendpackages", on_sendpackages)
        peer.register_handler("getpkgtxns", on_getpkgtxns)
        peer.register_handler("pkgtxns", on_pkgtxns)
        peer.register_handler("ancpkginfo", on_ancpkginfo)

    async def _reconciliation_loop(self) -> None:
        """Periodically reconcile transaction sets with Erlay peers."""
        try:
            while self.running:
                await asyncio.sleep(self._reconciliation_interval)
                if not self.running:
                    break

                for addr, recon in list(self._erlay_peers.items()):
                    # Skip peers with no pending transactions
                    if recon.set_size == 0:
                        continue
                    peer = self.get_peer_by_addr(addr)

                    # Skip if reconciliation already in progress, unless
                    # the peer has sat on our reqtxrcncl past the timeout:
                    # then flood its pending set and stop waiting.
                    if self._erlay_pending_recon.get(addr, False):
                        started = self._erlay_recon_started.get(addr)
                        if (
                            started is None
                            or time.monotonic() - started
                            < self._reconciliation_timeout
                        ):
                            continue
                        logger.debug(
                            f"Reconciliation with {addr} timed out, "
                            "flooding pending txs"
                        )
                        self._erlay_pending_recon[addr] = False
                        self._erlay_recon_started.pop(addr, None)
                        if peer is not None and peer.is_connected():
                            await self._flood_pending_invs(peer, addr)
                        continue

                    if peer is None or not peer.is_connected():
                        continue

                    try:
                        self._erlay_pending_recon[addr] = True
                        self._erlay_recon_started[addr] = time.monotonic()
                        # Send reqtxrcncl to initiate
                        q_coeff = 1  # q = 1/2^15 ≈ minimal estimate
                        req = ReqTxRcnclMessage(
                            set_size=recon.set_size,
                            q=q_coeff,
                        )
                        await peer.send_message(
                            req.to_network_message(self.network)
                        )
                        logger.debug(
                            f"Initiated reconciliation with {addr} "
                            f"(set_size={recon.set_size})"
                        )
                    except Exception as e:
                        self._erlay_pending_recon[addr] = False
                        logger.warning(
                            f"Failed to initiate reconciliation "
                            f"with {addr}: {e}"
                        )
        except asyncio.CancelledError:
            logger.debug("Reconciliation loop cancelled")
        except Exception as e:
            logger.error(f"Error in reconciliation loop: {e}")

    def erlay_add_tx_to_reconcile(self, txid: bytes, exclude_addr: str = "") -> None:
        """
        Queue a transaction for reconciliation with all Erlay peers.

        Instead of immediately broadcasting an INV to every peer, the
        transaction is added to each peer's reconciliation set and will
        be announced during the next reconciliation round.

        For non-Erlay peers, the caller should still send INV directly.

        Args:
            txid: 32-byte transaction hash
            exclude_addr: peer address to exclude (e.g. who sent us the tx)
        """
        for addr, recon in self._erlay_peers.items():
            if addr == exclude_addr:
                continue
            recon.add_tx(txid)

    def _erlay_try_reconcile(self, addr: str, txid: bytes) -> bool:
        """Add *txid* to *addr*'s reconciliation set.

        Returns False when the set is full (``MAX_RECONSET_SIZE``); the
        caller then floods the txid through the normal trickle queue, the
        BIP 330 fallback for a full set.
        """
        recon = self._erlay_peers.get(addr)
        if recon is None:
            return False
        return recon.add_tx(txid)

    def is_erlay_peer(self, addr: str) -> bool:
        """Check if a peer has Erlay negotiated."""
        return addr in self._erlay_peers

    def get_erlay_peers(self) -> list[str]:
        """Return addresses of all Erlay-capable peers."""
        return list(self._erlay_peers.keys())

    async def _flood_pending_invs(self, peer: Peer, addr: str) -> None:
        recon = self._erlay_peers.get(addr)
        if recon is None or recon.set_size == 0:
            return
        inv_items = [(INV_TYPE_TX, txid) for txid in list(recon.local_set)]
        if inv_items:
            try:
                inv_msg = InvMessage(inv_items)
                await peer.send_message(
                    inv_msg.to_network_message(self.network)
                )
                logger.debug(
                    f"Flooded {len(inv_items)} INVs to {addr} (fallback)"
                )
            except Exception as e:
                logger.warning(
                    f"Failed to flood INVs to {addr}: {e}"
                )
        # Mark all as announced
        for txid in list(recon.local_set):
            recon.mark_announced(txid)

    def get_best_peer(self) -> Peer | None:
        """
        Get peer with lowest latency.

        Returns:
            Best peer or None if no peers available
        """
        ready_peers = [
            p for p in self.peers.values()
            if p.is_connected()
        ]

        if not ready_peers:
            return None

        # Sort by latency (or score if latency not available)
        return min(
            ready_peers,
            key=lambda p: (
                p.latency if p.latency > 0 else 999,
                -p.score  # Higher score is better
            )
        )

    def get_all_ready_peers(self) -> list[Peer]:
        """
        Get all ready peers (full-relay outbound + block-relay-only + inbound).

        Returns:
            List of connected peers
        """
        all_peers = (
            list(self.peers.values())
            + list(self.block_relay_peers.values())
            + list(self.inbound_peers.values())
        )
        return [p for p in all_peers if p.is_connected()]

    def get_peer_by_addr(self, addr: str) -> Peer | None:
        """
        Get peer by address (searches full-relay, block-relay-only, and inbound).

        Args:
            addr: Peer address (host:port)

        Returns:
            Peer instance or None
        """
        return (
            self.peers.get(addr)
            or self.block_relay_peers.get(addr)
            or self.inbound_peers.get(addr)
        )

    async def broadcast(self, msg: NetworkMessage):
        """
        Broadcast message to all ready peers.

        Args:
            msg: NetworkMessage to broadcast
        """
        ready_peers = self.get_all_ready_peers()
        if not ready_peers:
            logger.warning("No peers available for broadcast")
            return

        # Send to all peers in parallel
        tasks = []
        for peer in ready_peers:
            async def send_to_peer(p):
                try:
                    await p.send_message(msg)
                except Exception as e:
                    logger.error(f"Failed to broadcast to {p.host}:{p.port}: {e}")
                    p.adjust_score(-5)  # Penalize for send failure

            tasks.append(send_to_peer(peer))

        await asyncio.gather(*tasks, return_exceptions=True)
        logger.debug(f"Broadcast {msg.command} to {len(ready_peers)} peers")

    def ban_peer(self, addr: str, duration: int = 86400):
        """
        Ban a peer temporarily.

        Args:
            addr: Peer address (host:port)
            duration: Ban duration in seconds (default: 24 hours)
        """
        self.ban_manager.ban_duration = duration
        self.ban_manager.ban(addr, reason="explicit ban_peer() call")

    def _on_peer_banned(self, ip: str) -> None:
        """Disconnect peers whose IP has just been banned.

        Applies Core-canonical exemptions from net_processing.cpp
        MaybeDiscourageAndDisconnect @5083:
          1. noban flag set  → skip entirely (whitelisted peer).
          2. is_manual flag set → skip entirely (addnode peer is re-dialed
             on disconnect anyway; banning it permanently is wrong).
          3. Local address    → disconnect only, no discourage.
          4. All others       → disconnect (ban already recorded in ban_manager).
        """
        all_buckets = [
            (self.peers, False),           # full-relay outbound
            (self.block_relay_peers, False),  # block-relay-only outbound
            (self.inbound_peers, True),    # inbound
        ]
        for bucket, _is_inbound in all_buckets:
            # Exact address match.  Bans are keyed by address (banman.ban_key),
            # so every connection from that IP goes, on any port -- and only
            # that IP: the previous ``a.startswith(ip)`` also hit
            # 198.51.100.70:* when 198.51.100.7 was banned.
            matching = [
                a for a, p in list(bucket.items())
                if a == ip or ban_key(a) == ip
                or getattr(p, "host", None) == ip
            ]
            for addr in matching:
                peer = bucket.get(addr)
                if peer is None:
                    continue
                # Guard 1: NoBan permission — skip entirely.
                if peer.noban:
                    logger.debug(
                        "_on_peer_banned: skipping noban peer %s", addr
                    )
                    continue
                # Guard 2: Manual (addnode) connection — skip entirely.
                if peer.is_manual:
                    logger.debug(
                        "_on_peer_banned: skipping manual peer %s", addr
                    )
                    continue
                # Guard 3: Local address — disconnect only, no discourage.
                if is_local_addr(peer.host):
                    logger.debug(
                        "_on_peer_banned: local peer %s — disconnect-only", addr
                    )
                    self._remove_peer_from_bucket(addr)
                    asyncio.ensure_future(peer.disconnect())
                    continue
                # Default: disconnect the peer (ban is already in ban_manager).
                # Pop via the helper so the netgroup counters are released;
                # the disconnect callback will find no entry to do it.
                self._remove_peer_from_bucket(addr)
                asyncio.ensure_future(peer.disconnect())
        self.known_addrs.discard(ip)

    def _is_block_failed_in_sync(self, block_hash: bytes) -> bool:
        """True if BlockSync has marked *block_hash* BLOCK_FAILED_*."""
        blk_sync = getattr(self, "block_sync", None)
        fn = getattr(blk_sync, "is_block_failed", None)
        if callable(fn):
            try:
                return bool(fn(block_hash))
            except Exception:
                return False
        return False

    def _is_cmpct_failed_in_sync(self, block_hash: bytes, cb=None) -> bool:
        """True if *block_hash* or *cb*'s parent header hash is marked failed."""
        if self._is_block_failed_in_sync(block_hash):
            return True
        hdr = getattr(cb, "header", None)
        if isinstance(hdr, (bytes, bytearray)) and len(hdr) >= 36:
            prev_hash = bytes(hdr[4:36])
            if self._is_block_failed_in_sync(prev_hash):
                blk_sync = getattr(self, "block_sync", None)
                mark_fn = getattr(blk_sync, "_mark_block_failed", None)
                if callable(mark_fn):
                    try:
                        mark_fn(block_hash, prev_hash)
                    except Exception:
                        pass
                return True
        return False

    def _note_block_requested(self, block_hash: bytes) -> None:
        """Tell BlockSync we sent a block getdata outside its download
        window, so the reply is buffered rather than dropped as unrequested
        (BlockSync.note_block_requested)."""
        blk_sync = getattr(self, "block_sync", None)
        fn = getattr(blk_sync, "note_block_requested", None)
        if callable(fn):
            try:
                fn(block_hash)
            except Exception:
                logger.debug("note_block_requested raised", exc_info=True)

    def record_misbehavior(self, addr: str, score: int, reason: str) -> bool:
        """Record misbehavior for a peer; auto-bans at threshold.

        Returns True if the peer was banned.
        """
        return self._punish(addr, score, reason)

    def _connected_peers_for(self, peer_id: str) -> list:
        """Connected peers *peer_id* names, as ``(bucket, key, peer)``.

        A connection key (``host:port``, also an unbracketed IPv6 one) names
        one connection.  A bare address names every connection from it.
        """
        buckets = (self.peers, self.block_relay_peers, self.inbound_peers)
        for bucket in buckets:
            peer = bucket.get(peer_id)
            if peer is not None:
                return [(bucket, peer_id, peer)]
        found = []
        for bucket in buckets:
            for key, peer in list(bucket.items()):
                host = getattr(peer, "host", None)
                if host and f"{host}:{getattr(peer, 'port', '')}" == peer_id:
                    return [(bucket, key, peer)]
                if host and host == peer_id:
                    found.append((bucket, key, peer))
        return found

    def _punish(self, peer_id: str, score: int, reason: str) -> bool:
        """Score a misbehaving peer with Core's exemptions applied first.

        net_processing.cpp MaybeDiscourageAndDisconnect, in order:
          1. NoBan permission -> "not punishing noban peer", return.
          2. Manual connection -> "not punishing manually connected peer".
          3. ``addr.IsLocal()`` -> disconnect THIS node only, no Discourage
             ("since that would discourage all peers on the same local
             address").
          4. Otherwise Discourage(addr) + DisconnectNode(addr) -- here
             ``BanManager.discourage`` and its ``_on_peer_banned`` callback.

        Discouragement is keyed by address, so cases 1-3 must never reach
        ``discourage()``: a recorded address would make the inbound gate
        (which checks ``is_banned_or_discouraged(host)`` before any noban
        flag is known) refuse the
        next connection from it.  For a bare address naming several
        connections, the exemption holds only if every one is exempt.
        """
        conns = self._connected_peers_for(peer_id)
        if conns and all(
            getattr(p, "noban", False) or getattr(p, "is_manual", False)
            for _b, _k, p in conns
        ):
            logger.warning(
                "Not punishing %s peer %s: %s (+%d)",
                "noban" if all(getattr(p, "noban", False) for _b, _k, p in conns)
                else "manually connected", peer_id, reason, score,
            )
            return False
        addr = self._ban_address(peer_id)
        if is_local_addr(addr):
            if not self.ban_manager.record_misbehavior(
                    peer_id, score, reason, discourage=False):
                return False
            for _bucket, _key, peer in conns:
                if getattr(peer, "noban", False) or getattr(peer, "is_manual", False):
                    continue
                # disconnect() fires _handle_peer_disconnected, which removes
                # the bucket entry and its accounting.
                asyncio.ensure_future(peer.disconnect())
            return True
        return self.ban_manager.record_misbehavior(addr, score, reason)

    def _ban_address(self, peer_id: str) -> str:
        """Map a peer identifier to the address a ban/score is keyed by.

        Callers pass connection keys -- usually ``f"{peer.host}:{peer.port}"``.
        Core discourages ``pnode.addr`` (net_processing.cpp
        MaybeDiscourageAndDisconnect), never an address+port.  For a key that
        belongs to a connected peer the peer's own host is authoritative;
        that is the only reliable way to strip the port from an unbracketed
        IPv6 key like ``2001:db8::1:8333``.  Anything else goes through
        ``banman.ban_key``.
        """
        for bucket in (self.peers, self.block_relay_peers, self.inbound_peers):
            peer = bucket.get(peer_id)
            if peer is not None and getattr(peer, "host", None):
                return peer.host
        for bucket in (self.peers, self.block_relay_peers, self.inbound_peers):
            for peer in list(bucket.values()):
                host = getattr(peer, "host", None)
                if host and f"{host}:{getattr(peer, 'port', '')}" == peer_id:
                    return host
        return ban_key(peer_id)

    def misbehaving(self, peer_id: str, score: int, reason: str) -> bool:
        """Record misbehavior for a peer (Bitcoin Core API compatibility).

        This method adds misbehavior points to a peer. When the cumulative
        score reaches the ban threshold (default 100), the peer is automatically
        disconnected and banned for the ban duration (default 24 hours).

        Common scores (from Bitcoin Core net_processing.cpp):
            - Invalid block: 100 (instant ban)
            - Invalid headers: 20
            - Invalid tx: 10
            - Unrequested data: 20

        Args:
            peer_id: Peer identifier (IP address or IP:port)
            score: Misbehavior score to add
            reason: Human-readable reason

        NoBan and manual peers are not punished (returns False); a local
        address is disconnected but never banned.  See ``_punish``.

        Returns:
            True if the peer was punished as a result (its address banned,
            or a local peer disconnected)
        """
        return self._punish(peer_id, score, reason)

    def unban_peer(self, addr: str):
        """
        Unban a peer.

        Args:
            addr: Peer address (host:port)
        """
        self.ban_manager.unban(addr)

    def add_peer_address(self, addr: str):
        """
        Add a peer address to known addresses.

        Args:
            addr: Peer address (host:port)
        """
        if not self.ban_manager.is_banned_or_discouraged(addr):
            self._add_known_addr(addr)
            logger.debug(f"Added peer address: {addr}")

    # --- Transaction Trickling (Privacy-Preserving Relay) ---

    async def _trickle_loop(self) -> None:
        """Background loop that sends queued INVs on Poisson-distributed schedule.

        For each peer with a trickle queue, checks if it's time to send INVs
        and dispatches them. Randomized timing prevents network observers from
        correlating transaction broadcasts with originating nodes.
        """
        try:
            while self.running:
                await asyncio.sleep(self._trickle_interval)
                if not self.running:
                    break

                current_time = time.time()

                # Process each peer's trickle queue
                for addr, queue in list(self._trickle_queues.items()):
                    if queue.pending_count == 0:
                        continue

                    # Check if it's time to send
                    if not queue.should_send(current_time):
                        continue

                    peer = self.get_peer_by_addr(addr)
                    if peer is None or not peer.is_connected():
                        # Peer disconnected — clean up
                        self._trickle_queues.pop(addr, None)
                        continue

                    # Skip block-relay-only peers (no tx relay)
                    if not peer.relay_txs:
                        queue.clear()
                        continue

                    # The previous trickle send to this peer is still
                    # draining: leave its queue due and serve it on a later
                    # pass.  Core instead keeps appending to the peer's
                    # vSendMsg; skipping here bounds what a stalled peer can
                    # make us hold to one INV message.
                    in_flight = self._trickle_send_tasks.get(addr)
                    if in_flight is not None and not in_flight.done():
                        continue

                    try:
                        # Get INVs to send, filtering by peer's feefilter (BIP133)
                        inv_items = queue.get_invs_to_send(
                            feefilter=peer.peer_feefilter
                        )
                        if inv_items:
                            # Send without awaiting: send_message's bounded
                            # drain may wait as long as a slow peer keeps
                            # reading, and awaiting it here would hold every
                            # peer later in this pass behind that one.
                            inv_msg = InvMessage(inv_items)
                            self._spawn_trickle_send(
                                addr, peer,
                                inv_msg.to_network_message(self.network),
                                len(inv_items),
                            )

                        # Schedule next send with Poisson delay
                        queue.schedule_next_send(current_time)

                    except Exception as e:
                        logger.warning(
                            f"Failed to send trickled INVs to {addr}: {e}"
                        )

        except asyncio.CancelledError:
            logger.debug("Trickle loop cancelled")
        except Exception as e:
            logger.error(f"Error in trickle loop: {e}")

    def _spawn_trickle_send(
        self, addr: str, peer: Peer, msg: NetworkMessage, count: int
    ) -> None:
        """Run one peer's trickled INV send as its own task."""

        async def _send() -> None:
            try:
                await peer.send_message(msg)
                logger.debug(f"Trickled {count} tx INVs to {addr}")
            except asyncio.CancelledError:
                raise
            except Exception as e:
                logger.warning(f"Failed to send trickled INVs to {addr}: {e}")

        task = asyncio.ensure_future(_send())
        self._trickle_send_tasks[addr] = task

        def _done(t: asyncio.Task) -> None:
            if self._trickle_send_tasks.get(addr) is t:
                del self._trickle_send_tasks[addr]

        task.add_done_callback(_done)

    def remove_confirmed_txs(self, txids) -> int:
        """Prune confirmed transaction ids from every peer's trickle queue."""
        txid_set = set(txids)
        if not txid_set or not self._trickle_queues:
            return 0
        removed = 0
        for queue in list(self._trickle_queues.values()):
            removed += queue.remove_txids(txid_set)
        return removed

    def queue_tx_for_relay(
        self,
        txid: bytes,
        wtxid: bytes,
        fee: int = 0,
        vsize: int = 0,
        exclude_addr: str = "",
    ) -> int:
        """Queue a transaction for trickled announcement to all eligible peers.

        Instead of immediately broadcasting INVs, the transaction is added to
        each peer's trickle queue and announced on a randomized schedule.

        BIP133: Fee information is stored so that transactions can be filtered
        based on each peer's feefilter at announcement time.

        For Erlay-enabled peers, transactions are added to the reconciliation
        set instead of the trickle queue (handled separately).

        Args:
            txid: 32-byte transaction hash
            wtxid: 32-byte witness transaction hash
            fee: Transaction fee in satoshis (for BIP133 feefilter)
            vsize: Virtual size in vbytes (for BIP133 feefilter)
            exclude_addr: Peer address to exclude (sender of the tx)

        Returns:
            Number of peers the transaction was queued for
        """
        queued_count = 0

        # Get all full-relay peers (outbound + inbound)
        all_relay_peers = list(self.peers.items()) + list(self.inbound_peers.items())

        for addr, peer in all_relay_peers:
            if addr == exclude_addr:
                continue
            if not peer.is_connected() or not peer.relay_txs:
                continue

            # For Erlay peers, add to reconciliation set instead; when the
            # set is full, fall through and flood via the trickle queue.
            if self.is_erlay_peer(addr) and self._erlay_try_reconcile(addr, txid):
                continue

            # Get or create trickle queue
            queue = self._trickle_queues.get(addr)
            if queue is None:
                queue = TrickleQueue(
                    is_inbound=peer.inbound,
                    wtxid_relay=peer.wtxid_relay,
                )
                self._trickle_queues[addr] = queue

            # Add to trickle queue with fee info for BIP133 filtering
            if queue.add_tx(txid, wtxid, fee=fee, vsize=vsize):
                queued_count += 1

        if queued_count > 0:
            logger.debug(
                f"Queued tx {txid.hex()[:16]}... for trickled relay to "
                f"{queued_count} peers (fee={fee}, vsize={vsize})"
            )

        return queued_count

    def mark_tx_known_by_peer(
        self,
        addr: str,
        txid: bytes,
        wtxid: bytes,
    ) -> None:
        """Mark a transaction as known by a peer (e.g., received from them).

        Prevents us from announcing the transaction back to the peer.

        Args:
            addr: Peer address
            txid: 32-byte transaction hash
            wtxid: 32-byte witness transaction hash
        """
        queue = self._trickle_queues.get(addr)
        if queue is not None:
            queue.mark_known(txid, wtxid)

    def update_peer_wtxid_relay(self, addr: str, wtxid_relay: bool) -> None:
        """Update a peer's wtxid relay preference.

        Called when wtxidrelay message is received during handshake.

        Args:
            addr: Peer address
            wtxid_relay: True if peer supports BIP339 wtxid relay
        """
        queue = self._trickle_queues.get(addr)
        if queue is not None:
            queue.wtxid_relay = wtxid_relay

    def get_trickle_stats(self) -> dict:
        """Get transaction trickling statistics.

        Returns:
            Dictionary with trickle queue stats
        """
        total_pending = sum(q.pending_count for q in self._trickle_queues.values())
        inbound_queues = sum(1 for q in self._trickle_queues.values() if q.is_inbound)
        outbound_queues = len(self._trickle_queues) - inbound_queues

        return {
            "trickle_queues": len(self._trickle_queues),
            "inbound_queues": inbound_queues,
            "outbound_queues": outbound_queues,
            "total_pending": total_pending,
        }

    def get_peer_count(self) -> int:
        """Get total number of connected peers (outbound + block-relay-only + inbound)"""
        return len(self.peers) + len(self.block_relay_peers) + len(self.inbound_peers)

    def get_ready_peer_count(self) -> int:
        """Get number of ready peers"""
        return len(self.get_all_ready_peers())

    def get_time_offset(self) -> int:
        """
        Median clock-skew across connected peers in seconds.

        Matches Bitcoin Core's GetTimeOffset() / getnetworkinfo.timeoffset:
        the median of each peer's handshake-time skew
        (their VERSION.timestamp minus our local time at receipt).
        Returns 0 if no peer has completed a VERSION handshake.
        """
        offsets = [
            p.time_offset
            for p in self.get_all_ready_peers()
            if getattr(p, "_version_received", False)
        ]
        if not offsets:
            return 0
        offsets.sort()
        mid = len(offsets) // 2
        if len(offsets) % 2:
            return offsets[mid]
        # Even count: integer average of the two middle values, rounded toward zero.
        return (offsets[mid - 1] + offsets[mid]) // 2

    def get_stats(self) -> dict:
        """
        Get peer manager statistics.

        Returns:
            Dictionary with statistics
        """
        ready_peers = self.get_all_ready_peers()
        avg_latency = (
            sum(p.latency for p in ready_peers if p.latency > 0) / len(ready_peers)
            if ready_peers else 0
        )
        avg_score = (
            sum(p.score for p in ready_peers) / len(ready_peers)
            if ready_peers else 0
        )

        onion_peers = sum(
            1 for p in ready_peers if is_onion_host(p.host)
        )
        i2p_peers = sum(
            1 for p in ready_peers if is_i2p_host(p.host)
        )

        trickle_stats = self.get_trickle_stats()

        return {
            "connected": len(self.peers) + len(self.block_relay_peers) + len(self.inbound_peers),
            "outbound": len(self.peers),
            "block_relay_only": len(self.block_relay_peers),
            "inbound": len(self.inbound_peers),
            "ready": len(ready_peers),
            "known": len(self.known_addrs),
            "banned": len(self.ban_manager.list_banned()),
            "avg_latency": avg_latency,
            "avg_score": avg_score,
            "erlay_peers": len(self._erlay_peers),
            "erlay_enabled": self.erlay_enabled,
            "proxy": self.proxy,
            "onion_proxy": self.onion,
            "onion_peers": onion_peers,
            "i2p_sam": self.i2psam,
            "i2p_address": self._i2p_address,
            "i2p_peers": i2p_peers,
            "tor_control": self.torcontrol,
            "tor_onion_address": self._tor_onion_address,
            "trickle_pending": trickle_stats["total_pending"],
            # Eclipse protection stats
            "outbound_netgroups": len(self._outbound_netgroups),
            "inbound_netgroups": len(self._inbound_netgroups),
            "anchors": len(self._anchors),
            "addrman_new": self.addrman.new_count(),
            "addrman_tried": self.addrman.tried_count(),
        }


# Alias for backward compatibility
P2PManager = PeerManager
