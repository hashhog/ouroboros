"""
Ongoing block synchronization from the Bitcoin network.

This module implements continuous block synchronization after initial sync,
handling new block announcements, validation, and chain reorganization.
"""

import asyncio
import hashlib
import logging
import os
import random
import threading
import time
from collections import Counter, defaultdict, deque
from collections.abc import Callable
from typing import Optional

# B3 Stage 1: IBD-drain validate_block runs through the Rust FFI (off-GIL)
# by default.  Matches Python's skip_scripts=True semantics, and only
# engaged when the sync module is present and the current block is below
# the assume-valid checkpoint.  The W90/W91 soak (2026-04-22) confirmed
# ~2.3× validate speedup with zero fallbacks or cross-check mismatches
# across >400 blocks, so this path flipped from opt-in to default-on.
# Set OUROBOROS_DISABLE_RUST_VALIDATE=1 to force the Python validator.
try:
    import sync as _sync_module
    _has_sync_module = True
except ImportError:
    _sync_module = None
    _has_sync_module = False

# B3 Stage 1 cross-check: OUROBOROS_VALIDATE_CROSS_CHECK=1 runs BOTH
# validators and logs mismatches.  Counters exposed via
# get_cross_check_stats() for the RPC layer.  Trust Python (Rust is
# advisory during the cross-check window).
_CROSS_CHECK_MAX_SAMPLES = 32
_cross_check_lock = threading.Lock()
_cross_check_stats: dict = {
    "matches": 0,
    "mismatches": 0,
    "samples": [],  # recent mismatches: {"height", "rust": (v,e), "python": (v,e)}
}


def get_cross_check_stats() -> dict:
    """Return a snapshot of the validate-path cross-check counters.

    Used by the RPC layer (``get_cross_check_stats``) to surface
    mismatch counts during the B3 Stage 1 soak window.
    """
    with _cross_check_lock:
        return {
            "matches": _cross_check_stats["matches"],
            "mismatches": _cross_check_stats["mismatches"],
            "samples": list(_cross_check_stats["samples"]),
        }


def _record_cross_check(
    matched: bool,
    *,
    height: int,
    rust_result: tuple,
    python_result: tuple,
) -> None:
    with _cross_check_lock:
        if matched:
            _cross_check_stats["matches"] += 1
        else:
            _cross_check_stats["mismatches"] += 1
            samples = _cross_check_stats["samples"]
            samples.append(
                {
                    "height": height,
                    "rust": rust_result,
                    "python": python_result,
                }
            )
            if len(samples) > _CROSS_CHECK_MAX_SAMPLES:
                del samples[: len(samples) - _CROSS_CHECK_MAX_SAMPLES]

# Bitcoin Core net_processing.cpp: MAX_BLOCKS_IN_FLIGHT_PER_PEER = 16.
# Bounds the damage a single slow peer can do during IBD — without this,
# the global 256-slot window divided across ~8 peers gives each peer ~32
# concurrent requests, so one peer stalling holds 32 blocks hostage for
# the full 20s timeout window.
MAX_BLOCKS_IN_FLIGHT_PER_PEER = 16

# Global budget for blocks fetched straight from an inv (the handle_inv
# shortcut).  Core never getdata's a block from an inv at all -- it sends
# getheaders and lets FindNextBlocksToDownload fetch -- so these requests are
# for hashes with no validated header.  Bounding them separately keeps a set
# of flooding peers (each within its per-peer cap) from filling the 256-slot
# download window: at most this many of those slots ever hold headerless
# inv announces.
INV_FETCH_MAX_IN_FLIGHT = 4 * MAX_BLOCKS_IN_FLIGHT_PER_PEER

# Bitcoin Core protocol.h:482: MAX_GETDATA_SZ = 1000.
# Peers reject GETDATA messages containing more than 1000 inventory items.
MAX_GETDATA_SZ = 1000

# Maximum number of re-request cycles a single block-download may incur in
# ``_handle_timeouts`` before it is permanently abandoned (dropped from the
# in-flight maps + perm-rejected) instead of being re-requested forever.
#
# Without this bound the at-tip RSS leak (2026-06-02/03 OOMs) accrued: peers
# at tip announce stale / competing / fork block hashes via ``inv`` that we
# dutifully request, but which never become part of our active chain and so
# never reach the ``handle_block`` -> connect path that pops them.
# ``_handle_timeouts`` re-armed ``requested_blocks`` / ``_block_request_peer``
# every cycle indefinitely (it only drops entries in the no-peers branch),
# and ``_w77_first_request_time`` was never touched by the timeout path at
# all — so every unique never-connecting requested hash leaked one entry in
# each of the three maps forever, and ``_block_request_peer`` holds live Peer
# references, keeping zombie Peers (transport buffers, BIP-324 state) alive.
# Core bounds this implicitly: a stalling block-download triggers
# BLOCK_DOWNLOAD_TIMEOUT_BASE disconnection of the peer and mapBlocksInFlight
# is torn down on FinalizeNode; there is no unbounded retain-and-retry queue.
BLOCK_REQUEST_MAX_ATTEMPTS = 10

# Hard bound on how many heights `_build_locator` will probe. A well-formed
# locator is ~32 entries (tip, then 10 single steps, then exponential), so a
# walk that has probed far past this is degenerate — which happens when the
# block index is sparse and the doubling never engages. Without the bound the
# walk is O(chain height) per locator.
MAX_LOCATOR_PROBES = 200

# Consecutive header batches with zero new headers accepted AND zero block
# bodies requested before we force the header→block transition.
# Live 2026-09-18: after an 8-day pause the node re-requested the same
# 1171-header gap (~1/s) for 20+ minutes and never sent getdata.  Three
# useless batches is enough to distinguish a single duplicate re-send
# from that loop; a restart was previously the only way out.
HEADER_STALL_BATCHES = 3

# Bitcoin Core MAX_HEADERS_RESULTS (net_processing.cpp).  A headers
# message shorter than this means the peer has no more headers to give.
MAX_HEADERS_RESULTS = 2000

# H1 — connect-frontier priority re-request interval (seconds).
#
# The strictly-in-order block drain (``_drain_block_buffer_locked``) can only
# advance on the CONNECT FRONTIER — slot 0 of ``_validated_headers`` == tip+1.
# Peers reliably flood the IBD buffer with FAR-AHEAD blocks, but the single
# round-robin-assigned peer for the frontier frequently fails to serve it
# within ``HEAD_TIMEOUT`` (size-aware, 128 s floor for mainnet-size), head-of-line-blocking the
# drain for minutes while ~14 later blocks sit ready.  This is a SCHEDULING
# problem (budget is ample), not a budget/peer-count one.
#
# Fix (H1 v2): each request cycle, re-issue the frontier as a SINGLE getdata to
# the TOP-scoring ready peer (bypassing the round-robin that starves it),
# rotating to a DIFFERENT top peer than its current holder so one unresponsive
# peer cannot hold it hostage.  This interval gates the re-issue so we rotate
# fresh peers on a tight cadence (the sync_loop ticks every 1 s during IBD)
# WITHOUT spamming — deliberately SHORTER than ``HEAD_TIMEOUT`` so the frontier
# retries a fresh peer long before the general head rescue would fire.  Core
# achieves the same reliability by disconnecting the block-download staller at
# BLOCK_STALLING_TIMEOUT and re-fetching from another peer (net_processing.cpp
# FindNextBlocksToDownload / the nodeStaller path); we rotate rather than
# disconnect.  SINGLE send to ONE peer — never a fan-out (fan-out with an
# awaited send to a marginal/closing transport caused the FIX-ATTEMPT-1
# socket.send() flood + sync-loop stall; reverted).
FRONTIER_REQUEST_INTERVAL = 5.0

# HOL download timeout (blockbrew 09695ad / Core BLOCK_DOWNLOAD_TIMEOUT_BASE).
#
# A mute-vs-slow discriminator has to finish a real body at a live peer's
# byte rate before rotating.  Live soak 2026-09-18 (block 967495 / 967513-
# 967519, ≈1.54 MB, weight ≥3.99M): p90 38.1 s / worst 56.0 s at ~32 KiB/s.
# The previous ``max(2, min(64, ema_mb * 25))`` budget was ~37 s at
# ema=1.47 MB and aborted those fetches.  Size for MaxBlockSerializedSize
# (4 MiB) at 32 KiB/s: 4_000_000 / 32768 ≈ 122 s, rounded to 128 s.
# Core's BLOCK_DOWNLOAD_TIMEOUT_BASE is one block interval (600 s).
MIN_LIVE_BLOCK_THROUGHPUT = 32 * 1024  # bytes/s
MAX_BLOCK_SERIALIZED_SIZE = 4_000_000
HEAD_TIMEOUT_MIN = 2.0
HEAD_TIMEOUT_MAX_WEIGHT = 128.0  # seconds; 4 MiB @ 32 KiB/s
# At-tip hedge delay (seconds): when synced at tip and a second peer has ALSO
# announced tip+1, hedge tip+1 to that second announcer after this many seconds
# so a slow/congested inbound announcer cannot push tip delay past ~2-3 s.
TIP_HEDGE_DELAY = 1.2
# Fast sync_loop poll cadence while waiting on an in-flight at-tip frontier
# block so the 1.2 s hedge fires promptly instead of waiting up to 1.0 s extra.
AT_TIP_INFLIGHT_SLEEP = 0.25
# Idle tip sync_loop wake interval (seconds), reduced from 10 s and wakeable
# immediately via _sync_wakeup so missed/async events never stall 10 s.
IDLE_SYNC_LOOP_SLEEP = 2.0

# Hard cap on the ``_w77_first_request_time`` telemetry map.  It is
# diagnostic-only (request->connect latency rollup) and must NEVER be
# load-bearing for memory.  FIFO-evict the oldest entry past this cap.  This
# is a belt-and-braces backstop in addition to the per-hash cleanup the
# abandon / perm-reject paths now perform — the dict can never outgrow this
# regardless of any future path that forgets to clean an entry.
W77_FIRST_REQUEST_MAX_ENTRIES = 20_000

# TTL (seconds) for an entry in ``_ibd_block_buffer`` that never lines up with
# ``_validated_headers`` (an "orphan").  The drain
# (``_drain_block_buffer_locked``) only ever pops hashes that appear
# contiguously from the connect frontier in ``_validated_headers``; a buffered
# block whose hash is NOT (or no longer) in that header queue — a competing /
# stale / fork block a peer delivered out of band, or a block left behind after
# a ``_validated_headers`` rebuild — is never popped and would retain its full
# ~1-2 MB raw payload forever.  The near-full eviction band only reclaims
# far-ahead entries while admitting new blocks; under a quiet-at-tip buffer
# that stays below the band, nothing reclaims orphans at all.  This is the
# second at-tip RSS-leak driver (peer with ``_partial_cmpct_blocks`` was the
# first; same OOM family, 2026-06-02/03).  ``_sweep_ibd_block_buffer`` (driven
# from ``sync_loop``) reclaims any buffer entry older than this whose hash is
# not currently in ``_validated_headers``, mirroring
# ``PeerManager._sweep_partial_cmpct_blocks``.  Generous (10 min) so a block
# that is briefly ahead of a header batch still in flight is never swept while
# legitimately awaited.
IBD_BUFFER_ORPHAN_TTL = 600.0

# How long, and how many, block hashes ``requested_blocks`` remembers after a
# request leaves it.  A body whose header is not queued is buffered only when
# we asked for that hash (Core AcceptBlock's fRequested).  Two cases need the
# memory: a queue reset (slot-misalign resync, W75 tip-stall recovery) clears
# ``requested_blocks`` and ``_validated_headers`` together, so replies still
# in flight then look unrequested; and getdatas sent outside the download
# window (p2p.py compact-block fallbacks, getblockfrompeer) never enter
# ``requested_blocks`` at all and are recorded via
# ``BlockSync.note_block_requested``.  Such a reply must not be dropped or
# scored: the peer answered a getdata we sent.
RECENT_REQUEST_TTL = IBD_BUFFER_ORPHAN_TTL
RECENT_REQUEST_MAX = 8192


class _InFlightBlockMap(dict):
    """``requested_blocks`` (hash -> request time) that also remembers, for
    ``RECENT_REQUEST_TTL`` seconds and at most ``RECENT_REQUEST_MAX`` hashes,
    every hash ever put into it, whichever path later removes the hash."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._recent: dict[bytes, float] = {}

    def __setitem__(self, key, value) -> None:
        super().__setitem__(key, value)
        self.note_requested(key)

    def note_requested(self, key) -> None:
        """Remember *key* as requested without putting it in flight (for
        getdatas sent outside the download window: compact-block fallbacks,
        getblockfrompeer)."""
        recent = self._recent
        recent.pop(key, None)
        recent[key] = time.monotonic()
        while len(recent) > RECENT_REQUEST_MAX:
            del recent[next(iter(recent))]

    def recently_requested(self, key) -> bool:
        ts = self._recent.get(key)
        return ts is not None and time.monotonic() - ts <= RECENT_REQUEST_TTL


from ouroboros.check_block import compute_merkle_root
from ouroboros.database import Block, BlockchainDatabase, Transaction
from ouroboros.p2p_messages import (
    INV_TYPE_BLOCK,
    INV_TYPE_COMPACT_BLOCK,
    INV_TYPE_TX,
    MSG_WITNESS_BLOCK,
    MSG_WITNESS_TX,
    MSG_WTX,
    NODE_NETWORK,
    NODE_NETWORK_LIMITED,
    NODE_WITNESS,
    BlockHeader,
    CmpctBlockMessage,
    GetDataMessage,
    GetHeadersMessage,
    HeadersMessage,
    InvMessage,
    NetworkMessage,
)
from ouroboros import assumevalid
from ouroboros.config import MIN_BLOCKS_TO_KEEP
from ouroboros.peer import Peer
from ouroboros.tx_request import TxRequestTracker
from ouroboros.fatal import (
    INTERNAL_ERROR_MARKER,
    InternalValidationError,
    abort_node,
    is_fatal,
    is_internal_error_text,
    is_system_error,
    retry_once_async,
)
from ouroboros.validation import (
    DIFFBITS_OK,
    MissingAncestorHeaderError,
    DIFFICULTY_ADJUSTMENT_INTERVAL,
    SIG_CACHE,
    BlockValidator,
    _bits_to_target_checked,
    _get_pow_limit,
    diffbits_unresolved_fallback_ok,
    permitted_difficulty_transition,
    rust_validator_lacks_prev_body as rust_lacks_prev_body,
)

logger = logging.getLogger(__name__)

# Error-string prefix the drain uses to carry a MissingAncestorHeaderError out
# of the (bool, str) validator contract: a HOLD, never a reject.
_MISSING_ANCESTOR_PREFIX = "missing-ancestor-header: "

# BIP-22 tokens Core reports as BLOCK_MUTATED (CheckMerkleRoot /
# CheckWitnessMalleation, validation.cpp).  The bytes do not match the header,
# so they say nothing about the block the header names: punish the sender,
# re-fetch, never mark the hash failed (InvalidBlockFound skips BLOCK_MUTATED).
_MUTATED_REJECT_TOKENS = frozenset({
    "bad-txnmrklroot", "bad-txns-duplicate", "bad-witness-merkle-match",
    "bad-witness-nonce-size", "unexpected-witness",
})
# Rejects that are not a verdict on the block at all: we could not decide
# (missing parent / ancestor header / common ancestor), a local engine limit,
# or Core's BLOCK_TIME_FUTURE (not marked failed, retried later).
_NONVERDICT_REJECT_MARKERS = (
    # Gate 6: a system fault (storage read/write, OOM, thread exhaustion) is
    # never a verdict — checked BEFORE any keyword mapping, so the text of a
    # wrapped DB error ("Transaction validation error: Database error: ...")
    # cannot be relabelled as a script / missing-inputs reason.
    INTERNAL_ERROR_MARKER, "database error",
    "missing-ancestor-header", "previous block not found",
    "prev-blk-not-found", "inconclusive", "missing common ancestor",
    "no common ancestor", "side-branch", "too deep", "reorg-disconnect-failed",
    "time-too-new", "too far in the future",
)
_NONVERDICT_REJECT_TOKENS = frozenset({
    "rejected", "inconclusive", "duplicate", "duplicate-invalid",
    "time-too-new",
})


def classify_block_reject(error: str) -> str:
    """Classify a block-validation failure the way Core's InvalidBlockFound /
    MaybePunishNodeForBlock do.

    Returns ``"verdict"`` (BLOCK_CONSENSUS: mark failed, punish the sender),
    ``"mutated"`` (BLOCK_MUTATED: punish, do not mark) or ``"nonverdict"``
    (cannot decide / local failure / unclassified: neither).  Unclassified
    errors are deliberately non-verdicts: a hash is only poisoned on a reason
    that maps to a known consensus token.
    """
    s = (error or "").strip()
    for _ffi_prefix in ("validate: ", "deserialize: "):
        if s.startswith(_ffi_prefix):
            s = s[len(_ffi_prefix):]
            break
    low = s.lower()
    if not low or any(m in low for m in _NONVERDICT_REJECT_MARKERS):
        return "nonverdict"
    # In-block duplicate tx (CVE-2012-2459) is a merkle MUTATION in Core
    # (bad-txns-duplicate, BLOCK_MUTATED).  bip22_result_string maps the Rust
    # "Duplicate transaction detected" text to the ConnectBlock token, so test
    # it before the mapping.  BIP30 ("duplicate unspent txid") is a verdict.
    if ("merkle root" in low and "witness" not in low) or (
        "duplicate transaction" in low
    ):
        return "mutated"
    from ouroboros.rpc import bip22_result_string  # local: rpc imports us
    try:
        token = bip22_result_string(s)
    except Exception:
        return "nonverdict"
    if token in _MUTATED_REJECT_TOKENS:
        return "mutated"
    if token in _NONVERDICT_REJECT_TOKENS:
        return "nonverdict"
    return "verdict"

# Core DEFAULT_MAX_TIP_AGE (kernel/chainstatemanager_opts.h:24).
ANNOUNCE_MAX_TIP_AGE_SECS = 24 * 60 * 60


def should_announce_tip(tip_time: int, now: float) -> bool:
    """Whether a freshly connected tip should be relayed to peers.

    Core's PeerManagerImpl::UpdatedBlockTip (net_processing.cpp:2162) does not
    relay while fInitialDownload; on a synced node the deciding IBD clause is
    the tip age against DEFAULT_MAX_TIP_AGE.
    """
    return tip_time + ANNOUNCE_MAX_TIP_AGE_SECS >= now


class _HdrInfo:
    """Ancestor view used by ``BlockValidator._get_expected_bits``.

    Deliberately duck-typed against ``ouroboros.database.Block`` (only
    ``bits`` / ``timestamp`` / ``prev_blockhash`` are read by the retarget
    math) so the SAME retarget engine serves the block-connect path and the
    P2P header path.  Holding a header-shaped record rather than a full
    ``Block`` keeps the header path off the ~1.5 MB-per-read block store.
    """

    __slots__ = ("height", "bits", "timestamp", "prev_blockhash")

    def __init__(self, height: int, bits: int, timestamp: int, prev_blockhash):
        self.height = height
        self.bits = int(bits)
        self.timestamp = int(timestamp)
        self.prev_blockhash = prev_blockhash

    def __repr__(self) -> str:  # pragma: no cover - debug aid
        return (
            f"_HdrInfo(height={self.height}, bits={self.bits:#010x}, "
            f"timestamp={self.timestamp})"
        )


class _G8SkipGate(Exception):
    """Control-flow sentinel: skip the G8 low-work gate for this batch
    (liveness guard when the chainwork index is unreadable at a non-zero
    tip). Caught by the G8 block's outer defense-in-depth except, whose
    semantics — keep the appended headers, continue — are exactly the
    skip we want."""


# Bitcoin Core's ``MAX_NUM_UNCONNECTING_HEADERS_MSGS`` from
# ``net_processing.cpp``.  A peer that delivers more than this many
# successive unconnecting-headers messages is misbehavior-scored and
# disconnected.  Tolerating up to 10 transient unlinked batches
# matches Core and prevents banning honest peers caught in a brief
# reorg, while still bounding the soft-DoS surface where a malicious
# peer keeps us in an infinite getheaders/orphan loop.
_MAX_NUM_UNCONNECTING_HEADERS_MSGS: int = 10

# Maximum combined reorg depth (disconnect + connect) the P2P fork path will
# bridge/route before refusing — mirrors rpc.MAX_REORG_DEPTH (=288).  Defined
# locally rather than imported from rpc to avoid the rpc↔block_sync import
# cycle (rpc imports block_sync); the reorg machinery itself re-checks the cap
# in rpc._reorg_to_side_branch_tip, so this is a download-side guard only.
MAX_REORG_DEPTH: int = 288


def _peer_services(peer) -> int:
    """Integer service flags, or 0 if the peer has no usable ``services``."""
    try:
        return int(getattr(peer, "services", 0) or 0)
    except (TypeError, ValueError):
        return 0


def _peer_announced_height(peer) -> int:
    """Best height this peer has revealed, or 0 if we have no signal.

    0 means unknown (handshake not observed / MagicMock tests), not "peer
    is at genesis".  Callers must not treat 0 as a reason to exclude.
    """
    def _as_int(value) -> int:
        try:
            return int(value)
        except (TypeError, ValueError):
            return 0

    return max(
        _as_int(getattr(peer, "best_known_height", 0) or 0),
        _as_int(getattr(peer, "start_height", 0) or 0),
    )


def _can_serve_witness_blocks(peer) -> bool:
    """True if ``peer`` advertises NODE_WITNESS and can serve MSG_WITNESS_BLOCK.

    Bitcoin Core parity: block download only fetches a segwit-active block
    from a peer when ``peer.m_their_services & NODE_WITNESS``
    (``CanServeWitnesses``, net_processing.cpp:1168), gating both the
    parallel and direct-fetch paths (net_processing.cpp:1501, 2854) and
    rejecting a "Pre-SegWit peer" outright when setting up a fetch
    (net_processing.cpp:1969).

    ouroboros requests EVERY block body as ``MSG_WITNESS_BLOCK`` (0x40000002),
    which a peer that does not advertise NODE_WITNESS silently drops — it
    serves headers, tx-relay, addr, etc. but never answers the block getdata.
    Sending the connect-frontier (tip+1) getdata to such peers is exactly the
    near-tip block-body wedge: the frontier is re-requested forever from
    non-witness peers that will never deliver it, so the tip never advances
    even though headers keep flowing.  Filtering block-download candidates to
    witness-capable peers restores Core's invariant.  (Pre-segwit blocks are
    served identically by witness peers, so this filter is safe at every
    height a MSG_WITNESS_BLOCK request is issued.)
    """
    return bool(_peer_services(peer) & NODE_WITNESS)


def _can_serve_blocks(peer) -> bool:
    """Core ``CanServeBlocks`` (net_processing.cpp:1152).

    A peer that advertises neither NODE_NETWORK nor NODE_NETWORK_LIMITED
    cannot serve block bodies.  NODE_WITNESS alone is CanServeWitnesses.
    """
    return bool(_peer_services(peer) & (NODE_NETWORK | NODE_NETWORK_LIMITED))


# BIP 159: pruned nodes serve only the last 288 blocks.
# Core net_processing.cpp:153-154 NODE_NETWORK_LIMITED_MIN_BLOCKS.
NODE_NETWORK_LIMITED_MIN_BLOCKS = 288


def _can_serve_block_at(peer, height: int) -> bool:
    """True if ``peer`` can serve a block body at ``height``.

    Core's pair is CanServeWitnesses ∩ CanServeBlocks, plus the peer's
    ``pindexBestKnownBlock`` must actually reach that height.  A known
    height of 0 is "no signal" — those peers stay eligible so unit tests
    that never set ``start_height`` keep working, and a just-handshaked
    peer is not locked out of the first getdata.

    The 0.15.99 stall class (docs/STALL-CLASS-70-CRITICALS.md): a
    long-lived NODE_WITNESS peer with a low frozen ``start_height`` kept
    score 100 (never picked as header-sync, so never demoted) and won
    H1, then silently dropped every frontier getdata.
    """
    if not _can_serve_witness_blocks(peer):
        return False
    if not _can_serve_blocks(peer):
        return False
    known = _peer_announced_height(peer)
    if known > 0 and known < int(height):
        return False
    services = _peer_services(peer)
    is_limited = (
        not (services & NODE_NETWORK)
        and bool(services & NODE_NETWORK_LIMITED)
    )
    if is_limited and known > 0:
        # Don't request blocks older than the limited window from a prune
        # peer (Core FindNextBlocksToDownload, net_processing.cpp:1532).
        if (known - int(height)) >= (NODE_NETWORK_LIMITED_MIN_BLOCKS - 2):
            return False
    return True


def _tip_peer_sort_key(peer, peer_manager=None) -> tuple:
    """Rank at-tip block-download peers: outbound before inbound, HB
    compact-block peers before general compact-block peers before others,
    then higher score, then lower latency."""
    is_inbound = 1 if getattr(peer, "inbound", False) else 0
    addr = f"{getattr(peer, 'host', '')}:{getattr(peer, 'port', 0)}"
    cmpct_peers = getattr(peer_manager, "cmpct_peers", None)
    hb_peers = getattr(peer_manager, "_hb_compact_peers", None)
    not_hb = (
        0 if (isinstance(hb_peers, (list, set, tuple)) and addr in hb_peers)
        else 1
    )
    not_cmpct = (
        0 if (isinstance(cmpct_peers, (set, list, tuple)) and addr in cmpct_peers)
        else 1
    )
    score = getattr(peer, "score", 100)
    if not isinstance(score, (int, float)):
        score = 100
    min_ping = getattr(peer, "min_ping", None)
    latency = getattr(peer, "latency", None)
    lat = (
        float(min_ping)
        if isinstance(min_ping, (int, float))
        else (float(latency) if isinstance(latency, (int, float)) else 999.0)
    )
    return (is_inbound, not_hb, not_cmpct, -score, lat)


def _announcers_first(peers: list, height: int, peer_manager=None) -> list:
    """``peers`` with those that announced a header at ``height`` or above
    moved to the front; within each group, prefer outbound and compact-block
    peers over inbound peers, then score and latency.

    ``Peer.synced_headers`` is ouroboros' ``pindexBestKnownBlock``: it only
    advances on the peer's own header announcements and deliveries, never
    on VERSION startHeight.  Core fetches a block only from a peer whose
    pindexBestKnownBlock covers it (FindNextBlocksToDownload) and fetches a
    new tip from the announcing peer (HeadersDirectFetchBlocks).  The other
    peers stay behind as a fallback.
    """
    def _announced(p) -> bool:
        try:
            return int(getattr(p, "synced_headers", -1)) >= int(height)
        except (TypeError, ValueError):
            return False

    flags = [_announced(p) for p in peers]
    if not any(flags):
        if peer_manager is not None:
            return sorted(peers, key=lambda p: _tip_peer_sort_key(p, peer_manager))
        return peers
    announcers = [p for p, f in zip(peers, flags) if f]
    others = [p for p, f in zip(peers, flags) if not f]
    announcers.sort(key=lambda p: _tip_peer_sort_key(p, peer_manager))
    others.sort(key=lambda p: _tip_peer_sort_key(p, peer_manager))
    return announcers + others


def _distribute_blocks_round_robin(
    items: list,
    candidates: list,
    peer_load: dict,
    max_per_peer: int,
    avoid: dict | None = None,
) -> tuple[dict, list]:
    """Round-robin distribute items across candidates, respecting per-peer cap.

    ``peer_load`` is mutated in place to reflect new assignments so callers
    can chain multiple distribution passes.  Returns ``(per_peer, assigned)``
    where ``per_peer`` is a ``candidate -> [items]`` dict covering every
    candidate (possibly with empty lists) and ``assigned`` is the subset of
    ``items`` that was placed.  Any remaining items are deferred — all
    candidates were at cap when iteration stopped.

    ``avoid`` is an optional ``block_hash -> peer`` map: when another
    candidate has a free slot, that hash is not handed back to the avoided
    peer (HOL stall rotation).  If every other candidate is at cap the
    avoided peer is still used as a last resort when it has room.
    """
    per_peer: dict = {c: [] for c in candidates}
    assigned: list = []
    if not candidates:
        return per_peer, assigned
    n = len(candidates)
    peer_idx = 0
    for item in items:
        key = item[1] if isinstance(item, tuple) and len(item) >= 2 else item
        avoid_peer = avoid.get(key) if avoid else None
        placed = False
        for attempt in range(n):
            target = candidates[(peer_idx + attempt) % n]
            if target is avoid_peer and n > 1:
                continue
            if peer_load.get(target, 0) < max_per_peer:
                per_peer[target].append(item)
                peer_load[target] = peer_load.get(target, 0) + 1
                assigned.append(item)
                peer_idx = (peer_idx + attempt + 1) % n
                placed = True
                break
        if placed:
            continue
        if (
            avoid_peer is not None
            and avoid_peer in per_peer
            and peer_load.get(avoid_peer, 0) < max_per_peer
        ):
            per_peer[avoid_peer].append(item)
            peer_load[avoid_peer] = peer_load.get(avoid_peer, 0) + 1
            assigned.append(item)
            continue
        # All candidates at cap — stop trying further items this round.
        break
    return per_peer, assigned


class BlockSync:
    """Synchronizes new blocks from network"""

    def __init__(
        self,
        db: BlockchainDatabase,
        validator: BlockValidator,
        peer_manager,  # PeerManager or compatible interface
        mempool=None,  # Optional mempool for re-adding txs after reorg
        fee_estimator=None,  # Optional FeeEstimator to feed confirmed-block fee data
        block_filter_index=None,  # Optional BIP 157/158 block-filter index
        coinstats_index=None,  # Optional -coinstatsindex (per-height MuHash)
        txospender_index=None,  # Optional -txospenderindex (outpoint->spender)
        wallet_notifier=None,  # Optional wallet block-connect/disconnect sink
        force_full_scripts=False,  # -assumevalid=0: force full script verification
        pruning_enabled=False,  # True when -prune=<MB> is set (undo may be gone)
    ):
        """Initialize block synchronizer."""
        self.db = db
        self.validator = validator
        self.peer_manager = peer_manager
        self.mempool = mempool
        self.fee_estimator = fee_estimator
        # BIP 157/158 — when set, every successfully connected block is
        # passed to ``block_filter_index.add_block(block, height)`` so the
        # index stays in lock-step with the chain tip.  None = disabled.
        self.block_filter_index = block_filter_index
        # -coinstatsindex — when set, every successfully connected block is
        # passed to ``coinstats_index.add_block(block, height, db)`` and every
        # disconnected block to ``coinstats_index.remove(hash, height)`` so the
        # per-height UTXO MuHash3072 commitment stays in lock-step with the
        # chain tip (same primary connect/disconnect path as the filter
        # index above).  None = disabled.
        self.coinstats_index = coinstats_index
        # -txospenderindex — when set, every successfully connected block is
        # passed to ``txospender_index.add_block(block, height, db)`` and every
        # disconnected block to ``txospender_index.remove_block(block, height)``
        # so the spent-outpoint -> spending-tx index stays in lock-step with the
        # chain tip (same primary connect/disconnect path as the indices above,
        # Core's TxoSpenderIndex CustomAppend/CustomRemove).  None = disabled.
        self.txospender_index = txospender_index
        # Wallet block-connect sink (Core CWallet::blockConnected). When set,
        # every canonically-connected block is passed to
        # ``wallet_notifier.notify_block_connected(block, height)`` so loaded
        # wallets scan it for relevant txs and keep their in-memory history /
        # owned-outpoint set in lock-step with the chain tip. Without this hook
        # P2P-synced funds are invisible until a manual ``rescanblockchain``.
        # None = no wallet (e.g. headers-only / index-only runs).
        self.wallet_notifier = wallet_notifier

        # -assumevalid=0 parity (Core's `-assumevalid=0` /
        # `Chainstate::m_options.assumevalid.IsNull()`): when True, the
        # assume-valid / checkpoint script-skip heuristic is DISABLED on the
        # live P2P drain/sync path.  Every block — including those at or below
        # the last hardcoded checkpoint (mainnet 850000) — runs full per-input
        # script/witness verification through the Python validator
        # (`validate_block(..., force_check_scripts=True)`) rather than the
        # Rust fast path (whose interpreter is decorative — it never runs
        # scripts).  Default False preserves the production behaviour
        # (assume-valid script-skip below the last checkpoint).  Set from the
        # `assumevalid` config key (see cli.py `--assumevalid` / node.py).
        self.force_full_scripts = bool(force_full_scripts)

        # Archive vs pruned parity (Core has NO reorg-depth cap — it follows the
        # most-work valid chain to any depth; the disconnect loop in
        # ActivateBestChainStep is unbounded and only FatalErrors when the undo
        # data of a block being disconnected is missing on disk).  On an ARCHIVE
        # node (the default — no `prune` config) every block's undo is present,
        # so the MAX_REORG_DEPTH refusal is gratuitous and causes a Class-A
        # consensus split (we would stay on the lower-work minority chain while
        # Core reorgs).  We therefore only enforce the depth cap when pruning is
        # enabled, where it protects against reorging past the retained undo
        # window (Core's physical missing-undo limit, expressed here as a
        # conservative refusal rather than a fatal abort).
        self.pruning_enabled = bool(pruning_enabled)

        # Track requested blocks (hash -> request_time)
        # FIXME: race condition if called from multiple threads?
        self.requested_blocks: dict[bytes, float] = _InFlightBlockMap()

        # Hashes the drain is currently deserializing / validating / connecting.
        # Those are not in requested_blocks (handle_block already popped them)
        # and not in _ibd_block_buffer (drain removed them), so without this
        # set H1 treats the frontier as missing and re-getdatas it on every
        # yield inside the drain — the 481807→515000 re-request loop.
        self._connecting_hashes: set[bytes] = set()

        # Track which peer each block was last requested from (hash -> Peer)
        self._block_request_peer: dict[bytes, Peer] = {}
        # Peer that most recently HOL/general-timed-out a given hash.  The
        # next getdata for that hash prefers a different peer (Core
        # BLOCK_STALLING_TIMEOUT then FindNextBlocksToDownload on others).
        self._last_stalled_peer: dict[bytes, Peer] = {}
        # Peers already sent a hedged at-tip getdata for a given frontier hash.
        self._tip_hedged_peers: dict[bytes, set[Peer]] = {}
        # Frontier hashes for which the single 2*TIP_HEDGE_DELAY full-block
        # (MSG_WITNESS_BLOCK) fallback getdata has already been dispatched.
        self._tip_full_fallback_sent: set[bytes] = set()
        # Wakeup event for sync_loop so header/block/disconnect events wake it
        # immediately instead of waiting out the idle sleep.
        self._sync_wakeup: asyncio.Event | None = None
        # Re-drain latch: set when _drain_block_buffer() is called while
        # _drain_lock is held so the active drain runs one more pass before
        # exiting instead of stranding a newly arrived block until sync_loop.
        self._drain_pending: bool = False

        # H1 throttle, SEPARATE from requested_blocks.  Pre-fix H1 wrote
        # requested_blocks[frontier]=now on every 5s re-issue, so the
        # size-aware HEAD_TIMEOUT never fired on the connect-frontier
        # (docs/STALL-CLASS-70-CRITICALS.md).  This map gates the rotation
        # cadence; requested_blocks keeps the original in-flight timestamp.
        self._h1_last_issue: dict[bytes, float] = {}

        # W77 — peer-timeout instrumentation.  100-block rollup emitted
        # from _drain_block_buffer_locked at the connect point.  The
        # per-cycle WARNING in _handle_timeouts obscures aggregate churn;
        # this rollup captures timeouts/cycle, failed-peer fan-out,
        # re-request distribution and request→connect latency.
        #
        # _w77_first_request_time retains the ORIGINAL request time;
        # self.requested_blocks is mutated on re-request and loses it.
        self._w77_blocks: int = 0
        self._w77_timeouts_total: int = 0
        self._w77_timeout_cycles: int = 0
        self._w77_failed_peers: set = set()
        self._w77_rerequest_peer_counts: Counter = Counter()
        self._w77_latency_sum_s: float = 0.0
        self._w77_latency_max_s: float = 0.0
        self._w77_first_request_time: dict[bytes, float] = {}
        # Insertion-order FIFO companion for the hard cap on the telemetry map.
        self._w77_first_request_order: deque[bytes] = deque()

        # Per-block re-request attempt counter (block_hash -> int).  Bumped on
        # every re-request in _handle_timeouts; a block that exceeds
        # BLOCK_REQUEST_MAX_ATTEMPTS and is not in the validated-header queue
        # is abandoned (see _abandon_block_request, no perm-reject) rather
        # than re-requested forever.  This is
        # what bounds requested_blocks / _block_request_peer for blocks a peer
        # announced but no peer will ever deliver into our active chain (stale
        # / fork / competing tips at the at-tip churn path — the 2026-06-02/03
        # OOM driver).  Cleared in lockstep with the in-flight maps.
        self._block_request_attempts: dict[bytes, int] = {}

        # W95 — recent-block-size EMA (MB), used by _handle_timeouts to
        # scale the general block-download timeout with payload size.
        # Initialised at 1.0 MB (roughly the mainnet average post-500k);
        # updated on every received block in handle_block.  Small alpha
        # keeps the signal smooth — we care about the bulk height
        # trend, not spikes from individual oversized blocks.
        self._w95_block_mb_ema: float = 1.0
        self._w95_block_mb_alpha: float = 0.05

        # Tx announcements, tracked per peer with Core's caps
        # (MAX_PEER_TX_ANNOUNCEMENTS / MAX_PEER_TX_REQUEST_IN_FLIGHT) and
        # expired in O(expired).  See tx_request.py.
        self._requested_txs = TxRequestTracker()

        # Track received blocks (hash -> Block)
        self.received_blocks: dict[bytes, Block] = {}

        # Orphan blocks: hash -> Block (blocks whose parent is not in our chain)
        # Ref: bitcoin/src/net_processing.cpp orphan_work_set, ProcessOrphanTx
        self.orphan_blocks: dict[bytes, Block] = {}
        self._max_orphans = 200

        # Track pending headers requests
        self.pending_headers: dict[bytes, float] = {}  # locator_hash -> request_time

        # Reorg detection
        self.last_best_hash: bytes | None = None
        self.reorg_depth: int = 0

        self._zmq_publisher = None

        # Tip-change notifier (Core KernelNotifications blockTip /
        # WaitTipChanged).  Set by the node via set_tip_notifier(); signalled
        # on every IBD/P2P/reorg tip advance so the wait-family RPCs can wake
        # promptly.  Left None until wired — guards keep this optional.
        self._tip_notifier = None

        self.running = False
        self._sync_task: asyncio.Task | None = None

        # Message handlers per peer (peer -> handler_dict)
        self._peer_handlers: dict[Peer, dict[str, Callable]] = defaultdict(dict)

        # Headers-first sync: validated header chain waiting for block download.
        # List of (block_hash, header) in chain order (oldest first).
        self._validated_headers: list[tuple[bytes, BlockHeader]] = []
        # Max blocks to have in-flight at once during headers-first sync.
        self._max_blocks_in_flight: int = 256
        # Hashes requested by the handle_inv direct-fetch shortcut (no
        # validated header when requested).  Bounded by
        # INV_FETCH_MAX_IN_FLIGHT; pruned to live requests in handle_inv and
        # abandoned (never re-routed) on their first timeout.
        self._inv_fetched_blocks: set[bytes] = set()

        # assumeUTXO header-metadata backfill (#52). A snapshot-bootstrapped
        # node has no block index below the snapshot base, so
        # get_median_time_past cannot compute an MTP for any older height and
        # every BIP-68 relative TIME lock on a pre-floor coin is silently
        # satisfied. Populated lazily by _maybe_start_header_backfill.
        self._header_backfill = None
        self._backfill_done: bool = False
        # Online backfill of the header into header-less block-index entries
        # (ouroboros.index_header_fill): the #52 rows above carry no header,
        # so getblockheader could not answer them.  Armed by
        # _index_header_fill_tick once the block index is contiguous.
        self._index_fill = None
        self._index_fill_off: bool = False
        # True only once the block index is PROVEN contiguous from genesis
        # (survey found no gap, or a backfill committed).  Distinct from
        # ``_backfill_done``, which also latches on the give-up paths.  While
        # False the drain connects NOTHING: Core validates the full header
        # chain before it ever uses a snapshot, and every ancestor-dependent
        # consensus value (BIP68 coin MTP, BIP113 cutoff, time-too-old, the
        # retarget period-first) is only defined with that chain present.
        self._prebase_headers_complete: bool = False
        # One backfill getheaders in flight at a time (Core MaybeSendGetHeaders
        # / HEADERS_RESPONSE_TIME, net_processing.cpp:2823-2835).  sync_loop
        # used to re-send the SAME locator every 1 s tick; a replay peer that
        # is busy streaming blocks answers each one, and every duplicate reply
        # after the first no longer continued the walk, fell through to the
        # tip-anchored path and was scored as "does not connect" (825 dropped
        # 2,000-header batches in 20 min on the 650000 R4 slice, ~17% CPU).
        self._backfill_req_locator: list[bytes] | None = None
        self._backfill_req_time: float = 0.0
        self._backfill_req_peer = None
        # Peer whose backfill batch was last rejected: the restarted walk asks
        # someone else first (see _request_backfill_headers).
        self._backfill_bad_peer = None
        # Locator anchors of backfill getheaders we sent (bounded).  A reply
        # whose first header builds on one of them answers OUR backfill
        # request; if the walk has moved past it, it is a stale duplicate and
        # is dropped here instead of being treated as an unconnecting batch.
        self._backfill_sent_anchors: deque[bytes] = deque(maxlen=64)

        # Per-peer counter of consecutive unconnecting-headers messages.
        # Mirrors Bitcoin Core's ``nUnconnectingHeaders`` accounting in
        # ``net_processing.cpp::ProcessHeadersMessage``.  Keyed by peer
        # ``host:port`` string.  Incremented on every header batch whose
        # first header doesn't connect; reset on any successful
        # connecting batch.  When the counter would exceed
        # ``_MAX_NUM_UNCONNECTING_HEADERS_MSGS`` (=10) we
        # ``misbehaving(20)`` the peer.  Pre-fix, ouroboros silently
        # ``break``ed out of the per-header loop on orphan with no
        # penalty — a malicious peer could keep us in a getheaders
        # loop forever.  See
        # ``CORE-PARITY-AUDIT/_header-sync-dos-cross-impl-audit-2026-05-06-part1.md``
        # (Pattern B), extended to Part-2 impls.
        self._unconnecting_headers_count: dict[str, int] = {}

        # Consecutive useless header batches (accepted == 0 and no getdata
        # in flight) — the resume-after-long-gap stall guard.  Reset on any
        # accepted header or any block request.
        self._stalled_header_batches: int = 0

        # Single sync peer for header downloads (Bitcoin Core pattern).
        # Only one peer is sent getheaders at a time to prevent out-of-order
        # header batches.  Switches to a different peer after a stall.
        self._header_sync_peer: Peer | None = None
        self._header_sync_time: float = 0.0  # When the last getheaders was sent
        self._header_sync_stall_timeout: float = 30.0  # Switch peer after 30s

        # IBD block buffer: blocks that arrived out of order are held here
        # keyed by block_hash until their parent is connected.  After each
        # successful connect, _drain_block_buffer() processes buffered
        # children sequentially.
        self._ibd_block_buffer: dict[bytes, Block] = {}
        self._max_ibd_buffer: int = 1024
        # Parallel insertion-time map for the orphan TTL sweep
        # (_sweep_ibd_block_buffer).  Keyed identically to _ibd_block_buffer;
        # an entry is recorded on every buffer insert and removed on every pop
        # / delete / clear so it never outlives its block.  See
        # IBD_BUFFER_ORPHAN_TTL for the leak this reclaims.  Insertion time is
        # kept in a sibling dict (not folded into the buffer tuple) so the
        # drain's `(block, raw_payload)` unpacking is untouched.
        self._ibd_block_buffer_ts: dict[bytes, float] = {}

        # Drain-loop stage timings (W60 B0, promoted to W76-PHASE cross-
        # impl phase table).  Accumulates wall-clock ns spent in each
        # stage since the last summary log, plus per-phase max for tail
        # latency.  Emitted every _w76_log_every blocks connected, then
        # reset.  Ouroboros's three-phase split (deserialize / validate
        # / connect) maps to blockbrew's W76 boundaries as
        # pre≈deserialize, first+script≈validate (conflated inside the
        # Rust FFI), persist≈connect.
        self._w76_blocks: int = 0
        self._w76_deserialize_sum_ns: int = 0
        self._w76_validate_sum_ns: int = 0
        self._w76_connect_sum_ns: int = 0
        self._w76_deserialize_max_ns: int = 0
        self._w76_validate_max_ns: int = 0
        self._w76_connect_max_ns: int = 0
        self._w76_log_every: int = 1000

        # W90 validation-path probe (2026-04-22).  W76-PHASE pins ~90% of
        # per-block wall-clock on the 'validate' stage but doesn't say
        # which validator ran or how the cost scales with tx count.  W90
        # splits validate by path (Rust fast-path vs Python), records
        # whether assumevalid's skip_scripts was in effect, and rolls up
        # a per-tx cost estimate every 100 blocks.  Diagnostic only —
        # remove once the W85 regression is root-caused.
        self._w90_blocks: int = 0
        self._w90_rust_used: int = 0
        self._w90_python_used: int = 0
        self._w90_skip_scripts_true: int = 0
        self._w90_tx_count_sum: int = 0
        self._w90_validate_sum_ns: int = 0
        self._w90_validate_max_ns: int = 0
        self._w90_slow_blocks: int = 0
        self._w90_log_every: int = 100
        self._w90_slow_threshold_ns: int = 8_000_000_000  # 8s

        # W91 drain-loop wall-clock probe (2026-04-22).  W90 showed the
        # validator drops 2.3× with Rust+skip_scripts but overall rate
        # got WORSE (−31%), meaning the 'non-work' budget per block
        # ballooned from ~138s/100-blocks to ~714s/100-blocks.  W91
        # splits that non-work time into (a) intra-drain async/DB
        # overhead (gap = wallclock − deser − val − con per block) and
        # (b) time the drain loop was idle between invocations
        # (drain_idle = entry_time − prev_exit_time).  A high
        # drain_idle_avg means peer delivery is rate-limiting; a high
        # gap_avg means connect / mempool / asyncio.sleep is the hotspot.
        self._w91_blocks: int = 0
        self._w91_wallclock_sum_ns: int = 0
        self._w91_wallclock_max_ns: int = 0
        self._w91_work_sum_ns: int = 0
        self._w91_last_connect_perf_ns: int = 0  # 0 = uninitialised
        self._w91_drain_entries: int = 0
        self._w91_drain_noprogress: int = 0
        self._w91_drain_idle_sum_ns: int = 0
        self._w91_drain_idle_max_ns: int = 0
        self._w91_last_drain_exit_perf_ns: int = 0
        self._w91_buffer_on_entry_sum: int = 0
        self._w91_log_every: int = 100

        # M0 flush/commit attribution (OUROBOROS-RUST-TRACK-SPEC §M0 item 4).
        # Ouroboros emitted ZERO flush/commit timing lines
        # (measured-baseline.md:172-174); the M4/M5 flush budget (≤15 ms
        # amortized) cannot be audited without a baseline.  The durable-commit
        # boundary that Python can see is the connect_block_from_bytes call —
        # its RocksDB WriteBatch apply is the flush/commit point.  We emit a
        # per-commit DEBUG line plus a throttled INFO rollup; PURE
        # instrumentation, no behavior change.  (Finer intra-connect flush
        # breakdown — WriteBatch apply vs UTXO update vs tx-index — needs
        # lib.rs-side timing and is deferred to M4, which owns the connect
        # loop.)
        self._flush_commits: int = 0
        self._flush_commit_sum_ns: int = 0
        self._flush_commit_max_ns: int = 0
        self._flush_log_every: int = 1000

        # Serializes `_drain_block_buffer` against itself.  The drain is
        # invoked from both `sync_loop` (periodic) and `handle_block`
        # (every incoming P2P block); without this lock two drains can
        # interleave, each awaiting `asyncio.to_thread(validate)` while
        # the other runs `connect_block_from_bytes` (mutates UTXO set).
        # That produced cross-check mismatches where Rust validated
        # against the pre-mutation UTXO and Python against the post-
        # mutation UTXO.  Lazy-init: asyncio.Lock() needs a running loop.
        self._drain_lock: asyncio.Lock | None = None
        self._drain_lock_since: float = 0.0
        self._drain_lock_holder: asyncio.Task | None = None
        self._announce_tasks: set = set()

        # W75-WATCHDOG: block-accept outcome counters + staleness guard.
        # Motivated by the 2026-04-14..19 wedge where the running
        # process accepted headers + requested blocks for 5 days but
        # tip never advanced past 801188.  Restart cleared the wedge
        # (see wave47-2026-04-16/W75-OUROBOROS-STALL.md).  These
        # counters + the watchdog check in `sync_loop` will surface
        # the next recurrence in-process instead of requiring an
        # external operator to notice height staleness.
        self._blk_received: int = 0
        self._blk_too_short: int = 0
        self._blk_duplicate: int = 0
        self._blk_buffered: int = 0
        self._blk_buffer_full: int = 0
        self._blk_error: int = 0
        self._blk_connected: int = 0
        self._blk_validate_rejected: int = 0
        self._blk_connect_failed: int = 0
        self._last_tip_advance: float = time.time()

        # Permanent reject set: hashes of blocks whose validation deterministically
        # failed (NOT including transient "Previous block not found").  When peers
        # redeliver a perm-rejected block, handle_block drops it without re-buffering
        # so we don't spin retrying the same bad bytes.  Capped at
        # ``_perm_rejected_max`` entries (FIFO eviction) to bound memory.
        self._perm_rejected_blocks: set[bytes] = set()
        self._perm_rejected_order: list[bytes] = []
        self._perm_rejected_max: int = 10000
        # Core BLOCK_FAILED_VALID / BLOCK_FAILED_CHILD: the subset of
        # perm-rejected hashes that carry a consensus VERDICT (a block that
        # failed validation, or one that descends from such a block).  Only
        # these gate headers (duplicate-invalid / bad-prevblk) and punish.
        # ``_perm_rejected_blocks`` additionally holds non-verdict
        # give-ups (abandoned requests), which must never punish a peer.
        self._failed_blocks: set[bytes] = set()
        self._failed_order: deque[bytes] = deque()
        # Separate capacity from _perm_rejected_max (10k): an IBD header queue
        # holds 50k+ descendants above tip+1, so sharing the 10k FIFO caused
        # InvalidBlockFound to self-evict the failed root and early children.
        self._failed_blocks_max: int = 200_000
        # Consensus-verdict roots (BLOCK_FAILED_VALID); pinned in _failed_blocks
        # so descendant cascades cannot evict the invalid block itself.
        self._failed_roots: set[bytes] = set()
        self._failed_roots_order: deque[bytes] = deque()
        self._failed_roots_max: int = 10_000
        # prev hash of each failed block where known, so ReconsiderBlock can
        # find the failed descendants / ancestors of a block (Core walks
        # m_block_index with GetAncestor; we walk the bounded failed set).
        self._failed_prev: dict[bytes, bytes] = {}
        # Roots invalidated by the operator (RPC invalidateblock).  Never
        # FIFO-evicted (an operator's invalidation must not be forgotten
        # because 10k peer-invalid blocks arrived later) and persisted by
        # the RPC layer across restarts (Core keeps BLOCK_FAILED_VALID in
        # the block index on disk).
        self._rpc_invalidated: set[bytes] = set()
        self.rpc_invalidated_path: str | None = None
        self.invalid_blocks_found: int = 0
        # Hashes whose buffered bytes came from BIP152 compact-block
        # reconstruction (node.py _compact_block_handler), not a solicited
        # full-block getdata.  A reconstruction that fails validation (short-id
        # collision, incomplete/witness-stripped fill) must NOT poison the hash
        # in _perm_rejected_blocks — Bitcoin Core treats a
        # PartiallyDownloadedBlock failure as "re-request the full block", never
        # as permanent block invalidity.  The drain drops such a failure and
        # re-requests the full witness block instead of perm-rejecting.
        self._compact_origin_hashes: set[bytes] = set()
        # Hashes whose compact-block reconstruction failed validation; retries
        # must request full MSG_WITNESS_BLOCK rather than looping on cmpctblock.
        self._compact_failed_hashes: set[bytes] = set()
        self._blk_perm_rejected_dropped: int = 0
        # Unrequested bodies whose header was not queued (never buffered).
        self._blk_unrequested_unknown_header: int = 0
        self._blk_unrequested_lowwork_fork: int = 0
        # Track which peer (as "host:port" string) delivered each buffered block
        # so the drain loop can score Misbehaving(100) against the right peer when
        # it finds BLOCK_MUTATED or BLOCK_INVALID_HEADER.  Entry cleared on
        # successful connect or on permanent rejection.
        self._block_source_peer_addr: dict[bytes, str] = {}
        # Fire WARN once per _wedge_warn_every if no-advance > _wedge_warn_after.
        self._wedge_warn_after: float = 300.0
        self._wedge_warn_every: float = 300.0
        self._last_wedge_warn: float = 0.0
        # W75-RECOVER (2026-08-28): the watchdog below used to only WARN.  On
        # 2026-08-28 this node sat wedged for 6760s emitting that warning every
        # 5 minutes — 22 times — while the fleet moved on 6 blocks, and only a
        # process restart cleared it.  A watchdog that can name the failure but
        # not act on it turns an outage into a *documented* outage.  After
        # _wedge_recover_after seconds of continued stall we now perform the
        # same in-memory sync-state reset the restart achieved.
        self._wedge_recover_after: float = 900.0
        self._wedge_recover_every: float = 900.0
        self._last_wedge_recover: float = 0.0
        self._wedge_recoveries: int = 0

        # BIP-130 / Core HeadersSyncState (PRESYNC/REDOWNLOAD anti-DoS).
        # Per-peer Rust state machine that tracks cumulative work +
        # 1-bit commitments during initial header sync.  Implemented in
        # `ferrous-utils/sync/src/validate/headers_presync.rs` and
        # exposed via `sync.PyHeadersSyncState`.  Pre-2026-05-06 the
        # production handler bypassed this and only checked chain
        # continuity — see CORE-PARITY-AUDIT/_header-sync-dos-cross-impl-
        # audit-2026-05-06-part2.md, RED finding #1.  Keyed by
        # (host, port); recreated when the sync peer changes or when
        # the state finalizes (success or failure).
        self._presync_states: dict[tuple[str, int], object] = {}

        # ----------------------------------------------------------------
        # Core TryLowWorkHeadersSync (net_processing.cpp:2765) — the PRESYNC
        # CONTINUATION the G8 gate below was missing (GEN-OURO-G8-PRESYNC).
        #
        # When a batch's total claimed work is under nMinimumChainWork, Core
        # does NOT stop: it opens a HeadersSyncState, stores nothing, and keeps
        # asking the same peer for the next batch, accumulating claimed work
        # until the threshold is crossed; only then are the headers requested
        # again (REDOWNLOAD) and committed.  Ouroboros rolled the batch back
        # and returned, so a node whose chain is legitimately below the bar —
        # a from-genesis IBD, or a datadir bootstrapped from an assumeUTXO
        # snapshot whose base is far below the tip — re-requested the SAME
        # 2000 headers every tick forever and never advanced.  That is why
        # tools/start-genesis-ibd.sh has to set OUROBOROS_MINCHAINWORK_OVERRIDE=0.
        #
        # ``_lowwork_presync`` holds, per peer key, the running walk:
        #   work      cumulative claimed work of chain_start + everything seen
        #   last_hash hash the next batch must extend
        #   headers   how many headers the walk has consumed (bounded)
        #   min_work  the threshold this walk has to cross
        #   asked_at  monotonic time of the last continuation getheaders
        # Nothing from a presync batch is stored, so a peer cannot grow our
        # memory with it; the per-header PoW gate below still applies, so
        # advancing the walk costs the peer real proof-of-work per header
        # (Core's HasValidProofOfWork check before TryLowWorkHeadersSync).
        self._lowwork_presync: dict[str, dict] = {}
        # Peers whose chain has PROVEN >= nMinimumChainWork during presync.
        # This is Core's ``already_validated_work`` (net_processing.cpp:3000):
        # once true, the anti-DoS work gate is skipped for that peer's headers
        # so the REDOWNLOAD pass can actually commit them.
        self._lowwork_validated: set[str] = set()
        # Best-header evidence for assumevalid from a PRESYNC walk that passed
        # through the assumevalid block (see _record_av_presync_proof).
        self._av_presync_proof: dict | None = None
        # Hard bound on one presync walk.  Core bounds the equivalent state via
        # the commitment budget in HeadersSyncState; this is the same idea in
        # one number — a peer that has served this many valid-PoW headers
        # without crossing the bar is not going to.
        self._lowwork_presync_max_headers: int = 4_000_000
        # No-progress deadline for one walk.  Enforced BOTH in `_catch_up`
        # (designated sync peer) and in `_sweep_stale_lowwork_presync`
        # (every other peer's walk, which `_catch_up` never visits).
        self._lowwork_presync_stall_secs: float = 60.0

        # Counters for the per-header PoW gate (used by tests + ops).
        self._headers_pow_rejected: int = 0
        self._headers_presync_failures: int = 0
        # bad-diffbits at header time (Core validation.cpp:4088-4089).
        # ``_rejected`` counts batches dropped because a header's nBits did
        # not equal GetNextWorkRequired; ``_unresolved`` counts the narrow
        # snapshot-bounded fallback engaging.  Both are WARNING-logged: a
        # wrong expected-bits computation must show up in minutes, not as a
        # silent stall (the G8 low-work gate froze the node for hours at
        # DEBUG level on 2026-07-20).
        self._headers_diffbits_rejected: int = 0
        self._headers_diffbits_unresolved: int = 0
        self._last_diffbits_unresolved_log: float = 0.0
        self._snapshot_base_height_cache: int | None = None

        # ----------------------------------------------------------------
        # Fork-header discovery store (GAP1 of the P2P-reorg fix).
        #
        # ``_validated_headers`` is a LINEAR, tip-anchored queue: slot 0 is
        # always tip+1 and every entry chains forward from our active DB tip
        # (the 938231 slot-alignment + IBD-window invariant).  It therefore
        # CANNOT hold a competing side chain that forks BELOW the active tip
        # — admitting such a header into that queue corrupts the slot↔height
        # mapping and false-rejects the block at connect time.
        #
        # Pre-fix, a header whose ``prev`` is a hash we know but which does
        # NOT extend our active tip was simply DROPPED at the continuity
        # check, so ouroboros never discovered a heavier fork over P2P (it
        # stayed on chain A forever — the reorg-drop production blocker).
        #
        # These maps are the side-chain analogue of the RPC layer's
        # ``_side_branch_blocks`` (rpc.py:1172): a separate, bounded store of
        # fork headers (and, once downloaded, their raw block bytes) that the
        # heavier-fork path feeds into the SAME submitblock side-branch reorg
        # machinery via the callback set by :meth:`set_reorg_handler`.  Kept
        # off ``_validated_headers`` so the normal tip-extension path stays
        # byte-identical.
        #
        # Bounded with evict-oldest (FIFO via dict insertion order, mirroring
        # rpc._evict_side_branch_if_full :6755) so a peer cannot grow them
        # without bound by spamming valid-prev fork headers.
        self._fork_headers: dict[bytes, BlockHeader] = {}      # hash -> header
        self._fork_header_prev: dict[bytes, bytes] = {}        # hash -> prev_hash
        self._fork_block_bytes: dict[bytes, bytes] = {}        # hash -> raw block
        # hash -> monotonic ts of the last getheaders we sent chasing this
        # fork tip / unknown-prev (rate-limits fork getheaders so a churn of
        # competing-tip invs / unconnecting batches cannot flood the peer).
        self._fork_getheaders_sent: dict[bytes, float] = {}
        self._fork_headers_max: int = 2048
        # Rate-limit window (s) for repeat fork getheaders on the same hash.
        self._fork_getheaders_interval: float = 5.0
        # Counters (tests + ops).
        self._fork_headers_stored: int = 0
        self._fork_reorg_triggered: int = 0
        # --- CPU-spin fix (receipts/BUG-ouroboros-recheck-forks-spin-2026-07-20) ---
        # _resolve_active_height memo: hash -> active height (or None for a
        # definitive miss).  Valid only while the active tip hash is unchanged
        # (a tip move / reorg can change any answer); self-invalidates by
        # comparing ``_active_height_cache_tip`` on every call.  Without this,
        # every fork-edge probe re-scanned the DB and the sync_loop pinned the
        # event loop (97% CPU, RPC starvation — py-spy-confirmed 2026-07-20).
        self._active_height_cache: dict[bytes, int | None] = {}
        self._active_height_cache_tip: bytes | None = None
        self._active_height_cache_max: int = 8192
        # _fork_tip_height memo: fork_tip_hash -> height|None.  The answer can
        # only change when the active tip moves OR the fork store gains/loses
        # an edge, so the cache is keyed on (tip_hash, store generation) and
        # cleared wholesale when either changes.
        self._fork_tip_height_cache: dict[bytes, int | None] = {}
        self._fork_tip_height_cache_key: tuple = (None, -1)
        self._fork_store_generation: int = 0
        # Per-fork-tip re-check backoff: hash -> (first_seen_mono, attempts,
        # next_retry_mono).  _recheck_forks re-evaluates a tip on an
        # exponential schedule (2s, 4s, … cap 60s) instead of every 1s tick,
        # and discards a tip that stays UNANCHORED (bridging header never
        # arrives) past the attempt cap or TTL — Core drops unconnectable
        # headers rather than perpetually re-evaluating them.
        self._fork_recheck_state: dict[bytes, tuple[float, int, float]] = {}
        self._fork_recheck_backoff_max: float = 60.0
        # Mirrors _MAX_NUM_UNCONNECTING_HEADERS_MSGS (=10): after this many
        # failed bridging chases, the fork tip is unresolvable — drop it.
        self._fork_unanchored_max_attempts: int = _MAX_NUM_UNCONNECTING_HEADERS_MSGS
        self._fork_unanchored_ttl: float = 600.0  # 10 min unanchored -> drop
        # Reorg route-through handlers, injected by node.py once both
        # block_sync and rpc_server are built (see set_reorg_handler).  Left
        # None in header-only / test contexts; the fork path then stores +
        # logs but does not attempt a reorg.
        self._attach_side_branch_block = None
        self._reorg_to_side_branch_tip = None
        self._reorg_db = None
        # Reference to the RPC server's side-branch buffer + evictor, captured
        # in set_reorg_handler so GAP3 can pre-populate a multi-block bridge
        # into the SAME buffer the reorg engine walks (single-reorg path).
        self._side_branch_buffer = None
        self._evict_side_branch_if_full = None
        # GAP0 fork discovery: peers we have already sent a one-shot initial
        # getheaders to (Core's per-peer headers-sync start).  A heavier
        # competing fork on an already-connected peer whose ADVERTISED height
        # is stale or equal is never selected by the height-gated
        # _get_sync_peer, so without an unconditional initial probe the
        # fork-aware path is unreachable.  Pruned to connected peers each tick
        # so a reconnect is re-probed.  Bounded by the peer count.
        self._initial_getheaders_sent: set = set()

    def _chain_lock(self):
        """The process chain lock (shared with the RPC server's node once
        :meth:`set_reorg_handler` has run; private before that)."""
        from ouroboros.chainlock import chain_lock

        holder = getattr(self, "_chain_lock_holder", None)
        return chain_lock(holder if holder is not None else self)

    def set_reorg_handler(self, rpc_server) -> None:
        """Wire the P2P fork path through the EXISTING submitblock side-branch
        reorg machinery on *rpc_server*.

        Called by node.py after both ``block_sync`` and ``rpc_server`` are
        constructed.  We store bound-method references to the RPC server's
        ``_attach_side_branch_block`` / ``_reorg_to_side_branch_tip`` (the
        tested reorg path submitblock already uses — rpc.py:6765/6920) rather
        than importing ``rpc`` at module top, which would create an import
        cycle (rpc imports block_sync).  This is the blockbrew / nimrod /
        lunarblock pattern: route the P2P fork through the same code path
        submitblock uses, never a second reorg engine.
        """
        _node = getattr(rpc_server, "node", None)
        if _node is not None:
            self._chain_lock_holder = _node
        try:
            self._attach_side_branch_block = rpc_server._attach_side_branch_block
            self._reorg_to_side_branch_tip = rpc_server._reorg_to_side_branch_tip
            # The reorg machinery reads its connect chain from the RPC server's
            # ``_side_branch_blocks`` buffer (the dict ``_attach_side_branch_block``
            # populates and ``_reorg_to_side_branch_tip`` walks).  Capture a
            # reference so GAP3 can pre-populate every bridging block of a
            # multi-block fork into the SAME buffer and then trigger ONE reorg
            # on the tip — instead of calling ``_attach_side_branch_block`` per
            # block, which would cascade a separate reorg for every fork block
            # above the active tip (each disconnect/reconnect, and the second
            # such call would re-walk an already-connected block).  Defaults to
            # None when absent so the fork path degrades to store-only.
            self._side_branch_buffer = getattr(
                rpc_server, "_side_branch_blocks", None
            )
            self._evict_side_branch_if_full = getattr(
                rpc_server, "_evict_side_branch_if_full", None
            )
            # The reorg machinery takes ``db`` as its first argument; pin the
            # block_sync DB so the fork path can call it without threading db
            # through every call site.
            self._reorg_db = self.db
            # Read back WHICH bridging block the engine's connect loop failed
            # on (rpc ``_last_reorg_failure``) so the fork path can run
            # InvalidBlockFound on that block instead of forgetting the fork.
            self._reorg_rpc_server = rpc_server
        except AttributeError as e:
            logger.warning(
                f"set_reorg_handler: rpc_server missing reorg method ({e}); "
                f"P2P fork reorg disabled"
            )

    def _note_received_block(self, block_hash: bytes) -> None:
        """Give a block whose data arrived over P2P its arrival-order id in
        the RPC server's equal-work tie-break (Core ReceivedBlockTransactions
        assigns nSequenceId on every path, not only submitblock).  No-op
        until ``set_reorg_handler`` has run."""
        _rpc = getattr(self, "_reorg_rpc_server", None)
        note = getattr(_rpc, "_note_block_seq", None)
        if note is None:
            return
        try:
            note(bytes(block_hash))
        except Exception:
            pass

    def _evict_fork_headers_if_full(self) -> None:
        """Bound the fork-header store (evict-oldest FIFO).

        Mirrors rpc._evict_side_branch_if_full (:6755): a peer could otherwise
        flood valid-prev fork headers and grow these maps without bound.  We
        evict the OLDEST entries (dict insertion order) across all three
        per-hash maps in lock-step once past the cap.
        """
        excess = len(self._fork_headers) - self._fork_headers_max
        if excess <= 0:
            return
        for _ in range(excess):
            try:
                k = next(iter(self._fork_headers))
            except StopIteration:
                break
            self._fork_headers.pop(k, None)
            self._fork_header_prev.pop(k, None)
            self._fork_block_bytes.pop(k, None)
            self._fork_getheaders_sent.pop(k, None)
            self._fork_recheck_state.pop(k, None)
        # Edges removed: invalidate cached _fork_tip_height answers.
        self._fork_store_generation += 1

    def set_zmq_publisher(self, publisher) -> None:
        """Attach a ZMQPublisher for real-time block/tx notifications."""
        self._zmq_publisher = publisher

    def set_tip_notifier(self, notifier) -> None:
        """Attach the node's tip-change notifier (Core WaitTipChanged).

        Signalled on every IBD/P2P tip advance and after a reorg so the
        wait-family RPCs wake promptly instead of polling.  Called by node.py
        after both block_sync and the notifier exist.
        """
        self._tip_notifier = notifier

    def _mark_perm_rejected(self, block_hash: bytes) -> None:
        """Add *block_hash* to the permanent-reject set, evicting the oldest
        entry once the set is full.  Idempotent: re-adding an existing hash
        does not advance the FIFO position.

        Also drops the hash from every block-request bookkeeping map: a
        perm-rejected block was delivered, validated-invalid, and will never
        reach the ``handle_block`` -> connect path that pops these.  Before
        this cleanup the ``_w77_first_request_time`` entry in particular
        leaked permanently (it is only popped by ``_w77_record_connect`` on a
        successful active-chain connect) — one leaked entry per perm-rejected
        block, an at-tip RSS-leak contributor.
        """
        self._abandon_block_request(block_hash)
        if block_hash in self._perm_rejected_blocks:
            return
        if len(self._perm_rejected_order) >= self._perm_rejected_max:
            evicted = self._perm_rejected_order.pop(0)
            self._perm_rejected_blocks.discard(evicted)
        self._perm_rejected_blocks.add(block_hash)
        self._perm_rejected_order.append(block_hash)

    def _ensure_failed_state(self) -> None:
        """Lazily initialize failed-block sets for ``BlockSync.__new__`` doubles."""
        if not hasattr(self, "_perm_rejected_blocks"):
            self._perm_rejected_blocks = set()
            self._perm_rejected_order = []
            self._perm_rejected_max = 10000
        if not hasattr(self, "_failed_blocks"):
            self._failed_blocks = set()
        if not hasattr(self, "_failed_order"):
            self._failed_order = deque()
        if not hasattr(self, "_failed_blocks_max"):
            self._failed_blocks_max = 200_000
        if not hasattr(self, "_failed_roots"):
            self._failed_roots = set()
        if not hasattr(self, "_failed_roots_order"):
            self._failed_roots_order = deque()
        if not hasattr(self, "_failed_roots_max"):
            self._failed_roots_max = 10_000
        if not hasattr(self, "_failed_prev"):
            self._failed_prev = {}
        if not hasattr(self, "_rpc_invalidated"):
            self._rpc_invalidated = set()

    def _mark_block_failed(
        self,
        block_hash: bytes,
        prev: bytes | None = None,
        *,
        is_root: bool = False,
    ) -> None:
        """BLOCK_FAILED_VALID / BLOCK_FAILED_CHILD for *block_hash*: never
        fetched again (perm-reject gate) and its header is refused
        (``duplicate-invalid`` / ``bad-prevblk``).  Bounded FIFO; consensus
        verdict roots (``is_root=True``) and RPC-invalidated roots stay pinned
        against eviction by descendant cascades."""
        self._ensure_failed_state()
        self._mark_perm_rejected(block_hash)
        if prev is not None:
            self._failed_prev[block_hash] = bytes(prev)
        if is_root and block_hash not in self._failed_roots:
            roots_cap = getattr(self, "_failed_roots_max", 10_000)
            if len(self._failed_roots_order) >= roots_cap:
                ev_root = self._failed_roots_order.popleft()
                self._failed_roots.discard(ev_root)
            self._failed_roots.add(block_hash)
            self._failed_roots_order.append(block_hash)
        if block_hash in self._failed_blocks:
            return
        cap = getattr(self, "_failed_blocks_max", 200_000)
        if len(self._failed_order) >= cap:
            for _ in range(len(self._failed_order)):
                ev = self._failed_order.popleft()
                if ev in self._failed_roots or ev in self._rpc_invalidated:
                    self._failed_order.append(ev)
                    continue
                self._failed_blocks.discard(ev)
                self._failed_prev.pop(ev, None)
                break
        self._failed_blocks.add(block_hash)
        self._failed_order.append(block_hash)

    def is_block_failed(self, block_hash: bytes) -> bool:
        """Core ``nStatus & BLOCK_FAILED_MASK`` for a hash this node knows."""
        return (
            block_hash in getattr(self, "_failed_blocks", ())
            or block_hash in getattr(self, "_failed_roots", ())
            or block_hash in getattr(self, "_rpc_invalidated", ())
        )

    def invalidate_from_rpc(self, block_hash: bytes, descendants=(), prev=None) -> int:
        """RPC ``invalidateblock`` -> Core ``InvalidateBlock`` +
        ``InvalidChainFound`` + ``RecalculateBestHeader`` for the sync layer.

        The RPC has already disconnected the active-chain part (Rust).  Here
        the block becomes BLOCK_FAILED_VALID and every known descendant
        BLOCK_FAILED_CHILD in the header/download layer: dropped from the
        tip-anchored header queue and the fork store, never requested again,
        and a header that is (or builds on) one of them is refused
        (``duplicate-invalid`` / ``bad-prevblk``), so the next announcement
        of the invalidated branch cannot reconnect it.  ``descendants`` is a
        sequence of ``(hash, prev)`` pairs (the disconnected blocks, in
        height order).  Cost: O(fork + failed set), no chain walk.
        """
        self._rpc_invalidated.add(block_hash)
        for h, p in descendants:
            self._failed_prev[h] = bytes(p)
        if prev is not None:
            self._failed_prev[block_hash] = bytes(prev)
        n = self._invalid_block_found(
            block_hash, "invalidateblock (RPC)",
            descendants=[h for h, _ in descendants], verdict=False,
        )
        # The queue was anchored to the old tip; the drain's slot-misalign
        # check would drop it on its next pass anyway — do it now so nothing
        # buffered for the invalidated branch is drained first.
        self._validated_headers.clear()
        self._header_sync_peer = None
        self._header_sync_time = 0.0
        return n

    def save_rpc_invalidated(self, path: str) -> None:
        """Atomically write the operator-invalidated roots (hex, internal
        byte order) to *path*."""
        import json as _json
        tmp = path + ".tmp"
        with open(tmp, "w") as f:
            _json.dump(sorted(h.hex() for h in self._rpc_invalidated), f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)

    def load_rpc_invalidated(self, path: str) -> int:
        """Restore operator-invalidated roots at startup: each is failed again
        in the header/download layer (its descendants are refused on header
        arrival as ``bad-prevblk``).  Missing file = none."""
        import json as _json
        self.rpc_invalidated_path = path
        try:
            with open(path) as f:
                roots = [bytes.fromhex(x) for x in _json.load(f)]
        except FileNotFoundError:
            return 0
        except Exception as e:
            logger.warning(f"invalidated-blocks file {path} unreadable: {e}")
            return 0
        for h in roots:
            if len(h) == 32:
                self._rpc_invalidated.add(h)
                self._mark_block_failed(h)
        if roots:
            logger.info(f"Restored {len(roots)} invalidateblock root(s) from {path}")
        return len(roots)

    # Cap on the tip-anchored queue prefix written by save_header_index.  A
    # PREFIX of an anchored queue is still anchored, so truncation never
    # leaves a gap; during IBD the dropped tail is re-learned from peers.
    HEADER_INDEX_PERSIST_MAX = 4096

    def save_header_index(self, path: str | None = None) -> None:
        """Atomically write the headers-only block-index entries to *path*.

        Core keeps every accepted header in the on-disk block index
        (validation.cpp ChainstateManager::AcceptBlockHeader ->
        BlockManager::AddToBlockIndex, flushed by WriteBlockIndexDB), so a
        header that arrived without its block is still known after a restart:
        getchaintips lists it as ``headers-only`` and getblockchaininfo counts
        it in ``headers`` (m_best_header).  Here those entries live in two
        memory-only stores, ``_validated_headers`` and ``_fork_headers``; this
        writes both (queue first, in order) as 80-byte header hex.
        """
        import json as _json
        path = path or getattr(self, "header_index_path", None)
        if not path:
            return
        queue = [hdr for _h, hdr in self._validated_headers[: self.HEADER_INDEX_PERSIST_MAX]]
        rows = {
            "queue": [hdr.serialize().hex() for hdr in queue if hdr is not None],
            "fork": [hdr.serialize().hex() for hdr in list(self._fork_headers.values())],
        }
        tmp = path + ".tmp"
        with open(tmp, "w") as f:
            _json.dump(rows, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)

    def load_header_index(self, path: str) -> int:
        """Restore the headers-only entries ``save_header_index`` wrote.

        Core's LoadBlockIndex reloads them with the rest of the block index.
        Each header is re-checked against what is known NOW: one whose block
        is already stored, or that is (or descends from) a failed block, or
        that fails proof of work, or whose parent is unknown, is dropped.
        Queue headers are re-queued only while they still extend the active
        tip; anything else goes through ``_store_fork_header``, the same
        admission the P2P and submitheader paths use.  Missing file = none.
        Returns the number of headers restored.
        """
        import json as _json
        self.header_index_path = path
        try:
            with open(path) as f:
                rows = _json.load(f)
            queue_hex = list(rows.get("queue", []))
            fork_hex = list(rows.get("fork", []))
        except FileNotFoundError:
            return 0
        except Exception as e:
            logger.warning(f"header-index file {path} unreadable: {e}")
            return 0

        def _parse(hx):
            try:
                raw = bytes.fromhex(hx)
                if len(raw) != 80:
                    return None
                hdr, _ = BlockHeader.from_payload(raw)
                return hashlib.sha256(hashlib.sha256(raw).digest()).digest(), hdr
            except Exception:
                return None

        def _stored(h: bytes) -> bool:
            try:
                return bool(self.db.has_block_hash(h))
            except Exception:
                return False

        def _admissible(h: bytes, hdr) -> bool:
            if _stored(h) or self.is_block_failed(h):
                return False
            if self.is_block_failed(bytes(hdr.prev_blockhash)):
                return False
            return type(self)._header_meets_pow(hdr)

        restored = 0
        try:
            tip_hash, _tip_height = self.db.get_best_block()
            tip_hash = bytes(tip_hash)
        except Exception:
            tip_hash = None
        queued = {h for h, _ in self._validated_headers}
        saved_queue = []
        for hx in queue_hex:
            parsed = _parse(hx)
            if parsed is None:
                break
            saved_queue.append(parsed)
        if not self._validated_headers:
            # Leading entries whose blocks were connected before the save
            # (up to the tip) are not headers-only any more.
            start = self._index_above_tip(saved_queue, tip_hash)
            saved_queue = saved_queue[start:] if start is not None else []
        for h, hdr in saved_queue:
            anchor = self._validated_headers[-1][0] if self._validated_headers else tip_hash
            if anchor is None or bytes(hdr.prev_blockhash) != anchor or h in queued:
                break
            if not _admissible(h, hdr):
                break
            self._validated_headers.append((h, hdr))
            queued.add(h)
            restored += 1

        pending = [p for p in (_parse(hx) for hx in fork_hex) if p is not None]
        progress = True
        while pending and progress:
            progress = False
            rest = []
            for h, hdr in pending:
                prev = bytes(hdr.prev_blockhash)
                if not (_stored(prev) or prev in self._fork_headers or prev in queued):
                    rest.append((h, hdr))
                    continue
                progress = True
                if h in self._fork_headers or h in queued or not _admissible(h, hdr):
                    continue
                self._store_fork_header(h, hdr, prev)
                if h in self._fork_headers:
                    restored += 1
            pending = rest
        if restored:
            logger.info(f"Restored {restored} headers-only block-index entr(ies) from {path}")
        return restored

    def best_header_height(self, tip_height: int) -> int:
        """Height of Core's ``m_best_header`` among the header stores.

        Core: the most-work block-index entry not marked failed
        (validation.cpp ChainstateManager::AcceptBlockHeader via
        AddToBlockIndex, RecalculateBestHeader), never below the active tip.
        On one network every header in these stores shares the active
        chain's difficulty rule, so most work is the greatest height; the
        failed check covers the entry and its recorded parent like
        ``_store_fork_header``'s admission.
        """
        best = int(tip_height)
        queue = self._validated_headers
        if queue:
            try:
                tip_hash, _ = self.db.get_best_block()
                start = self._index_above_tip(queue, bytes(tip_hash))
                if start is not None:
                    best = max(best, int(tip_height) + len(queue) - start)
            except Exception:
                pass
        for h in list(self._fork_headers):
            if self.is_block_failed(h):
                continue
            prev = self._fork_header_prev.get(h)
            if prev is not None and self.is_block_failed(bytes(prev)):
                continue
            try:
                height = self._fork_tip_height(h)
            except Exception:
                height = None
            if height is not None and height > best:
                best = height
        return best

    def reconsider_from_rpc(self, block_hash: bytes, get_prev=None) -> set:
        """RPC ``reconsiderblock`` -> Core ``ResetBlockFailureFlags``: clear
        the failure marks of *block_hash*, of every failed descendant and of
        every failed ancestor, in the header/download layer, so the branch
        can be fetched / connected again.  ``get_prev(hash)`` resolves a
        parent the failed set does not know (block store header).
        Returns the set of hashes whose marks were cleared."""
        self._ensure_failed_state()
        failed = self._failed_blocks | self._failed_roots | self._rpc_invalidated

        def prev_of(h):
            p = self._failed_prev.get(h)
            if p is None and get_prev is not None:
                try:
                    p = get_prev(h)
                except Exception:
                    p = None
                if p is not None:
                    self._failed_prev[h] = bytes(p)
            return p

        children: dict[bytes, list[bytes]] = defaultdict(list)
        for h in failed:
            p = prev_of(h)
            if p is not None:
                children[bytes(p)].append(h)
        clear: set[bytes] = {block_hash}
        stack = [block_hash]
        while stack:  # descendants
            for c in children.get(stack.pop(), ()):
                if c not in clear:
                    clear.add(c)
                    stack.append(c)
        cur = prev_of(block_hash)  # ancestors
        while cur is not None and cur in failed and cur not in clear:
            clear.add(cur)
            cur = prev_of(cur)
        cleared: set[bytes] = set()
        for h in clear:
            if h in failed or h in self._perm_rejected_blocks:
                cleared.add(h)
            self._failed_blocks.discard(h)
            self._failed_roots.discard(h)
            self._rpc_invalidated.discard(h)
            self._failed_prev.pop(h, None)
            if h in self._perm_rejected_blocks:
                self._perm_rejected_blocks.discard(h)
                try:
                    self._perm_rejected_order.remove(h)
                except ValueError:
                    pass
            self._block_request_attempts.pop(h, None)
        if cleared:
            self._failed_order = deque(x for x in self._failed_order if x in self._failed_blocks)
            self._failed_roots_order = deque(
                x for x in self._failed_roots_order if x in self._failed_roots
            )
            self._validated_headers.clear()
            self._header_sync_peer = None
            self._header_sync_time = 0.0
        return cleared

    def _invalid_block_found(
        self,
        block_hash: bytes,
        reason: str,
        descendants=(),
        verdict: bool = True,
        *,
        prev: bytes | None = None,
    ) -> int:
        """Core ``Chainstate::InvalidBlockFound`` + ``InvalidChainFound``
        (validation.cpp): mark the block that failed a consensus check
        BLOCK_FAILED_VALID and every known descendant BLOCK_FAILED_CHILD, and
        drop them from block selection — the tip-anchored header queue (linear:
        every slot after the failed one builds on it) and the fork store.  The
        next most-work VALID header chain (e.g. a same-height competitor) is
        then free to be queued and fetched.

        Callers MUST only pass a consensus verdict (``classify_block_reject``
        == "verdict"); BLOCK_MUTATED and cannot-decide errors are not marked.
        Returns the number of hashes marked.
        """
        self._ensure_failed_state()
        if isinstance(prev, (bytes, bytearray)):
            self._failed_prev[block_hash] = bytes(prev)
        seeds: list[bytes] = [block_hash]
        val_hdrs = getattr(self, "_validated_headers", None)
        if val_hdrs:
            for idx, (h, _hdr) in enumerate(val_hdrs):
                if h == block_hash:
                    _root_prev = getattr(_hdr, "prev_blockhash", None)
                    if isinstance(_root_prev, (bytes, bytearray)):
                        self._failed_prev.setdefault(block_hash, bytes(_root_prev))
                    _prev = block_hash
                    for x, _xh in val_hdrs[idx + 1:]:
                        seeds.append(x)
                        self._failed_prev[x] = _prev
                        _prev = x
                    self._validated_headers = val_hdrs[:idx]
                    break
        for _d in descendants:
            if isinstance(_d, tuple) and len(_d) == 2:
                _dh, _dp = _d
                if isinstance(_dp, (bytes, bytearray)):
                    self._failed_prev[_dh] = bytes(_dp)
                seeds.append(_dh)
            else:
                seeds.append(_d)
        fork_prev_map = getattr(self, "_fork_header_prev", {})
        children: dict[bytes, list[bytes]] = defaultdict(list)
        for child, prev in fork_prev_map.items():
            children[prev].append(child)
        ordered: list[bytes] = []
        seen: set[bytes] = set()
        bfs = deque(seeds)
        while bfs:
            h = bfs.popleft()
            if h in seen:
                continue
            seen.add(h)
            ordered.append(h)
            for c in children.get(h, ()):
                if c not in seen:
                    self._failed_prev.setdefault(c, h)
                    bfs.append(c)
        # Mark in reverse topological order (farthest descendants first, root
        # last) so that even in the 10k _perm_rejected_blocks FIFO, block_hash
        # and its chain-closest children are newest and never evicted by
        # far-ahead descendants.  Also abandon any in-flight block requests so
        # timeout handling cannot re-request a failed block or descendant.
        for h in reversed(ordered):
            self._mark_block_failed(
                h,
                fork_prev_map.get(h) or self._failed_prev.get(h),
                is_root=(h == block_hash and verdict),
            )
            if hasattr(self, "requested_blocks"):
                self._abandon_block_request(h)
            if hasattr(self, "_block_source_peer_addr"):
                self._block_source_peer_addr.pop(h, None)
            if hasattr(self, "_ibd_block_buffer"):
                self._buffer_remove(h)
            if hasattr(self, "_compact_origin_hashes"):
                self._compact_origin_hashes.discard(h)
            for _map_attr in (
                "_fork_headers",
                "_fork_block_bytes",
                "_fork_header_prev",
                "_fork_getheaders_sent",
                "_fork_recheck_state",
                "_side_branch_buffer",
                "orphan_blocks",
            ):
                _m = getattr(self, _map_attr, None)
                if _m is not None:
                    _m.pop(h, None)
        self._fork_store_generation = getattr(self, "_fork_store_generation", 0) + 1
        if verdict:
            self.invalid_blocks_found = getattr(self, "invalid_blocks_found", 0) + 1
        logger.warning(
            "InvalidBlockFound: block %s... %s (%s); marked "
            "failed with %d descendant(s) — never re-requested",
            block_hash.hex()[:16],
            "failed validation" if verdict else "marked invalid",
            reason, len(seen) - 1,
        )
        return len(seen)

    def _punish_block_source(self, block_hash: bytes, reason: str) -> None:
        """Core ``MaybePunishNodeForBlock`` (net_processing.cpp) for a block we
        requested and that failed BLOCK_CONSENSUS / BLOCK_MUTATED: Misbehaving
        the peer that delivered it (``mapBlockSource``).  The ban manager's
        ``_on_peer_banned`` disconnects it; a local address is disconnected
        but not discouraged, and noban/manual peers are exempt there."""
        addr = self._block_source_peer_addr.pop(block_hash, None)
        if not addr or not hasattr(self.peer_manager, "misbehaving"):
            return
        from ouroboros.banman import SCORE_INVALID_BLOCK
        try:
            self.peer_manager.misbehaving(
                addr, SCORE_INVALID_BLOCK, f"invalid block: {reason[:80]}"
            )
        except Exception as e:
            logger.debug(f"misbehaving({addr}) failed: {e}")

    def _record_first_request_time(self, block_hash: bytes, now: float) -> None:
        """Record the original request time for *block_hash* with a hard FIFO
        cap on ``_w77_first_request_time``.

        ``_w77_first_request_time`` is request->connect latency telemetry; it
        is only popped on a successful connect (``_w77_record_connect``), so a
        requested-but-never-connecting block (stale / fork / competing tip
        announced at the at-tip churn path) would otherwise leak its entry
        forever.  The per-hash cleanup in ``_abandon_block_request`` handles
        the common cases; this cap is the unconditional backstop that bounds
        the map regardless of any future path that forgets to clean up.
        """
        if block_hash in self._w77_first_request_time:
            return
        self._w77_first_request_time[block_hash] = now
        self._w77_first_request_order.append(block_hash)
        # The dict is popped independently on the common paths — delivery
        # (`_w77_record_connect`) and abandon (`_abandon_block_request`) — but a
        # plain deque cannot drop those hashes from its middle.  Before this
        # fix the FIFO therefore retained one stale block-hash per *connected*
        # block forever: the eviction gate below was on ``len(dict)``, and
        # because delivery keeps the dict small it never crossed the cap, so
        # the deque was never drained in steady state and grew unbounded across
        # a sync (leak confirmed 2026-07-07: single growing deque, block-hash
        # bytes, rooted at BlockSync._w77_first_request_order).  Fix: drain
        # stale front entries (hashes no longer resident in the dict = already
        # delivered/abandoned, telemetry already consumed — never a live
        # in-flight baseline) so the FIFO tracks only live requests, then cap on
        # the DEQUE length as the backstop.  Telemetry-only; no consensus path.
        _order = self._w77_first_request_order
        _times = self._w77_first_request_time
        while _order and _order[0] not in _times:
            _order.popleft()
        while len(_order) > W77_FIRST_REQUEST_MAX_ENTRIES:
            oldest = _order.popleft()
            _times.pop(oldest, None)

    def _abandon_block_request(self, block_hash: bytes) -> None:
        """Drop *block_hash* from every in-flight block-request map.

        Used when a requested block leaves the "wanted" state without a
        successful connect: permanent rejection, or exhausting
        ``BLOCK_REQUEST_MAX_ATTEMPTS`` re-request cycles for a block no peer
        will deliver into our active chain.  Keeps ``requested_blocks``,
        ``_block_request_peer`` (which holds live Peer references — leaking it
        pins zombie Peers), ``_w77_first_request_time`` and the attempt
        counter bounded.  Idempotent; safe on unknown hashes.
        """
        for _dict_attr in (
            "requested_blocks",
            "_block_request_peer",
            "_h1_last_issue",
            "_last_stalled_peer",
            "_tip_hedged_peers",
            "_w77_first_request_time",
            "_block_request_attempts",
        ):
            _d = getattr(self, _dict_attr, None)
            if _d is not None:
                _d.pop(block_hash, None)
        for _set_attr in (
            "_connecting_hashes",
            "_inv_fetched_blocks",
            "_tip_full_fallback_sent",
        ):
            _s = getattr(self, _set_attr, None)
            if _s is not None:
                _s.discard(block_hash)

    def _reclaim_inflight_slot(self, block_hash: bytes) -> Peer | None:
        """Free *block_hash*'s in-flight slot.  Returns the previous holder.

        Timed-out and disconnected downloads must not keep occupying the
        per-peer cap or the global 256-slot window — that is the live
        "all peers at cap" / 137-deferred leak.  Attempt counter and
        first-request telemetry stay so MAX_ATTEMPTS / W77 still work.
        """
        old = self._block_request_peer.pop(block_hash, None)
        self.requested_blocks.pop(block_hash, None)
        self._h1_last_issue.pop(block_hash, None)
        self._tip_hedged_peers.pop(block_hash, None)
        self._tip_full_fallback_sent.discard(block_hash)
        return old

    def _pick_peer_for_head(
        self, candidates: list, head_set: set[bytes] | None = None,
        *, allow_over_cap: bool = False,
    ) -> Peer | None:
        """Choose a peer for a head-of-window request.  Never evicts.

        Core (net_processing.cpp FindNextBlocksToDownload) hands a peer
        new blocks only while it has fewer than
        MAX_BLOCKS_IN_TRANSIT_PER_PEER in flight, and never cancels or
        re-requests a block that is still in flight except on a stall /
        download timeout.  ``7e55946`` / ``98ac21b`` instead "evicted"
        far-ahead in-flight entries to make the connect cursor the next
        body on the wire.  A getdata cannot be withdrawn: the peer still
        serves every evicted body, and the tail pass immediately
        re-getdata'd the evicted hashes because they had left
        ``requested_blocks``.  With ``_request_next_blocks`` running on
        every received block that loop re-downloaded up to 15 blocks per
        delivery (R4 slices: 131,859 served for 10,706 connected).

        ``allow_over_cap`` lets a head-of-window request that has NO live
        request anywhere (first request of tip+1, or a stall-timeout
        reassignment) take one slot above the cap rather than wait.  It
        never duplicates a live request; it is bounded by HEAD_OF_WINDOW.
        ``head_set`` is accepted for call-site compatibility and unused.
        """
        if not candidates:
            return None
        load = Counter(self._block_request_peer.values())
        for p in candidates:
            if load.get(p, 0) < MAX_BLOCKS_IN_FLIGHT_PER_PEER:
                return p
        if allow_over_cap:
            return candidates[0]
        return None

    # BIP34 activation height (mainnet).  Below this height the coinbase
    # scriptSig is unconstrained; above it the first push must encode the
    # block's height as little-endian CScriptNum.
    _BIP34_ACTIVATION_HEIGHT = 227_931

    @staticmethod
    def _decode_bip34_height(coinbase_script_sig: bytes) -> int | None:
        """Decode the BIP34-encoded height from a coinbase ``scriptSig``.

        Returns ``None`` if the scriptSig does not match the BIP34 shape we
        can decode (push-size 1..4, push fits within scriptSig).  This is
        not a consensus check — callers compare against an expected height
        and raise on mismatch.
        """
        if len(coinbase_script_sig) < 2:
            return None
        push_size = coinbase_script_sig[0]
        if push_size < 1 or push_size > 4:
            return None
        if 1 + push_size > len(coinbase_script_sig):
            return None
        return int.from_bytes(coinbase_script_sig[1:1 + push_size], "little")

    def _coinbase_height_mismatch(self, block, expected_height: int) -> bool:
        """True if the block's BIP34-encoded coinbase height disagrees with
        ``expected_height`` at heights where BIP34 is active.

        This is a slot-alignment guard, not a script-level consensus check
        (the validator does the full BIP34 enforcement).  A True here means
        the block we are about to validate at slot N is not actually the
        block at chain height N — the validated-header queue is corrupt.
        """
        if expected_height < self._BIP34_ACTIVATION_HEIGHT:
            return False
        try:
            txs = getattr(block, "transactions", None)
            if not txs:
                return False
            coinbase = txs[0]
            inputs = getattr(coinbase, "inputs", None)
            if not inputs:
                return False
            script_sig = inputs[0].script_sig
        except (AttributeError, IndexError, TypeError):
            return False
        encoded = self._decode_bip34_height(script_sig)
        if encoded is None:
            # scriptSig isn't BIP34-decodable; let the validator handle it.
            return False
        return encoded != expected_height

    @staticmethod
    def _body_merkle_reject_token(block) -> str | None:
        """Core ``CheckMerkleRoot`` (validation.cpp): the BLOCK_MUTATED token
        when *block*'s transactions do not hash to its header's merkle root
        (``bad-txnmrklroot``) or the tree is CVE-2012-2459 mutated
        (``bad-txns-duplicate``); ``None`` when the body is bound to the
        header.  A body whose root cannot even be computed is not bound."""
        try:
            txids = [bytes(tx.get_txid()) for tx in block.transactions]
            root, mutated = compute_merkle_root(txids)
            header_root = bytes(block.merkle_root)
        except Exception:
            return "bad-txnmrklroot"
        if root != header_root:
            return "bad-txnmrklroot"
        if mutated:
            return "bad-txns-duplicate"
        return None

    def _drop_unbound_body(self, block_hash: bytes, token: str) -> None:
        """BLOCK_MUTATED body in the drain: the bytes are not the block the
        header names, so they say nothing about it.  Punish the sender
        (Core MaybePunishNodeForBlock), forget the request so the header's
        real body is re-fetched, and leave the header queue, the rest of the
        buffer and other in-flight requests alone.  Never marked failed or
        perm-rejected: the header may still name a valid block.  A compact
        reconstruction is not the sender's claim (Core re-requests the full
        block without punishing), so it is dropped unpunished."""
        logger.warning(
            "Body for %s... is not bound to its header (%s); sender "
            "punished, block re-fetched, queue kept",
            block_hash.hex()[:16], token,
        )
        if block_hash in self._compact_origin_hashes:
            self._compact_origin_hashes.discard(block_hash)
            if len(self._compact_failed_hashes) >= 256:
                self._compact_failed_hashes.clear()
            self._compact_failed_hashes.add(block_hash)
        else:
            self._punish_block_source(block_hash, token)
        self._block_source_peer_addr.pop(block_hash, None)
        self._abandon_block_request(block_hash)

    def _handle_misaligned_block(
        self, block_hash: bytes, expected_height: int, block
    ) -> None:
        """Recovery path when a buffered block's BIP34 height does not match
        the slot we were about to validate it at.

        The queue index is corrupt: slot 0 of ``_validated_headers`` is the
        header of a block several heights above our actual chain tip, which
        is what triggered the 938231 vs 938349 wedge after a
        ``dumptxoutset`` rollback.  Discard the validated-header queue and
        the IBD block buffer, clear in-flight tracking, and let the next
        ``sync_loop`` tick rebuild the header chain from our real tip.

        The block is NOT marked as ``_perm_rejected_blocks``: its bytes are
        canonical mainnet data, just delivered at the wrong slot.  Marking
        it permanently rejected would also discard valid future redeliveries
        once the queue is realigned.
        """
        encoded = None
        try:
            encoded = self._decode_bip34_height(block.transactions[0].inputs[0].script_sig)
        except Exception:
            pass
        logger.error(
            "[slot-misalign] BIP34 height %s != expected slot %d for block "
            "%s — rebuilding validated_headers from chain tip "
            "(queue=%d, buffer=%d, in-flight=%d)",
            encoded,
            expected_height,
            block_hash.hex()[:16],
            len(self._validated_headers),
            len(self._ibd_block_buffer),
            len(self.requested_blocks),
        )
        self._validated_headers.clear()
        self._ibd_block_buffer.clear()
        self._ibd_block_buffer_ts.clear()
        self.requested_blocks.clear()
        self._block_request_peer.clear()
        self._h1_last_issue.clear()
        self._last_stalled_peer.clear()
        self._block_source_peer_addr.clear()
        self._connecting_hashes.clear()
        # _w77_first_request_time is the request→connect latency telemetry
        # dict; it pops only on a successful active-chain connect, so a bulk
        # queue-drop here would otherwise orphan every in-flight entry.
        # Clear it alongside the sibling maps (telemetry-only, safe to reset).
        self._w77_first_request_time.clear()
        self._w77_first_request_order.clear()
        self._block_request_attempts.clear()
        # Reset the header-sync stall timer so sync_loop picks a fresh
        # header sync peer immediately rather than waiting out the previous
        # peer's stall window.
        self._header_sync_peer = None
        self._header_sync_time = 0.0

    async def start(self):
        """Start block synchronization"""
        if self.running:
            logger.warning("BlockSync already running")
            return

        self.running = True
        logger.info("Starting block synchronization")

        # W90: log the validation-path env-var state once at startup so
        # we can correlate later [W90-VAL] rollups with the flag config
        # the process actually booted with.
        logger.info(
            "[W90-INIT] rust_validate_default=True "
            "disabled_by_env=%s cross_check=%s "
            "has_sync_module=%s has_validate_block_from_bytes=%s",
            os.environ.get("OUROBOROS_DISABLE_RUST_VALIDATE") == "1",
            os.environ.get("OUROBOROS_VALIDATE_CROSS_CHECK") == "1",
            _has_sync_module,
            hasattr(self.db, "validate_block_from_bytes"),
        )

        # Register message handlers for existing peers
        await self._register_handlers()

        # Start sync task
        self._sync_task = asyncio.create_task(self.sync_loop())

    async def stop(self):
        """Stop block synchronization"""
        if not self.running:
            return

        logger.info("Stopping block synchronization")
        self.running = False

        if self._sync_task:
            self._sync_task.cancel()
            try:
                await self._sync_task
            except asyncio.CancelledError:
                pass

        # Unregister handlers
        for peer in list(self._peer_handlers.keys()):
            await self._unregister_handlers(peer)

    async def _register_handlers(self):
        # Get all ready peers (assuming peer_manager has this method)
        if hasattr(self.peer_manager, 'get_all_ready_peers'):
            peers = self.peer_manager.get_all_ready_peers()
        else:
            # Fallback: try to get peers from peer_manager.peers
            peers = getattr(self.peer_manager, 'peers', [])
            if isinstance(peers, dict):
                peers = [p for p in peers.values() if hasattr(p, 'is_connected') and p.is_connected()]
            elif not isinstance(peers, list):
                peers = []

        for peer in peers:
            if not isinstance(peer, Peer):
                continue

            # Register handlers
            peer.register_handler("inv", self._make_inv_handler(peer))
            peer.register_handler("block", self._make_block_handler(peer))
            peer.register_handler("headers", self._make_headers_handler(peer))

            self._peer_handlers[peer] = {
                "inv": self._make_inv_handler(peer),
                "block": self._make_block_handler(peer),
                "headers": self._make_headers_handler(peer),
            }

    async def _unregister_handlers(self, peer: Peer):
        # Note: Peer class doesn't have unregister_handler, so we just remove from tracking
        if peer in self._peer_handlers:
            del self._peer_handlers[peer]

    def cleanup_peer(self, addr: str) -> None:
        """Drop all per-peer state associated with *addr* ("host:port").

        Called from ``PeerManager._cleanup_peer_state`` on disconnect.
        Before ouroboros #146 every per-peer map here grew unbounded over
        the process lifetime (no disconnect callback fired into block_sync),
        which combined with the much-larger ``TrickleQueue.known_filter``
        leak to wedge PID 1771536 (RSS 58 GB / swap 89 GB).

        The single largest item is ``_peer_handlers[peer]``, whose values
        are closures over both ``peer`` and ``self`` — leaving them in the
        dict keeps the *entire* zombie Peer alive (including its socket
        readers, BIP-324 transport state, message buffers, ...).
        """
        # ``_peer_handlers`` is keyed by Peer object, not addr string.  Match
        # by host:port — the same shape ``_peer_key`` uses.
        peers_to_drop = [
            p for p in list(self._peer_handlers.keys())
            if f"{getattr(p, 'host', '?')}:{getattr(p, 'port', '?')}" == addr
        ]
        for p in peers_to_drop:
            self._peer_handlers.pop(p, None)

        self._unconnecting_headers_count.pop(addr, None)
        self._requested_txs.forget_peer(addr)
        # Low-work PRESYNC walk + its `already_validated_work` flag are keyed
        # by the same host:port string and are per-CONNECTION state.
        self._lowwork_presync.pop(addr, None)
        self._lowwork_validated.discard(addr)

        # ``_block_request_peer`` is keyed by block-hash but holds Peer
        # values, so a disconnected peer still mid-request stays alive
        # through this dict until the request times out or completes.
        # Drop any entries pointing at the disconnected peer so the Peer
        # object can be GC'd promptly; the next sync_loop tick will
        # re-request these blocks from a live peer via the timeout path.
        hashes_to_drop = [
            bh for bh, p in list(self._block_request_peer.items())
            if p is not None
            and f"{getattr(p, 'host', '?')}:{getattr(p, 'port', '?')}" == addr
        ]
        for bh in hashes_to_drop:
            self._block_request_peer.pop(bh, None)
            # Reclaim the global in-flight slot too — leaving the hash in
            # requested_blocks after the holder is gone is the 87-in-flight
            # / empty-holder leak: HEAD pass skips it until HEAD_TIMEOUT.
            self.requested_blocks.pop(bh, None)
            self._h1_last_issue.pop(bh, None)
            # Drop the source-addr breadcrumb and attempt/hedge bookkeeping
            # too so stale hashes and Peer refs cannot accumulate.
            self._block_source_peer_addr.pop(bh, None)
            self._block_request_attempts.pop(bh, None)
            self._tip_hedged_peers.pop(bh, None)
            self._tip_full_fallback_sent.discard(bh)

        # Scrub any Peer references to the disconnected peer from
        # _last_stalled_peer and _tip_hedged_peers so the Peer object (and
        # its transport/handler state) can be GC'd promptly.
        stalled_to_drop = [
            bh for bh, p in list(self._last_stalled_peer.items())
            if p is not None
            and f"{getattr(p, 'host', '?')}:{getattr(p, 'port', '?')}" == addr
        ]
        for bh in stalled_to_drop:
            self._last_stalled_peer.pop(bh, None)

        for bh in list(self._tip_hedged_peers):
            hedged = self._tip_hedged_peers[bh]
            stale_p = [
                p for p in hedged
                if f"{getattr(p, 'host', '?')}:{getattr(p, 'port', '?')}" == addr
            ]
            for p in stale_p:
                hedged.discard(p)
            if not hedged:
                self._tip_hedged_peers.pop(bh, None)
                self._tip_full_fallback_sent.discard(bh)

        if self._header_sync_peer is not None and (
            f"{getattr(self._header_sync_peer, 'host', '?')}:"
            f"{getattr(self._header_sync_peer, 'port', '?')}" == addr
        ):
            self._header_sync_peer = None

        # ``_presync_states`` is keyed by (host, port) tuple.  Split and pop.
        if ":" in addr:
            host, port_str = addr.rsplit(":", 1)
            try:
                port = int(port_str)
            except ValueError:
                port = None
            if port is not None:
                self._presync_states.pop((host, port), None)

        # If this peer held in-flight blocks and we still have queued headers,
        # schedule an immediate re-request instead of waiting for sync_loop.
        if hashes_to_drop:
            self._wake_sync_loop()
            if self._validated_headers:
                try:
                    loop = asyncio.get_running_loop()
                    loop.create_task(self._request_next_blocks())
                except RuntimeError:
                    pass

    def _wake_sync_loop(self) -> None:
        """Wake sync_loop immediately if it is sleeping between ticks."""
        ev = getattr(self, "_sync_wakeup", None)
        if ev is not None:
            ev.set()

    async def on_block_notfound(self, peer: Peer, block_hashes: list[bytes]) -> None:
        """A peer replied ``notfound`` for requested block hash(es): drop its
        in-flight claim, mark it stalled for those hashes, and immediately
        rotate to another peer rather than waiting out HEAD_TIMEOUT."""
        rotated = False
        for bh in block_hashes:
            if self._block_request_peer.get(bh) is peer:
                self.requested_blocks.pop(bh, None)
                self._block_request_peer.pop(bh, None)
                self._h1_last_issue.pop(bh, None)
                self._tip_hedged_peers.pop(bh, None)
                self._tip_full_fallback_sent.discard(bh)
                self._last_stalled_peer[bh] = peer
                rotated = True
        if rotated:
            self._wake_sync_loop()
            if self._validated_headers:
                await self._request_next_blocks()

    def _record_tip_full_fallback_sent(self, block_hash: bytes) -> None:
        """Track a dispatched full-block fallback for *block_hash* (bounded)."""
        if len(self._tip_full_fallback_sent) >= 256:
            self._tip_full_fallback_sent.clear()
        self._tip_full_fallback_sent.add(block_hash)

    def _demote_slow_hedged_primary(
        self,
        block_hash: bytes,
        delivering_peer: Peer | None,
        req_ts: float | None,
    ) -> bool:
        """Demote the primary peer when a hedged peer delivers tip+1 first
        after the primary stalled past the hedge window.

        Prevents a silent inbound header-crawler from retaining score=100 and
        winning H1 on every subsequent block just because the hedge rescued
        the block before HEAD_TIMEOUT (128 s).
        """
        if delivering_peer is None or req_ts is None:
            return False
        primary = self._block_request_peer.get(block_hash)
        if primary is None or primary is delivering_peer:
            return False
        if block_hash not in self._tip_hedged_peers:
            return False
        if (
            getattr(self.peer_manager, "_connect_only", False) is True
            or getattr(primary, "is_manual", False) is True
            or getattr(primary, "noban", False) is True
        ):
            return False
        elapsed = time.time() - req_ts
        primary_inbound = bool(getattr(primary, "inbound", False))
        if elapsed >= TIP_HEDGE_DELAY or (primary_inbound and elapsed >= 0.5):
            primary.adjust_score(-5)
            logger.info(
                "At-tip hedge rescued %s from %s:%s after %.2fs; demoted "
                "non-delivering primary %s:%s (inbound=%s, score=%s)",
                block_hash.hex()[:12],
                getattr(delivering_peer, "host", "?"),
                getattr(delivering_peer, "port", "?"),
                elapsed,
                getattr(primary, "host", "?"),
                getattr(primary, "port", "?"),
                primary_inbound,
                getattr(primary, "score", "?"),
            )
            return True
        return False

    def accept_compact_block(
        self,
        block_hash: bytes,
        header: bytes,
        txs: list,
        peer: Peer | None = None,
    ) -> bool:
        """Buffer a reconstructed BIP-152 compact block, ensure its header is
        queued in ``_validated_headers``, and schedule an immediate drain.

        Routes through ``_buffer_put`` so the entry is always timestamped in
        ``_ibd_block_buffer_ts`` (eligible for orphan TTL reclamation) and
        constructs ``Block`` directly from the parsed header + txs so the drain
        skips redundant pure-Python ``Block.deserialize``.
        """
        from ouroboros.p2p_messages import encode_varint

        try:
            if self.db.has_block_hash(block_hash):
                return False
        except Exception:
            pass
        if self.is_block_failed(block_hash) or block_hash in self._perm_rejected_blocks:
            return False

        hdr, _ = BlockHeader.from_payload(header, 0)
        raw = bytearray(header)
        raw.extend(encode_varint(len(txs)))
        for tx in txs:
            raw.extend(tx.serialize_with_witness())
        raw_bytes = bytes(raw)

        blk = Block(
            version=hdr.version,
            prev_blockhash=hdr.prev_blockhash,
            merkle_root=hdr.merkle_root,
            timestamp=hdr.timestamp,
            bits=hdr.bits,
            nonce=hdr.nonce,
            transactions=list(txs),
            hash=block_hash,
        )

        if len(self._ibd_block_buffer) >= self._max_ibd_buffer and block_hash not in self._ibd_block_buffer:
            logger.debug(
                f"compact block dropped (buffer full): {block_hash.hex()[:16]}..."
            )
            return False

        self._buffer_put(block_hash, (blk, raw_bytes))
        self._compact_origin_hashes.add(block_hash)
        if peer is not None:
            self._block_source_peer_addr[block_hash] = f"{peer.host}:{peer.port}"
        req_ts = self.requested_blocks.get(block_hash)
        if peer is not None:
            self._demote_slow_hedged_primary(block_hash, peer, req_ts)
        self.requested_blocks.pop(block_hash, None)
        self._block_request_peer.pop(block_hash, None)
        self._block_request_attempts.pop(block_hash, None)
        self._h1_last_issue.pop(block_hash, None)
        self._tip_hedged_peers.pop(block_hash, None)
        self._tip_full_fallback_sent.discard(block_hash)
        self._blk_buffered += 1

        async def _enqueue_and_drain() -> None:
            try:
                queued = any(bh == block_hash for bh, _ in self._validated_headers)
                if not queued:
                    network = getattr(self.peer_manager, "network", "mainnet")
                    h_peer = peer
                    if h_peer is None:
                        from types import SimpleNamespace
                        h_peer = SimpleNamespace(
                            host="compact",
                            port=0,
                            score=100,
                            adjust_score=lambda _d: None,
                            is_connected=lambda: False,
                            note_block_height=lambda _h: None,
                            update_synced_headers=lambda _h: None,
                        )
                    hdr_netmsg = HeadersMessage(headers=[hdr]).to_network_message(network)
                    await self.handle_headers(hdr_netmsg, h_peer, min_pow_checked=False)
                # Ensure drain runs even if the header was already queued
                # before the compact block arrived.
                if self._validated_headers and self._validated_headers[0][0] in self._ibd_block_buffer:
                    await self._drain_block_buffer()
            except Exception as exc:
                logger.debug(
                    f"compact block enqueue/drain error for {block_hash.hex()[:16]}...: {exc}"
                )

        try:
            loop = asyncio.get_running_loop()
            task = loop.create_task(_enqueue_and_drain())
            self._announce_tasks.add(task)
            task.add_done_callback(self._announce_tasks.discard)
        except RuntimeError:
            pass
        return True

    def _make_inv_handler(self, peer: Peer):
        async def handler(msg: NetworkMessage):
            await self.handle_inv(msg, peer)
        return handler

    def _make_block_handler(self, peer: Peer):
        async def handler(msg: NetworkMessage):
            await self.handle_block(msg, peer)
        return handler

    def _make_headers_handler(self, peer: Peer):
        async def handler(msg: NetworkMessage):
            # Raw P2P headers from a peer have NOT been cleared by the
            # PRESYNC state machine yet — pass min_pow_checked=False so
            # that handle_headers enforces the G8 nMinimumChainWork gate
            # (Bitcoin Core validation.cpp:4229).
            await self.handle_headers(msg, peer, min_pow_checked=False)
        return handler

    def _register_new_peers(self):
        """Register handlers for any newly connected peers."""
        if hasattr(self.peer_manager, 'get_all_ready_peers'):
            peers = self.peer_manager.get_all_ready_peers()
        else:
            peers = getattr(self.peer_manager, 'peers', [])
            if isinstance(peers, dict):
                peers = list(peers.values())
        new_count = 0
        for peer in peers:
            if self.register_peer(peer):
                new_count += 1
        if new_count:
            logger.info(f"Registered block_sync handlers for {new_count} new peers (total: {len(self._peer_handlers)})")

    def register_peer(self, peer) -> bool:
        """Attach the inv / block / headers handlers to *peer*.  Idempotent.

        Called by the node the moment a peer finishes its handshake (inbound
        and outbound hooks), and by the sync_loop sweep as a backstop.  Core
        processes a peer's messages from the first one after VERACK; when
        registration waited for the next sync_loop tick (up to ~10 s) every
        ``headers`` / ``inv`` / ``block`` the peer sent first hit
        "No handler" and was dropped — a block announced by a freshly
        connected peer was never fetched.
        """
        if not isinstance(peer, Peer) or peer in self._peer_handlers:
            return False
        handlers = {
            "inv": self._make_inv_handler(peer),
            "block": self._make_block_handler(peer),
            "headers": self._make_headers_handler(peer),
        }
        for cmd, fn in handlers.items():
            peer.register_handler(cmd, fn)
        self._peer_handlers[peer] = handlers
        return True

    def _check_tip_parent_height(self, best_hash: bytes, best_height) -> bool:
        """True unless the index says the tip's parent is not at tip-1.

        Header-index only (no block bodies): the tip header comes from
        ``db.get_block_header`` (served from the connect-time header cache),
        heights from the hash-keyed block index.  Any lookup that cannot be
        answered is "no evidence", not an anomaly.
        """
        get_header = getattr(self.db, "get_block_header", None)
        get_height = getattr(self.db, "get_block_height_by_hash", None)
        if get_header is None or get_height is None or not best_height:
            return True
        try:
            tip = get_header(best_hash)
            if tip is None:
                return True
            prev_height = get_height(tip.prev_blockhash)
            if not isinstance(prev_height, int) or not isinstance(best_height, int):
                return True
        except Exception:
            return True
        if prev_height >= best_height - 1:
            return True
        logger.warning(
            f"Tip/parent height mismatch in the block index: tip "
            f"{best_hash[::-1].hex()[:16]}... at height {best_height}, parent "
            f"{bytes(tip.prev_blockhash)[::-1].hex()[:16]}... at height "
            f"{prev_height}"
        )
        return False

    async def sync_loop(self):
        """Main synchronization loop"""
        while self.running:
            try:
                # Register handlers for any new peers
                self._register_new_peers()

                # assumeUTXO header-metadata backfill (#52). Idempotent and
                # cheap once latched: on a genesis-synced node this is a single
                # index probe on the first tick and nothing thereafter. Driven
                # from here rather than start() so it survives a peer set that
                # is empty at startup.
                if not self._backfill_done:
                    await self._maybe_start_header_backfill()
                    if self._header_backfill is not None:
                        await self._request_backfill_headers()
                elif self._prebase_headers_complete and not self._index_fill_off:
                    await self._index_header_fill_tick()

                # Check if we're behind
                best_hash, best_height = self.db.get_best_block()

                # Tip-parent consistency probe (header index only).
                #
                # This used to read the FULL tip block and its FULL parent out
                # of BLOCKS_CF and convert both to Python Blocks on every tick
                # where the tip moved — i.e. on nearly every tick of IBD — only
                # to compare ``prev_block.height`` with the tip height.  That
                # comparison could never fire: ``db.get_block`` returns
                # ``height=None`` (PyBlock carries no height), so the
                # ``prev_block.height and ...`` guard was always False and
                # ``_handle_reorg`` was unreachable from here; real reorgs are
                # driven by the headers / block paths.  It was pure cost —
                # two multi-MB reads + two PyO3 conversions per tick (~10% of
                # a scripts-on R4 slice's CPU).
                #
                # What remains is the question it meant to ask, answered the
                # way Core does (CBlockIndex: pprev->nHeight == nHeight - 1)
                # from the header cache and the hash-keyed height index, with
                # no block-body read.  A violation is logged loudly; it does
                # not re-drive a reorg, since the old path never did either.
                if self.last_best_hash and self.last_best_hash != best_hash:
                    await asyncio.to_thread(
                        self._check_tip_parent_height, best_hash, best_height,
                    )

                self.last_best_hash = best_hash

                # Single-peer header sync (Bitcoin Core pattern).
                # Send getheaders to ONE designated peer at a time.
                # Switch peer if the current one stalls (no headers in 30s).
                now = time.time()
                if self._header_sync_peer and not self._header_sync_peer.is_connected():
                    self._header_sync_peer = None  # Peer disconnected

                # Release the designated header-sync peer once our chain +
                # queued headers have caught up to its known height, so idle
                # sync_loop ticks at tip do not spam getheaders every 2 s or
                # demote healthy at-tip peers on stall timeout.
                header_tip = int(best_height or 0) + len(self._validated_headers)
                if (
                    self._header_sync_peer
                    and self._peer_known_height(self._header_sync_peer) <= header_tip
                    and self._peer_key(self._header_sync_peer) not in self._lowwork_presync
                ):
                    self._header_sync_peer = None

                if self._header_sync_peer and (now - self._header_sync_time > self._header_sync_stall_timeout):
                    # Sync peer stalled — switch to a different one.
                    # Core-parity NoBan exemption: a manually-pinned peer
                    # (-connect / -addnode) is NEVER discouraged or banned for
                    # stalling (net_processing.cpp MaybeDiscourageAndDisconnect:
                    # peers with NetPermissionFlags::NoBan are exempt; -connect
                    # implies that protection).  Scoring +50 here bans the peer
                    # at the DISCOURAGEMENT_THRESHOLD, and under -connect that is
                    # the ONLY peer — the ban then blocks every reconnect
                    # (connect_to_node refuses a banned addr), wedging the sync
                    # permanently with no alternative peer to "switch" to.  A
                    # slow loopback block fetch from a busy archival Core is not
                    # misbehaviour.  Skip the score for pinned peers; just rotate
                    # the designated sync peer (which re-selects the same pinned
                    # peer and resets the stall timer, giving the download more
                    # time).
                    is_pinned = bool(
                        getattr(self.peer_manager, "_connect_only", False)
                        or getattr(self._header_sync_peer, "is_manual", False)
                        or getattr(self._header_sync_peer, "noban", False)
                    )
                    logger.info(
                        "Header sync peer %s stalled, switching%s",
                        self._header_sync_peer.host,
                        " (not scored)" if is_pinned else "",
                    )
                    # Rotate the designated header-sync peer WITHOUT banning it.
                    # A peer that is merely slow (or has no NEW headers to give)
                    # is NOT misbehaving: Bitcoin Core's headers-sync timeout
                    # drops the designated sync peer but never discourages it, and
                    # even block-download stalling past BLOCK_STALLING_TIMEOUT only
                    # sets fDisconnect — it does NOT Misbehaving/ban.  The prior
                    # misbehaving(+50) here == DISCOURAGEMENT_THRESHOLD, so it
                    # instantly banned+disconnected the sync peer every 30s.  Near
                    # tip that is catastrophic: once our validated-header frontier
                    # has caught up to the peers, EVERY designated sync peer
                    # "stalls" (there are no new headers to deliver) and gets
                    # insta-banned — churning away exactly the peers that were
                    # serving block bodies up to the tip, until only zombie peers
                    # (connected, high historical score, no longer serving) remain
                    # and tip+1 never downloads.  This was the recurring near-tip
                    # block-download wedge (h=957257/957262/957320…).  Apply only a
                    # small score demotion so block-download rotation prefers
                    # fresher peers; a genuinely dead socket is still reaped by the
                    # coarse inactivity sweep (is_recv_stalled) in
                    # PeerManager.maintain_connections.
                    if not is_pinned:
                        self._header_sync_peer.adjust_score(-2)
                    self._header_sync_peer = None

                if not self._header_sync_peer:
                    self._header_sync_peer = self._get_sync_peer(best_height)
                    if self._header_sync_peer:
                        self._header_sync_time = now

                if self._header_sync_peer:
                    await self._catch_up(self._header_sync_peer, best_height)

                # GAP0 — fork discovery at tip.  The height-gated selector
                # above only sends getheaders to a peer that ADVERTISES a
                # taller chain (_peer_known_height > our_height).  A heavier
                # competing fork on an already-connected peer whose advertised
                # height is stale or equal (a peer that mined past us after the
                # handshake, or a same-height fork carrying more work) is
                # therefore never discovered, and the fork-aware reorg path
                # (handle_headers GAP1 → fork download → side-branch reorg) is
                # unreachable dead code.  Core sends an initial getheaders to
                # every block-serving peer regardless of advertised height
                # (net_processing.cpp SendMessages :5796 — at tip it probes
                # *every* such peer, the locator starting just below the tip so
                # the reply is non-empty and the peer's best block is learned).
                # Mirror that with a one-shot per-peer initial getheaders, fired
                # only when no peer claims to be ahead of us (i.e. we are at the
                # tip of everything we currently know) so normal IBD — driven by
                # the taller-peer path above — is byte-for-byte unchanged.
                # Bounded: exactly one getheaders per peer per connection.
                if self._get_sync_peer(best_height) is None:
                    for peer in list(self._peer_handlers.keys()):
                        if peer in self._initial_getheaders_sent:
                            continue
                        if not (isinstance(peer, Peer) and peer.is_connected()):
                            continue
                        await self._catch_up(peer, best_height)
                        self._initial_getheaders_sent.add(peer)
                # Forget departed peers so a reconnect is re-probed (and the
                # set cannot retain refs to dead peers).
                if self._initial_getheaders_sent:
                    self._initial_getheaders_sent = {
                        p for p in self._initial_getheaders_sent
                        if isinstance(p, Peer) and p.is_connected()
                    }

                # Expire presync walks on peers `_catch_up` never visits.
                self._sweep_stale_lowwork_presync()

                # Handle timeouts
                await self._handle_timeouts()

                # Drain any buffered blocks that can now be connected.
                await self._drain_block_buffer()

                # Reclaim orphaned IBD-buffer entries (blocks that never line
                # up with validated_headers and so are never drained — the
                # second at-tip RSS-leak driver).  Cheap (early-returns on an
                # empty buffer; O(buffer) otherwise, buffer <= _max_ibd_buffer)
                # so it is safe to poll every tick; the TTL window does the
                # actual rate-limiting.
                await self._sweep_ibd_block_buffer()

                # Advance headers-first download window (in case blocks
                # connected between sync_loop iterations).
                await self._request_next_blocks()

                # PART 5: re-evaluate stored competing forks each tick.  A
                # fork that was NOT heavier when its headers arrived (or whose
                # bridging base only landed later) may have become heavier; a
                # per-tick re-check catches it without waiting for another
                # header batch.  Cheap (no-op when the fork store is empty).
                await self._recheck_forks()

                # Prune validated headers that have been downloaded and connected.
                self._prune_validated_headers()

                # W75-WATCHDOG: surface the block-accept wedge class
                # (tip frozen despite non-empty buffer + pending headers).
                self._check_wedge_watchdog()

            except Exception as e:
                logger.error(f"Error in sync loop: {e}", exc_info=True)

            # During IBD, tick fast (1 s).  While waiting on an in-flight at-tip
            # block, poll at AT_TIP_INFLIGHT_SLEEP (0.25 s) so the 1.2 s hedge
            # fires promptly.  At idle tip, sleep up to IDLE_SYNC_LOOP_SLEEP
            # (2 s) and wake immediately via _sync_wakeup.
            if self._sync_wakeup is None:
                self._sync_wakeup = asyncio.Event()
            self._sync_wakeup.clear()
            if (
                1 <= len(self._validated_headers) <= 8
                and self.requested_blocks
            ):
                sleep_s = AT_TIP_INFLIGHT_SLEEP
            elif self._validated_headers:
                sleep_s = 1.0
            else:
                sleep_s = IDLE_SYNC_LOOP_SLEEP
            try:
                await asyncio.wait_for(self._sync_wakeup.wait(), timeout=sleep_s)
            except TimeoutError:
                pass

    async def handle_inv(self, msg: NetworkMessage, peer: Peer):
        """Handle inventory announcement (blocks + transactions).

        Note: the MAX_INV_SZ (50000) oversize guard (Bitcoin Core
        net_processing.cpp:4040) lives in ``Peer.listen`` so it fires for
        EVERY peer (inbound attackers never get a block_sync inv handler);
        by the time an inv reaches here it is already size-bounded.
        """
        try:
            inv = InvMessage.from_payload(msg.payload)
            # logger.debug(f'inv from {peer.host}:{peer.port}, {len(inv.inventory)} items')

            blocks_to_request = []
            txs_to_request = []

            now = time.time()
            # Expire stale tx requests / announcements (GETDATA_TX_INTERVAL);
            # pops only the expired entries, never scans the whole tracker.
            tx_now = time.monotonic()
            self._requested_txs.expire(tx_now)
            peer_key = self._peer_key(peer)

            has_new_blocks = False
            # Last unknown-block inv hash in this batch — used as the rate-limit
            # key for the unknown-inv getheaders below (GAP1 / Core
            # MaybeSendGetHeaders), and to nudge fork discovery for a competing
            # tip announced via inv.
            _last_unknown_block: bytes | None = None
            # Lazily read our tip height only when a block inv needs it, so
            # tx-only inv batches stay on the cheap path.
            _our_tip_height: int | None = None
            # Core CanServeWitnesses / GetFetchFlags (net_processing.cpp:1166,
            # :2589): block fetches require NODE_WITNESS, and tx fetches only
            # carry MSG_WITNESS_FLAG for a witness-capable peer.
            _peer_can_witness = _can_serve_witness_blocks(peer)
            # Blocks this peer already has in flight (lazily counted on the
            # first unknown block inv).  Core never getdata's a block from an
            # inv at all (it sends getheaders; FindNextBlocksToDownload then
            # fetches at most MAX_BLOCKS_IN_FLIGHT_PER_PEER per peer), so the
            # direct-fetch shortcut below must honour the same per-peer cap.
            _peer_in_flight: int | None = None
            for inv_type, inv_hash in inv.inventory:
                if inv_type == INV_TYPE_BLOCK:
                    if self.is_block_failed(inv_hash):
                        continue
                    if not self.db.has_block_hash(inv_hash):
                        has_new_blocks = True
                        _last_unknown_block = inv_hash
                        # Core UpdateBlockAvailability (net_processing.cpp:4069):
                        # a block inv we do not yet have means the peer knows a
                        # block beyond our index.  We cannot know its exact
                        # height until headers arrive (Core stashes it in
                        # hashLastUnknownBlock keyed by chain work); height-wise
                        # the safe, useful bump is our_tip+1 — enough to keep
                        # the peer eligible in _get_sync_peer so sync does not
                        # starve.  The precise height lands when handle_headers
                        # runs note_block_height on the matching header batch.
                        if _our_tip_height is None:
                            _, _our_tip_height = self.db.get_best_block()
                        peer.note_block_height(_our_tip_height + 1)
                        # Directly request the block if not already in-flight.
                        # This is critical for receiving blocks from mining
                        # peers promptly (e.g., regtest mesh tests) rather
                        # than waiting for the full headers-first round-trip.
                        #
                        # Bound the inv-triggered request path: skip hashes we
                        # already perm-rejected, and honour the global
                        # in-flight cap.  Without the cap a peer (or peers) at
                        # tip announcing many stale / fork / competing block
                        # hashes via inv could push requested_blocks /
                        # _block_request_peer / _w77_first_request_time
                        # arbitrarily high — none of those announces become
                        # part of our active chain, so they never reach the
                        # connect path that pops them (at-tip RSS-leak path,
                        # 2026-06-02/03 OOMs).
                        #
                        # Core CanServeWitnesses: never request a block body
                        # from a peer without NODE_WITNESS (the announce still
                        # counts -- getheaders below -- just not the fetch).
                        #
                        # Per-peer cap (Core MAX_BLOCKS_IN_FLIGHT_PER_PEER):
                        # the global cap alone let ONE peer announcing 256+
                        # random hashes take every slot.  Those bodies never
                        # come (a notfound frees nothing), so the slots stay
                        # held until the download timeout and IBD's
                        # ``cap_inflight`` falls to zero.
                        #
                        # Global inv budget (INV_FETCH_MAX_IN_FLIGHT): many
                        # flooding peers, each under its own cap, must still
                        # leave the download window to the header chain.
                        if _peer_in_flight is None:
                            _peer_in_flight = sum(
                                1 for bh, rp in self._block_request_peer.items()
                                if rp is peer and bh in self.requested_blocks
                            )
                            # Forget inv fetches that were answered, abandoned
                            # or dropped on disconnect.
                            self._inv_fetched_blocks.intersection_update(
                                self.requested_blocks.keys()
                            )
                        if (
                            _peer_can_witness
                            and inv_hash not in self.requested_blocks
                            and inv_hash not in self._perm_rejected_blocks
                            and not self.is_block_failed(inv_hash)
                            and len(self.requested_blocks) < self._max_blocks_in_flight
                            and _peer_in_flight < MAX_BLOCKS_IN_FLIGHT_PER_PEER
                            and len(self._inv_fetched_blocks) < INV_FETCH_MAX_IN_FLIGHT
                        ):
                            _peer_in_flight += 1
                            self._inv_fetched_blocks.add(inv_hash)
                            blocks_to_request.append((MSG_WITNESS_BLOCK, inv_hash))
                            self.requested_blocks[inv_hash] = now
                            self._record_first_request_time(inv_hash, now)

                elif inv_type in (INV_TYPE_TX, MSG_WITNESS_TX, MSG_WTX):
                    # Request transactions we don't already have.
                    #
                    # BIP-339: a MSG_WTX(5) inv carries the WITNESS txid
                    # (wtxid); INV_TYPE_TX(1) / MSG_WITNESS_TX carry the plain
                    # txid.  Mirror Core's GetRequestsToSend
                    # (gtxid.IsWtxid() ? MSG_WTX : MSG_TX|fetch_flags): request
                    # a wtxid-announced tx with a MSG_WTX getdata so the peer
                    # resolves it through its wtxid index, and dedup in the
                    # wtxid namespace (get_transaction_by_wtxid).  Requesting a
                    # wtxid via MSG_WITNESS_TX (a TXID request) makes a segwit
                    # peer miss (wtxid != txid) and reply notfound — the tx is
                    # then never ingested (harness --tx-relay Ingested=NO).
                    # NB: ``is not None`` — Mempool defines __len__, so an EMPTY
                    # mempool is falsy; a bare ``if self.mempool`` would skip the
                    # very first tx request (the fresh-mempool case the harness
                    # exercises) and never ingest a wtxid-relayed tx.
                    if self.mempool is not None and inv_hash not in self._requested_txs:
                        if inv_type == MSG_WTX:
                            have = self.mempool.get_transaction_by_wtxid(inv_hash)
                            request_item = (MSG_WTX, inv_hash)
                        else:
                            have = self.mempool.get_transaction(inv_hash)
                            request_item = (
                                MSG_WITNESS_TX if _peer_can_witness
                                else INV_TYPE_TX,
                                inv_hash,
                            )
                        if not have:
                            # Ignored past MAX_PEER_TX_ANNOUNCEMENTS for this
                            # peer (Core AddTxAnnouncement).
                            self._requested_txs.announce(
                                peer_key, inv_hash, request_item, tx_now
                            )

            # Request queued announcements up to this peer's
            # MAX_PEER_TX_REQUEST_IN_FLIGHT; the rest wait for answers.
            if self.mempool is not None:
                txs_to_request = self._requested_txs.pop_requests(peer_key, tx_now)

            network = (
                self.peer_manager.network
                if hasattr(self.peer_manager, "network")
                else "mainnet"
            )

            if has_new_blocks:
                # Designate this peer as the sync peer if we don't have one,
                # so the normal single-peer header-sync loop drives forward
                # extension without overlapping header batches (the original
                # rationale for NOT blindly sending getheaders here — two peers
                # streaming headers arrive out of order and get dropped).
                if not self._header_sync_peer or not self._header_sync_peer.is_connected():
                    self._header_sync_peer = peer
                    self._header_sync_time = time.time()
                    logger.info(
                        f"Block inv from {peer.host}:{peer.port} — "
                        f"set as header sync peer"
                    )

                # GAP1 (Core MaybeSendGetHeaders, net_processing.cpp): on an
                # unknown-block inv, send a getheaders with a FULL locator so
                # the peer can find our common ancestor and stream the
                # bridging headers for a COMPETING fork that forks below our
                # tip.  Without this, a peer that announces a heavier
                # side-chain only via inv (no header push) is never asked for
                # the fork headers and the reorg is never discovered.  This is
                # rate-limited per-hash via ``_fork_getheaders_sent`` (5 s
                # window) so it cannot create the out-of-order header flood the
                # old "never send" rule guarded against — at steady tip the
                # same competing hash is announced repeatedly but we ask at
                # most once per window.
                if _last_unknown_block is not None:
                    await self._maybe_send_fork_getheaders(peer, _last_unknown_block)

            if blocks_to_request:
                getdata = GetDataMessage(inventory=blocks_to_request)
                try:
                    await peer.send_message(getdata.to_network_message(network))
                    for _, bh in blocks_to_request:
                        self._block_request_peer[bh] = peer
                    if len(self._validated_headers) <= 8:
                        self._wake_sync_loop()
                    logger.info(
                        f"Requested {len(blocks_to_request)} blocks directly "
                        f"from {peer.host}:{peer.port} (inv-triggered)"
                    )
                except Exception as e:
                    logger.error(f"Failed to request blocks: {e}")
                    # #74 (2026-08-27): the getdata never left — un-mark so
                    # another peer can request immediately instead of the
                    # in-flight budget staying consumed until the timeout
                    # sweep (same revert the dispatch sites at :5110/:6185
                    # already do).
                    for _, bh in blocks_to_request:
                        self.requested_blocks.pop(bh, None)
                        self._block_request_peer.pop(bh, None)
                        self._h1_last_issue.pop(bh, None)
                        self._inv_fetched_blocks.discard(bh)

            if txs_to_request:
                await self._send_tx_getdata(peer, txs_to_request, network)

        except Exception as e:
            logger.error(f"Error handling inv from {peer.host}:{peer.port}: {e}")
            peer.adjust_score(-2)

    async def _send_tx_getdata(self, peer: Peer, items: list, network: str) -> None:
        # Cap each GETDATA at MAX_GETDATA_SZ=1000 items (Core protocol.h:482).
        # Peers reject GETDATA messages with more than 1000 inventory items.
        for i in range(0, len(items), MAX_GETDATA_SZ):
            batch = items[i:i + MAX_GETDATA_SZ]
            getdata = GetDataMessage(inventory=batch)
            try:
                await peer.send_message(getdata.to_network_message(network))
                logger.debug(
                    f"Requested {len(batch)} txs from "
                    f"{peer.host}:{peer.port}"
                    + (f" (batch {i // MAX_GETDATA_SZ + 1})" if len(items) > MAX_GETDATA_SZ else "")
                )
            except Exception as e:
                logger.error(f"Failed to request txs: {e}")
                break

    async def on_tx_answered(self, peer: Peer, hashes) -> None:
        """A tx or notfound from *peer* answered *hashes* (txids and/or
        wtxids).  Frees their in-flight slots and requests the peer's next
        queued announcements, as Core's ReceivedResponse does."""
        tracker = self._requested_txs
        for h in hashes:
            tracker.received(h)
        if self.mempool is None:
            return
        items = tracker.pop_requests(self._peer_key(peer), time.monotonic())
        if items:
            network = getattr(self.peer_manager, "network", "mainnet")
            await self._send_tx_getdata(peer, items, network)

    async def handle_block(self, msg: NetworkMessage, peer: Peer):
        """Handle block delivery.

        During IBD (headers-first), blocks often arrive out of order from
        multiple peers.  Instead of treating out-of-order blocks as orphans
        (which breaks bootstrapping), we buffer them keyed by hash and
        drain the buffer sequentially after each successful connect.

        Perf: the block hash is computed from the 80-byte header only (cheap
        double-SHA256).  Full Python-side `Block.deserialize` is deferred to
        `_drain_block_buffer` where it runs inside `asyncio.to_thread`, so
        the event loop is not stalled by a ~1 MB per-block deser each time a
        peer delivers a block.  This is the primary bottleneck per py-spy
        (W13): every inbound block held the GIL-owning MainThread for the
        length of `Block.deserialize`, starving timeout handling, RPC, and
        peer message dispatch — including blocks already sitting in the OS
        socket buffer from other peers.
        """
        self._blk_received += 1
        try:
            payload = msg.payload
            if len(payload) < 80:
                self._blk_too_short += 1
                logger.error(f"Block payload too short from {peer.host}:{peer.port}")
                peer.adjust_score(-5)
                return

            # W95: feed the recent-block-size EMA used by _handle_timeouts.
            # Do this on every received block (including duplicates we're
            # about to drop below) so the signal tracks the true payload
            # distribution rather than just the unique-block subset.
            block_mb = len(payload) / (1024.0 * 1024.0)
            self._w95_block_mb_ema = (
                (1.0 - self._w95_block_mb_alpha) * self._w95_block_mb_ema
                + self._w95_block_mb_alpha * block_mb
            )

            # Compute block hash from the 80-byte header only.  This matches
            # wire / DB internal byte order used elsewhere in the codebase
            # (see `_header_to_block_hash`).
            block_hash = hashlib.sha256(
                hashlib.sha256(payload[:80]).digest()
            ).digest()

            # Was this delivery in response to one of our outstanding requests?
            # We sample this BEFORE clearing the in-flight entry so the
            # post-rollback duplicate suppression below can distinguish a
            # solicited redelivery (we still want it; the validated-header
            # queue includes its hash) from a genuinely-already-have-it
            # spontaneous duplicate.
            req_ts = self.requested_blocks.get(block_hash)
            was_requested = req_ts is not None
            prev_hash = bytes(payload[4:36])
            if (
                peer is not None
                and not self.is_block_failed(block_hash)
                and not self.is_block_failed(prev_hash)
                and block_hash not in getattr(self, "_perm_rejected_blocks", ())
            ):
                self._demote_slow_hedged_primary(block_hash, peer, req_ts)
            if was_requested:
                del self.requested_blocks[block_hash]
            self._block_request_peer.pop(block_hash, None)
            self._h1_last_issue.pop(block_hash, None)
            self._tip_hedged_peers.pop(block_hash, None)
            self._tip_full_fallback_sent.discard(block_hash)

            # Core AcceptBlock -> AcceptBlockHeader: refuse any block flagged
            # BLOCK_FAILED_* ("duplicate-invalid") or whose parent is flagged
            # ("bad-prevblk", marking the child failed) BEFORE fork-body or
            # IBD buffering so redelivered bytes can never be re-admitted.
            if self.is_block_failed(block_hash) or self.is_block_failed(prev_hash):
                cached = self.is_block_failed(block_hash)
                if not cached:
                    self._mark_block_failed(block_hash, prev_hash)
                if hasattr(self, "requested_blocks"):
                    self._abandon_block_request(block_hash)
                self._blk_perm_rejected_dropped = getattr(self, "_blk_perm_rejected_dropped", 0) + 1
                logger.debug(
                    f"Dropping failed block {block_hash.hex()[:16]}... "
                    f"({'duplicate-invalid' if cached else 'bad-prevblk'}) "
                    f"redelivered from {peer.host}:{peer.port}"
                )
                peer.adjust_score(-5)
                return

            if block_hash in getattr(self, "_perm_rejected_blocks", ()):
                if hasattr(self, "requested_blocks"):
                    self._abandon_block_request(block_hash)
                self._blk_perm_rejected_dropped = getattr(self, "_blk_perm_rejected_dropped", 0) + 1
                logger.debug(
                    f"Dropping perm-rejected block {block_hash.hex()[:16]}... "
                    f"redelivered from {peer.host}:{peer.port}"
                )
                peer.adjust_score(-5)
                return

            # GAP2: competing-fork body delivery.  If this block's hash is a
            # header we admitted into the fork store (handle_headers GAP1), it
            # is a bridging body for a heavier side chain — NOT a tip-extension
            # IBD block.  Stash the raw bytes in the SEPARATE ``_fork_block_bytes``
            # store (keyed by hash) rather than ``_ibd_block_buffer`` so the TTL
            # sweep (_sweep_ibd_block_buffer) cannot evict it before the whole
            # bridge is downloaded, and so the height-anchored IBD drain (which
            # only connects tip+1..) never tries to connect a fork body at a
            # height the active chain already occupies.  Then re-evaluate whether
            # the bridge is now complete and route it through the submitblock
            # side-branch reorg engine (GAP3 — _complete_fork_bridge).
            #
            # IBD wins: a hash that is the connect-frontier, currently being
            # connected, or already on the active chain is NOT a fork body
            # even if a locator replay also parked it in ``_fork_headers``.
            # Taking the fork path first was the "Fork body received" half of
            # the 481807→515000 loop (H1 kept re-requesting tip+1 because the
            # body never landed in ``_ibd_block_buffer``).
            if block_hash in self._fork_headers:
                if not self._is_ibd_wanted(block_hash):
                    # Core AcceptBlock: an UNREQUESTED body is kept only if
                    # its header has fHasMoreOrSameWork.  Bodies we asked for
                    # (GAP2 _request_fork_blocks only asks for heavier forks)
                    # are kept as before.
                    if not (
                        was_requested
                        or self._recently_requested(block_hash)
                        or self._fork_body_has_more_or_same_work(block_hash)
                    ):
                        self._drop_unrequested_lowwork_fork_body(block_hash, peer)
                        return
                    self._fork_block_bytes[block_hash] = payload
                    # mapBlockSource: who to punish if the reorg engine finds
                    # this body consensus-invalid (_complete_fork_bridge).
                    self._block_source_peer_addr[block_hash] = f"{peer.host}:{peer.port}"
                    logger.info(
                        f"Fork body {block_hash.hex()[:16]}... received from "
                        f"{peer.host}:{peer.port} ({len(self._fork_block_bytes)}/"
                        f"{len(self._fork_headers)} fork bodies present)"
                    )
                    # Continue draining the missing bridging bodies and, once the
                    # bridge to a known active-chain ancestor is complete, attach +
                    # reorg.  Guarded so a malformed bridge cannot wedge the loop.
                    try:
                        await self._on_fork_body_received(block_hash, peer)
                    except Exception as e:
                        logger.error(
                            f"fork-bridge handling for {block_hash.hex()[:16]}... "
                            f"failed: {e}",
                            exc_info=True,
                        )
                    return

            # Already have this block?  Skip duplicate ONLY if we did not
            # request it.  After a chainstate rollback, BLOCKS_CF still
            # contains the previously-stored bytes for blocks that have
            # since been disconnected from the active chain, so
            # `has_block_hash=True` does NOT mean "block is on chain".  If
            # the block is something we asked for, accept the bytes into
            # the buffer so the drain path can re-validate and re-connect
            # them — without this, after a rollback we would drop every
            # peer redelivery on the floor and the drain would wait
            # forever for a buffer entry that never arrives.
            if not was_requested and self.db.has_block_hash(block_hash):
                self._blk_duplicate += 1
                # Rate-limited visibility (2026-07-20): this branch silently ate
                # every redelivery of a stored-but-not-connected block for
                # hours while the tip sat frozen — the drop reason was
                # invisible at INFO.  One line per 30s is cheap and makes the
                # wedge class diagnosable from the log alone.
                _now = time.time()
                if _now - getattr(self, "_last_dup_drop_log", 0.0) > 30.0:
                    self._last_dup_drop_log = _now
                    logger.info(
                        f"Dropping unrequested already-stored block "
                        f"{block_hash.hex()[:16]}... from "
                        f"{peer.host}:{peer.port} (dup #{self._blk_duplicate}; "
                        f"was_requested=False, has_block_hash=True — stored "
                        f"bytes exist but block may not be CONNECTED)"
                    )
                return

            # Permanently rejected on a prior validation pass (already checked
            # at entry above; kept as a belt-and-suspenders guard).
            if block_hash in getattr(self, "_perm_rejected_blocks", ()) or self.is_block_failed(block_hash):
                self._blk_perm_rejected_dropped = getattr(self, "_blk_perm_rejected_dropped", 0) + 1
                peer.adjust_score(-5)
                return

            # G19c fTooFarAhead gate (Bitcoin Core validation.cpp:4325-4350):
            # Unrequested blocks claiming a height more than MIN_BLOCKS_TO_KEEP
            # (288) above the active tip are silently dropped.  Without this
            # gate a peer can fill _ibd_block_buffer with blocks at heights
            # millions above tip, wasting memory and CPU.
            # Only applied to unrequested blocks — requested blocks (those we
            # explicitly fetched via getdata) are always buffered regardless of
            # their position relative to tip, mirroring Core's `if (!fRequested)`
            # guard condition.
            # Height of this body on the queued header chain (slot 0 == tip+1).
            # Used for getpeerinfo.synced_blocks (nCommonHeight) on any
            # delivery whose header we have, and for the unrequested
            # fTooFarAhead gate below.
            claimed_height: int | None = None
            active_height: int = 0
            height_lookup_ok = False
            try:
                _, active_height = self.db.get_best_block()
                for _idx, (_bh, _) in enumerate(self._validated_headers):
                    if _bh == block_hash:
                        claimed_height = active_height + 1 + _idx
                        break
                height_lookup_ok = True
            except Exception:
                claimed_height = None

            if not was_requested:
                if (
                    claimed_height is not None
                    and claimed_height > active_height + MIN_BLOCKS_TO_KEEP
                ):
                    logger.debug(
                        f"fTooFarAhead: dropping unrequested block "
                        f"{block_hash.hex()[:16]}... claimed_height={claimed_height} "
                        f"active_height={active_height} limit={active_height + MIN_BLOCKS_TO_KEEP} "
                        f"from {peer.host}:{peer.port}"
                    )
                    return
                if (
                    claimed_height is None
                    and height_lookup_ok
                    and not self._recently_requested(block_hash)
                ):
                    # Unrequested body whose header is not on the queued
                    # header chain.  Core runs AcceptBlockHeader before it
                    # stores any body (validation.cpp AcceptBlock): an
                    # unknown prev is "prev-blk-not-found" (BLOCK_MISSING_PREV
                    # -> Misbehaving in MaybePunishNodeForBlock), and a
                    # known-prev header must still pass PoW, fHasMoreOrSameWork
                    # and fTooFarAhead before an UNREQUESTED body is kept.
                    # The fTooFarAhead gate above cannot fire here (it needs
                    # a height), and our drain only ever connects bodies whose
                    # header sits in ``_validated_headers`` — so buffering
                    # this body bought nothing but up to ~1016 x 4 MB of RAM
                    # held until the IBD_BUFFER_ORPHAN_TTL sweep, with the
                    # buffer cap squeezing out real IBD bodies meanwhile.
                    # Never buffer it unless we asked for this hash (a reply
                    # to a getdata sent outside the download window, or one
                    # in flight across a queue reset: those fall through and
                    # are buffered as before).  A genuine new block reaches us
                    # again through the headers-first path once its header is
                    # queued.
                    self._drop_unrequested_unknown_header_block(
                        block_hash, payload, peer
                    )
                    return

            if claimed_height is not None:
                # Core pindexLastCommonBlock on a delivered body whose
                # height we know.  A received body implies the header is
                # also in common (nSyncHeight advances too).
                _upd = getattr(peer, "update_synced_blocks", None)
                if callable(_upd):
                    _upd(claimed_height)
                else:
                    peer.note_block_height(claimed_height)

            # Buffer the raw payload (keyed by hash) for sequential
            # processing.  `None` sentinel means "not yet deserialized" —
            # the drainer will deserialize lazily in a worker thread when it
            # actually needs to validate/connect this block.
            # W101: asymmetric, head-reserving admission.  W100 made the
            # REQUEST side always re-fetch the head-of-window (tip+1..
            # tip+HEAD_OF_WINDOW, _request_next_blocks); this is its
            # RECEIVE-side complement.  The old flat `len < _max_ibd_buffer`
            # cap let the 256 in-flight far-ahead arrivals fill the buffer
            # (buffer_target 768 + max_in_flight 256 == _max_ibd_buffer 1024
            # exactly) leaving ZERO room to ADMIT tip+1, which the drain
            # (_drain_block_buffer_locked) needs in slot 0 to advance at all
            # -- the 946044 buffer-admission deadlock (W101).  Fix: reserve
            # HEAD_OF_WINDOW slots for the head-of-window so a contiguous-
            # from-tip block is ALWAYS admittable, evicting the FARTHEST-
            # height resident if at the hard cap.  Core never gates the
            # connect-frontier block on a receive buffer (it spills to disk);
            # this restores that invariant for our bounded RAM buffer.  Never
            # drop a head-ward block to keep a farther one (the W85 invariant).
            # HEAD_OF_WINDOW MUST match _request_next_blocks / _handle_timeouts
            # -- a divergence silently reclassifies tip+1 as far-ahead at one
            # site and re-opens the wedge.
            HEAD_OF_WINDOW = 8  # MUST match _request_next_blocks / _handle_timeouts
            buf_len = len(self._ibd_block_buffer)
            if buf_len < self._max_ibd_buffer - HEAD_OF_WINDOW:
                # Common case: ample room.  Admit anything (far-ahead or head).
                # No is-head probe -- the hot path stays free of
                # get_block_hash_by_height calls and scans.
                self._buffer_put(block_hash, (None, payload))
                self._block_source_peer_addr[block_hash] = f"{peer.host}:{peer.port}"
                self._blk_buffered += 1
                _now = time.time()
                if _now - getattr(self, "_last_buf_log", 0.0) > 30.0:
                    self._last_buf_log = _now
                    logger.info(
                        f"Buffered block {block_hash.hex()[:16]}... "
                        f"(buffer={len(self._ibd_block_buffer)}, "
                        f"buffered_total={self._blk_buffered})"
                    )
            else:
                # Near-full (top HEAD_OF_WINDOW slots): only the head-of-window
                # may use the reserved slots.  Build head_set with the SAME
                # cheap primitive _request_next_blocks / _handle_timeouts use --
                # get_block_hash_by_height(tip+1+i)==bh (returns None for
                # unconnected heights, NOT has_block_hash, so rollback-orphans
                # don't shadow the genuine head; the 938231 guard).  Guarded to
                # run ONLY when near-full, so the uncongested path never pays.
                _, _active_height = self.db.get_best_block()
                head_set: set[bytes] = set()
                for _i, (_bh, _) in enumerate(self._validated_headers):
                    if self.db.get_block_hash_by_height(_active_height + 1 + _i) == _bh:
                        continue
                    head_set.add(_bh)
                    if len(head_set) >= HEAD_OF_WINDOW:
                        break
                is_head = block_hash in head_set
                if is_head and buf_len < self._max_ibd_buffer:
                    # Head-of-window into one of the reserved slots.
                    self._buffer_put(block_hash, (None, payload))
                    self._block_source_peer_addr[block_hash] = f"{peer.host}:{peer.port}"
                    self._blk_buffered += 1
                elif is_head:
                    # Hard cap AND this is the head-of-window: evict the
                    # FARTHEST-height resident far-ahead block to make room.
                    # Slot index in _validated_headers == height-above-tip
                    # (slot 0 == tip+1 by the anchored-queue invariant), so the
                    # resident with the LARGEST slot index is the farthest.
                    # Walk from the TAIL downward and take the first resident
                    # not in head_set -- O(distance from tail to first far-ahead
                    # resident), typically O(1).  The evicted block stays in
                    # _validated_headers and is re-fetchable later via the TAIL
                    # pass once the buffer drops below buffer_target, so eviction
                    # only costs a re-download of an already-speculative block --
                    # never a head-ward one (W82/W85-safe).
                    evict_hash: bytes | None = None
                    for _i in range(len(self._validated_headers) - 1, -1, -1):
                        _bh = self._validated_headers[_i][0]
                        if _bh in self._ibd_block_buffer and _bh not in head_set:
                            evict_hash = _bh
                            break
                    if evict_hash is not None:
                        self._buffer_remove(evict_hash)
                        self._block_source_peer_addr.pop(evict_hash, None)
                        self._blk_buffer_full += 1  # count the eviction-drop
                        self._buffer_put(block_hash, (None, payload))
                        self._block_source_peer_addr[block_hash] = f"{peer.host}:{peer.port}"
                        self._blk_buffered += 1
                    else:
                        # No far-ahead resident to evict (buffer is ALL
                        # head-of-window) -- admit anyway.  The head set is
                        # bounded at HEAD_OF_WINDOW, so this can over-fill by at
                        # most HEAD_OF_WINDOW slots, and it IS the contiguous
                        # prefix so it drains immediately at the drain below.
                        self._buffer_put(block_hash, (None, payload))
                        self._block_source_peer_addr[block_hash] = f"{peer.host}:{peer.port}"
                        self._blk_buffered += 1
                else:
                    # Far-ahead block while in the reserved band -- drop it.
                    # It is re-requestable via the TAIL pass and is NOT the
                    # block the drain is waiting for.
                    self._blk_buffer_full += 1
                    logger.debug(
                        f"IBD buffer near-full ({buf_len}/{self._max_ibd_buffer}, "
                        f"head reserve={HEAD_OF_WINDOW}), dropping far-ahead "
                        f"{block_hash.hex()[:16]}..."
                    )
                    return

            # Try to drain buffered blocks in chain order.
            await self._drain_block_buffer()

            # Advance / refill the download window on every receipt, not only
            # after a successful connect.  handle_block already popped this
            # hash from requested_blocks, freeing a slot; fill it now rather
            # than waiting for the 1s sync_loop tick (and rather than H1
            # re-requesting the block we just received).
            await self._request_next_blocks()

        except Exception as e:
            self._blk_error += 1
            logger.error(f"Error handling block from {peer.host}:{peer.port}: {e}", exc_info=True)
            # Gate 6: a system fault on OUR side says nothing about the peer
            # (Core ProcessMessages logs a caught exception, never punishes).
            if not is_system_error(e):
                peer.adjust_score(-5)

    def _fork_body_has_more_or_same_work(self, block_hash: bytes) -> bool:
        """Core ``fHasMoreOrSameWork`` for a fork-store header: True iff the
        cumulative chainwork AT ``block_hash`` (not at a fork tip above it)
        is >= the active tip's.  No anchored work basis counts as False: an
        unrequested body is only worth RAM when we can show it may matter,
        and the GAP2 download path requests it once its fork is heavier."""
        fork_cw = self._fork_tip_chainwork(block_hash)
        if fork_cw is None:
            return False
        try:
            _, active_height = self.db.get_best_block()
            active_cw = (
                self.db.get_chainwork_by_height(active_height)
                if active_height >= 0 else 0
            )
        except Exception:
            return False
        if not active_cw:
            return False
        return fork_cw >= active_cw

    def _drop_unrequested_lowwork_fork_body(
        self, block_hash: bytes, peer: Peer
    ) -> None:
        """Drop an unrequested body for a fork header with less work than the
        tip, as Core's AcceptBlock does (``if (!fHasMoreOrSameWork) return
        true;`` for an unrequested block).  Not a misbehaviour: a peer may
        legitimately relay a stale block.  Without this every body for a
        "stored only" fork header sat in ``_fork_block_bytes`` until the
        header was evicted — up to the fork-store cap x 4 MB on regtest or
        testnet4, where low-work siblings are free to mine."""
        self._blk_unrequested_lowwork_fork += 1
        _now = time.time()
        if _now - getattr(self, "_last_lowwork_fork_drop_log", 0.0) > 30.0:
            self._last_lowwork_fork_drop_log = _now
            logger.info(
                f"Dropping unrequested fork body {block_hash.hex()[:16]}... "
                f"from {peer.host}:{peer.port}: less work than the active tip "
                f"(total {self._blk_unrequested_lowwork_fork})"
            )

    def _recently_requested(self, block_hash: bytes) -> bool:
        """True if we sent a getdata for *block_hash* within
        ``RECENT_REQUEST_TTL`` (see ``_InFlightBlockMap``)."""
        fn = getattr(self.requested_blocks, "recently_requested", None)
        return bool(callable(fn) and fn(block_hash))

    def note_block_requested(self, block_hash: bytes) -> None:
        """Record a block getdata sent outside the download window (compact-
        block fallback, getblockfrompeer) so its reply, whose header may not
        be queued, is buffered rather than dropped as unrequested."""
        fn = getattr(self.requested_blocks, "note_requested", None)
        if callable(fn):
            fn(bytes(block_hash))

    def _prev_header_known(self, prev_hash: bytes) -> bool:
        """True if *prev_hash* names a header we already hold anywhere: the
        active tip, the validated-header queue, the fork store, or the
        on-disk block index / block store.  A lookup that raises counts as
        known, so a local fault never turns into a peer penalty."""
        try:
            tip_hash, _ = self.db.get_best_block()
            if prev_hash == tip_hash:
                return True
            if any(h == prev_hash for h, _hdr in self._validated_headers):
                return True
            if prev_hash in self._fork_headers:
                return True
            get_entry = getattr(self.db, "get_block_index_entry", None)
            if callable(get_entry) and get_entry(prev_hash) is not None:
                return True
            return bool(self.db.has_block_hash(prev_hash))
        except Exception:
            return True

    def _drop_unrequested_unknown_header_block(
        self, block_hash: bytes, payload: bytes, peer: Peer
    ) -> None:
        """Drop an unrequested ``block`` whose header is not queued, and score
        the sender when its prev is unknown (Core BLOCK_MISSING_PREV).

        Core discourages on the first missing-prev block.  We score
        SCORE_UNSOLICITED_BLOCK per body instead (on the connection score and
        in the BanManager, whose cumulative threshold bans), because unlike
        Core's block index our header queue can be cleared.  Replies to our
        own recent getdatas never reach here (``handle_block`` buffers them);
        a known-prev body is dropped without a penalty.
        """
        self._blk_unrequested_unknown_header += 1
        prev_hash = bytes(payload[4:36])
        why = "prev known" if self._prev_header_known(prev_hash) else None
        addr = f"{peer.host}:{peer.port}"
        _now = time.time()
        if _now - getattr(self, "_last_unknown_hdr_drop_log", 0.0) > 30.0:
            self._last_unknown_hdr_drop_log = _now
            logger.info(
                f"Dropping unrequested block {block_hash.hex()[:16]}... from "
                f"{addr}: header not in the validated-header queue "
                f"(prev {prev_hash.hex()[:16]}...; "
                f"{why or 'prev unknown: prev-blk-not-found'}; "
                f"total {self._blk_unrequested_unknown_header})"
            )
        if why is not None:
            return
        from ouroboros.banman import SCORE_UNSOLICITED_BLOCK
        peer.adjust_score(-SCORE_UNSOLICITED_BLOCK)
        if hasattr(self.peer_manager, "misbehaving"):
            try:
                self.peer_manager.misbehaving(
                    addr, SCORE_UNSOLICITED_BLOCK,
                    "prev-blk-not-found (unrequested block)",
                )
            except Exception as e:
                logger.debug(f"misbehaving({addr}) failed: {e}")

    def _buffer_put(self, block_hash: bytes, value) -> None:
        """Insert *value* (a ``(block, raw_payload)`` tuple) into the IBD
        block buffer and record its insertion time for the orphan TTL sweep.

        The single insert chokepoint so ``_ibd_block_buffer_ts`` can never
        drift out of sync with ``_ibd_block_buffer``.  A re-insert (e.g. the
        transient "Previous block not found" / connect-failure requeue) keeps
        the ORIGINAL insertion timestamp so a block that keeps bouncing on a
        slow parent still ages toward the TTL rather than resetting its clock
        forever.
        """
        self._ibd_block_buffer[block_hash] = value
        self._ibd_block_buffer_ts.setdefault(block_hash, time.monotonic())

    def _buffer_remove(self, block_hash: bytes):
        """Pop *block_hash* from the IBD block buffer (and its timestamp).

        Returns the popped value, or ``None`` if absent.  The single removal
        chokepoint mirroring :meth:`_buffer_put`.
        """
        self._ibd_block_buffer_ts.pop(block_hash, None)
        return self._ibd_block_buffer.pop(block_hash, None)

    async def _sweep_ibd_block_buffer(self) -> int:
        """Reclaim orphaned IBD-buffer entries (at-tip RSS-leak BUG 2).

        The drain (:meth:`_drain_block_buffer_locked`) only pops a buffered
        block once its hash appears contiguously from the connect frontier in
        ``_validated_headers``.  A buffered block whose hash is NOT in that
        header queue — a stale / competing / fork block delivered out of band,
        or a leftover from a ``_validated_headers`` rebuild — is never popped
        and retains its ~1-2 MB raw payload forever.  This sweep, driven from
        :meth:`sync_loop`, drops any buffer entry that (a) is not currently in
        ``_validated_headers`` AND (b) is older than ``IBD_BUFFER_ORPHAN_TTL``.

        A block that is legitimately ahead of an in-flight header batch is
        protected by the TTL window (10 min) — it will be in
        ``_validated_headers`` long before then; an orphan that never lines up
        is reclaimed once aged out.  Mirrors
        ``PeerManager._sweep_partial_cmpct_blocks``.  Returns the number of
        entries swept (for tests / telemetry).
        """
        if not self._ibd_block_buffer:
            return 0
        now = time.monotonic()
        # Adopt any un-timestamped buffer entry (belt-and-braces so no bypass
        # of _buffer_put can ever pin a block permanently outside TTL sweep).
        for bh in self._ibd_block_buffer:
            self._ibd_block_buffer_ts.setdefault(bh, now)
        wanted = {bh for bh, _ in self._validated_headers}
        expired = [
            bh
            for bh, ts in self._ibd_block_buffer_ts.items()
            if bh not in wanted and now - ts > IBD_BUFFER_ORPHAN_TTL
        ]
        # Also reclaim any timestamp that lost its buffer entry through a path
        # that bypassed _buffer_remove (belt-and-braces; should be empty).
        stale_ts = [bh for bh in self._ibd_block_buffer_ts
                    if bh not in self._ibd_block_buffer]
        for bh in expired:
            self._ibd_block_buffer.pop(bh, None)
            self._ibd_block_buffer_ts.pop(bh, None)
            self._block_source_peer_addr.pop(bh, None)
            self._compact_origin_hashes.discard(bh)
        for bh in stale_ts:
            self._ibd_block_buffer_ts.pop(bh, None)
            self._compact_origin_hashes.discard(bh)
        if expired:
            logger.debug(
                "TTL-swept %d orphan IBD-buffer block(s) (> %.0fs, not in "
                "validated_headers); buffer=%d",
                len(expired), IBD_BUFFER_ORPHAN_TTL, len(self._ibd_block_buffer),
            )
        return len(expired)

    async def _drain_block_buffer(self) -> int:
        """Connect buffered blocks in chain order.

        Walks the validated header queue starting from the current tip,
        checking if the next expected block is in the buffer.  Connects
        as many sequential blocks as possible.

        Returns the number of blocks connected.
        """
        if self._drain_lock is None:
            self._drain_lock = asyncio.Lock()
        # If another drain task already holds the lock, latch ``_drain_pending``
        # so the active drain runs one more pass before releasing the lock —
        # otherwise a block/header arriving at the tail of block 1's connect
        # would sit idle until sync_loop's next tick.
        if self._drain_lock.locked():
            self._drain_pending = True
            return 0
        async with self._drain_lock:
            self._drain_lock_since = time.time()
            self._drain_lock_holder = asyncio.current_task()
            try:
                total_connected = 0
                _lock = self._chain_lock()
                while True:
                    self._drain_pending = False
                    # Core cs_main: the drain validates and connects under the
                    # chain lock shared with submitblock / the reorg engine /
                    # invalidate / reconsider / precious / dumptxoutset rollback
                    # (ouroboros.chainlock), handing it over between blocks.
                    async with _lock:
                        self._held_chain_lock = _lock
                        try:
                            total_connected += await self._drain_block_buffer_locked()
                        finally:
                            self._held_chain_lock = None
                    if not self._drain_pending:
                        break
                return total_connected
            finally:
                self._drain_lock_since = 0.0
                self._drain_lock_holder = None

    async def _prebase_headers_ready(self) -> bool:
        """Core-parity gate: is the full header chain below the tip held?

        Arms the survey/backfill on demand (the drain can run before the first
        sync_loop tick).  Returns False — and the caller connects nothing —
        until the block index is proven contiguous from genesis.
        """
        if self._prebase_headers_complete:
            return True
        if not self._backfill_done and self._header_backfill is None:
            await self._maybe_start_header_backfill()
        if self._prebase_headers_complete:
            return True
        _now = time.time()
        if _now - getattr(self, "_last_prebase_hold_log", 0.0) > 60.0:
            self._last_prebase_hold_log = _now
            bf = self._header_backfill
            if bf is not None:
                buffered, target = bf.progress()
                logger.warning(
                    "block connection HELD: pre-snapshot header backfill "
                    "%d/%d — ancestor-dependent consensus checks (BIP68 coin "
                    "MTP, BIP113, time-too-old, retarget) need the full header "
                    "chain, as in Core", buffered, target,
                )
            else:
                logger.warning(
                    "block connection HELD: block index below the tip is not "
                    "contiguous from genesis and no header backfill is "
                    "running (backfill_done=%s) — fail-closed; a restart "
                    "re-surveys", self._backfill_done,
                )
        return False

    async def _drain_block_buffer_locked(self) -> int:
        connected = 0
        if not await self._prebase_headers_ready():
            return 0
        # W91: record drain entry — idle since previous exit, and buffer
        # size at the moment we start draining.
        _w91_entry_ns = time.perf_counter_ns()
        self._w91_drain_entries += 1
        self._w91_buffer_on_entry_sum += len(self._ibd_block_buffer)
        if self._w91_last_drain_exit_perf_ns:
            idle_ns = _w91_entry_ns - self._w91_last_drain_exit_perf_ns
            if idle_ns > 0:
                self._w91_drain_idle_sum_ns += idle_ns
                if idle_ns > self._w91_drain_idle_max_ns:
                    self._w91_drain_idle_max_ns = idle_ns
        current_hash, current_height = self.db.get_best_block()

        if not self._validated_headers:
            _now = time.time()
            if _now - getattr(self, "_last_drain_empty_log", 0.0) > 30.0:
                self._last_drain_empty_log = _now
                logger.info(
                    f"Drain idle: validated-header queue EMPTY at tip "
                    f"{current_height} (headers arriving but not connecting "
                    f"into the queue?)"
                )

        # Sanity-check the queue invariant before draining.  If
        # ``_validated_headers[0]`` does not extend the active chain tip
        # (which can happen after a chainstate rollback or reorg between
        # when the queue was built and now), drop the entire queue and
        # let the next sync_loop tick rebuild it.  We deliberately do NOT
        # use ``has_block_hash`` to "skip already-connected" headers: that
        # probe returns True for any stored block, including ones
        # disconnected from the active chain by a rollback, and the skip
        # silently advances the drain pointer past orphaned slots — that
        # is the 938231 wedge from 2026-05-02.  Slot 0 is always tip+1
        # by the invariant we now enforce.  One misalignment is not stale:
        # the tip IS a queue entry (submitblock connected it without popping
        # the queue); then only that connected prefix goes.  The drain holds
        # its own lock here and has not started connecting.
        if (not self._queue_anchored_to_tip()
                and not self._trim_connected_queue_prefix()):
            logger.warning(
                "[slot-misalign] validated_headers no longer anchors to tip "
                "%s — dropping queue (%d entries) for fresh resync",
                current_hash.hex()[:16] if current_hash else "?",
                len(self._validated_headers),
            )
            self._validated_headers.clear()
            self._ibd_block_buffer.clear()
            self._ibd_block_buffer_ts.clear()
            self.requested_blocks.clear()
            self._block_request_peer.clear()
            self._h1_last_issue.clear()
            self._last_stalled_peer.clear()
            self._tip_hedged_peers.clear()
            self._tip_full_fallback_sent.clear()
            self._block_source_peer_addr.clear()
            self._compact_origin_hashes.clear()
            self._compact_failed_hashes.clear()
            self._connecting_hashes.clear()
            # Telemetry-only request→connect latency dict; clear with the
            # sibling maps so a bulk queue-drop doesn't orphan its entries.
            self._w77_first_request_time.clear()
            self._w77_first_request_order.clear()
            self._block_request_attempts.clear()
            self._header_sync_peer = None
            self._header_sync_time = 0.0
            self._w91_last_drain_exit_perf_ns = time.perf_counter_ns()
            return 0

        while self._validated_headers:
            if is_fatal():
                # Core AbortNode: nothing more is connected once a system
                # fault has halted the node (gate 6).
                break
            next_hash, next_hdr = self._validated_headers[0]
            # Core FindMostWorkChain / AcceptBlock: a block flagged
            # BLOCK_FAILED_* (by a validation verdict or by RPC
            # invalidateblock) is never connected, nor is anything built on
            # it.  Drop it and the rest of the queue (every later slot
            # descends from it) — no punishment: the bytes were not judged.
            next_hdr_prev = getattr(next_hdr, "prev_blockhash", None)
            if self.is_block_failed(next_hash) or (
                isinstance(next_hdr_prev, (bytes, bytearray))
                and self.is_block_failed(bytes(next_hdr_prev))
            ):
                logger.warning(
                    "Refusing to connect block %s...: marked failed (duplicate-invalid)",
                    next_hash.hex()[:16],
                )
                self._invalid_block_found(
                    next_hash,
                    "duplicate-invalid",
                    verdict=False,
                    prev=bytes(next_hdr_prev)
                    if isinstance(next_hdr_prev, (bytes, bytearray))
                    else None,
                )
                break
            self._connecting_hashes.add(next_hash)

            # Is the next block in our buffer?  If not, fall back to bytes
            # already persisted in BLOCKS_CF: a prior run may have STORED the
            # body without ever CONNECTING it (download ran ahead of
            # validation, then the process died/rolled back).  Without this
            # fallback the node deadlocks: _request_next_blocks skips the
            # block (the height index says "already have it"), the network
            # never re-delivers it as a requested block, and the drain waits
            # forever on a buffer entry that cannot arrive (GEN-OURO 434499
            # wedge, 2026-07-20).  Core-parity: Core connects from its on-disk
            # block files whenever the next block's data is present
            # (ActivateBestChain does not care how the bytes arrived).
            if next_hash not in self._ibd_block_buffer:
                try:
                    _disk_bytes = await asyncio.to_thread(
                        self.db.get_block_bytes, next_hash
                    )
                except Exception:
                    _disk_bytes = None
                if not _disk_bytes:
                    _now = time.time()
                    if _now - getattr(self, "_last_drain_wait_log", 0.0) > 30.0:
                        self._last_drain_wait_log = _now
                        logger.info(
                            f"Drain waiting on network for "
                            f"{next_hash.hex()[:16]}... (height "
                            f"{current_height + 1}; queue="
                            f"{len(self._validated_headers)} buffer="
                            f"{len(self._ibd_block_buffer)} requested="
                            f"{len(self.requested_blocks)}; no disk bytes)"
                        )
                    self._connecting_hashes.discard(next_hash)
                    break  # genuinely need the network download
                _now = time.time()
                if _now - getattr(self, "_last_disk_drain_log", 0.0) > 30.0:
                    self._last_disk_drain_log = _now
                    logger.info(
                        f"Draining stored-but-unconnected block "
                        f"{next_hash.hex()[:16]}... from BLOCKS_CF "
                        f"(disk fallback; buffer miss at height "
                        f"{current_height + 1})"
                    )
                block, raw_payload = None, _disk_bytes
            else:
                block, raw_payload = self._buffer_remove(next_hash)

            # Lazy-deserialize: `handle_block` defers the ~1 MB Python-side
            # `Block.deserialize` here so it runs in a worker thread and
            # does not stall the event loop on block arrival.  Sentinel
            # `None` means "not yet deserialized".
            deserialize_ns = 0
            if block is None:
                t0 = time.perf_counter_ns()
                try:
                    block = await asyncio.to_thread(Block.deserialize, raw_payload)
                except Exception as e:
                    logger.warning(
                        f"Failed to deserialize buffered block "
                        f"{next_hash.hex()[:16]}...: {e}"
                    )
                    # Deserialization failure is unrecoverable for this block —
                    # the bytes are corrupt.  Drop it and let the timeout handler
                    # re-fetch from a different peer.
                    self._connecting_hashes.discard(next_hash)
                    break
                deserialize_ns = time.perf_counter_ns() - t0

            # Validate and connect in a thread to avoid blocking the event
            # loop.  Individual block validations at higher heights can take
            # seconds (Rust FFI + DB writes).  Running them in a thread lets
            # the event loop service RPC requests and peer messages meanwhile.
            new_height = current_height + 1

            # Defensive BIP34 height-vs-slot sanity check.
            # Decode the BIP34-encoded height from the coinbase scriptSig and
            # confirm it matches the slot we're about to validate this block
            # against.  A mismatch means our `_validated_headers` queue is
            # misaligned (slot N is holding a header whose block-hash maps
            # to a different chain height than tip+1).  This is the live
            # 938231 vs 938349 wedge: peers correctly delivered the block
            # whose hash sat at slot 0 in our queue, but that hash was the
            # NEXT chain-tip after a disconnected old chain — not tip+1.
            # When this fires, the slot index is corrupt — drop the
            # validated_headers queue and request fresh headers rather than
            # spinning the drain loop and starving the connect path.
            if self._coinbase_height_mismatch(block, new_height):
                # The coinbase only says something about the header in slot 0
                # if the body is bound to that header.  handle_block keys a
                # body by its first 80 bytes alone, so any peer can pair a
                # queued header with a junk body; without this check one such
                # ~200-byte message wiped the queue, the buffer and every
                # in-flight request, unpunished and repeatable.  Core runs
                # CheckMerkleRoot (validation.cpp CheckBlock) before a body is
                # stored at all: a mismatch is BLOCK_MUTATED -- punish the
                # sender, re-fetch, touch nothing else.
                unbound = self._body_merkle_reject_token(block)
                if unbound is not None:
                    self._drop_unbound_body(next_hash, unbound)
                    self._connecting_hashes.discard(next_hash)
                    break
                self._handle_misaligned_block(next_hash, new_height, block)
                self._connecting_hashes.discard(next_hash)
                break

            t_val = time.perf_counter_ns()

            # P2P block acceptance pipeline — Core ProcessNewBlock parity.
            # Entry point 3 of 5 (wave-29 audit).  The validate→connect
            # sequence below is the canonical IBD path.  RPC entry points
            # (rpc_submitblock, rpc_submitblockbatch, rpc_generatetoaddress)
            # use the unified ``accept_block`` helper in rpc.py which mirrors
            # this same pipeline.  The Rust import-blocks path
            # (import_blocks_from_file) was updated alongside this commit.
            #
            # B3 Stage 1: Rust validate fast path (default-on as of the
            # W90/W91 soak, 2026-04-22).
            #
            # Two env-flag modes:
            # - OUROBOROS_VALIDATE_CROSS_CHECK=1 → run BOTH Rust and Python,
            #   compare results, log mismatches, trust Python.  Soak window.
            # - OUROBOROS_DISABLE_RUST_VALIDATE=1 → force the Python
            #   validator (emergency opt-out; retained for diagnostics).
            # - otherwise (default) → run Rust only, fall back to Python
            #   on unexpected errors.  Steady state.
            #
            # Both Rust-using paths are gated on can_skip_scripts_for_block
            # (so below assumevalid checkpoint only); above the checkpoint,
            # Python's script verification path is kept regardless of flags.
            cross_check = os.environ.get("OUROBOROS_VALIDATE_CROSS_CHECK") == "1"
            route_only = (
                not cross_check
                and os.environ.get("OUROBOROS_DISABLE_RUST_VALIDATE") != "1"
            )
            rust_available = (
                _has_sync_module
                and hasattr(self.db, "validate_block_from_bytes")
            )
            network = (
                self.peer_manager.network
                if hasattr(self.peer_manager, "network")
                else "mainnet"
            )
            # Core's assumevalid conditions, not height alone (see
            # _assumevalid_skip).  ``assumed_valid`` is handed to the Python
            # validator too, so a Rust fallback keeps the same verdict.
            assumed_valid = False
            if not self.force_full_scripts:
                try:
                    assumed_valid, _av_reason = self._assumevalid_skip(
                        next_hash, new_height
                    )
                except Exception as _av_e:
                    assumed_valid, _av_reason = False, f"error: {_av_e}"
                self._note_assumevalid_decision(
                    new_height, assumed_valid, _av_reason
                )
            skip_scripts = bool(
                assumed_valid and (cross_check or route_only) and rust_available
            )
            # -assumevalid=0: never route to the Rust fast path (its interpreter
            # is decorative — it does not run scripts).  Forcing skip_scripts
            # False here keeps every block on the Python validator branch below,
            # where force_check_scripts=True actually invokes the script
            # interpreter per-input.
            #
            # Same forced-Python route for the FIRST block above an assumeUTXO
            # snapshot base: the Rust validator resolves the parent by reading
            # a full block BODY out of BLOCKS_CF (validate/block.rs:499-501)
            # and a snapshot load never writes one for the base, so it rejects
            # base+1 with "Previous block not found" — which this drain treats
            # as a transient ordering error and re-buffers, retrying forever
            # while the tip sits on the base.  Below the assumevalid cut (a
            # snapshot base under the last checkpoint) that is the ONLY route
            # the block ever takes, so the node can never leave the base.  The
            # Python validator rebuilds the header-only prev block from the
            # persisted base_blockheader.  Affects exactly one block per
            # snapshot load: base+1's body lands in BLOCKS_CF when it connects.
            if skip_scripts and rust_lacks_prev_body(
                self.db, self.validator, block.prev_blockhash
            ):
                logger.info(
                    "Height %d: parent is the assumeUTXO snapshot base (no "
                    "block body on disk) — routing to the Python validator; "
                    "the Rust validator cannot resolve a bodyless parent",
                    new_height,
                )
                skip_scripts = False

            async def _run_rust() -> tuple[bool, str]:
                try:
                    await asyncio.to_thread(
                        self.db.validate_block_from_bytes,
                        raw_payload,
                        new_height - 1,
                        True,
                        network,
                    )
                    return True, ""
                except ValueError as e:
                    return False, str(e)

            async def _run_python() -> tuple[bool, str]:
                try:
                    # Gate 6: a system fault (DB read error, MemoryError,
                    # thread exhaustion) is retried once; a second one comes
                    # back as an INTERNAL result, never a verdict.
                    return await retry_once_async(
                        lambda: asyncio.to_thread(
                            self.validator.validate_block,
                            block,
                            known_height=new_height,
                            force_check_scripts=self.force_full_scripts,
                            assumed_valid=assumed_valid,
                        ),
                        where=f"validate_block h={new_height}",
                    )
                except MissingAncestorHeaderError as e:
                    # Not a verdict: hold the block (see the dispatch below).
                    return False, _MISSING_ANCESTOR_PREFIX + str(e)
                except InternalValidationError as e:
                    return False, str(e)

            validated_via_rust = False
            # Tracks whether one of the branches below has already assigned a
            # (valid, error) verdict.  Without this, cross-check at a height
            # where the Rust path cannot engage (skip_scripts=False — the
            # permanent condition at tip) fell through BOTH gated branches and
            # then hit `if not valid:` with `valid` unbound (UnboundLocalError).
            # The old `not cross_check` fallback guard could never run the
            # Python validator in that case.  See OUROBOROS-RUST-TRACK-SPEC §M0.
            verdict_assigned = False
            if cross_check and rust_available and skip_scripts:
                try:
                    rust_result = await _run_rust()
                except Exception as e:
                    logger.warning(
                        f"Rust validate raised unexpectedly at height "
                        f"{new_height}: {e}; skipping cross-check for this block"
                    )
                    rust_result = None
                python_result = await _run_python()
                valid, error = python_result
                verdict_assigned = True
                if rust_result is not None:
                    # Match on the accept/reject boolean only. Rust and
                    # Python often reject invalid blocks for different
                    # diagnostic reasons (e.g. "Previous block hash
                    # mismatch" vs "Previous block not found") — that is
                    # not a consensus disagreement. The strict tuple-eq
                    # check flagged those as mismatches during initial
                    # soak, drowning out real (True, False) / (False,
                    # True) divergences.
                    matched = rust_result[0] == python_result[0]
                    _record_cross_check(
                        matched,
                        height=new_height,
                        rust_result=rust_result,
                        python_result=python_result,
                    )
                    if not matched:
                        logger.error(
                            f"B3 cross-check MISMATCH at height {new_height}: "
                            f"rust={rust_result} python={python_result}"
                        )
                        # B3 diagnostic: when Python rejected with
                        # "Input not found: <txid>:<vout>" but Rust accepted,
                        # re-probe the outpoint directly against the shared
                        # DB to determine whether the two sides actually see
                        # different UTXO state (a real Rust vs Python DB read
                        # divergence) or whether the asymmetry is in the
                        # intra-block view construction (one side finds it in
                        # `extras`/`intra_block_utxos`, the other doesn't).
                        # Also check whether the outpoint is created by an
                        # earlier tx in the same block — if so, the divergence
                        # is intra-block-view, not DB.
                        try:
                            perr = python_result[1] or ""
                            marker = "Input not found: "
                            if marker in perr:
                                # Extract failing tx index from the "Transaction N invalid:" prefix
                                failing_tx_idx: int | None = None
                                try:
                                    m = perr.split("Transaction ", 1)[1]
                                    failing_tx_idx = int(m.split(" ", 1)[0])
                                except Exception:
                                    pass
                                tail = perr[perr.rindex(marker) + len(marker):]
                                txhex, _, vout_s = tail.partition(":")
                                vout_s = vout_s.split(" ")[0].split(",")[0]
                                op_txid = bytes.fromhex(txhex.strip())
                                op_vout = int(vout_s.strip())
                                probe = self.db.get_utxo(op_txid, op_vout)
                                created_in_block: int | None = None
                                for ti, btx in enumerate(block.transactions):
                                    if btx.get_txid() == op_txid:
                                        if op_vout < len(btx.outputs):
                                            created_in_block = ti
                                        break
                                logger.error(
                                    f"B3 mismatch probe h={new_height} "
                                    f"outpoint={txhex}:{op_vout} "
                                    f"db_get_utxo={'HIT' if probe else 'MISS'} "
                                    f"created_by_block_tx_index={created_in_block} "
                                    f"n_block_tx={len(block.transactions)} "
                                    f"failing_tx_idx={failing_tx_idx}"
                                )
                                # Re-run Rust immediately on the same bytes.
                                # If Rust now rejects, this is timing/state-
                                # change (another block applied between the
                                # two cross-check calls). If Rust still
                                # accepts, the divergence is pure logic.
                                try:
                                    self.db.validate_block_from_bytes(
                                        raw_payload, new_height - 1, True, network
                                    )
                                    rust_reprobe = "ACCEPT"
                                except ValueError as e:
                                    rust_reprobe = f"REJECT:{str(e)[:80]}"
                                # Probe every input of the failing tx to see
                                # how many resolve via DB (not yet checking
                                # intra-block, since tx idx is known).
                                db_hits = db_misses = intra_hits = 0
                                if failing_tx_idx is not None and 0 <= failing_tx_idx < len(block.transactions):
                                    ftx = block.transactions[failing_tx_idx]
                                    intra: dict[tuple[bytes, int], int] = {}
                                    for ti in range(failing_tx_idx):
                                        ptx = block.transactions[ti]
                                        ptxid = ptx.get_txid()
                                        for vo in range(len(ptx.outputs)):
                                            intra[(ptxid, vo)] = ti
                                    for tin in ftx.inputs:
                                        u = self.db.get_utxo(tin.prev_txid, tin.prev_vout)
                                        if u is not None:
                                            db_hits += 1
                                        elif (tin.prev_txid, tin.prev_vout) in intra:
                                            intra_hits += 1
                                        else:
                                            db_misses += 1
                                logger.error(
                                    f"B3 mismatch probe2 h={new_height} "
                                    f"failing_tx={failing_tx_idx} "
                                    f"n_inputs={len(ftx.inputs) if failing_tx_idx is not None else '?'} "
                                    f"db_hits={db_hits} intra_hits={intra_hits} "
                                    f"db_misses={db_misses} rust_reprobe={rust_reprobe}"
                                )
                        except Exception as probe_err:
                            logger.debug(
                                f"B3 mismatch probe failed at "
                                f"h={new_height}: {probe_err}"
                            )
                    elif rust_result[1] != python_result[1]:
                        logger.debug(
                            f"B3 cross-check agree (different error text) "
                            f"at height {new_height}: "
                            f"rust={rust_result[1][:80]!r} "
                            f"python={python_result[1][:80]!r}"
                        )
            elif route_only and rust_available and skip_scripts:
                try:
                    valid, error = await _run_rust()
                    validated_via_rust = True
                    verdict_assigned = True
                except Exception as e:
                    logger.warning(
                        f"Rust validate_block_from_bytes raised "
                        f"unexpectedly at height {new_height}: {e}; "
                        f"falling back to Python validator"
                    )

            # Fall back to the Python validator whenever no branch above
            # produced a verdict: route_only when skip_scripts is False or Rust
            # raised, AND cross_check when the Rust path could not engage
            # (skip_scripts=False) so its Python-trusted branch never ran.
            if not verdict_assigned:
                valid, error = await _run_python()
            validate_ns = time.perf_counter_ns() - t_val
            # Normalize the Rust FFI reject prefix before the reject dispatch
            # below.  The Rust validate/connect path wraps every reject as
            # "validate: <msg>" (and deserialize failures as "deserialize:
            # <msg>"; ferrous-utils/sync/src/lib.rs:3413-3418), but the
            # dispatch matches Python-validator strings verbatim
            # (== "Previous block not found"; startswith(("Invalid merkle
            # root", "Invalid header"))).  Without stripping the prefix, a
            # Rust-routed "Previous block not found" would be perm-rejected +
            # peer-banned instead of re-buffered, and a Rust-routed mutated
            # block would miss the misbehaving() score.  Python-validator
            # errors never carry these prefixes, so this is a no-op for the
            # Python path.  See OUROBOROS-RUST-TRACK-SPEC §M0 item 2.
            if error:
                for _ffi_prefix in ("validate: ", "deserialize: "):
                    if error.startswith(_ffi_prefix):
                        error = error[len(_ffi_prefix):]
                        break
            if not valid and is_internal_error_text(error):
                # GATE 6: the node could not decide (a system fault recurred
                # after one retry).  Core FatalError -> AbortNode: never mark
                # the block failed, never punish its sender, never connect.
                # Keep the block buffered and halt.
                abort_node(f"block {next_hash.hex()[:16]}... h={new_height}: {error}")
                self._buffer_put(next_hash, (block, raw_payload))
                self._connecting_hashes.discard(next_hash)
                break
            if not valid and error and error.startswith(_MISSING_ANCESTOR_PREFIX):
                # FAIL CLOSED without a verdict: an ancestor header this check
                # needs is not held.  Re-buffer and stop — never perm-reject,
                # never score the peer (Core would simply have the header).
                _now = time.time()
                if _now - getattr(self, "_last_missing_ancestor_log", 0.0) > 30.0:
                    self._last_missing_ancestor_log = _now
                    logger.warning(
                        "block %s... at height %d HELD (not rejected): %s",
                        next_hash.hex()[:16], new_height,
                        error[len(_MISSING_ANCESTOR_PREFIX):],
                    )
                self._buffer_put(next_hash, (block, raw_payload))
                self._connecting_hashes.discard(next_hash)
                break
            if not valid:
                self._blk_validate_rejected += 1
                logger.warning(
                    f"✗ Invalid block at height {new_height}: {error}"
                )
                # "Previous block not found" is a transient ordering error —
                # the block data is good but the parent is not yet in the DB.
                # Put the block back in the buffer so the next drain attempt
                # can try again once the parent has been connected.
                # Any other validation error is a permanent failure: the block
                # bytes are bogus (sent by a misbehaving peer).  Drop it so
                # the timeout handler re-fetches from a different peer, and
                # add the hash to ``_perm_rejected_blocks`` so subsequent
                # redeliveries from any peer get dropped at handle_block
                # without a fresh deserialize / validate cycle.
                if error == "Previous block not found":
                    self._buffer_put(next_hash, (block, raw_payload))
                elif next_hash in self._compact_origin_hashes:
                    # These bytes came from BIP152 compact-block reconstruction,
                    # not a solicited full block.  A reconstruction can fail
                    # validation for a recoverable reason — a 6-byte short-id
                    # collision substituting the wrong mempool tx, or an
                    # incomplete/witness-stripped fill — none of which means the
                    # block itself is invalid.  Bitcoin Core treats a
                    # PartiallyDownloadedBlock / FillBlock failure as
                    # "reconstruction failed -> request the full block"
                    # (net_processing.cpp), NEVER as permanent block invalidity.
                    # Drop the bad reconstruction and let the head-of-window
                    # request loop re-fetch the FULL witness block
                    # (MSG_WITNESS_BLOCK); do NOT poison the hash and do NOT
                    # penalise the peer.  Poisoning here was the at-tip wedge:
                    # every later honest full-block delivery got dropped at
                    # handle_block's _perm_rejected gate and the tip froze until
                    # a restart cleared the in-memory set.
                    self._compact_origin_hashes.discard(next_hash)
                    if len(self._compact_failed_hashes) >= 256:
                        self._compact_failed_hashes.clear()
                    self._compact_failed_hashes.add(next_hash)
                    self._abandon_block_request(next_hash)
                    self._block_source_peer_addr.pop(next_hash, None)
                    logger.warning(
                        f"Compact-reconstructed block {next_hash.hex()[:16]}... "
                        f"failed validation ({error}); dropping + re-requesting "
                        f"full witness block (not perm-rejecting)"
                    )
                    self._connecting_hashes.discard(next_hash)
                    break
                else:
                    # Core BlockChecked -> MaybePunishNodeForBlock and
                    # InvalidBlockFound (net_processing.cpp / validation.cpp):
                    #   BLOCK_CONSENSUS (and an invalid header) -> mark the
                    #     block failed + descendants, punish the sender, and
                    #     drop it from the header queue so the competing
                    #     valid chain is queued and fetched instead.  Before
                    #     this the hash stayed in slot 0 of the queue: the
                    #     head-of-window re-requested it, every redelivery was
                    #     dropped as perm-rejected, the same-height competitor
                    #     was never queued, and the sender was never punished.
                    #   BLOCK_MUTATED -> punish and re-fetch, never mark: the
                    #     bytes do not match the header, so they say nothing
                    #     about the block the header names.
                    #   anything unclassified -> perm-rejected only (the
                    #     pre-existing behaviour), no punishment.
                    kind = (
                        "verdict" if error.startswith("Invalid header")
                        else classify_block_reject(error)
                    )
                    if kind == "verdict":
                        self._punish_block_source(next_hash, error)
                        self._invalid_block_found(next_hash, error)
                    elif kind == "mutated":
                        self._punish_block_source(next_hash, error)
                        self._abandon_block_request(next_hash)
                        logger.warning(
                            f"Mutated block {next_hash.hex()[:16]}... "
                            f"({error}); sender punished, NOT marked failed — "
                            f"will re-fetch"
                        )
                    else:
                        self._mark_perm_rejected(next_hash)
                    self._block_source_peer_addr.pop(next_hash, None)
                self._connecting_hashes.discard(next_hash)
                break

            # Clear peer-address tracking for successfully accepted block
            self._block_source_peer_addr.pop(next_hash, None)
            self._compact_origin_hashes.discard(next_hash)
            self._compact_failed_hashes.discard(next_hash)

            # Post-validation connect gate: re-check BLOCK_FAILED_* right
            # before mutating the chainstate (covers concurrent invalidateblock
            # or verdicts that arrived across the async validation thread, and
            # verifies the payload's own header hash + prev_blockhash).
            blk_prev = getattr(block, "prev_blockhash", None)
            payload_hash = (
                hashlib.sha256(hashlib.sha256(raw_payload[:80]).digest()).digest()
                if isinstance(raw_payload, (bytes, bytearray)) and len(raw_payload) >= 80
                else None
            )
            if (
                payload_hash is not None
                and payload_hash != next_hash
                and self.is_block_failed(payload_hash)
            ):
                logger.warning(
                    "Dropping mismatched failed payload %s... staged for %s...",
                    payload_hash.hex()[:16],
                    next_hash.hex()[:16],
                )
                self._connecting_hashes.discard(next_hash)
                break
            if self.is_block_failed(next_hash) or (
                isinstance(blk_prev, (bytes, bytearray))
                and self.is_block_failed(bytes(blk_prev))
            ):
                logger.warning(
                    "Refusing to connect block %s... at height %d: marked failed (duplicate-invalid)",
                    next_hash.hex()[:16],
                    new_height,
                )
                self._invalid_block_found(
                    next_hash,
                    "duplicate-invalid",
                    verdict=False,
                    prev=bytes(blk_prev)
                    if isinstance(blk_prev, (bytes, bytearray))
                    else None,
                )
                self._connecting_hashes.discard(next_hash)
                break

            # Connect block
            t_con = time.perf_counter_ns()
            try:
                if hasattr(self.db, 'connect_block_from_bytes'):
                    # A failed WriteBatch commits nothing: retry once, then
                    # halt (Core: a failed flush/write is FatalError).
                    await retry_once_async(
                        lambda: asyncio.to_thread(
                            self.db.connect_block_from_bytes,
                            raw_payload, new_height, network,
                        ),
                        where=f"connect_block_from_bytes h={new_height}",
                    )
                else:
                    await asyncio.to_thread(self.validator.apply_block, block)
            except InternalValidationError as e:
                self._blk_connect_failed += 1
                abort_node(f"connect h={new_height}: {e}", e)
                self._buffer_put(next_hash, (block, raw_payload))
                self._connecting_hashes.discard(next_hash)
                break
            except Exception as e:
                self._blk_connect_failed += 1
                logger.error(f"Failed to connect block at height {new_height}: {e}")
                # DB connect failure is also transient (e.g. chain-tip mismatch
                # due to a concurrent update).  Put the block back so we retry.
                self._buffer_put(next_hash, (block, raw_payload))
                self._connecting_hashes.discard(next_hash)
                break
            connect_ns = time.perf_counter_ns() - t_con

            # M0 flush/commit attribution — the connect above is the durable
            # RocksDB commit boundary for this block.
            self._flush_record_commit(new_height, connect_ns)

            self._w76_record_phases(deserialize_ns, validate_ns, connect_ns)
            self._w90_record_validate(
                validate_ns=validate_ns,
                via_rust=validated_via_rust,
                skip_scripts=skip_scripts,
                tx_count=len(block.transactions) if block is not None else 0,
                height=new_height,
            )
            self._w91_record_connect(deserialize_ns, validate_ns, connect_ns)

            connected += 1
            current_height = new_height
            self._note_received_block(next_hash)
            # Advance the header queue NOW, before any subsequent await
            # (block_filter_index / sleep(0) / ...).  Pre-fix the connected
            # header stayed at slot 0 until a bulk slice at the end of the
            # drain; every yield between connect and that slice let
            # _prune_validated_headers see slot0.prev != new tip and drop
            # the whole queue (630 slot-misaligns on 481807→515000).
            if self._validated_headers and self._validated_headers[0][0] == next_hash:
                self._validated_headers = self._validated_headers[1:]
            self._connecting_hashes.discard(next_hash)
            self._blk_connected += 1
            self._last_tip_advance = time.time()

            self._w77_record_connect(next_hash, self._last_tip_advance)

            # Feed fee estimator
            if self.fee_estimator is not None:
                try:
                    self.fee_estimator.process_block(block, new_height, self.mempool)
                except Exception:
                    pass

            # BIP 157/158 — index the basic filter for this block once it
            # is canonically connected.  Off-thread because filter
            # construction touches the DB (prevout lookups) and is tens of
            # ms per block; we don't want to gate the connect loop on it.
            # Errors here are non-fatal: an index fault must never stall
            # IBD.  TODO(BIP157): batch-flush the underlying file writes
            # rather than open(...wb) per block; reorg-aware rollback.
            if self.block_filter_index is not None:
                try:
                    await asyncio.to_thread(
                        self.block_filter_index.add_block,
                        block,
                        new_height,
                        self.db,
                    )
                except Exception as e:
                    logger.warning(
                        f"block_filter_index.add_block failed at "
                        f"height {new_height}: {e}"
                    )

            # -coinstatsindex — update the per-height UTXO MuHash3072
            # commitment for this canonically-connected block.  Off-thread
            # (modular-exp per coin is non-trivial) and non-fatal: an index
            # fault must never stall IBD.  Same primary connect path Core's
            # CoinStatsIndex::CustomAppend runs on via BlockConnected.  The
            # spent-prevout removal reads the SPENT_CF undo record written by
            # the Rust connect above, so it MUST run after the chainstate
            # connect (it does — connect happened earlier in this loop body).
            if self.coinstats_index is not None:
                try:
                    await asyncio.to_thread(
                        self.coinstats_index.add_block,
                        block,
                        new_height,
                        self.db,
                    )
                except Exception as e:
                    logger.warning(
                        f"coinstats_index.add_block failed at "
                        f"height {new_height}: {e}"
                    )

            # -txospenderindex — record (spent outpoint -> spending tx) for
            # every non-coinbase input of this canonically-connected block.
            # Off-thread + non-fatal (an index fault must never stall IBD).
            # Same primary connect path Core's TxoSpenderIndex::CustomAppend
            # runs on via BlockConnected.
            if self.txospender_index is not None:
                try:
                    await asyncio.to_thread(
                        self.txospender_index.add_block,
                        block,
                        new_height,
                        self.db,
                    )
                except Exception as e:
                    logger.warning(
                        f"txospender_index.add_block failed at "
                        f"height {new_height}: {e}"
                    )

            # Wallet block-connect (Core CWallet::blockConnected ->
            # AddToWalletIfInvolvingMe). Off-thread because the scan walks
            # every tx/output. Errors are non-fatal: a wallet fault must never
            # stall IBD — the wallet can always be rebuilt via rescanblockchain.
            if self.wallet_notifier is not None:
                try:
                    await asyncio.to_thread(
                        self.wallet_notifier.notify_block_connected,
                        block,
                        new_height,
                    )
                except Exception as e:
                    logger.warning(
                        f"wallet notify_block_connected failed at "
                        f"height {new_height}: {e}"
                    )

            # Remove confirmed txs from mempool off the event loop so
            # acquiring mempool._lock never stalls P2P/RPC dispatch, while
            # running BEFORE _tip_notifier.notify() to preserve Core's
            # ConnectTip -> removeForBlock -> NotifyBlockTip consistency order.
            if self.mempool is not None:
                await asyncio.to_thread(self.mempool.remove_block_transactions, block)

            # Prune confirmed txs from per-peer trickle queues so low-fee
            # entries held below a peer's feefilter cannot linger post-confirm.
            if hasattr(self.peer_manager, "remove_confirmed_txs"):
                try:
                    confirmed_txids = [
                        tx.get_txid() for tx in block.transactions
                        if not getattr(tx, "is_coinbase", False)
                    ]
                    if confirmed_txids:
                        self.peer_manager.remove_confirmed_txs(confirmed_txids)
                except Exception:
                    pass

            if self._zmq_publisher:
                self._zmq_publisher.notify_block(block)

            # Wake the wait-family RPCs on this tip advance (Core
            # KernelNotifications blockTip / WaitTipChanged).  Best-effort: a
            # notifier fault must never stall IBD.
            if self._tip_notifier is not None:
                try:
                    self._tip_notifier.notify()
                except Exception:
                    pass

            # Block relay: announce the new tip to peers (cmpctblock / headers
            # / inv per peer preference). Core: UpdatedBlockTip ->
            # SendMessages, skipped during IBD. _announce_block used to be
            # reached only from the orphan-resolution path, so ouroboros
            # connected P2P blocks here but never relayed them: two Core peers
            # linked only through ouroboros never converged (regtest relay
            # test 2026-09-26). Best-effort: an announce fault must never
            # stall block connection.
            #
            # NOT awaited here: this loop runs under _drain_lock, and every
            # other drain call returns 0 while the lock is held.  On mainnet
            # 2026-10-05 the announce of 969990 parked on one peer's socket
            # (writer.drain() on a peer that stopped reading), so the lock was
            # never released: blocks kept being buffered but nothing connected
            # for 45 min, and W75-RECOVER's map reset could not help because
            # the wedge was the lock-holding coroutine itself.  Core announces
            # from SendMessages, per peer, decoupled from ActivateBestChain.
            if should_announce_tip(block.timestamp, time.time()):
                self._schedule_announce(block, next_hash, new_height)

            # Log progress every 1000 blocks
            if new_height % 1000 == 0 or connected == 1:
                logger.info(
                    f"✓ Block {new_height} connected "
                    f"(buffer={len(self._ibd_block_buffer)}, "
                    f"in-flight={len(self.requested_blocks)})"
                )

            # Yield to the event loop after each block so that RPC handlers,
            # peer message processing, and other coroutines are not starved
            # during IBD.  Without this, the while loop holds the event loop
            # for the entire drain (potentially hundreds of blocks), causing
            # multi-second RPC latency spikes.
            await asyncio.sleep(0)
            # Between blocks: let a waiting chainstate writer (submitblock,
            # invalidateblock, ...) run; the next iteration re-reads the tip.
            _held = getattr(self, "_held_chain_lock", None)
            if _held is not None:
                await _held.yield_if_contended()

        # Connected headers are popped at the connect point above, before
        # any yield, so the queue stays tip-anchored across awaits.  A
        # bulk slice here would be too late: the 481807→515000 run dropped
        # the queue 630 times on that race.

        # W91: record drain exit.  No-progress drains (connected==0)
        # are counted separately — they indicate the drain woke up but
        # the next-expected block wasn't buffered.  Exit timestamp
        # feeds into the next drain's idle measurement.
        if connected == 0:
            self._w91_drain_noprogress += 1
        self._w91_last_drain_exit_perf_ns = time.perf_counter_ns()

        return connected

    def _header_to_block_hash(self, header) -> bytes:
        header_bytes = header.serialize()
        block_hash_raw = hashlib.sha256(hashlib.sha256(header_bytes).digest()).digest()
        return block_hash_raw  # internal byte order — matches DB and wire

    @staticmethod
    def _bits_to_target(bits: int) -> int:
        """Decode Bitcoin's compact 'bits' representation into a 256-bit target.

        Mirrors ``ouroboros.validation._bits_to_target`` (and Core's
        ``arith_uint256::SetCompact``) — duplicated here to keep
        ``handle_headers`` import-free of the heavyweight validator
        module on the hot header-receive path.
        """
        mantissa = bits & 0x007FFFFF
        exponent = (bits >> 24) & 0xFF
        if mantissa == 0:
            return 0
        if exponent <= 3:
            return mantissa >> (8 * (3 - exponent))
        return mantissa << (8 * (exponent - 3))

    @classmethod
    def _header_pow_hash(cls, header, pow_limit: int | None = None) -> bytes | None:
        """Return the header's block hash iff it meets CheckProofOfWork.

        Core ``DeriveTarget`` / ``CheckProofOfWorkImpl`` (pow.cpp:146-170):
        decode nBits; reject negative, overflow, zero, or (when
        ``pow_limit`` is given) target > powLimit; then hash <= target.

        ``_header_meets_pow`` used to hash the header and throw the digest
        away, so every presync header was serialized and double-SHA256'd
        TWICE — once here and once in ``_header_to_block_hash`` for the
        linkage.  Both callers want the same 32 bytes, so compute them once
        and hand them back.  Microbenchmark: 1.501 us (_header_meets_pow) +
        1.114 us (_header_to_block_hash) per header.  End to end over an
        identical 3,998,000-header presync walk, node CPU went from 21.21 s
        to 14.73 s -- 5.31 -> 3.68 us/header, 30.6% off the hot path.
        """
        try:
            target, is_negative, is_overflow = _bits_to_target_checked(
                int(header.bits)
            )
            if is_negative or is_overflow or target <= 0:
                return None
            if pow_limit is not None and target > pow_limit:
                return None
            block_hash = hashlib.sha256(
                hashlib.sha256(header.serialize()).digest()
            ).digest()
            if int.from_bytes(block_hash, "little") > target:
                return None
            return block_hash
        except Exception:
            # Malformed bits or serialization -> treat as failed PoW.
            return None

    @classmethod
    def _header_meets_pow(cls, header, pow_limit: int | None = None) -> bool:
        """Return True iff the header passes CheckProofOfWork.

        Without ``pow_limit`` this is hash<=claimed-target plus the
        negative/overflow/zero decode rejects.  With ``pow_limit`` it is
        full Core ``DeriveTarget`` (pow.cpp:155): target > powLimit is
        "high-hash", not "bad-diffbits".

        Ref: bitcoin/src/pow.cpp ``CheckProofOfWork``;
        CORE-PARITY-AUDIT/_header-sync-dos-cross-impl-audit-2026-05-06-part2.md
        RED finding #1.
        """
        return cls._header_pow_hash(header, pow_limit=pow_limit) is not None

    def _header_pow_limit(self) -> int:
        """powLimit for the header-sync CheckProofOfWork gate.

        ``_header_pow_limit_override`` is a test-only ceiling so suites
        that mine in-process at nBits above mainnet powLimit can isolate
        ContextualCheckBlockHeader (bad-diffbits) from CheckBlockHeader
        (high-hash).  Production never sets it.
        """
        override = getattr(self, "_header_pow_limit_override", None)
        if override is not None:
            return int(override)
        network = getattr(self.peer_manager, "network", "mainnet") or "mainnet"
        return _get_pow_limit(network)

    def _resolve_active_height(self, block_hash: bytes) -> int | None:
        """Return the active-chain height of ``block_hash``, or ``None`` if it
        is not on the active best chain.

        Mirrors the resolution tiering in rpc._resolve_parent_height (active
        tip → Rust ``find_height_of_hash`` → Python backwards-walk on
        ``get_block_hash_by_height``) but consults ONLY the active chain — the
        fork store is checked separately by the caller.  Used to (a) test
        whether a fork header's prev anchors to a known active-chain block and
        (b) compute the fork-point height for the strictly-heavier compare.
        """
        try:
            tip_hash, tip_height = self.db.get_best_block()
        except Exception:
            tip_hash, tip_height = None, None
        if tip_hash is not None and block_hash == tip_hash:
            return tip_height
        if tip_height is None:
            return None
        # Memo (positive AND negative results), valid while the tip hash is
        # unchanged.  The fork case is by definition the negative case (fork
        # headers are not on the active chain), so caching misses is what
        # kills the per-tick re-scan spin.
        if self._active_height_cache_tip != tip_hash:
            self._active_height_cache.clear()
            self._active_height_cache_tip = tip_hash
        elif block_hash in self._active_height_cache:
            return self._active_height_cache[block_hash]
        result: int | None = None
        if hasattr(self.db, "find_height_of_hash"):
            try:
                h = self.db.find_height_of_hash(block_hash, tip_height)
                if h is not None:
                    result = h
            except Exception:
                pass
        if result is None and hasattr(self.db, "get_block_hash_by_height"):
            # Bounded backwards scan: every caller of this helper is on the
            # fork path (_fork_anchor_known / _fork_tip_height /
            # _fork_tip_chainwork / _fork_bridge_chain), and the reorg
            # machinery refuses any fork point deeper than MAX_REORG_DEPTH
            # below the tip — so an anchor below that window is useless even
            # if found.  The previous unbounded range(tip_height, -1, -1)
            # walked ~905k synchronous DB reads per MISS on mainnet, on the
            # event loop, which was the CPU-spin / RPC-starvation root cause.
            floor = max(0, tip_height - (MAX_REORG_DEPTH + 1))
            for h in range(tip_height, floor - 1, -1):
                try:
                    candidate = self.db.get_block_hash_by_height(h)
                except Exception:
                    candidate = None
                if candidate is not None and bytes(candidate) == block_hash:
                    result = h
                    break
        # Bound the memo (keys are fork-walk cursor hashes; the fork store is
        # capped at _fork_headers_max, so this should never trip in practice).
        if len(self._active_height_cache) >= self._active_height_cache_max:
            self._active_height_cache.clear()
        self._active_height_cache[block_hash] = result
        return result

    def _fork_anchor_known(self, prev_hash: bytes) -> bool:
        """True iff ``prev_hash`` is a block we already know — on the active
        best chain OR already stored in the fork header store.

        This is the gate that separates a genuine COMPETING FORK (admit into
        ``_fork_headers``) from a genuinely-unconnecting header (truly-unknown
        prev → DoS counter + getheaders + break, unchanged).
        """
        if prev_hash is None:
            return False
        if prev_hash in self._fork_headers:
            return True
        return self._resolve_active_height(prev_hash) is not None

    # =====================================================================
    # bad-diffbits at header time (Core validation.cpp:4088-4089, the FIRST
    # check in ContextualCheckBlockHeader)
    # =====================================================================

    def _header_ancestor_provider(
        self,
        start_hash: bytes,
        start_height: int,
        db_tip_hash: bytes | None,
        db_tip_height: int | None,
        queue_index: dict,
        batch_headers: dict,
    ):
        """Build ``ancestor_at(height) -> _HdrInfo | None`` for the ancestry of
        the block at ``start_hash`` / ``start_height``.

        This is Core's ``pindexLast->GetAncestor(nHeight)`` (pow.cpp:45, :73)
        — height-addressed WITHIN a pointer-proven ancestry.

        WHY NOT ``db.get_block_hash_by_height``?  POISON-IMMUNITY.  The header
        path validates headers that sit ABOVE our validated tip, and the
        height->hash index (a) does not contain them at all and (b) describes
        OUR active chain, which is a different chain from the candidate being
        validated whenever a fork is in play.  Resolving a candidate header's
        retarget ancestors through that index INVERTS the check: at a
        boundary it hands back some unrelated block's timestamp/bits, so the
        honest header's correct nBits mismatches and is rejected while an
        attacker who picks nBits to match the *poisoned* answer is accepted.
        camlcoin shipped exactly that inversion this week.

        Resolution order — pointers only:
          1. headers seen earlier in the batch currently being processed;
          2. ``_validated_headers`` — linear and tip-anchored, so slot i is
             height ``db_tip_height + 1 + i``; indexed POSITIONALLY, never by
             a height index;
          3. if the cursor IS the active tip at the walk's height, stop and
             treat that as the active-chain anchor — do NOT walk
             ``_fork_headers`` / ``_batch_headers`` from there.  A 2000-header
             P2P re-send of the tip (MAX_HEADERS) cannot contain the
             period-first (always 2016 back); walking it and then asking
             ``_resolve_active_height`` (288-block floor) is how a connected
             retarget ancestor became ``missing-period-first`` at 284,256;
          4. ``_fork_headers`` / ``_fork_header_prev`` — walk the stored prev
             edges (the same walk ``_fork_tip_height`` does);
          5. once the pointer walk reaches a hash that the height index
             agrees is the active-chain block at the walk's height (or that
             ``_resolve_active_height`` places on the active best chain),
             that hash's ancestry IS the active chain by definition, so
             BELOW that anchor ``db.get_block_by_height(h)`` is legitimate.

        Returns ``None`` for any height it cannot reach.  It never substitutes
        an active-chain block for an unproven ancestor.

        The walk is INCREMENTAL and memoized: mainnet non-boundary headers
        never call the provider at all (expected == prev.bits, zero lookups),
        a boundary costs one hop into the queue/anchor, and the testnet
        min-difficulty walk-back descends only as far as it actually needs.
        """
        chain: dict[int, _HdrInfo] = {}
        memo: dict[int, _HdrInfo | None] = {}
        # Mutable walk state (closure-shared; no `nonlocal` gymnastics).
        st = {
            "cursor": start_hash,
            "height": start_height,
            "steps": 0,
            "exhausted": False,
            "anchor_height": None,   # active-chain anchor (index legit below)
            "anchor_hash": None,     # that anchor's hash (pointer-proven)
            "queue_base": None,      # positional queue base height
        }
        # A retarget boundary reaches back exactly 2016; the min-difficulty
        # walk-back terminates at the previous boundary.  Give it one interval
        # plus the fork-store depth and refuse to walk further.
        max_walk = DIFFICULTY_ADJUSTMENT_INTERVAL + MAX_REORG_DEPTH + 8

        def _header_for(h: bytes):
            hdr = batch_headers.get(h)
            if hdr is not None:
                return hdr
            return self._fork_headers.get(h)

        def _extend(target_height: int) -> None:
            """Descend the pointer chain until ``target_height`` is recorded,
            an active-chain anchor is found, or we run out."""
            while (
                not st["exhausted"]
                and st["anchor_height"] is None
                and st["queue_base"] is None
                and st["height"] >= target_height
                and st["height"] >= 0
                and st["steps"] <= max_walk
            ):
                cursor = st["cursor"]
                h = st["height"]
                # (2) tip-anchored validated queue: slot i == db_tip+1+i.
                slot = queue_index.get(cursor)
                if slot is not None and db_tip_height is not None:
                    if db_tip_height + 1 + slot != h:
                        # Our height derivation disagrees with the queue's own
                        # positional height — the queue is stale.  Refuse.
                        st["exhausted"] = True
                        return
                    st["queue_base"] = db_tip_height
                    st["anchor_height"] = db_tip_height
                    st["anchor_hash"] = db_tip_hash
                    return
                # (3) Cursor is the active tip at the height the walk claims.
                # Core's GetAncestor from pindexLast on the best chain does
                # not detour through a re-sent header batch / fork store:
                # the ancestry BELOW the tip is the active chain.  Checking
                # this BEFORE ``_header_for`` is load-bearing — the fork
                # store and the current batch both commonly contain the tip
                # hash after a 2000-header re-send, and walking them cannot
                # reach a period-first 2016 back (MAX_HEADERS is 2000).
                if (
                    db_tip_hash is not None
                    and db_tip_height is not None
                    and cursor == db_tip_hash
                    and h == db_tip_height
                ):
                    st["anchor_height"] = db_tip_height
                    st["anchor_hash"] = db_tip_hash
                    return
                # (1)/(4) headers we hold: batch member or fork-store member.
                hdr = _header_for(cursor)
                if hdr is None:
                    break
                chain[h] = _HdrInfo(
                    h, int(hdr.bits), int(hdr.timestamp),
                    getattr(hdr, "prev_blockhash", None),
                )
                nxt = getattr(hdr, "prev_blockhash", None)
                if nxt is None:
                    st["exhausted"] = True
                    return
                st["cursor"] = bytes(nxt)
                st["height"] = h - 1
                st["steps"] += 1
            if st["anchor_height"] is not None or st["queue_base"] is not None:
                return
            if st["steps"] > max_walk or st["height"] < 0:
                st["exhausted"] = True
                return
            if st["height"] < target_height:
                return  # target already recorded in `chain`
            # (5) The walk left the headers we hold.  If the cursor is on the
            # active best chain AT the height our walk says it is, the walk is
            # pointer-proven down to the active chain and height-addressed
            # reads below it are Core's GetAncestor.  The height cross-check
            # is what makes this safe: a hash that resolves to a DIFFERENT
            # height means our derivation is wrong, so we refuse rather than
            # answer with a block from the wrong height.
            #
            # Prefer the O(1) height-index agreement check over
            # ``_resolve_active_height``: that helper only scans
            # MAX_REORG_DEPTH (288) blocks, which is the right bound for
            # fork-anchor detection but not for a retarget ancestor 2016
            # back.  ``get_block_hash_by_height(h) == cursor`` is Core's
            # proof that this hash is the active-chain block at h, at any
            # depth, and it cannot invert — a poisoned index row at h
            # would be a different hash and would not match the pointer.
            cursor = st["cursor"]
            anchor_h = None
            if db_tip_hash is not None and cursor == db_tip_hash:
                anchor_h = db_tip_height
            elif hasattr(self.db, "get_block_hash_by_height"):
                try:
                    candidate = self.db.get_block_hash_by_height(st["height"])
                except Exception:
                    candidate = None
                if candidate is not None and bytes(candidate) == cursor:
                    anchor_h = st["height"]
            if anchor_h is None:
                maybe = self._resolve_active_height(cursor)
                if maybe is not None:
                    anchor_h = maybe
            if anchor_h is not None and anchor_h == st["height"]:
                st["anchor_height"] = anchor_h
                st["anchor_hash"] = cursor
            else:
                st["exhausted"] = True

        def _blk_to_info(target_height: int, blk):
            """Coerce a Block-like into an _HdrInfo, or None if it is not
            usable (a stub / mock whose bits are not integral)."""
            if blk is None:
                return None
            try:
                return _HdrInfo(
                    target_height, int(blk.bits), int(blk.timestamp),
                    getattr(blk, "prev_blockhash", None),
                )
            except (TypeError, ValueError, AttributeError):
                return None

        def ancestor_at(target_height: int):
            if target_height < 0 or target_height > start_height:
                return None
            if target_height in memo:
                return memo[target_height]
            _extend(target_height)
            info = chain.get(target_height)
            if info is None:
                qb = st["queue_base"]
                if qb is not None and target_height > qb:
                    slot = target_height - qb - 1
                    if 0 <= slot < len(self._validated_headers):
                        hdr = self._validated_headers[slot][1]
                        info = _HdrInfo(
                            target_height, int(hdr.bits), int(hdr.timestamp),
                            getattr(hdr, "prev_blockhash", None),
                        )
            if info is None:
                anchor_h = st["anchor_height"]
                if anchor_h is not None and target_height <= anchor_h:
                    # BELOW a pointer-proven active-chain anchor the height
                    # index describes this very ancestry — Core's
                    # pindexLast->GetAncestor(h).
                    try:
                        info = _blk_to_info(
                            target_height,
                            self.db.get_block_by_height(target_height),
                        )
                    except Exception:
                        info = None
                    if info is None:
                        # Pruned body: the block index still holds the
                        # header (Core reads CBlockIndex, never the body).
                        # Without this a pruned node answered None for the
                        # retarget period's first block, 2015 below the tip,
                        # and rejected every valid retarget header as
                        # bad-diffbits, banning the peer that sent it.
                        info = self._index_header_info(target_height)
                    if info is None and target_height == anchor_h:
                        # The anchor's own hash is known by pointer, so a
                        # by-hash read is still pointer-addressed.
                        anchor_hash = st["anchor_hash"]
                        if anchor_hash is not None:
                            try:
                                info = _blk_to_info(
                                    target_height,
                                    self.db.get_block(anchor_hash),
                                )
                            except Exception:
                                info = None
                            if info is None:
                                # assumeUTXO base: the BODY is absent but the
                                # loader persisted the 80-byte header.  Same
                                # gap _synthesize_snapshot_prev_block exists
                                # for on the block-connect path.
                                try:
                                    info = _blk_to_info(
                                        target_height,
                                        self.validator._synthesize_snapshot_prev_block(
                                            anchor_hash
                                        ),
                                    )
                                except Exception:
                                    info = None
                            if (
                                info is None
                                and db_tip_hash is not None
                                and anchor_hash == db_tip_hash
                            ):
                                # Last resort for the ACTIVE TIP only.  The DB
                                # caches the tip's own header fields
                                # (database.py:386 `_tip_bits`/`_tip_timestamp`,
                                # updated on every connect).  This is still
                                # pointer-addressed — it describes exactly the
                                # block whose hash we walked to, not "whatever
                                # is at height N" — so it does not reopen the
                                # poisoning hole.  It exists so an assumeUTXO
                                # datadir with no readable base body cannot
                                # stall header admission outright.
                                _tb = getattr(self.db, "_tip_bits", None)
                                _tt = getattr(self.db, "_tip_timestamp", None)
                                if _tb and _tt:
                                    info = _HdrInfo(
                                        target_height, int(_tb), int(_tt), None
                                    )
            memo[target_height] = info
            return info

        return ancestor_at

    def _index_header_info(self, height: int):
        """``_HdrInfo`` for the active-chain block at *height* from the block
        index (the header survives a pruned body), or None.  The header is
        hash-checked against the height index's hash by
        ``get_index_header_bytes``."""
        try:
            block_hash = self.db.get_block_hash_by_height(height)
            if not isinstance(block_hash, (bytes, bytearray)) or len(block_hash) != 32:
                return None
            raw = self.db.get_index_header_bytes(bytes(block_hash))
        except Exception:
            return None
        if not isinstance(raw, (bytes, bytearray)) or len(raw) != 80:
            return None
        return _HdrInfo(
            height,
            int.from_bytes(raw[72:76], "little"),
            int.from_bytes(raw[68:72], "little"),
            bytes(raw[4:36]),
        )

    def _snapshot_base_height(self) -> int:
        """Height of the assumeUTXO snapshot this datadir was bootstrapped
        from, or -1 when it was not.

        This bounds the ONLY condition under which an unresolvable retarget
        ancestor is allowed to fall back instead of hard-rejecting: below a
        snapshot base the blocks genuinely do not exist (the same gap that
        forces ``_synthesize_snapshot_prev_block`` and
        ``_snapshot_base_mtp_fallback``).  It is a fixed property of our own
        storage — a peer cannot induce it — which is what makes the fallback
        narrow rather than attacker-steerable.
        """
        cached = getattr(self, "_snapshot_base_height_cache", None)
        if cached is not None:
            return cached
        base = -1
        try:
            from ouroboros.snapshot import (
                SnapshotManager,
                get_assumeutxo_by_hash,
            )
            network = getattr(self.peer_manager, "network", "mainnet")
            # Prefer the SnapshotManager the node already wired into the
            # validator (same object `_synthesize_snapshot_prev_block` uses);
            # only construct one as a fallback, from the DB's real data dir
            # (`BlockchainDatabase._data_dir`, database.py:378).
            sm = getattr(self.validator, "snapshot_manager", None)
            if sm is None:
                data_dir = (
                    getattr(self.db, "_data_dir", None)
                    or getattr(self.db, "data_dir", None)
                )
                if data_dir is None:
                    raise RuntimeError("no data dir to probe for a snapshot")
                sm = SnapshotManager(self.db, network, str(data_dir))
            base_hash = sm.read_snapshot_base_blockhash()
            if base_hash:
                entry = get_assumeutxo_by_hash(network, bytes(base_hash))
                if entry is not None:
                    base = int(entry.height)
        except Exception as _e:  # pragma: no cover - defensive
            logger.debug("snapshot base height probe failed: %s", _e)
        self._snapshot_base_height_cache = base
        return base

    def _diffbits_validator(self):
        """The ONE retarget engine (``BlockValidator._get_expected_bits``),
        bound for header-time use.

        Constraint 5: do not reimplement the retarget math.  When the node was
        constructed without a REAL validator (None, or a stub/mock in a test
        fixture) a bare ``BlockValidator`` shell is used instead — it needs
        only ``network``, plus ``db`` for the default ancestor resolver, which
        the header path always overrides with the pointer-based provider.

        The ``isinstance`` test is deliberate rather than ``hasattr``: a
        ``MagicMock`` answers ``hasattr`` for everything and would return a
        Mock from ``_get_expected_bits``, which then fails to unpack and turns
        every header into a fail-closed reject.  The rule must be evaluated by
        the real engine or by nothing.
        """
        cached = getattr(self, "_diffbits_validator_cache", None)
        if cached is not None:
            return cached
        v = self.validator
        if not isinstance(v, BlockValidator):
            v = BlockValidator.__new__(BlockValidator)
            v.network = getattr(self.peer_manager, "network", "mainnet")
            v.db = self.db
        self._diffbits_validator_cache = v
        return v

    def _check_header_diffbits(
        self,
        header,
        height: int,
        parent_info,
        ancestor_at,
    ) -> tuple[bool, str, int | None]:
        """Core ContextualCheckBlockHeader's FIRST gate, at header-admission
        time — ``block.nBits != GetNextWorkRequired(pindexPrev, ...)`` ->
        ``bad-diffbits`` (validation.cpp:4088-4089).

        This is NOT the hash-vs-declared-target check.  ``_header_meets_pow``
        already does that one (Core's CheckBlockHeader -> "high-hash",
        validation.cpp:3832); it proves only that the miner did the work its
        OWN nBits claims, which for a difficulty-1 claim is ~nothing.  The
        gate here is nBits-vs-REQUIRED.

        Returns ``(ok, reason, expected_bits)``.
        """
        try:
            expected_bits, status = self._diffbits_validator()._get_expected_bits(
                height, parent_info, header, ancestor_at=ancestor_at
            )
        except Exception as _e:
            # Fail CLOSED.  This is reached when the parent itself could not be
            # resolved on a network whose rule needs it (every network except
            # regtest, which short-circuits to powLimit before touching the
            # parent).  "I could not evaluate the rule" must never mean "admit".
            logger.warning(
                "bad-diffbits check errored at height %d: %s — rejecting "
                "(fail-closed)", height, _e,
            )
            return False, "diffbits-check-error", None

        if status == DIFFBITS_OK:
            if int(header.bits) != int(expected_bits):
                return False, "bad-diffbits", expected_bits
            return True, "ok", expected_bits

        # --- unresolvable ancestor -------------------------------------
        # FAIL-OPEN IS THE BUG.  The only legitimate cause on a healthy node
        # is the assumeUTXO gap: for roughly the first 2016 blocks above a
        # snapshot base, the height-2016 boundary ancestor genuinely does not
        # exist on disk.  Bound the fallback to exactly that; ANY other cause
        # is a hard reject.
        if parent_info is None:
            return False, f"bad-diffbits-no-parent({status})", None
        snap_base = self._snapshot_base_height()
        first_height = height - DIFFICULTY_ADJUSTMENT_INTERVAL
        if snap_base < 0 or first_height > snap_base:
            return False, f"bad-diffbits-unresolved({status})", None

        prev_bits = int(getattr(parent_info, "bits", 0) or 0)
        network = getattr(self.peer_manager, "network", "mainnet")
        if not diffbits_unresolved_fallback_ok(
            network, height, prev_bits, int(header.bits)
        ):
            return False, f"bad-diffbits-fallback({status})", None

        self._headers_diffbits_unresolved += 1
        _now = time.time()
        if _now - getattr(self, "_last_diffbits_unresolved_log", 0.0) > 60.0:
            self._last_diffbits_unresolved_log = _now
            logger.warning(
                "bad-diffbits ancestors unresolvable at height %d (%s, "
                "first_height=%d <= snapshot_base=%d) — accepted on the "
                "narrow snapshot fallback (bits=%#010x prev=%#010x); "
                "unresolved total=%d",
                height, status, first_height, snap_base,
                int(header.bits), prev_bits,
                self._headers_diffbits_unresolved,
            )
        return True, "unresolved-fallback", None

    def _is_ibd_wanted(self, block_hash: bytes) -> bool:
        """True if ``block_hash`` belongs to the active-chain IBD path.

        Used to keep locator-replayed headers/bodies out of the fork store
        so H1 does not re-request a block the drain already owns.
        """
        if block_hash in self._connecting_hashes:
            return True
        if any(h == block_hash for h, _ in self._validated_headers):
            return True
        return isinstance(self._resolve_active_height(block_hash), int)

    def _store_fork_header(self, block_hash: bytes, header, prev_hash: bytes) -> None:
        """Record a competing-fork header (and its prev edge) in the bounded
        fork store.  Does NOT touch ``_validated_headers`` (that queue stays
        linear + tip-anchored).  Idempotent on the hash.
        """
        if block_hash in self._fork_headers:
            return
        # Core AcceptBlockHeader: a failed header, or one whose parent is
        # failed (BLOCK_INVALID_PREV), never enters the block index.
        if self.is_block_failed(block_hash) or self.is_block_failed(bytes(prev_hash)):
            self._mark_block_failed(block_hash, prev_hash)
            return
        # A locator replay of an already-connected (or IBD-queued) header is
        # not a competing fork.  Storing those as forks made handle_block
        # consume their re-delivered bodies as fork bodies, which is the
        # other half of the 481807→515000 re-request/fork loop.
        if self._is_ibd_wanted(block_hash):
            return
        self._fork_headers[block_hash] = header
        self._fork_header_prev[block_hash] = prev_hash
        self._fork_headers_stored += 1
        # New edge: cached _fork_tip_height answers may now be stale.
        self._fork_store_generation += 1
        self._evict_fork_headers_if_full()

    def _fork_tip_height(self, fork_tip_hash: bytes) -> int | None:
        """Compute the height of ``fork_tip_hash`` by walking ``_fork_header_prev``
        down to the first ancestor that is on the active chain, then counting
        forward.  Returns ``None`` if the fork does not anchor to a known
        active-chain block within ``MAX_REORG_DEPTH`` hops (defensive).

        Memoized per (active tip, fork-store generation): the answer cannot
        change unless the active tip moved or the fork store gained/lost an
        edge, so the per-tick re-check (PART 5) costs one dict lookup per tip
        instead of a fresh walk (CPU-spin fix, 2026-07-20).
        """
        try:
            _cache_tip, _ = self.db.get_best_block()
        except Exception:
            _cache_tip = None
        cache_key = (_cache_tip, self._fork_store_generation)
        if self._fork_tip_height_cache_key != cache_key:
            self._fork_tip_height_cache.clear()
            self._fork_tip_height_cache_key = cache_key
        elif fork_tip_hash in self._fork_tip_height_cache:
            return self._fork_tip_height_cache[fork_tip_hash]
        result: int | None = None
        cursor = fork_tip_hash
        steps = 0
        # +1 over MAX_REORG_DEPTH so a fork exactly at the cap still resolves.
        max_walk = MAX_REORG_DEPTH + 1
        while steps <= max_walk:
            anchor_h = self._resolve_active_height(cursor)
            if anchor_h is not None:
                # cursor is the common-ancestor on the active chain; the fork
                # tip is `steps` blocks above it.
                result = anchor_h + steps
                break
            prev = self._fork_header_prev.get(cursor)
            if prev is None:
                # Walked off the known fork edges without hitting the active
                # chain — incomplete fork (a bridging header is missing).
                break
            cursor = prev
            steps += 1
        self._fork_tip_height_cache[fork_tip_hash] = result
        return result

    def _fork_tip_chainwork(self, fork_tip_hash: bytes) -> int | None:
        """Cumulative 256-bit chainwork at ``fork_tip_hash``.

        Walks ``_fork_header_prev`` from the fork tip to the first ancestor
        that is on the active chain, accumulating ``_bits_to_work(header.bits)``
        for every bridging fork header.  Then adds the common ancestor's
        stored cumulative chainwork from the DB.

        Mirrors Bitcoin Core's ``CBlockIndex::nChainWork`` semantics:
        arith_uint256 (exact 256-bit unsigned), reorg only on STRICTLY greater.
        Returns ``None`` if the fork doesn't anchor within MAX_REORG_DEPTH or
        if a bridging header is missing from the fork store.

        If the DB doesn't have chainwork persisted for the anchor (returns 0),
        the returned value is the incremental fork work above the ancestor —
        still monotone and correct for the equal-/greater-work comparison, but
        may undercount if the anchor's own history is not represented.
        """
        cursor = fork_tip_hash
        accumulated = 0
        seen: set[bytes] = set()
        max_walk = MAX_REORG_DEPTH + 1
        for _ in range(max_walk + 1):
            if cursor in seen:
                return None  # cycle guard
            seen.add(cursor)
            anchor_h = self._resolve_active_height(cursor)
            if anchor_h is not None:
                # cursor is the common ancestor on the active chain.
                # Its cumulative chainwork is stored in the DB.
                try:
                    ancestor_cw = self.db.get_chainwork_by_height(anchor_h)
                except Exception:
                    ancestor_cw = 0
                return ancestor_cw + accumulated
            # cursor is a fork header — accumulate its proof-of-work.
            header = self._fork_headers.get(cursor)
            if header is None:
                return None  # incomplete fork store
            accumulated += self._bits_to_work(header.bits)
            prev = self._fork_header_prev.get(cursor)
            if prev is None:
                return None
            cursor = prev
        return None

    async def _maybe_send_fork_getheaders(self, peer: Peer, key_hash: bytes) -> None:
        """Send a getheaders with a FULL locator to *peer* to chase a fork /
        unknown-prev header, rate-limited per ``key_hash``.

        Core's ProcessHeadersMessage sends getheaders on nUnconnectingHeaders
        (the unconnecting case) and MaybeSendGetHeaders fires on an unknown
        block inv — both with the node's full block locator so the peer can
        find the common ancestor and stream the bridging headers.  Pre-fix
        ouroboros sent NEITHER from these paths, so a heavier fork below our
        tip was never discovered.  Rate-limited via ``_fork_getheaders_sent``
        so a churn of competing-tip invs / unconnecting batches cannot flood
        the peer.
        """
        now = time.monotonic()
        last = self._fork_getheaders_sent.get(key_hash)
        if last is not None and (now - last) < self._fork_getheaders_interval:
            return
        try:
            _, best_height = self.db.get_best_block()
        except Exception:
            best_height = 0
        locator = self._build_locator(best_height if isinstance(best_height, int) else 0)
        if not locator:
            return
        network = (
            self.peer_manager.network
            if hasattr(self.peer_manager, "network")
            else "mainnet"
        )
        getheaders = GetHeadersMessage(
            version=70015,
            locator_hashes=locator,
            hash_stop=b"\x00" * 32,
        )
        try:
            await peer.send_message(getheaders.to_network_message(network))
            # Re-stamp under the current key (move-to-end so the FIFO cap below
            # evicts genuinely-stale keys first) and bound the map.  A churn of
            # DISTINCT unknown-block invs at steady tip (the at-tip RSS-leak
            # scenario) would otherwise grow this rate-limit map without bound,
            # since unknown-inv keys never enter ``_fork_headers`` and so are
            # never reached by ``_evict_fork_headers_if_full``.
            self._fork_getheaders_sent.pop(key_hash, None)
            self._fork_getheaders_sent[key_hash] = now
            self._bound_fork_getheaders_sent()
            logger.info(
                f"Sent fork/unconnecting getheaders (locator {len(locator)} "
                f"hashes) to {peer.host}:{peer.port}"
            )
        except Exception as e:
            logger.debug(f"fork getheaders send failed to {peer.host}: {e}")

    def _bound_fork_getheaders_sent(self) -> None:
        """FIFO-cap the fork-getheaders rate-limit map.

        Independent of ``_evict_fork_headers_if_full`` (which is keyed off
        ``_fork_headers``): unknown-block-inv keys (Core MaybeSendGetHeaders)
        never enter the fork-header store, so without this they would leak one
        rate-limit entry per distinct hash.  Capped at ``2 * _fork_headers_max``
        — comfortably above the legitimate distinct-fork-tip count while still
        bounding the at-tip inv churn.
        """
        cap = self._fork_headers_max * 2
        excess = len(self._fork_getheaders_sent) - cap
        for _ in range(excess):
            try:
                k = next(iter(self._fork_getheaders_sent))
            except StopIteration:
                break
            self._fork_getheaders_sent.pop(k, None)

    def _get_presync_state(self, peer: Peer):
        """Lazily create / fetch the Rust ``PyHeadersSyncState`` for *peer*.

        Returns ``None`` if the Rust ``sync`` module does not export the
        anti-DoS state machine (older builds / test stubs).  In that
        case the caller still gets the per-header PoW gate +
        chain-continuity checks; only the presync commitment-tracking
        defense-in-depth is skipped.

        State is keyed by ``(peer.host, peer.port)`` and reused across
        successive ``headers`` messages from the same peer so cumulative
        work + commitments accumulate correctly (Core's
        ``HeadersSyncState`` is per-peer).
        """
        if not _has_sync_module:
            return None
        cls = getattr(_sync_module, "PyHeadersSyncState", None)
        if cls is None:
            return None  # Test stub or older build without presync exposed.
        try:
            host = getattr(peer, "host", None)
            port = getattr(peer, "port", None)
            key = (host, port)
        except Exception:
            return None
        state = self._presync_states.get(key)
        if state is not None:
            return state
        # Build a fresh state.
        # chain_start = our current best block (genesis fork point).
        # chain_start_height / chain_start_bits are now forwarded so the
        # Rust state machine initialises commitment slots and difficulty
        # checks correctly when we are not syncing from genesis.
        # Bug 1/2/3/4/5 fix: pass height + bits, not just hash + time.
        # Core: HeadersSyncState ctor (headerssync.cpp:17-46).
        try:
            best_hash, best_height = self.db.get_best_block()
        except Exception:
            best_hash = b"\x00" * 32
            best_height = 0
        if not isinstance(best_hash, (bytes, bytearray)) or len(best_hash) != 32:
            best_hash = b"\x00" * 32
            best_height = 0
        # Retrieve the nBits stored for the tip header so the presync
        # machine can seed its prev_bits correctly.
        best_bits: int = 0
        network = self.peer_manager.network if hasattr(self.peer_manager, "network") else "mainnet"
        try:
            if hasattr(self.db, "get_block_bits"):
                best_bits = int(self.db.get_block_bits(best_hash) or 0)
            elif hasattr(self.db, "get_block_metadata_by_hash"):
                meta = self.db.get_block_metadata_by_hash(best_hash)
                best_bits = int(getattr(meta, "bits", 0) or 0) if meta else 0
        except Exception:
            best_bits = 0
        # SNAPSHOT BOOTSTRAP: after an assumeUTXO import the tip header's nBits
        # is not reachable via the metadata lookups above — the import / base-
        # index persist writes only height + chainwork + timestamp
        # (store_block_metadata_persistent has no bits field), and the Python
        # BlockchainDatabase exposes no get_block_bits, so best_bits resolves to
        # 0 for the snapshot base AND for the first blocks connected above it.
        # Seeding the presync state with prev_bits=0 makes the Rust
        # HeadersSyncState reject the FIRST real headers batch with "Invalid
        # difficulty transition at height tip+1: 0 -> <real bits>" (a non-
        # boundary height demands unchanged bits, and 0 != <real bits>),
        # starving the block downloader of headers and wedging forward-sync a
        # few blocks above the base.  Bitcoin Core never hits this: its
        # HeadersSyncState ctor seeds chain_start from a real CBlockIndex
        # carrying the tip's nBits (headerssync.cpp:17-46).
        #
        # Recover the real prev_bits, in priority order:
        #   1. the tip block's own header bits (offset 72 of the stored bytes /
        #      Block.bits) — works for any block connected above the base that
        #      has a body (e.g. tip 944185 on a restart);
        #   2. the assumeUTXO base_header (offset 72) keyed by the tip hash —
        #      needed when the tip IS the snapshot base (944183), which has no
        #      block body in BLOCKS_CF, only the persisted base header.
        # Snapshot-bootstrap-scoped (only fires when best_bits would otherwise
        # be 0); default-preserving for normal sync, where best_bits already
        # resolves to the tip header's real value above.
        if best_bits == 0:
            recovered_bits = 0
            recovered_src = ""
            # 1. Tip block header bits (block above the base, has a body).
            try:
                if hasattr(self.db, "get_block_bytes"):
                    raw = self.db.get_block_bytes(bytes(best_hash))
                    if raw is not None and len(raw) >= 80:
                        recovered_bits = int.from_bytes(raw[72:76], "little")
                        recovered_src = "tip block header"
                if recovered_bits == 0 and hasattr(self.db, "get_block"):
                    blk = self.db.get_block(bytes(best_hash))
                    b = int(getattr(blk, "bits", 0) or 0) if blk else 0
                    if b > 0:
                        recovered_bits = b
                        recovered_src = "tip Block.bits"
            except Exception:
                recovered_bits = 0
            # 2. assumeUTXO base_header (tip == snapshot base, no body).
            if recovered_bits == 0:
                try:
                    from ouroboros.snapshot import get_assumeutxo_by_hash
                    au = get_assumeutxo_by_hash(network, bytes(best_hash))
                    if au is not None and au.base_header is not None \
                            and len(au.base_header) == 80:
                        b = int.from_bytes(au.base_header[72:76], "little")
                        if b > 0:
                            recovered_bits = b
                            recovered_src = "assumeUTXO base header"
                except Exception:
                    recovered_bits = 0
            if recovered_bits > 0:
                best_bits = recovered_bits
                logger.info(
                    "[snapshot] Seeded presync prev_bits from %s: height=%d "
                    "bits=%#010x (no nBits in base-index metadata)",
                    recovered_src, int(best_height), recovered_bits,
                )
        try:
            mtp = int(self.db.get_median_time_past()) if hasattr(self.db, "get_median_time_past") else 0
        except Exception:
            mtp = 0
        if mtp <= 0:
            mtp = int(time.time())
        try:
            state = cls(
                network,
                bytes(best_hash),
                int(mtp),
                int(best_height),
                int(best_bits),
            )
        except Exception as e:
            logger.debug(f"PyHeadersSyncState init failed ({network}): {e}")
            return None
        self._presync_states[key] = state
        return state

    def _drop_presync_state(self, peer: Peer):
        """Forget any presync state associated with *peer*.

        Called after a presync failure (the state has self-finalized to
        ``Final``) or when the peer disconnects.  Prevents stale state
        from poisoning a subsequent retry against a different peer.
        """
        try:
            host = getattr(peer, "host", None)
            port = getattr(peer, "port", None)
            self._presync_states.pop((host, port), None)
        except Exception:
            pass

    def _peer_key(self, peer: Peer) -> str:
        """Stable lookup key for the per-peer unconnecting-headers map.

        Uses the same ``host:port`` form the misbehavior path passes to
        ``peer_manager.misbehaving``.
        """
        host = getattr(peer, "host", "?")
        port = getattr(peer, "port", "?")
        return f"{host}:{port}"

    def _height_of_queued_header(self, block_hash: bytes) -> int | None:
        """Height of *block_hash* if it sits in the validated-header queue.

        Slot i is db_tip + 1 + i (the queue-anchor invariant).  Returns
        None when the hash is not queued or the tip cannot be read —
        matching Core GetNodeStateStats skipping a QueuedBlock with a
        null pindex.
        """
        try:
            _, tip_h = self.db.get_best_block()
        except Exception:
            return None
        if tip_h is None:
            return None
        for i, (bh, _) in enumerate(self._validated_headers):
            if bh == block_hash:
                return int(tip_h) + 1 + i
        return None

    def inflight_heights_for_peer(self, peer: Peer) -> list[int]:
        """getpeerinfo.inflight: heights of blocks requested from *peer*.

        Core GetNodeStateStats walks CNodeState.vBlocksInFlight and
        emits each QueuedBlock's pindex->nHeight (rpc/net.cpp:273-277).
        Hashes we do not have a queued header for are omitted.
        """
        heights: list[int] = []
        for bh, p in list(self._block_request_peer.items()):
            if p is not peer:
                continue
            h = self._height_of_queued_header(bh)
            if h is not None:
                heights.append(h)
        heights.sort()
        return heights

    def presync_height_for_peer(self, peer: Peer) -> int:
        """getpeerinfo.presynced_headers: PRESYNC height, or -1.

        Core HeadersSyncState::GetPresyncHeight (rpc/net.cpp:270).  -1
        unless this peer is in the low-work PRESYNC/REDOWNLOAD walk.
        """
        state = self._lowwork_presync.get(self._peer_key(peer))
        if not state:
            return -1
        try:
            return int(state.get("height", -1))
        except (TypeError, ValueError):
            return -1

    def _note_unconnecting_headers(self, peer: Peer) -> bool:
        """Increment the per-peer unconnecting-headers counter for *peer*.

        Returns ``True`` if the counter has exceeded
        ``_MAX_NUM_UNCONNECTING_HEADERS_MSGS`` (caller MUST disconnect /
        misbehavior-score the peer); returns ``False`` to indicate the
        counter is still under the bound.  Mirrors Bitcoin Core's
        ``nUnconnectingHeaders`` increment in
        ``net_processing.cpp::ProcessHeadersMessage``.
        """
        key = self._peer_key(peer)
        next_count = self._unconnecting_headers_count.get(key, 0) + 1
        self._unconnecting_headers_count[key] = next_count
        return next_count > _MAX_NUM_UNCONNECTING_HEADERS_MSGS

    def _reset_unconnecting_headers(self, peer: Peer) -> None:
        """Reset the unconnecting-headers counter for *peer*.

        Called on every successful connecting headers batch (Core's
        ``nUnconnectingHeaders = 0`` in the success path) and after
        the threshold-exceeded ban path so a re-connect under the
        same address starts fresh.
        """
        self._unconnecting_headers_count.pop(self._peer_key(peer), None)

    def _unconnecting_headers_count_for(self, peer: Peer) -> int:
        """Read the per-peer counter (used by tests)."""
        return self._unconnecting_headers_count.get(self._peer_key(peer), 0)

    @staticmethod
    def _bits_to_work(bits: int) -> int:
        """Compute the proof-of-work contributed by a single block with *bits*.

        work = 2^256 // (target + 1)

        Mirrors the accumulation formula in database.py and Bitcoin Core's
        ``GetBlockProof`` in ``chain.cpp``.  Used to check per-batch
        cumulative work against ``nMinimumChainWork`` (G8 gate).
        """
        mantissa = bits & 0x007FFFFF
        exponent = (bits >> 24) & 0xFF
        if mantissa == 0:
            return 0
        if exponent <= 3:
            target = mantissa >> (8 * (3 - exponent))
        else:
            target = mantissa << (8 * (exponent - 3))
        if target <= 0:
            return 0
        return (2 ** 256) // (target + 1)

    def _network_name(self) -> str:
        return (
            self.peer_manager.network
            if hasattr(self.peer_manager, "network")
            else "mainnet"
        )

    def _queue_end_chainwork(self, tip_cw: int) -> int:
        """Chainwork of the last header in the validated-header queue.

        Cached on that header's hash: a hash fixes its whole ancestry, so its
        chainwork does not change as blocks below it connect.
        """
        queue = self._validated_headers
        last_hash = queue[-1][0]
        cached = getattr(self, "_av_queue_end_cw", None)
        if cached is not None and cached[0] == last_hash:
            return cached[1]
        memo: dict[int, int] = {}
        total = tip_cw
        for _h, hdr in queue:
            b = int(hdr.bits)
            w = memo.get(b)
            if w is None:
                w = memo[b] = self._bits_to_work(b)
            total += w
        self._av_queue_end_cw = (last_hash, total)
        return total

    def _assumevalid_skip(self, block_hash: bytes, height: int) -> tuple[bool, str]:
        """Core's assumevalid decision for the block the drain is connecting.

        Returns ``(skip_scripts, reason)``.  Mirrors ConnectBlock
        (validation.cpp): skip only if the block is an ancestor of the
        assumevalid block and of the best header, the assumevalid block is in
        the headers, the best header has nMinimumChainWork, and the best
        header is more than two weeks of work past the block.  The reasons
        are Core's ``script_check_reason`` strings.

        ouroboros holds a bounded header window (the validated-header queue)
        instead of Core's full header index, so two pieces of evidence stand
        in for a lookup Core can always make:

        * ancestry: the block's header chain (the tip-anchored queue,
          continuity-checked as it was built) reaches the assumevalid block
          or one of its pinned ancestors (``assumevalid.MAINNET_ANCESTOR_PINS``)
          at or above the block's height;
        * best header: either the queue's last header, or the chain a
          low-work PRESYNC walk proved (``_av_presync_proof``), which is
          only recorded when that walk passed every pin and the assumevalid
          block itself.

        Any condition that cannot be shown counts as failed: the block's
        scripts are checked.
        """
        if getattr(self, "force_full_scripts", False):
            return False, "assumevalid=0 (always verify)"
        params = assumevalid.params_for(self._network_name())
        if params is None:
            return False, "no assumevalid block for this network"
        if height > params.height:
            return False, "block height above assumevalid height"

        queue = self._validated_headers
        tip_hash, tip_height = self.db.get_best_block()
        if (
            not queue
            or queue[0][0] != block_hash
            or height != int(tip_height) + 1
            or queue[0][1].prev_blockhash != tip_hash
        ):
            return False, "block not in best header chain"

        pin = assumevalid.pin_at_or_above(params, height)
        if pin is None:  # unreachable: height <= params.height
            return False, "block not in assumevalid chain"
        pin_height, pin_hash = pin
        idx = pin_height - height
        if idx >= len(queue):
            return False, "assumevalid chain not yet in headers"
        if queue[idx][0] != pin_hash:
            return False, "block not in assumevalid chain"

        tip_cw = int(self.db.get_chainwork_by_height(int(tip_height)) or 0)
        if tip_cw > 0:
            # Same correction the G8 gate applies for a datadir whose
            # post-snapshot chainwork was stored from 0 (0 when not needed).
            try:
                tip_cw += int(self._snapshot_chainwork_offset())
            except Exception:
                pass
        if tip_cw <= 0:
            return False, "no chainwork for the active tip"
        block_cw = tip_cw + self._bits_to_work(int(queue[0][1].bits))

        # Best-header candidates: (chainwork, its own block proof, has the
        # assumevalid block on its chain).
        candidates: list[tuple[int, int, bool]] = []
        av_idx = params.height - height
        queue_has_av = av_idx < len(queue) and queue[av_idx][0] == params.block_hash
        candidates.append((
            self._queue_end_chainwork(tip_cw),
            self._bits_to_work(int(queue[-1][1].bits)),
            queue_has_av,
        ))
        proof = getattr(self, "_av_presync_proof", None)
        if proof is not None and self._presync_proof_descends_from(
            proof, height, pin_height
        ):
            candidates.append((proof["work"], self._bits_to_work(proof["bits"]), True))
        if not any(c[2] for c in candidates):
            return False, "assumevalid hash not in headers"
        # Core's m_best_header: the most-work header we hold.  Every candidate
        # descends from this block, so the ancestor test is already met.
        best_cw, best_proof, _ = max(candidates)
        min_work = int(
            _sync_module.get_minimum_chain_work(self._network_name()), 16
        ) if _has_sync_module else 0
        if min_work <= 0:
            return False, "no nMinimumChainWork for this network"
        if best_cw < min_work:
            return False, "best header chainwork below minimumchainwork"
        if assumevalid.proof_equivalent_time(
            best_cw, block_cw, best_proof
        ) <= assumevalid.TWO_WEEKS_IN_SECONDS:
            return False, "block too recent relative to best header"
        return True, "assumevalid"

    def _record_av_presync_proof(self, state: dict) -> None:
        """Keep a PRESYNC walk that crossed nMinimumChainWork as best-header
        evidence for _assumevalid_skip, but only if it walked through the
        assumevalid block and matched every pin on the way.  A walk that
        swapped in another chain anywhere along it proves nothing here.
        """
        if not (state.get("av_seen") and state.get("av_pins_ok")):
            return
        proof = {
            "work": int(state["work"]),
            "bits": int(state["bits"]),
            "height": int(state["height"]),
            "start_height": int(state["start_height"]),
            "start_hash": bytes(state["start_hash"]),
        }
        old = getattr(self, "_av_presync_proof", None)
        if old is None or proof["work"] >= old["work"]:
            self._av_presync_proof = proof

    def _presync_proof_descends_from(
        self, proof: dict, height: int, pin_height: int
    ) -> bool:
        """True if the PRESYNC-proven chain descends from the block at
        *height* (queue slot 0, an ancestor of the pin at *pin_height*).

        The walk matched every pin above its start, so a pin above the start
        is on the walked chain.  Otherwise the walk's start header must be on
        this block's own header chain (the queue).
        """
        start_h = proof["start_height"]
        if pin_height > start_h:
            return True
        idx = start_h - height
        queue = self._validated_headers
        return 0 <= idx < len(queue) and queue[idx][0] == proof["start_hash"]

    def _note_assumevalid_decision(
        self, height: int, skip: bool, reason: str
    ) -> None:
        """Log each change of the assumevalid verdict once, so a sync that
        stops skipping (or starts) says why."""
        last = getattr(self, "_av_last_reason", None)
        if last == reason:
            return
        self._av_last_reason = reason
        logger.info(
            "assumevalid at height %d: %s (%s)",
            height,
            "skipping script checks" if skip else "checking scripts",
            reason,
        )

    def _snapshot_chainwork_offset(self) -> int:
        """Cached assumeUTXO chainwork correction offset for the G8 gate.

        A datadir bootstrapped from an assumeUTXO snapshot before the
        snapshot loader persisted the snapshot block's BlockMetadata has
        every post-snapshot block's stored chainwork accumulated from 0.
        ``get_chainwork_by_height`` therefore returns a value ~32x below
        the true cumulative work, so the raw DB-tip base understates the
        chain and the G8 nMinimumChainWork gate rejects every honest
        mainnet headers batch (the too-little-chainwork brick,
        2026-05-19).  This returns the canonical snapshot-height chainwork
        to add back; it returns 0 for a correctly built datadir.

        The result is cached: detection reads the DB once, and the value
        is stable for the process lifetime (the snapshot height does not
        change).  Mirrors ``Node._chainwork_snapshot_offset`` so the RPC
        chainwork display and this gate agree on the corrected total.
        """
        if not hasattr(self, "_snapshot_offset_cache"):
            from ouroboros.snapshot import detect_snapshot_chainwork_offset
            network = (
                self.peer_manager.network
                if hasattr(self.peer_manager, "network")
                else "mainnet"
            )
            self._snapshot_offset_cache = detect_snapshot_chainwork_offset(
                self.db, network
            )
        return self._snapshot_offset_cache

    # ------------------------------------------------------------------
    # Low-work headers PRESYNC (Bitcoin Core TryLowWorkHeadersSync /
    # HeadersSyncState, net_processing.cpp:2765 + headerssync.cpp)
    # ------------------------------------------------------------------

    async def _send_locator_getheaders(self, peer: Peer, locator: list) -> bool:
        """Send one getheaders with *locator* to *peer*. True if it went out."""
        if not locator:
            return False
        try:
            msg = GetHeadersMessage(
                version=70015,
                locator_hashes=locator,
                hash_stop=b"\x00" * 32,
            )
            network = getattr(self.peer_manager, "network", "mainnet")
            await peer.send_message(msg.to_network_message(network))
            self._header_sync_time = time.time()
            return True
        except Exception as exc:
            logger.debug(
                "low-work presync: getheaders to %s failed: %s",
                self._peer_key(peer), exc,
            )
            return False

    async def _request_lowwork_continuation(
        self, peer: Peer, *, min_interval: float = 0.0
    ) -> None:
        """Ask *peer* for the batch after the presync walk's current head.

        Core's ProcessNextHeaders issues exactly one continuation getheaders per
        processed presync batch, anchored on the last header it saw
        (headerssync.cpp).  ``min_interval`` rate-limits the *re*-ask path so a
        peer that keeps replying with something other than the continuation
        cannot make us spin.
        """
        key = self._peer_key(peer)
        state = self._lowwork_presync.get(key)
        if state is None:
            return
        now = time.time()
        if min_interval and now - state.get("asked_at", 0.0) < min_interval:
            return
        state["asked_at"] = now
        await self._send_locator_getheaders(peer, [state["last_hash"]])

    def _check_headers_pow(self, headers: list, peer: Peer) -> list | None:
        """Core ``CheckHeadersPoW`` (net_processing.cpp:2617-2631).

        Returns the batch's block hashes (one per header, in order) when every
        header meets its own claimed target AND the batch is internally
        continuous; returns ``None`` after scoring the peer otherwise.

        ORDERING IS THE POINT.  Core runs this on EVERY headers message before
        the message can reach ``HeadersSyncState``, and says so in the source
        (net_processing.cpp:2981-2984): "make sure these pass basic sanity
        checks ... (note: this check is required before passing any headers
        into HeadersSyncState)".  Ouroboros had the check but ran it too late:
        ``_advance_lowwork_presync`` compared ``headers[0].prev_blockhash``
        first and returned, so a peer with an OPEN walk could push unlimited
        2000-header messages of random bytes at ZERO proof-of-work cost.  The
        early return also skipped the ordinary path, so the
        ``MAX_NUM_UNCONNECTING_HEADERS_MSGS`` guard never saw them either.
        Measured before this fix: 114,382,000 garbage headers (9.26 GB)
        consumed in 182 s at 90% of a core, with zero PoW rejections, zero
        misbehaviour and the walk still open.

        The hashes are returned rather than recomputed by the caller so the
        presync loop does not double-hash (see ``_header_pow_hash``).
        """
        key = self._peer_key(peer)

        def _reject(reason: str) -> None:
            logger.warning(
                "headers from %s: %s — scoring the peer and dropping any "
                "presync walk (Core CheckHeadersPoW, net_processing.cpp:2617)",
                key, reason,
            )
            peer.adjust_score(-20)
            if hasattr(self.peer_manager, "misbehaving"):
                self.peer_manager.misbehaving(key, 100, reason)
            self._lowwork_presync.pop(key, None)

        # Pass 1 — HasValidProofOfWork over the WHOLE batch, then pass 2 —
        # CheckHeadersAreContinuous.  Core runs them in that order
        # (net_processing.cpp:2620 then :2627), and a batch carrying both
        # defects must report the PoW one, so the passes are not interleaved.
        hashes: list = []
        for header in headers:
            block_hash = self._header_pow_hash(
                header, pow_limit=self._header_pow_limit(),
            )
            if block_hash is None:
                self._headers_pow_rejected += 1
                _reject("header with invalid proof of work")
                return None
            hashes.append(block_hash)

        for idx in range(1, len(headers)):
            if getattr(headers[idx], "prev_blockhash", None) != hashes[idx - 1]:
                _reject("non-continuous headers sequence")
                return None

        return hashes

    def _sweep_stale_lowwork_presync(self) -> None:
        """Expire presync walks that have gone quiet, for EVERY peer.

        The 60 s no-progress watchdog in ``_catch_up`` only runs for the
        DESIGNATED header-sync peer, so a walk opened by any other peer — one
        that pushed an unsolicited full batch, which is all it takes — was
        never watchdogged at all and lived until disconnect.  The state is
        O(1) per peer so this was not an exhaustion path, but it left a peer
        able to hold a walk open indefinitely without ever being asked to
        prove liveness.  Same 60 s deadline, checked from the sync loop so it
        applies to every walk.
        """
        if not self._lowwork_presync:
            return
        now = time.time()
        for key, state in list(self._lowwork_presync.items()):
            asked = state.get("asked_at", 0.0) or state.get("started", 0.0)
            if now - asked <= self._lowwork_presync_stall_secs:
                continue
            logger.warning(
                "low-work headers PRESYNC on %s stalled (no batch for %.0fs "
                "after %d headers) — abandoning the walk",
                key, now - asked, state.get("headers", 0),
            )
            self._lowwork_presync.pop(key, None)

    async def _begin_lowwork_presync(
        self,
        batch_size: int,
        resume_hash: bytes | None,
        resume_height: int,
        resume_bits: int,
        peer: Peer,
        total_work: int,
        min_work: int,
    ) -> None:
        """Open a PRESYNC walk on *peer* after the G8 low-work gate fired.

        Mirrors Core's ``TryLowWorkHeadersSync``: the batch is discarded, a
        per-peer walk is opened, and the SAME peer is asked for the next batch
        so claimed work can accumulate.  Core only bothers when the message was
        full — a short message means the peer has nothing more, so its chain
        genuinely ends below the threshold and there is nothing to wait for
        ("Ignoring low-work chain", net_processing.cpp:2799).
        """
        key = self._peer_key(peer)
        if resume_hash is None:
            return
        if batch_size < 2000:
            logger.info(
                "Ignoring low-work chain from %s: message was not full "
                "(%d headers) so the peer has no more to give",
                key, batch_size,
            )
            return
        self._lowwork_presync[key] = {
            "work": int(total_work),
            "last_hash": bytes(resume_hash),
            "height": int(resume_height),
            "bits": int(resume_bits),
            "headers": int(batch_size),
            "min_work": int(min_work),
            "asked_at": 0.0,
            "started": time.time(),
            # assumevalid evidence (see _assumevalid_skip): where the walk
            # began, and whether it has matched every assumevalid pin it
            # passed and reached the assumevalid block itself.
            "start_height": int(resume_height),
            "start_hash": bytes(resume_hash),
            "av_pins_ok": True,
            "av_seen": False,
        }
        logger.warning(
            "low-work headers PRESYNC opened on %s: chain work %#x < "
            "nMinimumChainWork %#x — walking the peer's headers WITHOUT "
            "storing them until the threshold is crossed (Core "
            "TryLowWorkHeadersSync)",
            key, int(total_work), int(min_work),
        )
        await self._request_lowwork_continuation(peer)

    async def _advance_lowwork_presync(
        self, headers: list, peer: Peer, *, hashes: list | None = None,
    ) -> None:
        """Consume one PRESYNC batch: verify PoW + linkage, accumulate work.

        Nothing is written and nothing is queued — the walk holds one hash and
        one integer per peer, so a peer cannot grow our memory with it, and
        every header it advances us by costs it real proof-of-work.  This is
        the anti-DoS bargain Core's HeadersSyncState makes; what it adds on top
        (1-bit commitments over the presynced chain) guards the REDOWNLOAD pass
        against a peer swapping in a cheaper chain, which here is bounded
        instead by re-checking PoW, difficulty and continuity on every
        redownloaded header before it can be committed.
        """
        key = self._peer_key(peer)
        state = self._lowwork_presync.get(key)
        if state is None or not headers:
            return

        if getattr(headers[0], "prev_blockhash", None) != state["last_hash"]:
            # Not the continuation we asked for: a late reply to an earlier
            # getheaders, or the peer restarted its stream.  Ignore it and
            # re-ask rather than tearing down a walk that may be 400k headers
            # in.
            await self._request_lowwork_continuation(peer, min_interval=5.0)
            return

        network = getattr(self.peer_manager, "network", "mainnet")
        av_params = assumevalid.params_for(network)
        av_pins = av_params.pins if av_params is not None else {}
        work = state["work"]
        prev = state["last_hash"]
        height = state["height"]
        bits = state["bits"]
        taken = 0
        # ``hashes`` is supplied by the caller when the batch already went
        # through `_check_headers_pow` (the P2P path), which verified PoW and
        # internal continuity and computed each block hash once.  Re-deriving
        # them here would serialize + double-SHA256 every header a second
        # time.  Direct callers (tests, internal use) pass None and get the
        # per-header PoW gate below, unchanged.
        for idx, header in enumerate(headers):
            if getattr(header, "prev_blockhash", None) != prev:
                break  # non-continuous tail: keep the prefix that linked
            # Core headerssync.cpp:189 — PermittedDifficultyTransition is
            # checked on EVERY presynced header.  Without it, per-header PoW
            # alone lets a peer hold difficulty at the minimum for the whole
            # walk, which is what makes a low-work header flood cheap; with it
            # the peer's chain has to retarget like the real one.
            next_height = height + 1
            next_bits = int(header.bits)
            if bits and not permitted_difficulty_transition(
                network, next_height, bits, next_bits
            ):
                logger.warning(
                    "low-work presync: header at height %d from %s has an "
                    "impermissible difficulty transition (%#010x -> %#010x) — "
                    "dropping the walk and scoring the peer",
                    next_height, key, bits, next_bits,
                )
                peer.adjust_score(-20)
                if hasattr(self.peer_manager, "misbehaving"):
                    self.peer_manager.misbehaving(
                        key, 100, "invalid header received",
                    )
                self._lowwork_presync.pop(key, None)
                return
            if hashes is not None:
                next_hash = hashes[idx]
            else:
                # Core checks HasValidProofOfWork BEFORE presync and treats a
                # failure as misbehaviour (net_processing.cpp:2975).
                next_hash = self._header_pow_hash(
                    header, pow_limit=self._header_pow_limit(),
                )
                if next_hash is None:
                    self._headers_pow_rejected += 1
                    logger.warning(
                        "low-work presync: header from %s does not meet its "
                        "own target — dropping the walk and scoring the peer",
                        key,
                    )
                    peer.adjust_score(-20)
                    if hasattr(self.peer_manager, "misbehaving"):
                        self.peer_manager.misbehaving(
                            key, 100, "header with invalid proof of work",
                        )
                    self._lowwork_presync.pop(key, None)
                    return
            work += self._bits_to_work(next_bits)
            pin_hash = av_pins.get(next_height)
            if pin_hash is not None:
                if bytes(next_hash) != pin_hash:
                    state["av_pins_ok"] = False
                elif next_height == av_params.height:
                    state["av_seen"] = True
            prev = next_hash
            height = next_height
            bits = next_bits
            taken += 1

        if taken == 0:
            await self._request_lowwork_continuation(peer, min_interval=5.0)
            return

        state["work"] = work
        state["last_hash"] = prev
        state["height"] = height
        state["bits"] = bits
        state["headers"] += taken
        self._header_sync_time = time.time()

        now = time.time()
        if now - getattr(self, "_last_lowwork_log", 0.0) > 30.0:
            self._last_lowwork_log = now
            logger.info(
                "low-work headers PRESYNC on %s: %d headers walked, work "
                "%#x / %#x", key, state["headers"], work, state["min_work"],
            )

        if work >= state["min_work"]:
            # Core: PRESYNC -> REDOWNLOAD.  The peer's chain has proven enough
            # work, so its headers may now be stored.  We did not keep them, so
            # re-request from OUR tip and let the ordinary tip-anchored path
            # validate and commit them; `_lowwork_validated` is Core's
            # `already_validated_work`, which exempts that pass from the gate
            # that sent us here.
            self._lowwork_presync.pop(key, None)
            self._lowwork_validated.add(key)
            self._reset_unconnecting_headers(peer)
            self._record_av_presync_proof(state)
            logger.warning(
                "low-work headers PRESYNC SATISFIED on %s after %d headers: "
                "work %#x >= nMinimumChainWork %#x — redownloading from our "
                "tip and committing (Core PRESYNC -> REDOWNLOAD)",
                key, state["headers"], work, state["min_work"],
            )
            try:
                _, tip_height = self.db.get_best_block()
            except Exception:
                tip_height = 0
            await self._send_locator_getheaders(
                peer, self._build_locator(int(tip_height or 0)),
            )
            return

        if state["headers"] >= self._lowwork_presync_max_headers:
            logger.warning(
                "low-work headers PRESYNC on %s abandoned: %d headers walked "
                "without reaching nMinimumChainWork", key, state["headers"],
            )
            self._lowwork_presync.pop(key, None)
            return

        if len(headers) >= 2000:
            await self._request_lowwork_continuation(peer)
        else:
            logger.warning(
                "low-work headers PRESYNC on %s ended below the bar: the peer "
                "has no more headers (%d walked, work %#x < %#x)",
                key, state["headers"], work, state["min_work"],
            )
            self._lowwork_presync.pop(key, None)

    async def handle_headers(self, msg: NetworkMessage, peer: Peer, *, min_pow_checked: bool = True):
        """Handle headers message — headers-first sync.

        Validates that received headers form a chain connecting to our
        current tip (or to the end of already-validated headers), then
        queues them for block download in a limited window.  This mirrors
        Bitcoin Core's approach in net_processing.cpp where block data is
        only requested after headers have been validated and connected.

        ``min_pow_checked`` mirrors Bitcoin Core's ``min_pow_checked`` parameter
        on ``AcceptBlockHeader`` / ``ProcessNewBlockHeaders``
        (validation.cpp:4186, 4242).  When False (raw P2P headers from a peer
        that has NOT been cleared by the PRESYNC state machine), this function
        computes the TOTAL chain work of the candidate chain — the cumulative
        work already stored at our DB tip PLUS the work of every queued header
        — and rejects the batch with ``too-little-chainwork`` if that total
        falls below ``nMinimumChainWork``.  The base term is essential: without
        it the check measures only the in-flight header window and rejects
        every batch once the node is past genesis.  When True (PRESYNC or
        trusted paths), the check is skipped.  Default is True for
        backward-compat with internal callers.

        Core canonical: validation.cpp:4229
            if (!min_pow_checked) return state.Invalid(BLOCK_HEADER_LOW_WORK,
                                                       "too-little-chainwork");
        """
        try:
            headers_msg = HeadersMessage.from_payload(msg.payload)

            # Stall-clock: a headers reply from the designated sync peer
            # (empty, unconnecting, or accepted) proves the peer is alive.
            # Pre-fix the clock only reset on an *accepted* batch, so every
            # honest at-tip peer tripped the 30s rotate + adjust_score(-2)
            # (docs/STALL-CLASS-70-CRITICALS.md).
            if peer == self._header_sync_peer:
                self._header_sync_time = time.time()

            if not headers_msg.headers:
                return

            logger.info(f"Received {len(headers_msg.headers)} headers from {peer.host}:{peer.port}")

            # assumeUTXO backfill (#52): these headers sit ~950k below the
            # active tip, so the normal connect path would classify them as
            # unconnecting and discard them. Route them to the backfill FIRST;
            # `wants()` is non-mutating so an ordinary sync batch falls through
            # untouched.
            if self._header_backfill is not None or self._backfill_sent_anchors:
                raw_headers = [h.serialize() for h in headers_msg.headers]
                if await self._consume_backfill_headers(raw_headers, peer):
                    return

            # Online index header fill: a reply to its getheaders also starts
            # far below the tip.  wants() is non-mutating.
            _fill = self._index_fill
            if _fill is not None and _fill.waiting_on_peer():
                raw_headers = [h.serialize() for h in headers_msg.headers]
                if _fill.wants(raw_headers):
                    await self._consume_index_fill_headers(raw_headers, peer)
                    return

            # Core: IsContinuationOfLowWorkHeadersSync (net_processing.cpp:3007)
            # runs BEFORE the headers are looked at as ordinary sync headers.
            # A peer in low-work PRESYNC is serving a chain that is NOT anchored
            # to our tip — its batches start thousands of blocks above it — so
            # they must never reach the tip-anchored queue below, where they
            # would be scored as unconnecting and eventually get the peer
            # banned.  Nothing here is stored: the walk only accumulates work.
            if not min_pow_checked and self._peer_key(peer) in self._lowwork_presync:
                # Core net_processing.cpp:2985 — CheckHeadersPoW runs BEFORE
                # the message reaches HeadersSyncState, and the source calls
                # that ordering required (:2981-2984).  Without it a peer with
                # an open walk can flood random bytes for free: the walk's
                # own PoW gate sits below a prev-hash comparison that returns
                # first, and the early return here also bypasses the
                # MAX_NUM_UNCONNECTING_HEADERS_MSGS guard in the ordinary path.
                _pow_hashes = self._check_headers_pow(
                    headers_msg.headers, peer,
                )
                if _pow_hashes is None:
                    return
                await self._advance_lowwork_presync(
                    headers_msg.headers, peer, hashes=_pow_hashes,
                )
                return

            # QUEUE-ANCHOR INVARIANT (must hold before ANY height is derived).
            # Every header height below is computed positionally from the
            # queue: slot i == db_tip_height + 1 + i.  If slot 0 no longer
            # extends the DB tip (post-reorg / rollback) every derived height
            # is wrong, and validating nBits against a fabricated height
            # INVERTS the check.  Drop the stale queue loudly instead.
            if self._validated_headers and not self._queue_anchored_to_tip():
                if self._drain_lock is not None and self._drain_lock.locked():
                    # Drain is advancing the queue across an await; do not
                    # drop it out from under the connect that just landed,
                    # and do not derive heights from a mid-connect queue.
                    return
            if (self._validated_headers and not self._queue_anchored_to_tip()
                    and not self._trim_connected_queue_prefix()):
                logger.error(
                    "[slot-misalign] validated_headers no longer anchors to "
                    "the DB tip at headers-receive time — clearing %d entries "
                    "rather than deriving bad-diffbits heights from a stale "
                    "queue",
                    len(self._validated_headers),
                )
                self._validated_headers.clear()

            # Throttle header accumulation: if we already have a huge backlog
            # of validated headers waiting for block download, skip processing
            # more until we catch up.  This prevents unbounded memory growth
            # and keeps the set-dedup cost manageable.
            _MAX_HEADER_QUEUE = 50_000
            if len(self._validated_headers) > _MAX_HEADER_QUEUE:
                logger.debug(
                    f"Header queue at {len(self._validated_headers)}, "
                    f"skipping batch until blocks catch up"
                )
                return

            # Determine expected prev_hash: either last validated header or our DB tip.
            # The DB tip is ALSO the positional base for every height derived
            # below (slot i == db_tip_height + 1 + i), so read it once here
            # rather than per header.
            try:
                _db_tip_hash, _db_tip_height = self.db.get_best_block()
            except Exception:
                _db_tip_hash, _db_tip_height = None, None
            if self._validated_headers:
                expected_prev = self._validated_headers[-1][0]  # hash of last queued header
            else:
                expected_prev = _db_tip_hash

            accepted = 0
            # Snapshot the fork-store counter so we can tell, after the loop,
            # whether THIS batch admitted any competing-fork headers (GAP1) —
            # the heavier-fork download trigger fires only when it did.
            _fork_stored_before = self._fork_headers_stored
            # Track the last fork-header hash we stored in this batch so the
            # heavier-fork check below knows the candidate fork tip without a
            # second scan.
            _last_fork_hash: bytes | None = None
            # Headers that pass PoW + chain continuity in this batch and
            # therefore should be fed to the Rust ``HeadersSyncState``
            # presync state machine for commitment tracking.  Collected
            # here so we hand them to the state machine in one call
            # after the loop, matching Core's batch semantics.
            presync_feed: list = []
            # Build the known-hash index ONCE before the loop instead of
            # rebuilding it for every header.  With 200K+ queued headers
            # this was O(n*m) and burned 97% CPU, starving RPC.
            #
            # It maps hash -> SLOT (not just membership) so the bad-diffbits
            # ancestor provider can address queued ancestors positionally —
            # slot i is height db_tip_height+1+i — instead of going through
            # the attacker-poisonable height->hash index.  `x in known_hashes`
            # keeps working unchanged on a dict.
            known_hashes = {h: i for i, (h, _) in enumerate(self._validated_headers)}
            # Headers already processed in THIS batch, by hash — source (1) of
            # the ancestor provider.
            _batch_headers: dict[bytes, object] = {}
            # One-line batch anatomy (rate-limited): first header's identity
            # vs the queue anchor.  Added 2026-07-20 while chasing a batch
            # consumption point that no existing branch logged.
            _now = time.time()
            _log_batch = _now - getattr(self, "_last_batch_anatomy_log", 0.0) > 30.0
            if _log_batch and headers_msg.headers:
                self._last_batch_anatomy_log = _now
                _h0 = headers_msg.headers[0]
                _h0_hash = self._header_to_block_hash(_h0)
                _h0_prev = getattr(_h0, "prev_blockhash", None)
                logger.info(
                    f"[batch-anatomy] n={len(headers_msg.headers)} "
                    f"h0={_h0_hash.hex()[:16]} "
                    f"h0.prev={bytes(_h0_prev).hex()[:16] if _h0_prev is not None else 'None'} "
                    f"(type {type(_h0_prev).__name__}) "
                    f"expected_prev={expected_prev.hex()[:16] if expected_prev else 'None'} "
                    f"(type {type(expected_prev).__name__}) "
                    f"queue={len(self._validated_headers)}"
                )
            for header in headers_msg.headers:
                block_hash = self._header_to_block_hash(header)
                _batch_headers[block_hash] = header

                # Skip duplicates already in our validated queue.  This is
                # safe because such hashes were chain-validated when first
                # appended; advancing expected_prev preserves slot ordering.
                # Core UpdateBlockAvailability still sets pindexBestKnownBlock
                # (nSyncHeight / getpeerinfo.synced_headers) for an already-
                # known header this peer announced.
                if block_hash in known_hashes:
                    expected_prev = block_hash
                    if _db_tip_height is not None:
                        _upd = getattr(peer, "update_synced_headers", None)
                        _h = int(_db_tip_height) + 1 + int(known_hashes[block_hash])
                        if callable(_upd):
                            _upd(_h)
                        else:
                            peer.note_block_height(_h)
                    continue

                # Core AcceptBlockHeader (validation.cpp) against the failed
                # set: a header we already marked BLOCK_FAILED_VALID is
                # "duplicate-invalid" (BLOCK_CACHED_INVALID — MaybePunish
                # punishes only an OUTBOUND peer: an inbound one may simply
                # not know yet), and a header whose parent is failed is
                # "bad-prevblk" (BLOCK_INVALID_PREV — always punished, and
                # never added to the index; we mark it failed so its body is
                # never fetched).  ProcessNewBlockHeaders stops at the first
                # invalid header, so the rest of the batch is dropped.
                _hdr_prev = getattr(header, "prev_blockhash", None)
                if self.is_block_failed(block_hash) or (
                    _hdr_prev is not None and self.is_block_failed(bytes(_hdr_prev))
                ):
                    cached = self.is_block_failed(block_hash)
                    if not cached:
                        self._mark_block_failed(block_hash, _hdr_prev)
                    logger.info(
                        f"Header {block_hash.hex()[:16]}... from "
                        f"{peer.host}:{peer.port} "
                        f"{'is marked invalid (duplicate-invalid)' if cached else 'builds on an invalid block (bad-prevblk)'}"
                        f" — dropping batch"
                    )
                    if (not cached or not getattr(peer, "inbound", False)) and hasattr(
                        self.peer_manager, "misbehaving"
                    ):
                        from ouroboros.banman import SCORE_INVALID_BLOCK
                        self.peer_manager.misbehaving(
                            f"{peer.host}:{peer.port}", SCORE_INVALID_BLOCK,
                            "duplicate-invalid" if cached else "bad-prevblk",
                        )
                        self._drop_presync_state(peer)
                    return

                # Per-header PoW gate (BIP-130 anti-DoS).  Pre-2026-05-06
                # this loop only checked chain continuity, letting a peer
                # flood our 50K-slot queue with valid-prev forged-PoW
                # headers (audit RED #1).  We now require
                # ``double-SHA256(header) <= target(bits)`` before append.
                # Mirrors Bitcoin Core's CheckBlockHeader sequence.
                if not self._header_meets_pow(
                    header, pow_limit=self._header_pow_limit(),
                ):
                    self._headers_pow_rejected += 1
                    logger.warning(
                        f"Header {block_hash.hex()[:16]}... fails PoW "
                        f"(bits=0x{int(header.bits):08x}) from "
                        f"{peer.host}:{peer.port} — dropping batch"
                    )
                    # Treat as misbehavior: a peer that sends a header
                    # whose hash does not meet its claimed target is
                    # either attacking or corrupt.  Discard the rest of
                    # this batch and tell the peer manager.
                    peer.adjust_score(-20)
                    if hasattr(self.peer_manager, "misbehaving"):
                        addr = f"{peer.host}:{peer.port}"
                        self.peer_manager.misbehaving(
                            addr, 100, "header fails PoW (hash > target)"
                        )
                    self._drop_presync_state(peer)
                    return

                # NOTE: do NOT skip on `db.has_block_hash(block_hash)` here.
                # `BLOCKS_CF` retains every block we have ever received — it
                # is NOT pruned to the active chain when a block is
                # disconnected (e.g. by a `dumptxoutset` rollback or a reorg).
                # Skipping orphaned-but-stored headers and advancing
                # expected_prev along the OLD chain causes _validated_headers
                # slot 0 to become a header several blocks past our actual
                # tip: when block download then proceeds, the peer (correctly)
                # delivers a block whose BIP34 height does not match the slot
                # we requested it for, and validation rejects it with
                # "Invalid coinbase" forever.  See the 938231 vs 938349 wedge
                # in /data/nvme1/hashhog-mainnet/logs/ouroboros.log on
                # 2026-05-02 for the live manifestation.  Chain-prev
                # validation below catches all the cases the old skip was
                # papering over.

                # Validate chain continuity: header must extend expected_prev.
                header_prev = header.prev_blockhash if hasattr(header, 'prev_blockhash') else None
                if header_prev != expected_prev:
                    # ----------------------------------------------------------
                    # GAP1: competing-fork discovery.
                    #
                    # The header does NOT extend the active tip-anchored queue.
                    # Pre-fix this was unconditionally treated as
                    # "unconnecting" and the batch was dropped — so a heavier
                    # fork that forks BELOW our tip (R3's chain B in the proof)
                    # was never discovered and ouroboros stayed on chain A
                    # forever (the reorg-drop production blocker).
                    #
                    # Distinguish two cases by whether ``header_prev`` is a
                    # KNOWN hash — on our active best chain OR already in the
                    # fork store (so a multi-header fork batch chains onto its
                    # own earlier members):
                    #   * KNOWN prev  -> genuine competing FORK.  PoW already
                    #     passed above; store it in the SEPARATE bounded
                    #     ``_fork_headers`` store (NOT ``_validated_headers``,
                    #     which must stay linear + tip-anchored) and continue.
                    #     The validated cursor ``expected_prev`` is left pinned
                    #     to the active tip; the next fork header re-enters this
                    #     branch via its prev now being in ``_fork_headers``.
                    #   * UNKNOWN prev -> genuinely unconnecting.  Send a
                    #     getheaders with a FULL locator so the peer can find
                    #     our common ancestor and stream the bridging headers
                    #     (Core ProcessHeadersMessage nUnconnectingHeaders →
                    #     getheaders), keep the Core-parity DoS counter, and
                    #     break.
                    if self._fork_anchor_known(header_prev):
                        # NB: do NOT advance ``expected_prev`` and do NOT add to
                        # ``known_hashes`` — both track the TIP-ANCHORED
                        # validated chain only.  A subsequent header that
                        # builds on THIS fork header will re-enter this branch
                        # (its prev is now in ``_fork_headers`` →
                        # ``_fork_anchor_known`` True), so the whole fork batch
                        # accumulates in the fork store while the validated
                        # cursor stays pinned to the active tip.  Advancing
                        # ``expected_prev`` here would make the next fork header
                        # look like a tip-extension and wrongly append it to
                        # ``_validated_headers`` (slot-misalignment).
                        #
                        # bad-diffbits (Core validation.cpp:4088-4089) applies
                        # to fork headers too: AcceptBlockHeader runs
                        # ContextualCheckBlockHeader for EVERY header, not just
                        # tip-extending ones, so a difficulty-1 side chain must
                        # never reach the fork store (from where it can drive a
                        # reorg).
                        _fork_parent_h = self._fork_tip_height(header_prev)
                        if _fork_parent_h is None:
                            # Unanchored fork: the height is unknown, so the
                            # rule cannot be evaluated.  Failing to resolve
                            # must never mean "admit" — ask for the bridging
                            # headers and drop this one without penalty.
                            logger.debug(
                                "Fork header %s... has unresolvable height "
                                "(prev %s...) — requesting bridge, not storing",
                                block_hash.hex()[:16], header_prev.hex()[:16],
                            )
                            await self._maybe_send_fork_getheaders(
                                peer, header_prev
                            )
                            self._reset_unconnecting_headers(peer)
                            continue
                        _fork_height = _fork_parent_h + 1
                        _fork_provider = self._header_ancestor_provider(
                            header_prev, _fork_parent_h,
                            _db_tip_hash, _db_tip_height,
                            known_hashes, _batch_headers,
                        )
                        _fork_parent_info = _fork_provider(_fork_parent_h)
                        if _fork_parent_info is None:
                            # "I cannot reach the parent" is not "the header is
                            # invalid".  Core never conflates the two: a header
                            # whose prev is absent returns prev-blk-not-found
                            # (validation.cpp:4215-4217) and never reaches
                            # ContextualCheckBlockHeader, which asserts a
                            # non-null pindexPrev (validation.cpp:4083).
                            # Request the bridge; do NOT score the peer.
                            logger.debug(
                                "Fork header %s... at height %d: parent "
                                "unresolvable — requesting bridge, no penalty",
                                block_hash.hex()[:16], _fork_height,
                            )
                            await self._maybe_send_fork_getheaders(
                                peer, header_prev
                            )
                            self._reset_unconnecting_headers(peer)
                            continue
                        _ok, _reason, _exp = self._check_header_diffbits(
                            header, _fork_height, _fork_parent_info,
                            _fork_provider,
                        )
                        if not _ok:
                            self._headers_diffbits_rejected += 1
                            logger.warning(
                                "Fork header %s... at height %d REJECTED "
                                "(%s): bits=%#010x expected=%s parent=%s... "
                                "from %s:%s — dropping batch",
                                block_hash.hex()[:16], _fork_height, _reason,
                                int(header.bits),
                                f"{_exp:#010x}" if _exp is not None else "?",
                                header_prev.hex()[:16],
                                peer.host, peer.port,
                            )
                            peer.adjust_score(-20)
                            if hasattr(self.peer_manager, "misbehaving"):
                                self.peer_manager.misbehaving(
                                    f"{peer.host}:{peer.port}", 100,
                                    "bad-diffbits",
                                )
                            self._drop_presync_state(peer)
                            return
                        self._store_fork_header(block_hash, header, header_prev)
                        _last_fork_hash = block_hash
                        logger.info(
                            f"Fork header {block_hash.hex()[:16]}... stored "
                            f"(prev {header_prev.hex()[:16]}... is known, "
                            f"does not extend active tip) from "
                            f"{peer.host}:{peer.port}"
                        )
                        # A connecting (fork-extending) batch is NOT
                        # unconnecting — reset the per-peer counter, matching
                        # Core's nUnconnectingHeaders=0 on any header that
                        # links to our block index.
                        self._reset_unconnecting_headers(peer)
                        continue

                    logger.warning(
                        f"Header {block_hash.hex()[:16]}... does not connect "
                        f"(expected prev {expected_prev.hex()[:16]}..., "
                        f"got {header_prev.hex()[:16] if header_prev else 'None'}...) — "
                        f"dropping remaining {len(headers_msg.headers) - accepted} headers"
                    )
                    # Core-parity unconnecting-headers counter: when the
                    # FIRST header of the batch fails the chain-continuity
                    # check (accepted == 0), this is the
                    # ``nUnconnectingHeaders`` case in
                    # net_processing.cpp::ProcessHeadersMessage.
                    # Tolerate up to MAX_NUM_UNCONNECTING_HEADERS_MSGS=10
                    # successive misses before banning the peer.  Pre-fix,
                    # ouroboros silently ``break``ed with no penalty; see
                    # CORE-PARITY-AUDIT/_header-sync-dos-cross-impl-audit-2026-05-06-part1.md
                    # (Pattern B).
                    if accepted == 0:
                        # Core nUnconnectingHeaders → getheaders: ask this peer
                        # for the bridging headers (full locator) BEFORE the
                        # DoS break, so an honest peer announcing a fork whose
                        # base we haven't seen yet can backfill it.  Rate-
                        # limited per first-unknown-hash; does NOT itself
                        # exempt the peer from the misbehavior counter below.
                        await self._maybe_send_fork_getheaders(peer, block_hash)
                        if self._note_unconnecting_headers(peer):
                            addr = f"{peer.host}:{peer.port}"
                            logger.warning(
                                f"Peer {addr} exceeded "
                                f"MAX_NUM_UNCONNECTING_HEADERS_MSGS="
                                f"{_MAX_NUM_UNCONNECTING_HEADERS_MSGS}, "
                                f"misbehaving + dropping presync state"
                            )
                            peer.adjust_score(-20)
                            if hasattr(self.peer_manager, "misbehaving"):
                                self.peer_manager.misbehaving(
                                    addr, 20, "too many unconnecting headers"
                                )
                            self._reset_unconnecting_headers(peer)
                            self._drop_presync_state(peer)
                    break

                # ------------------------------------------------------------
                # bad-diffbits — Core's FIRST ContextualCheckBlockHeader gate
                # (validation.cpp:4088-4089), reached from AcceptBlockHeader
                # (validation.cpp:4224) for every header, including these.
                #
                # Runs AFTER _header_meets_pow (CheckBlockHeader / "high-hash",
                # validation.cpp:3832) and AFTER chain continuity has fixed the
                # parent, and BEFORE the header is admitted to any store —
                # matching Core's order and its early exit in
                # ProcessNewBlockHeaders.
                #
                # The height is derived POSITIONALLY from the tip-anchored
                # queue (slot i == db_tip_height + 1 + i), which is why the
                # queue-anchor invariant is asserted at the top of this
                # function: a stale queue makes every height wrong and inverts
                # the check.
                # ------------------------------------------------------------
                if _db_tip_height is None:
                    logger.error(
                        "Cannot derive header heights (DB tip unreadable) — "
                        "refusing to admit headers without the bad-diffbits "
                        "check"
                    )
                    return
                # Height comes from the PARENT'S IDENTITY, never from the queue
                # LENGTH.  Core derives it exactly this way —
                # `nHeight = pindexPrev->nHeight + 1` (validation.cpp:4084),
                # off the looked-up parent index, not off any counter.
                #
                # `len(self._validated_headers)` is only equal to the parent's
                # position when every earlier header in this batch was
                # APPENDED.  The duplicate-skip path above (:3593) advances
                # `expected_prev` WITHOUT appending, so after a peer re-sends
                # headers we already hold, the length overshoots the cursor.
                # A batch of [A1,A2,B0,…] where we already hold A1..A5 and B0
                # forks off A2 then derived height db_tip+5+1 for a header
                # whose true height is db_tip+3 — and the ancestor provider,
                # whose queue cross-check correctly refused to answer for a
                # parent at the wrong height, returned None.  That became
                # "diffbits-check-error" and a 100-point ban on a peer serving
                # a perfectly honest competing branch.
                _parent_slot = known_hashes.get(expected_prev)
                if _parent_slot is not None:
                    _parent_height = _db_tip_height + 1 + _parent_slot
                elif expected_prev == _db_tip_hash:
                    _parent_height = _db_tip_height
                else:
                    _parent_height = None

                if _parent_height is None:
                    # We cannot place the parent, so we cannot evaluate the
                    # rule.  That is OUR uncertainty, not peer misbehaviour:
                    # Core in this position has already returned
                    # "prev-blk-not-found" from AcceptBlockHeader
                    # (validation.cpp:4215-4217) and asks for the bridging
                    # headers.  Ask, drop the batch, do NOT score the peer.
                    logger.debug(
                        "Header %s... has unplaceable parent %s... — "
                        "requesting bridge, not admitting",
                        block_hash.hex()[:16],
                        (expected_prev or b"").hex()[:16],
                    )
                    await self._maybe_send_fork_getheaders(peer, expected_prev)
                    self._drop_presync_state(peer)
                    return

                # A header building on an INTERIOR queue member is a competing
                # fork, not a tip extension.  Appending it would break the
                # linear tip-anchored invariant (slot i == db_tip+1+i) that
                # every height derivation here depends on, silently poisoning
                # the heights of everything after it.  Core keeps forks in the
                # same block index precisely because that index is a tree; our
                # queue is a list and cannot represent one.
                if _parent_slot is not None and _parent_slot != len(self._validated_headers) - 1:
                    logger.debug(
                        "Header %s... builds on queue slot %d (tip slot %d) — "
                        "competing fork, not admitting to the linear queue",
                        block_hash.hex()[:16], _parent_slot,
                        len(self._validated_headers) - 1,
                    )
                    await self._maybe_send_fork_getheaders(peer, expected_prev)
                    self._drop_presync_state(peer)
                    return

                _height = _parent_height + 1
                _provider = self._header_ancestor_provider(
                    header_prev if header_prev is not None else expected_prev,
                    _parent_height,
                    _db_tip_hash, _db_tip_height,
                    known_hashes, _batch_headers,
                )
                _parent_info = _provider(_parent_height)
                if _parent_info is None:
                    # Same distinction as above, one layer down: the rule is
                    # unevaluable because we cannot reach the parent, which is
                    # NOT evidence the header is bad.  Core cannot reach this
                    # state at all — ContextualCheckBlockHeader asserts
                    # pindexPrev != nullptr (validation.cpp:4083) and
                    # GetAncestor within a fully-linked index cannot fail.
                    # Never convert our own gap into a ban.
                    logger.debug(
                        "Header %s... at height %d: parent unresolvable — "
                        "requesting bridge, not admitting (no penalty)",
                        block_hash.hex()[:16], _height,
                    )
                    await self._maybe_send_fork_getheaders(peer, expected_prev)
                    self._drop_presync_state(peer)
                    return
                _ok, _reason, _exp = self._check_header_diffbits(
                    header, _height, _parent_info, _provider
                )
                if not _ok:
                    self._headers_diffbits_rejected += 1
                    logger.warning(
                        "Header %s... at height %d REJECTED (%s): "
                        "bits=%#010x expected=%s parent=%s... from %s:%s — "
                        "dropping batch",
                        block_hash.hex()[:16], _height, _reason,
                        int(header.bits),
                        f"{_exp:#010x}" if _exp is not None else "?",
                        (header_prev or b"").hex()[:16],
                        peer.host, peer.port,
                    )
                    peer.adjust_score(-20)
                    if hasattr(self.peer_manager, "misbehaving"):
                        self.peer_manager.misbehaving(
                            f"{peer.host}:{peer.port}", 100, "bad-diffbits"
                        )
                    self._drop_presync_state(peer)
                    return

                known_hashes[block_hash] = len(self._validated_headers)
                self._validated_headers.append((block_hash, header))
                expected_prev = block_hash
                accepted += 1
                presync_feed.append(header)

            # G8 — nMinimumChainWork gate (Bitcoin Core validation.cpp:4229).
            #
            # When the caller has NOT already cleared this batch via the
            # PRESYNC / headerssync state machine (``min_pow_checked=False``),
            # compute the cumulative proof-of-work contributed by every header
            # in the current validated-headers queue and reject the batch if it
            # falls below ``nMinimumChainWork``.  This closes the dead-helper
            # gap: ``validate_minimum_chain_work`` exists in the Rust
            # ``PyChainParams`` / ``ferrous-utils/sync/src/validate/header.rs``
            # but was never wired from Python; the equivalent Python path uses
            # ``_sync_module.get_minimum_chain_work`` from config.py, which
            # also delegates to the same Rust symbol.
            #
            # The check is placed AFTER the per-header PoW + chain-continuity
            # loop so that we roll back only NEW headers (accepted in this
            # batch) when the threshold isn't met — consistent with Core
            # rejecting each header individually when min_pow_checked=False
            # (the batch semantics here are equivalent: all-or-nothing per
            # call, matching ``ProcessNewBlockHeaders``' early-exit semantics).
            # Core: `if (!already_validated_work && TryLowWorkHeadersSync(...))`
            # (net_processing.cpp:3064).  A peer whose chain crossed the bar in
            # PRESYNC is exempt for the REDOWNLOAD pass that follows — without
            # this the redownloaded headers would hit the same gate that sent
            # us into presync and the walk could never terminate.
            _already_validated_work = self._peer_key(peer) in self._lowwork_validated
            if (
                accepted > 0
                and not min_pow_checked
                and not _already_validated_work
                and _has_sync_module
            ):
                try:
                    # Replay-harness escape hatch (default UNSET => production
                    # behaviour BYTE-FOR-BYTE; the chainparams value is used).
                    # When OUROBOROS_MINCHAINWORK_OVERRIDE is set, use it as
                    # nMinimumChainWork instead. This lets a TRUSTED capped
                    # block-replay server drive a from-GENESIS differential
                    # replay: a genesis-first chain's cumulative work is below
                    # mainnet nMinimumChainWork by definition, so the G8
                    # low-work rollback below would otherwise re-request the
                    # first batch forever and never advance the header tip.
                    # Value is hex (0x-optional); "0" disables the G8 gate.
                    # This is an IBD-liveness knob only — it never weakens any
                    # per-header PoW / continuity consensus check above it.
                    _mcw_override = os.environ.get("OUROBOROS_MINCHAINWORK_OVERRIDE")
                    if _mcw_override is not None and _mcw_override.strip() != "":
                        _s = _mcw_override.strip().lower()
                        if _s.startswith("0x"):
                            _s = _s[2:]
                        min_work_int = int(_s or "0", 16)
                    else:
                        min_work_hex = _sync_module.get_minimum_chain_work(
                            self.peer_manager.network
                            if hasattr(self.peer_manager, "network")
                            else "mainnet"
                        )
                        min_work_int = int(min_work_hex, 16)
                    if min_work_int > 0:
                        # Compute the TOTAL chain work of the candidate chain,
                        # exactly as Bitcoin Core does in
                        # net_processing.cpp::TryLowWorkHeadersSync:
                        #     total_work = chain_start_header.nChainWork
                        #                  + CalculateClaimedHeadersWork(headers)
                        # i.e. the work of the block the new headers fork
                        # FROM, plus the work of the new headers themselves.
                        #
                        # `_validated_headers` only holds headers not yet
                        # downloaded as blocks; it always connects to our
                        # active DB tip (enforced by the `expected_prev`
                        # anchor + per-header chain-continuity check above).
                        # The base term is therefore the cumulative chain
                        # work already stored at the DB tip.  Omitting it —
                        # the pre-fix behaviour — measured only the work of
                        # the few thousand in-flight headers and rejected
                        # EVERY batch with `too-little-chainwork` once the
                        # node was past genesis, wedging sync indefinitely
                        # (mainnet stall at h=948464, 2026-05-19).
                        base_chain_work = 0
                        try:
                            _, _db_tip_height = self.db.get_best_block()
                            _base = self.db.get_chainwork_by_height(
                                _db_tip_height
                            )
                            # Coerce defensively: an older Rust build (or a
                            # test stub) may return a non-int.  Falling back
                            # to a 0 base only makes the gate STRICTER, never
                            # weaker, so it is always safe.
                            base_chain_work = int(_base) if _base else 0
                            # Snapshot-offset correction.  A datadir
                            # bootstrapped from an assumeUTXO snapshot
                            # BEFORE the snapshot loader persisted the
                            # snapshot block's BlockMetadata has every
                            # post-snapshot block's stored chainwork
                            # accumulated from 0 — ~32x too small — so
                            # this raw `base` understates the true
                            # cumulative work and the gate below rejects
                            # every honest mainnet batch (the
                            # too-little-chainwork brick, 2026-05-19).
                            # `detect_snapshot_chainwork_offset` returns
                            # the canonical snapshot-height chainwork to
                            # add back; it returns 0 for a correctly
                            # built datadir, so adding it is always safe
                            # and never weakens the gate.
                            try:
                                base_chain_work += (
                                    self._snapshot_chainwork_offset()
                                )
                            except Exception as _oe:
                                logger.debug(
                                    f"G8: snapshot-offset detect failed "
                                    f"({_oe}); using uncorrected base"
                                )
                        except Exception as _e:
                            logger.debug(
                                f"G8: could not read DB-tip chainwork "
                                f"({_e}); using 0 base"
                            )
                        # G8 LIVENESS GUARD (2026-07-20, GEN-OURO 434499
                        # wedge, final layer): a 0 base at a NON-ZERO tip is
                        # not "stricter but safe" — it is a permanent sync
                        # brick.  With the chainwork index unreadable at the
                        # tip (index gap / older writer), base=0 makes
                        # base+window < nMinimumChainWork true for EVERY
                        # batch, and the rollback below silently un-appends
                        # each one at DEBUG — the queue never fills, blocks
                        # are never requested, the node freezes at its tip
                        # forever.  Core cannot enter this state (nChainWork
                        # is in-memory and always present at the fork point).
                        # A tip of 434k+ FULLY-VALIDATED blocks (scripts on)
                        # already embodies the work the gate is probing for;
                        # per-header PoW + chain continuity above remain
                        # enforced.  Skip the gate LOUDLY instead of bricking.
                        if base_chain_work == 0 and _db_tip_height and _db_tip_height > 0:
                            _now = time.time()
                            if _now - getattr(self, "_last_g8_skip_log", 0.0) > 60.0:
                                self._last_g8_skip_log = _now
                                logger.warning(
                                    f"G8 low-work gate SKIPPED: chainwork "
                                    f"index unreadable at tip "
                                    f"{_db_tip_height} (base=0) — accepting "
                                    f"batch on per-header PoW+continuity "
                                    f"only. Backfill the chainwork index to "
                                    f"restore the gate."
                                )
                            raise _G8SkipGate()
                        headers_work = sum(
                            self._bits_to_work(int(hdr.bits))
                            for _, hdr in self._validated_headers
                        )
                        batch_work = base_chain_work + headers_work
                        if batch_work < min_work_int:
                            # Roll back: DO NOT COMMIT the headers we just
                            # appended — the candidate chain has not yet proven
                            # enough cumulative work.
                            # Hash of the last header that actually linked
                            # into the tip-anchored queue — the point a PRESYNC
                            # continuation must resume from.  Read BEFORE the
                            # rollback: `headers[-1]` is not necessarily it (a
                            # batch can stop short on a fork/unconnecting
                            # header while `accepted` is still > 0).
                            _lowwork_resume = (
                                self._validated_headers[-1][0]
                                if self._validated_headers else None
                            )
                            # Height + nBits of that same header.  The queue is
                            # tip-anchored (slot i == db_tip + 1 + i), so the
                            # last slot sits at db_tip + len(queue).  PRESYNC
                            # needs both to keep checking Core's
                            # PermittedDifficultyTransition across batches.
                            _lowwork_resume_height = (
                                int(_db_tip_height or 0) + len(self._validated_headers)
                            )
                            _lowwork_resume_bits = (
                                int(self._validated_headers[-1][1].bits)
                                if self._validated_headers else 0
                            )
                            del self._validated_headers[-accepted:]
                            self._headers_pow_rejected += accepted
                            # WARNING (rate-limited), not DEBUG: this rollback
                            # silently un-appending every batch was invisible
                            # for hours during the 2026-07-20 wedge — a gate
                            # that stalls sync must be loud.
                            _now = time.time()
                            if _now - getattr(self, "_last_g8_reject_log", 0.0) > 60.0:
                                self._last_g8_reject_log = _now
                                logger.warning(
                                    f"G8: batch of {accepted} headers from "
                                    f"{peer.host}:{peer.port} not committed: "
                                    f"cumulative work {batch_work:#066x} "
                                    f"(base {base_chain_work:#066x} + headers "
                                    f"{headers_work:#066x}) < nMinimumChainWork "
                                    f"{min_work_int:#066x} "
                                    f"(too-little-chainwork; G8, low-work presync)"
                                )
                            # Bitcoin Core NEVER punishes a peer for serving a
                            # low-work header chain.  In
                            # net_processing.cpp::MaybePunishNodeForBlock the
                            # BLOCK_HEADER_LOW_WORK result is a bare `break`
                            # (no Misbehaving), and low-work chains are routed
                            # through presync (TryLowWorkHeadersSync) which
                            # stores nothing and bans no one — it just keeps
                            # requesting header batches until cumulative work
                            # reaches nMinimumChainWork.  A fresh node syncing
                            # from genesis is BELOW nMinimumChainWork by
                            # definition, so every honest genesis-first batch
                            # would otherwise be treated as an attack and the
                            # serving peer banned, permanently bricking IBD.
                            # We therefore do NOT adjust score or flag
                            # misbehaving here; the per-header PoW gate above
                            # (a genuine BLOCK_CONSENSUS violation) still bans,
                            # and the presync/HeadersSyncState layer remains the
                            # anti-DoS bound for low-difficulty header floods.
                            self._drop_presync_state(peer)
                            # Core TryLowWorkHeadersSync: open a PRESYNC walk on
                            # this peer and KEEP ASKING.  Returning here without
                            # it — the pre-fix behaviour — is what froze a
                            # legitimately-below-the-bar node at its tip: the
                            # same batch was re-requested and re-rolled-back
                            # every tick, forever.
                            await self._begin_lowwork_presync(
                                len(headers_msg.headers), _lowwork_resume,
                                _lowwork_resume_height, _lowwork_resume_bits, peer,
                                base_chain_work + headers_work, min_work_int,
                            )
                            return
                except Exception as _e:
                    # Defense-in-depth: a Rust-side error in
                    # get_minimum_chain_work must NOT break header sync.
                    # Log and continue — the presync state machine is the
                    # primary anti-DoS defense; this gate is defense-in-depth.
                    logger.debug(
                        f"get_minimum_chain_work raised: {_e} — "
                        f"skipping G8 check for this batch"
                    )

            # Successful connecting batch resets the per-peer
            # unconnecting-headers counter (Core's
            # ``nUnconnectingHeaders = 0`` in the success path).
            if _log_batch:
                logger.info(
                    f"[batch-anatomy] outcome: accepted={accepted} "
                    f"queue_now={len(self._validated_headers)}"
                )
            if accepted > 0:
                self._reset_unconnecting_headers(peer)
                # Track the peer's live best-known height (Core's
                # UpdateBlockAvailability on the last header of a batch —
                # net_processing.cpp:2668).  The validated-header queue is
                # anchored to our DB tip and chain-continuity-checked above,
                # so slot N holds the header at height db_tip+1+N; the last
                # slot is therefore the highest header this peer has revealed.
                # Feeding this to note_block_height keeps header-sync peer
                # selection from relying on the frozen handshake start_height.
                try:
                    _, _hdr_tip_height = self.db.get_best_block()
                    _h = _hdr_tip_height + len(self._validated_headers)
                    _upd = getattr(peer, "update_synced_headers", None)
                    if callable(_upd):
                        _upd(_h)
                    else:
                        peer.note_block_height(_h)
                except Exception as _e:
                    logger.debug(
                        f"note_block_height (headers) failed for "
                        f"{peer.host}:{peer.port}: {_e}"
                    )

            # Hand the freshly-accepted, PoW-validated, chain-connected
            # headers to the Rust ``PyHeadersSyncState`` for commitment
            # tracking + cumulative-work accounting.  This is the
            # defense-in-depth presync layer: even if an attacker were to
            # somehow slip past the per-header PoW gate (e.g., via a fork
            # of unbounded difficulty drops), the cumulative-work check
            # vs ``nMinimumChainWork`` and the 1-bit commitments still
            # detect bogus chains.
            #
            # Note: we feed only freshly-appended headers, not duplicates
            # already in our queue.  Errors from the Rust state machine
            # are logged + the state is dropped (it self-finalises to
            # ``Final``); failure does NOT roll back the per-header
            # accept already done — the PoW gate above is the
            # consensus-relevant gate, the presync is anti-DoS only.
            # Track whether the presync state machine requested an
            # additional GETHEADERS even though this message was not full.
            # This happens on PRESYNC→REDOWNLOAD transition: the state
            # machine signals request_more=True regardless of message size
            # so that we re-request headers from the chain start for the
            # redownload pass.  Mirrors Core's ProcessNextHeaders logic:
            #   if (full_headers_message || state == REDOWNLOAD) request_more = true
            # headerssync.cpp:85-89.
            _presync_request_more: bool = False

            if presync_feed:
                presync = self._get_presync_state(peer)
                if presync is not None:
                    try:
                        full_message = len(headers_msg.headers) >= 2000
                        serialized = [h.serialize() for h in presync_feed]
                        result = presync.process_headers(serialized, full_message)
                        if not result.success:
                            self._headers_presync_failures += 1
                            logger.warning(
                                f"PyHeadersSyncState rejected batch from "
                                f"{peer.host}:{peer.port}: {result.error}"
                            )
                            self._drop_presync_state(peer)
                        else:
                            # Bug 6 fix: honour request_more from the state
                            # machine even when the message is not full.
                            # When PRESYNC transitions to REDOWNLOAD on a
                            # sub-2000-header batch the Rust side sets
                            # request_more=True; we must propagate that so
                            # the continuation GETHEADERS fires.
                            # Core: headerssync.cpp:85-89.
                            _presync_request_more = bool(result.request_more)
                    except Exception as e:
                        # Defense-in-depth only: a Rust-side error here
                        # must not break header sync.  Log + drop the
                        # state so a later batch can retry from scratch.
                        logger.debug(
                            f"PyHeadersSyncState.process_headers raised: {e}"
                        )
                        self._drop_presync_state(peer)

            if accepted:
                logger.info(
                    f"Validated {accepted} new headers (queue: {len(self._validated_headers)})"
                )
                # Reset sync peer stall timer on successful headers
                if peer == self._header_sync_peer:
                    self._header_sync_time = time.time()
                # Kick off block downloads for the next window.
                await self._request_next_blocks()

                # Ask for more headers when:
                #   (a) full batch (2000 headers) — more likely available, OR
                #   (b) presync state machine flagged request_more — signals
                #       a PRESYNC→REDOWNLOAD transition that requires a
                #       continuation even on a sub-2000 batch.
                # Core: ProcessNextHeaders request_more logic — headerssync.cpp:84-89.
                # Sent BEFORE draining so a drain that empties _validated_headers
                # cannot drop the continuation locator.
                if (
                    self._validated_headers
                    and (len(headers_msg.headers) >= MAX_HEADERS_RESULTS or _presync_request_more)
                ):
                    # Send continuation to the SAME peer (which is the sync
                    # peer).  This ensures sequential header batches from one
                    # peer, avoiding out-of-order interleaving.
                    target = self._header_sync_peer if self._header_sync_peer and self._header_sync_peer.is_connected() else peer
                    network = self.peer_manager.network if hasattr(self.peer_manager, 'network') else "mainnet"
                    last_hash = self._validated_headers[-1][0]
                    getheaders = GetHeadersMessage(
                        version=70015,
                        locator_hashes=[last_hash],
                        hash_stop=b'\x00' * 32,
                    )
                    try:
                        await target.send_message(getheaders.to_network_message(network))
                        self._header_sync_time = time.time()
                        logger.info(f"Requesting more headers after {last_hash.hex()[:16]}... from {target.host}")
                    except Exception as e:
                        logger.error(f"Failed to request continuation headers: {e}")

                # If the frontier block body is ALREADY buffered (e.g., inv
                # direct-fetch or compact block beat headers), drain it now
                # instead of waiting up to IDLE_SYNC_LOOP_SLEEP in sync_loop.
                if self._validated_headers and self._validated_headers[0][0] in self._ibd_block_buffer:
                    await self._drain_block_buffer()
            elif self._validated_headers:
                # Duplicate re-send of a gap we already queued (the live
                # 1171-header loop): Core still calls FindNextBlocksToDownload
                # after a known-headers message.  Do not wait for accepted>0.
                await self._request_next_blocks()
                if self._validated_headers and self._validated_headers[0][0] in self._ibd_block_buffer:
                    await self._drain_block_buffer()

            # Resume-after-long-gap stall guard.  If N consecutive batches
            # accept nothing new AND we still have not requested a body,
            # force tip+1 getdata on this peer rather than looping forever.
            if (
                accepted == 0
                and self._validated_headers
                and not self.requested_blocks
            ):
                self._stalled_header_batches += 1
                if self._stalled_header_batches >= HEADER_STALL_BATCHES:
                    logger.warning(
                        "[header-stall-guard] %d consecutive header batches "
                        "from %s:%s accepted 0 new headers and requested 0 "
                        "blocks (queue=%d) — forcing header→block transition",
                        self._stalled_header_batches,
                        peer.host, peer.port,
                        len(self._validated_headers),
                    )
                    await self._force_block_download_from(peer)
            else:
                self._stalled_header_batches = 0

            # GAP1 → GAP2/GAP3 trigger: if this batch admitted competing-fork
            # headers, evaluate whether the fork is now STRICTLY HEAVIER than
            # our active best chain and, if so, kick off the bridging-body
            # download that GAP2/GAP3 route through the submitblock reorg
            # machinery.  Done after the tip-extension path above so the
            # normal IBD / tip-extend flow is untouched when no fork headers
            # were stored.
            if (
                self._fork_headers_stored > _fork_stored_before
                and _last_fork_hash is not None
            ):
                await self._maybe_trigger_fork_download(_last_fork_hash, peer)

        except Exception as e:
            logger.error(f"Error handling headers from {peer.host}:{peer.port}: {e}")
            # Gate 6: a system fault (header-store write, DB read, OOM, a
            # reorg that hit one) is not the peer's misbehaviour.  Core's
            # ProcessMessages catch never punishes; header verdicts are
            # scored on their own explicit paths above.
            if is_system_error(e):
                return
            peer.adjust_score(-2)
            if hasattr(self.peer_manager, 'misbehaving'):
                addr = f"{peer.host}:{peer.port}"
                self.peer_manager.misbehaving(addr, 20, f"invalid headers: {e}")

    async def _maybe_trigger_fork_download(
        self, fork_tip_hash: bytes, peer: Peer
    ) -> bool:
        """If the stored fork ending at ``fork_tip_hash`` is STRICTLY HEAVIER
        than our active best chain, begin downloading its bridging bodies
        (GAP2) so the fork can be routed through the submitblock side-branch
        reorg machinery (GAP3).

        PART 1 (this phase) implements the heavier-fork DECISION and records
        the candidate; the body-download (``_request_fork_blocks``) and the
        route-through (``_attach_side_branch_block`` callback) are wired in the
        GAP2/GAP3 phases.  This method is the single entry point both phases
        will hang off, and it is also re-evaluated each sync_loop tick (PART 5)
        so a fork that becomes heavier later still triggers.

        Chain selection uses cumulative 256-bit chainwork (Core
        CBlockIndexWorkComparator: nChainWork first, then first-seen
        sequence-id tie-break).  Reorg only on STRICTLY greater work;
        equal-work forks keep the current tip.

        Returns True iff the fork was found strictly heavier (a download was
        requested or would be once GAP2 lands).
        """
        fork_height = self._fork_tip_height(fork_tip_hash)
        if fork_height is None:
            # Fork does not anchor to a known active-chain ancestor yet (a
            # bridging header is still missing).  Chase the missing base by
            # asking this peer for more headers with a full locator.
            await self._maybe_send_fork_getheaders(peer, fork_tip_hash)
            return False
        try:
            _, active_height = self.db.get_best_block()
        except Exception:
            active_height = -1

        # --- Cumulative chainwork comparison (Core arith_uint256 semantics) ---
        # Prefer exact 256-bit chainwork over the height shortcut: at a
        # difficulty-adjustment boundary, a shorter fork can have MORE work
        # than the active tip if it carries harder blocks.
        fork_cw = self._fork_tip_chainwork(fork_tip_hash)
        try:
            active_cw = self.db.get_chainwork_by_height(active_height) if active_height >= 0 else 0
        except Exception:
            active_cw = 0

        # Use exact chainwork comparison only when BOTH values are available:
        # fork_cw is not None (fork store is complete) AND active_cw > 0
        # (the active tip's cumulative work is persisted in the DB).
        # If the active tip's chainwork is 0 (unavailable), comparing fork
        # incremental work against 0 would always favour the fork — wrong.
        if fork_cw is not None and active_cw > 0:
            # Chainwork data available: use exact comparison.
            if fork_cw <= active_cw:
                # Not strictly heavier (equal work = first-seen tie-break,
                # keep the current tip per CBlockIndexWorkComparator).
                logger.debug(
                    "Fork tip %s... h=%d cw=0x%064x not strictly heavier than "
                    "active h=%d cw=0x%064x; stored only",
                    fork_tip_hash.hex()[:16], fork_height, fork_cw,
                    active_height, active_cw,
                )
                return False
        else:
            # Chainwork basis unavailable (old datadir / pre-persistence
            # rows). REFUSE to reorganise (#49, 2026-08-27): Core selects
            # chains on cumulative work alone (CBlockIndexWorkComparator,
            # validation.cpp:3114-3123) — a HEIGHT term must never drive a
            # disconnect (the #45 length-beats-work class; a taller
            # min-difficulty fork carrying less work would have evicted the
            # heavier chain here). Keep the current tip until header sync /
            # backfill repopulates the work basis; requesting more headers
            # is the only action height may motivate.
            logger.warning(
                "Fork tip %s... h=%d vs active h=%d: NO CHAINWORK BASIS "
                "(fork_cw=%s, active_cw=%d) — refusing height-based reorg; "
                "keeping current tip until work data is available",
                fork_tip_hash.hex()[:16], fork_height, active_height,
                "None" if fork_cw is None else hex(fork_cw), active_cw,
            )
            return False

        # Strictly heavier — this fork should become the active chain.
        self._fork_reorg_triggered += 1
        logger.warning(
            "Heavier competing fork discovered: tip %s... h=%d "
            "cw=0x%064x > active h=%d cw=0x%064x — requesting bridging "
            "bodies for reorg",
            fork_tip_hash.hex()[:16], fork_height, fork_cw,
            active_height, active_cw,
        )
        # GAP2 hand-off: download the missing bridging bodies, then GAP3
        # routes the completed bridge through the submitblock side-branch
        # reorg path.  ``_request_fork_blocks`` short-circuits to the GAP3
        # attach/reorg directly when every bridging body is already present
        # (e.g. the bodies arrived via the normal inv/getdata path before the
        # heavier-fork trigger fired).
        try:
            await self._request_fork_blocks(fork_tip_hash, peer)
        except Exception as e:
            logger.error(f"_request_fork_blocks failed: {e}", exc_info=True)
        return True

    def _fork_bridge_chain(
        self, fork_tip_hash: bytes
    ) -> tuple[list[bytes], bytes | None, int | None] | None:
        """Walk ``_fork_header_prev`` from ``fork_tip_hash`` down to the first
        ancestor that is on the ACTIVE chain (the common ancestor / fork
        point).

        Returns ``(bridge_hashes, ancestor_hash, ancestor_height)`` where
        ``bridge_hashes`` is the fork chain in FORWARD order
        (ancestor+1 … fork_tip), ``ancestor_hash`` is the common-ancestor block
        on the active chain, and ``ancestor_height`` is its active-chain
        height.  Returns ``None`` if the fork does not yet anchor to a known
        active-chain block within ``MAX_REORG_DEPTH`` hops (a bridging header
        is still missing — the caller should chase it with getheaders).

        This is the descent the GAP2 download and GAP3 attach both need: the
        same edge-set ``_fork_tip_height`` walks, but it returns the full
        ordered hash list rather than just the height.  No tip floor — a fork
        body may be at or below the active tip height (Core stores side-branch
        blocks in the index regardless of height).
        """
        bridge_rev: list[bytes] = []
        cursor = fork_tip_hash
        # +1 over the cap so a bridge exactly at MAX_REORG_DEPTH still resolves;
        # the rpc reorg loop applies the authoritative depth cap itself.
        for _ in range(MAX_REORG_DEPTH + 2):
            anchor_h = self._resolve_active_height(cursor)
            if anchor_h is not None:
                # cursor is the common ancestor on the active chain; everything
                # collected so far is the fork bridge above it.
                bridge_rev.reverse()
                return bridge_rev, cursor, anchor_h
            bridge_rev.append(cursor)
            prev = self._fork_header_prev.get(cursor)
            if prev is None:
                # Walked off the known fork edges without reaching the active
                # chain — a bridging header is missing.
                return None
            cursor = prev
        # Exceeded the walk bound without anchoring — too deep / cyclic.
        return None

    async def _request_fork_blocks(self, fork_tip_hash: bytes, peer: Peer) -> None:
        """GAP2: download the missing bridging bodies of the heavier fork that
        ends at ``fork_tip_hash``.

        Descends ``_fork_header_prev`` from the fork tip to the common ancestor
        on the active chain, requesting (``MSG_WITNESS_BLOCK`` getdata) every
        fork body we do NOT already have buffered in ``_fork_block_bytes``.  The
        request bypasses the IBD head-of-window / buffer-pressure throttle
        (those gates are anchored to the active-tip download window, which a
        below-tip fork body is never part of) but still records each request in
        ``requested_blocks`` / ``_block_request_peer`` so the normal in-flight
        bookkeeping + timeout re-request path covers fork bodies too.  Honours
        the global in-flight cap so a deep fork cannot blow past
        ``_max_blocks_in_flight``.

        Once every bridging body is present this defers to
        ``_complete_fork_bridge`` (GAP3) immediately, so a fork whose bodies all
        arrived before the heavier-fork trigger fired reorgs without waiting for
        the next delivery.
        """
        chain = self._fork_bridge_chain(fork_tip_hash)
        if chain is None:
            # Bridge incomplete — a header is missing.  Chase it.
            await self._maybe_send_fork_getheaders(peer, fork_tip_hash)
            return
        bridge_hashes, _ancestor_hash, _ancestor_h = chain
        if bridge_hashes and self.is_block_failed(_ancestor_hash):
            self._invalid_block_found(
                bridge_hashes[0],
                "bad-prevblk in fork request",
                descendants=[
                    (bridge_hashes[_j], bridge_hashes[_j - 1])
                    for _j in range(1, len(bridge_hashes))
                ],
                verdict=False,
                prev=_ancestor_hash,
            )
            self._discard_fork(fork_tip_hash)
            return
        for _idx, _bh in enumerate(bridge_hashes):
            if self.is_block_failed(_bh):
                self._invalid_block_found(
                    _bh,
                    "duplicate-invalid in fork request",
                    descendants=[
                        (bridge_hashes[_j], bridge_hashes[_j - 1])
                        for _j in range(_idx + 1, len(bridge_hashes))
                    ],
                    verdict=False,
                    prev=_ancestor_hash if _idx == 0 else bridge_hashes[_idx - 1],
                )
                self._discard_fork(fork_tip_hash)
                return

        # Core CanServeWitnesses: bodies are only fetched from NODE_WITNESS
        # peers.  A pre-segwit peer may still announce the fork (headers
        # above), but the body getdata waits for a witness-capable peer
        # (the per-tick _recheck_forks re-evaluation).
        if not _can_serve_witness_blocks(peer):
            return

        ibd_owned = [h for h in bridge_hashes if self._is_ibd_wanted(h)]
        missing = [
            h for h in bridge_hashes
            if h not in self._fork_block_bytes
            and not self._have_fork_body(h)
            and h not in ibd_owned
        ]
        if ibd_owned and not missing:
            # Locator-replayed IBD hashes, not a complete side-branch.
            return
        if not missing:
            # Every bridging body is in hand — go straight to attach + reorg.
            await self._complete_fork_bridge(fork_tip_hash)
            return

        network = (
            self.peer_manager.network
            if hasattr(self.peer_manager, "network")
            else "mainnet"
        )
        now = time.time()
        to_request: list[tuple[int, bytes]] = []
        for h in missing:
            if h in self.requested_blocks:
                continue  # already in flight (this or another peer)
            if len(self.requested_blocks) + len(to_request) >= self._max_blocks_in_flight:
                # Respect the global in-flight cap; the per-tick _recheck_forks
                # re-evaluation (PART 5) will request the rest as slots free up.
                break
            to_request.append((MSG_WITNESS_BLOCK, h))

        if not to_request:
            return
        getdata = GetDataMessage(inventory=to_request)
        try:
            await peer.send_message(getdata.to_network_message(network))
            for _, h in to_request:
                self.requested_blocks[h] = now
                self._record_first_request_time(h, now)
                self._block_request_peer[h] = peer
            logger.info(
                f"Requested {len(to_request)} fork bridging bodies "
                f"(tip {fork_tip_hash.hex()[:16]}...) from "
                f"{peer.host}:{peer.port}"
            )
        except Exception as e:
            logger.error(f"Failed to request fork bodies: {e}")

    def _have_fork_body(self, block_hash: bytes) -> bool:
        """True iff the raw bytes for ``block_hash`` are recoverable without a
        new network request — either buffered in ``_fork_block_bytes`` or
        already persisted in ``BLOCKS_CF`` (a block we received earlier and
        stored, e.g. one that was on the active chain before a prior reorg, or
        was delivered via the IBD path).  ``BLOCKS_CF`` is never pruned to the
        active chain, so a disconnected block's bytes survive there."""
        if block_hash in self._fork_block_bytes:
            return True
        # Prefer the bytes-present probe (``has_block_data``) so we do not skip
        # downloading a body for which we only have the header; fall back to the
        # block-store existence probe (``has_block_hash``) when absent.
        probe = getattr(self.db, "has_block_data", None)
        if probe is None:
            probe = getattr(self.db, "has_block_hash", None)
        if probe is None:
            return False
        try:
            return bool(probe(block_hash))
        except Exception:
            return False

    def _load_fork_body(self, block_hash: bytes) -> bytes | None:
        """Return the raw bytes for a bridging block: the freshly-downloaded
        copy in ``_fork_block_bytes`` if present, else the persisted copy from
        ``BLOCKS_CF`` (so a bridge that partially overlaps already-stored blocks
        does not need them re-fetched)."""
        raw = self._fork_block_bytes.get(block_hash)
        if raw is not None:
            return raw
        for getter in ("get_block_bytes", "get_raw_block", "get_block_raw"):
            fn = getattr(self.db, getter, None)
            if fn is None:
                continue
            try:
                raw = fn(block_hash)
            except Exception:
                raw = None
            if raw:
                return bytes(raw)
        # Last resort: re-serialize a deserialized block, if the DB exposes one.
        try:
            blk = self.db.get_block(block_hash)  # type: ignore[attr-defined]
        except Exception:
            blk = None
        if blk is not None and hasattr(blk, "serialize"):
            try:
                return blk.serialize()
            except Exception:
                return None
        return None

    async def _on_fork_body_received(self, block_hash: bytes, peer: Peer) -> None:
        """Called from ``handle_block`` after a bridging body is stashed.

        Finds the fork tip(s) that ``block_hash`` belongs to and re-drives the
        download (to fetch any still-missing bodies) and, when the bridge is
        complete, the GAP3 attach/reorg.  Routing through the tip keeps the
        bridge-completion logic in one place (``_request_fork_blocks`` →
        ``_complete_fork_bridge``).
        """
        for tip_hash in self._fork_tip_hashes():
            # Only re-drive tips whose bridge this body is part of.  Cheap
            # membership walk (bounded by MAX_REORG_DEPTH).
            chain = self._fork_bridge_chain(tip_hash)
            if chain is None:
                continue
            bridge_hashes, _anc, _anch = chain
            if block_hash not in bridge_hashes and tip_hash != block_hash:
                continue
            await self._request_fork_blocks(tip_hash, peer)

    async def _complete_fork_bridge(self, fork_tip_hash: bytes) -> str | None:
        """GAP3: route a fully-downloaded heavier fork through the EXISTING
        submitblock side-branch reorg engine.

        Pre-conditions (checked here, not assumed): the reorg handler is wired
        (``set_reorg_handler`` ran), the fork still anchors to a known
        active-chain ancestor, every bridging body is in hand, and the fork tip
        is strictly heavier than the active tip.

        For each bridging block in FORWARD chain order it calls the RPC server's
        ``_attach_side_branch_block(db, raw, hash, prev, height)`` — the SAME
        tested machinery ``submitblock`` uses (rpc.py:6765).  Each call stashes
        the block in the RPC server's ``_side_branch_blocks`` map; the heaviest
        (the fork tip) auto-triggers ``_reorg_to_side_branch_tip``
        (rpc.py:6912), which disconnects the active chain back to the common
        ancestor and connects the buffered fork blocks — full ConnectBlock
        validation (UTXO/script/BIP-30/sigops) runs there against the
        disconnected chainstate, and the mempool is refilled.  We never call
        ``accept_block`` directly on a fork body: that connects at tip+1 only
        and cannot reorg.

        Returns the BIP-22 result string of the final (tip) attach, or ``None``
        on success / when the bridge is not yet actionable (still downloading,
        not heavier, or no reorg handler).
        """
        if self._attach_side_branch_block is None or self._reorg_db is None:
            # No reorg handler wired (header-only / test context) — keep the
            # fork stored; nothing more to do.
            logger.debug(
                "fork bridge complete but no reorg handler wired; storing only"
            )
            return None

        chain = self._fork_bridge_chain(fork_tip_hash)
        if chain is None:
            return None  # bridge still incomplete (a header is missing)
        bridge_hashes, ancestor_hash, ancestor_height = chain
        if not bridge_hashes:
            return None  # fork tip IS the ancestor (nothing to connect)
        if self.is_block_failed(ancestor_hash):
            self._invalid_block_found(
                bridge_hashes[0],
                "bad-prevblk",
                descendants=[
                    (bridge_hashes[_j], bridge_hashes[_j - 1])
                    for _j in range(1, len(bridge_hashes))
                ],
                verdict=False,
                prev=ancestor_hash,
            )
            self._discard_fork(fork_tip_hash)
            return "bad-prevblk"
        for _idx, _bh in enumerate(bridge_hashes):
            if self.is_block_failed(_bh):
                self._invalid_block_found(
                    _bh,
                    "duplicate-invalid",
                    descendants=[
                        (bridge_hashes[_j], bridge_hashes[_j - 1])
                        for _j in range(_idx + 1, len(bridge_hashes))
                    ],
                    verdict=False,
                    prev=ancestor_hash if _idx == 0 else bridge_hashes[_idx - 1],
                )
                self._discard_fork(fork_tip_hash)
                return "duplicate-invalid"

        # All bridging bodies must be in hand before we touch the chainstate.
        bodies: dict[bytes, bytes] = {}
        for h in bridge_hashes:
            raw = self._load_fork_body(h)
            if raw is None:
                logger.debug(
                    f"fork bridge {fork_tip_hash.hex()[:16]}... still missing "
                    f"body {h.hex()[:16]}...; deferring reorg"
                )
                return None
            bodies[h] = raw

        # Strictly-heavier re-check by WORK (#49, 2026-08-27): the active
        # chain may have advanced since the trigger fired. The old check
        # was the self-described "height-as-work regtest shortcut" — a
        # height term deciding chain selection in BOTH directions (it could
        # wrongly refuse a still-heavier fork after the active chain grew
        # taller-but-lighter, and wrongly proceed for a taller-but-lighter
        # fork). Core re-evaluates on cumulative work only
        # (CBlockIndexWorkComparator); no work basis -> no reorg.
        fork_height = ancestor_height + len(bridge_hashes)
        fork_cw = self._fork_tip_chainwork(fork_tip_hash)
        try:
            _, active_height = self.db.get_best_block()
        except Exception:
            active_height = -1
        try:
            active_cw = (
                self.db.get_chainwork_by_height(active_height)
                if active_height >= 0 else 0
            )
        except Exception:
            active_cw = 0
        if fork_cw is None or active_cw <= 0:
            logger.warning(
                "fork bridge %s... h=%d vs active h=%d: NO CHAINWORK BASIS "
                "at re-check — refusing reorg",
                fork_tip_hash.hex()[:16], fork_height, active_height,
            )
            return None
        if fork_cw <= active_cw:
            logger.debug(
                f"fork bridge {fork_tip_hash.hex()[:16]}... cw=0x{fork_cw:x} no "
                f"longer heavier than active cw=0x{active_cw:x}; not reorging"
            )
            return None

        # Depth guard — ONLY on a pruned node.  Core has no reorg-depth cap
        # (ActivateBestChainStep disconnects to the fork point unbounded); on an
        # archive node (default) all undo is present, so refusing an over-deep
        # bridge would strand us on the lower-work minority chain = Class-A
        # consensus divergence.  When pruning is enabled the cap protects
        # against bridging a reorg past the retained undo window.  Undo data
        # is needed only for the blocks being DISCONNECTED (active tip down
        # to the fork point), so the cap is on that depth; the bridge (the
        # blocks to connect) is necessarily longer than it, and capping the
        # bridge refused even a 288-deep reorg, which a pruned node can do.
        disconnect_depth = (
            active_height - ancestor_height if active_height >= 0 else 0
        )
        if self.pruning_enabled and disconnect_depth > MAX_REORG_DEPTH:
            logger.warning(
                f"fork bridge {fork_tip_hash.hex()[:16]}... too deep for a "
                f"pruned node (disconnect {disconnect_depth} > {MAX_REORG_DEPTH} "
                f"retained-undo window); refusing reorg"
            )
            return None

        logger.warning(
            f"Routing heavier P2P fork (tip {fork_tip_hash.hex()[:16]}..., "
            f"h={fork_height}, {len(bridge_hashes)} bridging blocks) through "
            f"submitblock side-branch reorg engine"
        )
        # The rpc reorg engine reorgs whenever ``_attach_side_branch_block`` is
        # called with a block ABOVE the active tip.  A multi-block fork has
        # MULTIPLE blocks above the active tip, so calling attach per block
        # would cascade a separate reorg for each one (and the second such call
        # would re-walk an already-connected block).  Instead, pre-populate the
        # SAME ``_side_branch_blocks`` buffer the engine walks with every
        # bridging block EXCEPT the tip, then call ``_attach_side_branch_block``
        # ONLY on the tip — the heaviest block, which triggers exactly ONE
        # ``_reorg_to_side_branch_tip`` that disconnects back to the common
        # ancestor and connects the whole buffered bridge through the full
        # ConnectBlock validation (UTXO/script/BIP-30/sigops) + mempool refill.
        # This is the plan's "the heaviest block auto-triggers
        # _reorg_to_side_branch_tip" with no cascade.
        if self._side_branch_buffer is None:
            # No buffer reference (older rpc server / test handler without the
            # buffer).  Fall back to attaching only the tip and let the engine's
            # own resolution handle the bridge.  Pre-populating is preferred but
            # this keeps a degraded path working.
            logger.debug(
                "fork bridge: no side-branch buffer reference; tip-only attach"
            )
        else:
            height = ancestor_height
            for h in bridge_hashes:
                height += 1
                if h == fork_tip_hash:
                    continue  # the tip is attached (validated + reorg) below
                prev = self._fork_header_prev.get(h, ancestor_hash)
                self._side_branch_buffer[h] = (prev, height, bodies[h])
                self._note_received_block(h)
            if self._evict_side_branch_if_full is not None:
                try:
                    self._evict_side_branch_if_full()
                except Exception:
                    pass

        # Attach the tip — its height > active tip, so this is the call that
        # drives the single reorg through the engine.
        tip_prev = self._fork_header_prev.get(fork_tip_hash, ancestor_hash)
        _rpc = getattr(self, "_reorg_rpc_server", None)
        if _rpc is not None:
            _rpc._last_reorg_failure = None
        try:
            result: str | None = await self._attach_side_branch_block(
                self._reorg_db, bodies[fork_tip_hash], fork_tip_hash,
                tip_prev, fork_height,
            )
        except Exception as e:
            logger.error(
                f"attach_side_branch_block for fork tip "
                f"{fork_tip_hash.hex()[:16]}... (h={fork_height}) failed: {e}",
                exc_info=True,
            )
            return None
        # Which block failed, and was it a verdict?  The connect loop records
        # (hash, error); a reject with no record came from the attach-time
        # CheckBlock/contextual-header gates, which judge the TIP itself.
        failure = getattr(_rpc, "_last_reorg_failure", None) if _rpc is not None else None
        if failure is not None:
            failed_hash, failed_err = failure
        elif result is not None:
            failed_hash, failed_err = fork_tip_hash, result
        else:
            failed_hash, failed_err = None, None
        if (
            failed_hash is not None
            and failed_hash in bridge_hashes
            and classify_block_reject(failed_err) == "verdict"
        ):
            # Core InvalidBlockFound + MaybePunishNodeForBlock: mark the
            # failing block and every bridge block above it failed (so the
            # same announcement can never re-drive the fetch + reorg), and
            # punish the peer that delivered the failing body.
            idx = bridge_hashes.index(failed_hash)
            self._punish_block_source(failed_hash, failed_err)
            self._invalid_block_found(
                failed_hash, failed_err, descendants=bridge_hashes[idx + 1:]
            )
        elif failed_hash is not None and failed_hash in bridge_hashes and (
            classify_block_reject(failed_err) == "mutated"
        ):
            self._punish_block_source(failed_hash, failed_err)
        if result is not None:
            # The reorg engine rejected the heavier fork (invalid block in the
            # connect loop, missing ancestor, too-deep, etc.).  Drop the bridge
            # so the per-tick re-check does not retry it forever, and purge the
            # blocks we pre-populated into the side-branch buffer.
            logger.warning(
                f"P2P fork reorg rejected by engine: {result}; "
                f"dropping fork {fork_tip_hash.hex()[:16]}..."
            )
            if self._side_branch_buffer is not None:
                for h in bridge_hashes:
                    self._side_branch_buffer.pop(h, None)
            self._discard_fork(fork_tip_hash)
            return result

        # The tip attach auto-triggered the reorg inside the rpc engine.  If it
        # succeeded the active tip is now the fork tip; clear the fork store
        # entries for this bridge so the per-tick re-check does not re-attach.
        try:
            _, new_tip_height = self.db.get_best_block()
        except Exception:
            new_tip_height = -1
        if new_tip_height >= fork_height:
            self._reorg_applied_via_p2p = getattr(
                self, "_reorg_applied_via_p2p", 0
            ) + 1
            logger.warning(
                f"P2P fork reorg APPLIED: active tip now h={new_tip_height} "
                f"(was h={active_height}); fork {fork_tip_hash.hex()[:16]}... "
                f"adopted"
            )
            self._discard_fork(fork_tip_hash)
        return result

    def _discard_fork(self, fork_tip_hash: bytes) -> None:
        """Drop a fork bridge (tip → common ancestor) from the fork store after
        it has been adopted or rejected, so the per-tick re-check (PART 5) does
        not re-process it.  Walks the same edge set as ``_fork_bridge_chain``
        but tolerates a now-changed active chain by stopping at the first hash
        no longer in ``_fork_header_prev``."""
        cursor = fork_tip_hash
        for _ in range(MAX_REORG_DEPTH + 2):
            self._fork_headers.pop(cursor, None)
            self._fork_block_bytes.pop(cursor, None)
            self._fork_getheaders_sent.pop(cursor, None)
            self._fork_recheck_state.pop(cursor, None)
            self._block_source_peer_addr.pop(cursor, None)
            prev = self._fork_header_prev.pop(cursor, None)
            if prev is None:
                break
            cursor = prev
        # Edges removed: invalidate cached _fork_tip_height answers.
        self._fork_store_generation += 1

    def _fork_tip_hashes(self) -> list[bytes]:
        """Return the hashes in the fork store that are NOT the prev of any
        other stored fork header — i.e. the current fork TIPS.

        A multi-header fork batch stores a chain h1→h2→…→hN; only hN is a tip.
        Re-evaluating only tips keeps the per-tick re-check O(forks) rather
        than O(forks²).
        """
        if not self._fork_headers:
            return []
        referenced = set(self._fork_header_prev.values())
        return [h for h in self._fork_headers if h not in referenced]

    async def _recheck_forks(self) -> None:
        """PART 5: per-tick re-evaluation of stored competing forks.

        For each current fork tip, re-run the strictly-heavier check so a fork
        that becomes heavier later (e.g. its bridging base arrived after the
        initial batch, or the active chain rolled back) still triggers the
        download/reorg path.  No-op when the fork store is empty.

        CPU-spin fix (receipts/BUG-ouroboros-recheck-forks-spin-2026-07-20):
        each tip is re-checked on an EXPONENTIAL backoff (2s, 4s, … cap 60s)
        instead of every 1s tick, the loop yields to the event loop between
        tips, and a tip that stays UNANCHORED (its bridging header never
        arrives despite our getheaders chases) is discarded after
        ``_fork_unanchored_max_attempts`` failures or ``_fork_unanchored_ttl``
        seconds — Core drops unconnectable headers rather than perpetually
        re-evaluating them.  Responsiveness is preserved: a header batch that
        extends a stored fork still triggers ``_maybe_trigger_fork_download``
        immediately from ``handle_headers`` (the GAP1 trigger), which this
        backoff does not gate.
        """
        if not self._fork_headers:
            if self._fork_recheck_state:
                self._fork_recheck_state.clear()
            return
        peer = self._header_sync_peer
        if peer is None or not peer.is_connected():
            # Fall back to any ready peer so getheaders for a missing fork base
            # can still be sent.
            try:
                ready = [
                    p for p in self.peer_manager.get_all_ready_peers()
                    if isinstance(p, Peer) and p.is_connected()
                ] if hasattr(self.peer_manager, "get_all_ready_peers") else []
            except Exception:
                ready = []
            peer = ready[0] if ready else None
        if peer is None:
            return
        now = time.monotonic()
        for tip_hash in self._fork_tip_hashes():
            state = self._fork_recheck_state.get(tip_hash)
            if state is not None and now < state[2]:
                continue  # backing off — not due for re-evaluation yet
            triggered = False
            try:
                triggered = await self._maybe_trigger_fork_download(tip_hash, peer)
            except Exception as e:
                logger.debug(f"_recheck_forks: {tip_hash.hex()[:16]}...: {e}")
            # Yield between tips so a long re-check pass can never monopolise
            # the event loop (RPC + peer I/O run in the gaps).
            await asyncio.sleep(0)
            if triggered:
                # Fork went heavier → download/reorg path took over; the
                # adopt/reject paths call _discard_fork which clears state.
                self._fork_recheck_state.pop(tip_hash, None)
                continue
            first_seen, attempts, _ = state if state is not None else (now, 0, now)
            attempts += 1
            delay = min(
                self._fork_recheck_backoff_max, float(2 ** min(attempts, 6))
            )
            self._fork_recheck_state[tip_hash] = (first_seen, attempts, now + delay)
            # Unanchored (bridging header still missing) is the
            # never-resolving case: _fork_tip_height is memoized, so this
            # probe is a dict lookup.  Cap the chase.
            if self._fork_tip_height(tip_hash) is None and (
                attempts >= self._fork_unanchored_max_attempts
                or (now - first_seen) >= self._fork_unanchored_ttl
            ):
                logger.info(
                    "Discarding unanchored fork tip %s... after %d attempts / "
                    "%.0fs (bridging header never arrived)",
                    tip_hash.hex()[:16], attempts, now - first_seen,
                )
                self._discard_fork(tip_hash)
        # Prune backoff state for tips no longer in the fork store (evicted /
        # adopted / no longer a tip) so the map cannot grow unbounded.
        if self._fork_recheck_state:
            for k in list(self._fork_recheck_state):
                if k not in self._fork_headers:
                    del self._fork_recheck_state[k]

    def _block_download_fallback_peer(self) -> Peer | None:
        """Peer to request bodies from when no one passes CanServeBlocks.

        After a long offline gap the only connected peers may be
        NODE_NETWORK_LIMITED (BIP-159 288-block window) while we are
        1000+ blocks behind.  They served the headers; asking them for
        bodies is better than looping getheaders forever.  Prefer the
        designated header-sync peer, then any connected ready peer.
        """
        def _ok(p) -> bool:
            # CanServeBlocks is relaxed here, CanServeWitnesses is NOT: a
            # peer without NODE_WITNESS can never serve MSG_WITNESS_BLOCK.
            return (isinstance(p, Peer) and p.is_connected()
                    and _can_serve_witness_blocks(p))

        sync = self._header_sync_peer
        if _ok(sync):
            return sync
        if hasattr(self.peer_manager, "get_all_ready_peers"):
            for p in self.peer_manager.get_all_ready_peers():
                if _ok(p):
                    return p
        return None

    async def _force_block_download_from(self, peer: Peer) -> None:
        """Send tip+1 getdata to *peer*, ignoring CanServeBlocks.

        Last-resort exit from the resume-after-gap header loop.  Does
        not go through ``_request_next_blocks`` so a no-op / empty
        candidate set cannot swallow it.
        """
        if not self._validated_headers:
            return
        if peer is None or not peer.is_connected():
            return
        if not _can_serve_witness_blocks(peer):
            # Core CanServeWitnesses: never a block getdata to a pre-segwit peer.
            return
        frontier_hash, frontier_hdr = self._validated_headers[0]
        frontier_prev = getattr(frontier_hdr, "prev_blockhash", None)
        if self.is_block_failed(frontier_hash) or (
            isinstance(frontier_prev, (bytes, bytearray))
            and self.is_block_failed(bytes(frontier_prev))
        ):
            self._invalid_block_found(
                frontier_hash, "duplicate-invalid in stall-guard", verdict=False
            )
            return
        if (
            frontier_hash in self._ibd_block_buffer
            or frontier_hash in self._connecting_hashes
        ):
            return
        network = (
            self.peer_manager.network
            if hasattr(self.peer_manager, "network")
            else "mainnet"
        )
        try:
            getdata = GetDataMessage(
                inventory=[(MSG_WITNESS_BLOCK, frontier_hash)]
            )
            await peer.send_message(getdata.to_network_message(network))
        except Exception as e:
            logger.error(
                "stall-guard getdata to %s:%s failed: %s",
                peer.host, peer.port, e,
            )
            return
        now = time.time()
        if frontier_hash not in self.requested_blocks:
            self.requested_blocks[frontier_hash] = now
            self._record_first_request_time(frontier_hash, now)
            self._wake_sync_loop()
        self._h1_last_issue[frontier_hash] = now
        self._block_request_peer[frontier_hash] = peer
        logger.warning(
            "[header-stall-guard] forced tip+1 getdata %s from %s:%s",
            frontier_hash.hex()[:12], peer.host, peer.port,
        )

    def _should_request_compact_block(
        self, peer: Peer, block_hash: bytes, at_tip: bool
    ) -> bool:
        """True if an at-tip getdata to *peer* should use BIP-152
        INV_TYPE_COMPACT_BLOCK (4) instead of full MSG_WITNESS_BLOCK."""
        if not at_tip:
            return False
        if block_hash in self._compact_failed_hashes:
            return False
        if not _can_serve_witness_blocks(peer):
            return False
        if self.mempool is None:
            return False
        txs = getattr(self.mempool, "transactions", None)
        if not isinstance(txs, dict) or not txs:
            return False
        pm = self.peer_manager
        if pm is None or not callable(getattr(pm, "_on_compact_block", None)):
            return False
        cmpct_peers = getattr(pm, "cmpct_peers", None)
        if not isinstance(cmpct_peers, (set, list, tuple)):
            return False
        addr = f"{peer.host}:{peer.port}"
        return addr in cmpct_peers

    async def _request_next_blocks(self):
        """Request blocks from the validated header queue up to the in-flight limit.

        Anchored to the connected tip: only requests blocks that are within
        _max_blocks_in_flight of the last block we've actually stored in the
        DB.  This ensures blocks arrive roughly in order and can chain
        sequentially, avoiding orphan cascades.
        """
        if not self._validated_headers:
            return
        # Nothing can connect until the pre-snapshot header chain is held
        # (see _prebase_headers_ready); requesting bodies now only fills the
        # buffer and competes with the backfill walk for the peer.
        # Gate only once the survey has spoken (a backfill is armed, or it
        # gave up): before the first survey the drain's own gate arms it.
        if not self._prebase_headers_complete and (
            self._header_backfill is not None or self._backfill_done
        ):
            return

        network = self.peer_manager.network if hasattr(self.peer_manager, 'network') else "mainnet"

        # Slot 0 of `_validated_headers` is the next block to request after
        # our active tip (invariant enforced by the chain-prev check in
        # handle_headers and the anchor check in _drain_block_buffer_locked).
        # We MUST NOT use db.has_block_hash here to "skip already-connected
        # slots": that probe returns True for any block ever stored,
        # including blocks disconnected from the active chain by a rollback
        # or reorg, which advances `start` past orphaned hashes and ends up
        # requesting a block several heights above tip+1 — the 938231
        # misalignment wedge from 2026-05-02.
        _, current_height = self.db.get_best_block()
        start = 0
        in_flight = len(self.requested_blocks)
        cap_inflight = max(0, self._max_blocks_in_flight - in_flight)

        # W93: throttle new requests against IBD-buffer pressure.  W92's
        # 2.7× rate gain accelerated the W85 wedge from ~10h to ~2h21m
        # because download outpaced drain — buffer filled with non-tip+1
        # blocks until next-expected arrivals were dropped at the cap.
        # Hold (buffer_used + in_flight) under buffer_safety × capacity
        # so the buffer never reaches the deadlock threshold.  Already-
        # in-flight blocks (including tip+1) and timed-out re-requests
        # bypass this cap; only NEW requests get held back.
        buffer_safety = 0.75
        buffer_target = int(self._max_ibd_buffer * buffer_safety)
        buffer_used = len(self._ibd_block_buffer)
        cap_buffer = max(0, buffer_target - buffer_used - in_flight)
        throttled_by_buffer = cap_buffer < cap_inflight

        # W100: the head-of-window slots (first HEAD_OF_WINDOW headers not
        # yet on the active chain, starting at tip+1) MUST bypass cap_buffer
        # -- bounded only by cap_inflight and the per-peer cap, exactly as
        # this function's W93 comment above always CLAIMED but never
        # implemented. Without this, once in_flight drains to 0 while the
        # buffer sits at buffer_target (received blocks self-remove from
        # requested_blocks at handle_block but stay in the buffer),
        # cap_buffer == 0 and the one block that would let the drain advance
        # -- tip+1 -- is never re-requested by EITHER path (_handle_timeouts
        # only iterates requested_blocks, which is empty). Deadlock. This is
        # Core-faithful: Core (FindNextBlocks) always fetches the window-head
        # block, gated only by in-flight count, never by a receive buffer,
        # and SKIPS blocks it already has data for (net_processing.cpp
        # :1506-1511) -- which is why the HEAD pass below also skips slots
        # already sitting in _ibd_block_buffer.
        # Same head_set primitive as _handle_timeouts -- get_block_hash_by_height,
        # NOT has_block_hash, so orphaned blocks don't make us skip the
        # genuine head (the 938231 wedge guard).
        HEAD_OF_WINDOW = 8
        head_set: set[bytes] = set()
        # The CONNECT FRONTIER is the first queued header not yet on the active
        # chain (tip+1). It is the ONLY block the drain can advance on, so it
        # gets a dedicated priority re-request below (H1).
        frontier_hash: bytes | None = None
        for i, (bh, hdr) in enumerate(self._validated_headers):
            hdr_prev = getattr(hdr, "prev_blockhash", None)
            if self.is_block_failed(bh) or (
                isinstance(hdr_prev, (bytes, bytearray))
                and self.is_block_failed(bytes(hdr_prev))
            ):
                self._invalid_block_found(
                    bh, "duplicate-invalid in request", verdict=False
                )
                break
            if self.db.get_block_hash_by_height(current_height + 1 + i) == bh:
                continue
            if frontier_hash is None:
                frontier_hash = bh
            head_set.add(bh)
            if len(head_set) >= HEAD_OF_WINDOW:
                break

        # Peers eligible to serve blocks, sorted by score (descending) so the
        # chain-closest work goes to the highest-quality peers.  Computed once
        # here and reused by BOTH the frontier-priority send (H1) and the
        # normal round-robin distribution below.
        # Block download requires a peer that can actually serve the
        # connect-frontier: CanServeWitnesses ∩ CanServeBlocks, and
        # pindexBestKnownBlock >= frontier height.  NODE_WITNESS alone
        # was the pre-fix filter; a high-score /Satoshi:0.15.99/ with a
        # 2017-era start_height won H1 and silently dropped every getdata
        # (docs/STALL-CLASS-70-CRITICALS.md).
        frontier_height = int(current_height or 0) + 1
        if hasattr(self.peer_manager, 'get_all_ready_peers'):
            candidates = [p for p in self.peer_manager.get_all_ready_peers()
                          if isinstance(p, Peer) and p.is_connected()
                          and _can_serve_block_at(p, frontier_height)]
        else:
            candidates = []
        if not candidates:
            fallback = self._block_download_fallback_peer()
            if fallback is not None:
                logger.warning(
                    "no CanServeBlocks peer for frontier height %d "
                    "(queue=%d) — requesting bodies from %s:%s anyway "
                    "(resume-after-gap fallback)",
                    frontier_height, len(self._validated_headers),
                    fallback.host, fallback.port,
                )
                candidates = [fallback]
        candidates.sort(key=lambda p: -getattr(p, 'score', 100))

        # At tip, the frontier body goes first to a peer that ANNOUNCED it.
        # Core only fetches a block from a peer whose pindexBestKnownBlock
        # (set by that peer's headers/inv/cmpctblock, never by VERSION
        # startHeight) covers it, and fetches a new tip directly from the
        # announcing peer (HeadersDirectFetchBlocks).  ``_can_serve_block_at``
        # keeps "no height signal" peers eligible, so score order alone sent
        # tip+1 to a silent score-100 inbound that never served it, and every
        # such block waited out the 128 s HEAD_TIMEOUT (mainnet 2026-11-15:
        # ~2m15s Core-to-connected on most blocks).  Announcers are moved to
        # the front (score order kept within each group); the rest stay as a
        # fallback.  Far from tip the queue is longer than the head window
        # and the order is unchanged.  The HEAD pass below orders each slot
        # the same way, so tip+2 of a two-block burst is covered too.
        at_tip = len(self._validated_headers) <= HEAD_OF_WINDOW
        frontier_order = (
            _announcers_first(candidates, frontier_height, self.peer_manager) if at_tip
            else candidates
        )

        now = time.time()

        # ------------------------------------------------------------------
        # H1 — CONNECT-FRONTIER PRIORITY (single send, no fan-out).
        #
        # First-request the frontier (tip+1) as ONE getdata to the top-scoring
        # ready peer.  Do NOT re-getdata an in-flight frontier whose holder is
        # still connected and servable — that duplicate send to a single
        # --connect feeder is the 481807→515000 re-request loop.  Rotation of a
        # stalled download is _handle_timeouts (HEAD_TIMEOUT).  Re-issue only
        # when the holder is gone or unservable.  Skip when the frontier is in
        # the IBD buffer or currently being connected by the drain.
        # ------------------------------------------------------------------
        if (
            frontier_hash is not None
            and candidates
            and not self.is_block_failed(frontier_hash)
            and frontier_hash not in self._ibd_block_buffer
            and frontier_hash not in self._connecting_hashes
        ):
            current_peer = self._block_request_peer.get(frontier_hash)
            holder_live = (
                current_peer is not None
                and current_peer in candidates
                and current_peer.is_connected()
            )
            # Don't re-request an in-flight block whose holder can still
            # serve it.  Rotation of a stalled download is _handle_timeouts
            # (HEAD_TIMEOUT).  H1 re-getdata to the same --connect feeder
            # every 5s was the 481807→515000 re-request/fork loop.
            if frontier_hash in self.requested_blocks and holder_live:
                # If tip+1 is currently held only by an inbound peer (e.g., an
                # inbound header-crawler that won the 1 ms announcement race)
                # and an outbound announcer has now announced tip+1, immediately
                # dispatch the single hedged getdata to the top-ranked outbound
                # announcer (Core HeadersDirectFetchBlocks outbound preference)
                # rather than waiting TIP_HEDGE_DELAY.
                if (
                    at_tip
                    and getattr(current_peer, "inbound", False)
                    and not self._tip_hedged_peers.get(frontier_hash)
                ):
                    outbound_announcers = []
                    for p in frontier_order:
                        if getattr(p, "inbound", False) or p is current_peer:
                            continue
                        try:
                            if int(getattr(p, "synced_headers", -1)) >= frontier_height:
                                outbound_announcers.append(p)
                        except (TypeError, ValueError):
                            continue
                    if outbound_announcers:
                        hedge_peer = outbound_announcers[0]
                        req_inv_type = (
                            INV_TYPE_COMPACT_BLOCK
                            if self._should_request_compact_block(
                                hedge_peer, frontier_hash, True
                            )
                            else MSG_WITNESS_BLOCK
                        )
                        hedged_set = self._tip_hedged_peers.setdefault(
                            frontier_hash, set()
                        )
                        hedged_set.add(hedge_peer)
                        try:
                            self.note_block_requested(frontier_hash)
                            getdata = GetDataMessage(
                                inventory=[(req_inv_type, frontier_hash)]
                            )
                            await hedge_peer.send_message(
                                getdata.to_network_message(network)
                            )
                            if req_inv_type == MSG_WITNESS_BLOCK:
                                self._record_tip_full_fallback_sent(frontier_hash)
                            self._wake_sync_loop()
                            logger.info(
                                "At-tip immediate outbound hedge: requested tip+1 %s "
                                "(inv_type=%d) from outbound announcer %s:%s while "
                                "held by inbound primary %s:%s",
                                frontier_hash.hex()[:12],
                                req_inv_type,
                                hedge_peer.host,
                                hedge_peer.port,
                                current_peer.host,
                                current_peer.port,
                            )
                        except Exception as e:
                            hedged_set.discard(hedge_peer)
                            if not hedged_set:
                                self._tip_hedged_peers.pop(frontier_hash, None)
                            logger.debug(
                                "At-tip immediate outbound hedge send to %s:%s failed: %s",
                                hedge_peer.host, hedge_peer.port, e,
                            )
            else:
                last_h1 = self._h1_last_issue.get(frontier_hash)
                if last_h1 is None:
                    # First H1 after a normal-path request: honour the in-flight
                    # timestamp so we do not re-issue before the interval.
                    last_h1 = self.requested_blocks.get(frontier_hash)
                if (
                    last_h1 is None
                    or (now - last_h1) >= FRONTIER_REQUEST_INTERVAL
                    or not holder_live
                ):
                    # Rotate: a peer that is NOT the current holder and NOT
                    # the peer that just HOL-timed-out this hash.  If every
                    # candidate is at the per-peer cap, tip+1 (which has no
                    # live request anywhere) takes one slot above the cap
                    # rather than wait -- the one-peer campaign rig must not
                    # defer the connect cursor (866210, buf=725).
                    stalled = self._last_stalled_peer.get(frontier_hash)
                    others = [
                        p for p in frontier_order
                        if p is not current_peer and p is not stalled
                    ]
                    frontier_peer = self._pick_peer_for_head(
                        others, head_set, allow_over_cap=False,
                    )
                    if frontier_peer is None:
                        rest = [p for p in frontier_order if p is not current_peer]
                        frontier_peer = self._pick_peer_for_head(
                            rest, head_set, allow_over_cap=False,
                        )
                    if frontier_peer is None:
                        frontier_peer = self._pick_peer_for_head(
                            frontier_order, head_set, allow_over_cap=True,
                        )
                    if frontier_peer is not None:
                        try:
                            req_inv_type = (
                                INV_TYPE_COMPACT_BLOCK
                                if self._should_request_compact_block(
                                    frontier_peer, frontier_hash, at_tip
                                )
                                else MSG_WITNESS_BLOCK
                            )
                            getdata = GetDataMessage(
                                inventory=[(req_inv_type, frontier_hash)]
                            )
                            await frontier_peer.send_message(
                                getdata.to_network_message(network)
                            )
                            # Do NOT reset requested_blocks[frontier] on re-issue —
                            # that timestamp is the in-flight clock HEAD_TIMEOUT
                            # reads.  H1 cadence lives in _h1_last_issue.
                            if frontier_hash not in self.requested_blocks:
                                self.requested_blocks[frontier_hash] = now
                                self._record_first_request_time(frontier_hash, now)
                                if at_tip:
                                    self._wake_sync_loop()
                            self._h1_last_issue[frontier_hash] = now
                            self._block_request_peer[frontier_hash] = frontier_peer
                            logger.info(
                                "H1 frontier priority: re-requested tip+1 %s "
                                "from %s:%s (score=%s)",
                                frontier_hash.hex()[:12],
                                frontier_peer.host, frontier_peer.port,
                                getattr(frontier_peer, 'score', '?'),
                            )
                        except Exception as e:
                            # Exactly the existing normal-path failure discipline:
                            # log, penalize, and DO NOT drop a validly-tracked
                            # in-flight entry.  Never awaits a drain on a stuck
                            # transport — this is why FIX-ATTEMPT-1's flood cannot
                            # recur.
                            logger.error(
                                "H1 frontier priority send to %s:%s failed: %s",
                                frontier_peer.host, frontier_peer.port, e,
                            )
                            frontier_peer.adjust_score(-2)

        to_request: list[tuple[int, bytes]] = []
        seen: set[bytes] = set()
        # HEAD pass: head-of-window slots bypass cap_buffer, capped only by
        # cap_inflight (and the per-peer cap, applied in distribution below).
        # Skip slots already in requested_blocks (in flight) or already in
        # _ibd_block_buffer (received out of order, awaiting drain) -- Core
        # FindNextBlocks does not re-fetch data it already holds. tip+1 in
        # the wedge is, by definition, NOT in the buffer (that is the
        # deadlock), so it survives this skip and is requested.
        head_budget = cap_inflight
        # Only head_set members can be appended here, so stop once every one
        # of them has been visited.  Without this bound the loop walked the
        # WHOLE remaining header queue (tens of thousands of entries) on every
        # call whenever the head slots were already in flight — measured at
        # ~15% of the event-loop thread's wall time on range slices, holding
        # the GIL the validation worker needs.  Same output, same order.
        head_unvisited = set(head_set)
        for i in range(start, len(self._validated_headers)):
            if head_budget <= 0 or not head_unvisited:
                break
            block_hash, hdr = self._validated_headers[i]
            hdr_prev = getattr(hdr, "prev_blockhash", None)
            if self.is_block_failed(block_hash) or (
                isinstance(hdr_prev, (bytes, bytearray))
                and self.is_block_failed(bytes(hdr_prev))
            ):
                self._invalid_block_found(
                    block_hash, "duplicate-invalid in request", verdict=False
                )
                break
            if block_hash not in head_set:
                continue
            head_unvisited.discard(block_hash)
            if (block_hash in self.requested_blocks
                    or block_hash in seen
                    or block_hash in self._ibd_block_buffer
                    or block_hash in self._connecting_hashes):
                continue
            to_request.append((MSG_WITNESS_BLOCK, block_hash))
            seen.add(block_hash)
            head_budget -= 1

        # TAIL pass: NEW far-ahead requests stay throttled by cap_buffer.
        # Budget is what's left of cap_inflight after the head pass, clamped
        # by cap_buffer (the W93 throttle) -- this is the W85 over-fetch
        # guard, unchanged for speculative tail fetches.
        #
        # Skip bodies we already hold (Core FindNextBlocks HAVE_DATA).  The
        # pre-fix tail pass re-getdata'd buffered far-ahead and filled the
        # per-peer cap with duplicates — campaign log "deferred N (all
        # peers at cap)" with buf=725.  Do not prefetch past a hole: if
        # any head-of-window slot is neither buffered, in-flight, nor in
        # this cycle's to_request, tail_budget is 0 so the only peer's
        # pipeline stays on the connect cursor.
        heads_covered = all(
            h in self.requested_blocks
            or h in self._ibd_block_buffer
            or h in self._connecting_hashes
            or h in seen
            for h in head_set
        )
        tail_budget = (
            min(cap_inflight - len(to_request), cap_buffer)
            if heads_covered else 0
        )
        if tail_budget > 0:
            for i in range(start, len(self._validated_headers)):
                if tail_budget <= 0:
                    break
                block_hash, hdr = self._validated_headers[i]
                hdr_prev = getattr(hdr, "prev_blockhash", None)
                if self.is_block_failed(block_hash) or (
                    isinstance(hdr_prev, (bytes, bytearray))
                    and self.is_block_failed(bytes(hdr_prev))
                ):
                    self._invalid_block_found(
                        block_hash, "duplicate-invalid in request", verdict=False
                    )
                    break
                if (block_hash in self.requested_blocks
                        or block_hash in seen
                        or block_hash in self._ibd_block_buffer
                        or block_hash in self._connecting_hashes):
                    continue
                to_request.append((MSG_WITNESS_BLOCK, block_hash))
                seen.add(block_hash)
                tail_budget -= 1

        if not to_request:
            return

        # Tail items stay under the per-peer cap.  Head-of-window items
        # prefer a peer under the cap; the connect cursor (tip+1) may take
        # one slot above it so a one-peer campaign rig with 16 far-ahead
        # in flight never defers it ("all peers at cap", height 866210).
        # Nothing already in flight is evicted or re-requested here.
        if not candidates:
            return

        head_items = [it for it in to_request if it[1] in head_set]
        tail_items = [it for it in to_request if it[1] not in head_set]
        per_peer: dict = {c: [] for c in candidates}
        assigned: list = []

        # Slot N of the validated-header queue is height tip+1+N (the queue
        # is anchored to the DB tip); used for the at-tip announcer order.
        slot_height = (
            {bh: frontier_height + i
             for i, (bh, _) in enumerate(self._validated_headers)}
            if at_tip else {}
        )
        for item in head_items:
            bh = item[1]
            stalled = self._last_stalled_peer.get(bh)
            order = (
                _announcers_first(candidates, slot_height[bh], self.peer_manager)
                if bh in slot_height else candidates
            )
            others = [p for p in order if p is not stalled]
            over_cap = bh == frontier_hash
            target = self._pick_peer_for_head(
                others, head_set, allow_over_cap=False,
            )
            if target is None:
                target = self._pick_peer_for_head(
                    order, head_set, allow_over_cap=over_cap,
                )
            if target is None:
                continue
            per_peer[target].append(item)
            assigned.append(item)
            # Account immediately so the next head item sees this slot
            # as taken when checking the per-peer cap.
            self.requested_blocks[bh] = now
            self._record_first_request_time(bh, now)
            self._block_request_peer[bh] = target
            if at_tip:
                self._wake_sync_loop()

        peer_load = Counter(self._block_request_peer.values())
        tail_per_peer, tail_assigned = _distribute_blocks_round_robin(
            tail_items, candidates, peer_load, MAX_BLOCKS_IN_FLIGHT_PER_PEER,
            avoid=self._last_stalled_peer,
        )
        for target_peer, items in tail_per_peer.items():
            per_peer.setdefault(target_peer, []).extend(items)
        assigned.extend(tail_assigned)

        if not assigned:
            return

        for _, bh in tail_assigned:
            self.requested_blocks[bh] = now
            self._record_first_request_time(bh, now)

        for target_peer, items in per_peer.items():
            if not items:
                continue
            try:
                getdata = GetDataMessage(inventory=items)
                await target_peer.send_message(getdata.to_network_message(network))
                for _, bh in items:
                    self._block_request_peer[bh] = target_peer
            except Exception as e:
                logger.error(f"Failed to send getdata to {target_peer.host}:{target_peer.port}: {e}")
                target_peer.adjust_score(-2)
                # Un-mark blocks we failed to dispatch so another peer can try them.
                for _, bh in items:
                    self.requested_blocks.pop(bh, None)
                    self._block_request_peer.pop(bh, None)
                    self._h1_last_issue.pop(bh, None)

        deferred = len(to_request) - len(assigned)
        extra = f", deferred {deferred} (all peers at cap)" if deferred else ""
        if throttled_by_buffer:
            extra += f" [W93 throttle: buf={buffer_used}+inflight={in_flight}, target={buffer_target}]"
        logger.info(
            f"Requested {len(assigned)} blocks (tip+{start}, "
            f"in-flight: {in_flight}+{len(assigned)}/{self._max_blocks_in_flight}"
            f"{extra})"
        )

    def _queue_anchored_to_tip(self) -> bool:
        """Sanity check: does ``_validated_headers[0]`` extend our current
        chain tip?

        The intended invariant of ``_validated_headers`` is that slot 0 is
        always tip+1.  The queue can become stale across a chainstate
        rollback (e.g. ``dumptxoutset`` rolled tip from 938348 → 938230 on
        2026-05-02) or a reorg: the queue was built relative to the OLD
        tip, so its slot 0 now extends a block that is no longer the
        active tip.  Detecting that here lets the caller drop the queue
        rather than spinning the drain on stale slot indexes.

        Note: we deliberately do NOT consult ``has_block_hash`` /
        ``get_block_hash_by_height`` here.  Those CFs are not pruned on
        block disconnect — after a rollback they still point at the OLD
        chain's hashes, so using them to "skip already-connected" headers
        re-introduces exactly the 938231 wedge we are trying to avoid.
        Active-chain membership is defined by walkability from the actual
        tip via ``prev_blockhash``, which is what we check here.
        """
        if not self._validated_headers:
            return True  # vacuously anchored
        try:
            current_hash, _ = self.db.get_best_block()
        except Exception:
            return True  # cannot determine; conservative: assume OK
        _bh, hdr = self._validated_headers[0]
        return getattr(hdr, "prev_blockhash", None) == current_hash

    @staticmethod
    def _index_above_tip(queue, tip_hash) -> int | None:
        """Index of the first entry of the linear header *queue* that lies
        above *tip_hash*, or ``None`` if the queue does not build on it.

        0 when slot 0 extends the tip.  When the tip IS a queue entry (its
        block was connected by a path that does not pop the queue, e.g.
        ``submitblock``), the entries up to it are its ancestors by the
        queue's own prev links, so they are connected and the rest are
        still headers-only (Core keeps them in the block index and
        ``m_best_header`` stays at the queue end).  Walkability through the
        queue, not ``has_block_hash``, decides; see
        ``_queue_anchored_to_tip``.
        """
        if not queue:
            return 0
        if tip_hash is None:
            return None
        first = queue[0][1]
        if first is not None and getattr(first, "prev_blockhash", None) == tip_hash:
            return 0
        for k, (h, _hdr) in enumerate(queue):
            if h == tip_hash:
                return k + 1
        return None

    def _trim_connected_queue_prefix(self) -> bool:
        """If the active tip is a queue entry (a path that does not pop the
        queue, e.g. ``submitblock``, connected it), drop the entries up to
        it, as the drain's own pop would have.  True when that happened, and
        the queue then extends the tip; False otherwise (nothing changed).
        Callers must not run this while a drain is mid-connect."""
        if not self._validated_headers:
            return False
        try:
            tip, _ = self.db.get_best_block()
        except Exception:
            return False
        start = self._index_above_tip(self._validated_headers, tip)
        if not start:
            return False
        self._validated_headers = self._validated_headers[start:]
        return True

    def _prune_validated_headers(self):
        """Drop the queue if it no longer anchors to the active chain tip.

        With the post-2026-05-02 fix, the per-connect path in
        ``_drain_block_buffer_locked`` pops connected headers itself, so
        this function is reduced to a stale-queue safety net: if some
        external code (rollback, reorg, RPC ``invalidateblock``) has
        moved the active tip out from under us, slot 0 of
        ``_validated_headers`` no longer extends ``get_best_block()``.
        Drop the queue rather than pretending the stale slots are
        connected — a hash-based prune would silently bury the
        misalignment under `has_block_hash` returning True for orphaned
        blocks.
        """
        if self._drain_lock is not None and self._drain_lock.locked():
            # Drain is mid-connect; slot 0 may still be the block that just
            # became the tip until the drain pops it.  Do not drop the queue.
            return
        if not self._validated_headers:
            return
        if not self._queue_anchored_to_tip():
            if self._trim_connected_queue_prefix():
                return
            try:
                current_hash, _ = self.db.get_best_block()
                tip_short = current_hash.hex()[:16]
            except Exception:
                tip_short = "?"
            logger.warning(
                "[slot-misalign] _prune_validated_headers dropping stale "
                "queue (%d entries) — slot 0 no longer extends tip %s",
                len(self._validated_headers),
                tip_short,
            )
            self._validated_headers.clear()

    def _check_wedge_watchdog(self) -> None:
        """Emit a diagnostic WARN if the block-accept path looks wedged.

        Wedge preconditions (all of):
        - No tip advance in the last `_wedge_warn_after` seconds.
        - Non-empty validated-header queue (we have headers to connect).
        - Non-empty IBD block buffer (blocks arriving but not connecting).

        Rate-limited to one WARN every `_wedge_warn_every` seconds.
        See wave47-2026-04-16/W75-OUROBOROS-STALL.md for the manifestation
        this is designed to surface.
        """
        now = time.time()
        if now - self._last_wedge_warn < self._wedge_warn_every:
            return
        stale = now - self._last_tip_advance
        if stale < self._wedge_warn_after:
            return
        # A drain that never returns holds _drain_lock, and every other drain
        # call then returns 0 without connecting anything — no map reset can
        # fix that (2026-10-05: the holder was parked in a block announce for
        # 45 min; the buffer/queue preconditions below kept this watchdog
        # silent until a new peer happened to deliver a block).  Name the
        # holder and where it is suspended, regardless of buffer state.
        held_since = getattr(self, "_drain_lock_since", 0.0)
        if held_since and now - held_since >= self._wedge_warn_after:
            holder = getattr(self, "_drain_lock_holder", None)
            where = "?"
            try:
                frames = holder.get_stack() if holder is not None else []
                if frames:
                    f = frames[-1]
                    where = f"{f.f_code.co_filename}:{f.f_lineno} in {f.f_code.co_name}"
            except Exception:
                pass
            logger.warning(
                "[W75-WATCHDOG] drain lock held %.0fs (tip frozen %.0fs) — "
                "the connect loop is suspended at %s; no other drain can run",
                now - held_since, stale, where,
            )
            self._last_wedge_warn = now
            return
        if not self._validated_headers:
            return  # caught up — stalling here is just "no new blocks to fetch"
        if not self._ibd_block_buffer:
            return  # downloader-bound, not accept-path-bound
        try:
            _, best_height = self.db.get_best_block()
        except Exception:
            best_height = -1
        logger.warning(
            f"[W75-WATCHDOG] tip-stall suspected: "
            f"no_advance_for={stale:.0f}s tip={best_height} "
            f"buffer={len(self._ibd_block_buffer)}/{self._max_ibd_buffer} "
            f"pending_headers={len(self._validated_headers)} "
            f"requested={len(self.requested_blocks)} "
            f"| counters recv={self._blk_received} "
            f"dup={self._blk_duplicate} buf={self._blk_buffered} "
            f"full={self._blk_buffer_full} short={self._blk_too_short} "
            f"err={self._blk_error} conn={self._blk_connected} "
            f"val_rej={self._blk_validate_rejected} "
            f"con_fail={self._blk_connect_failed}"
        )
        self._last_wedge_warn = now
        self._maybe_recover_from_wedge(now, stale, best_height)

    def _maybe_recover_from_wedge(
        self, now: float, stale: float, best_height: int,
    ) -> bool:
        """Self-heal a confirmed tip stall by resetting in-memory sync state.

        Only fires once the stall has persisted `_wedge_recover_after` seconds
        — three times the warn threshold — so a slow-but-progressing sync is
        never disturbed.  The reset is exactly the seven-map clear the
        misaligned-block and queue-drop paths already use, and is precisely
        what a process restart accomplishes: drop the validated-header queue,
        the block buffer and all in-flight request bookkeeping so the fetcher
        re-derives them from the chain tip and re-requests from a fresh peer
        selection.  On-disk state is untouched.

        Returns True if a recovery was performed.
        """
        if stale < self._wedge_recover_after:
            return False
        if now - self._last_wedge_recover < self._wedge_recover_every:
            return False

        self._wedge_recoveries += 1
        logger.warning(
            "[W75-RECOVER] tip-stall persisted %.0fs (> %.0fs) at tip=%d — "
            "resetting in-memory sync state (recovery #%d): dropping "
            "queue=%d buffer=%d in-flight=%d. On-disk state untouched; the "
            "fetcher re-derives from the chain tip.",
            stale, self._wedge_recover_after, best_height,
            self._wedge_recoveries, len(self._validated_headers),
            len(self._ibd_block_buffer), len(self.requested_blocks),
        )

        # Same seven maps the sibling reset paths clear — keep in lockstep so
        # a bulk drop never orphans one of them.
        self._validated_headers.clear()
        self._ibd_block_buffer.clear()
        self._ibd_block_buffer_ts.clear()
        self.requested_blocks.clear()
        self._block_request_peer.clear()
        getattr(self, "_h1_last_issue", {}).clear()
        getattr(self, "_last_stalled_peer", {}).clear()
        self._block_source_peer_addr.clear()
        getattr(self, "_connecting_hashes", set()).clear()
        self._w77_first_request_time.clear()

        self._last_wedge_recover = now
        return True

    def _schedule_announce(
        self, block: Block, block_hash: bytes, height: int,
    ) -> asyncio.Task:
        """Announce *block* in the background, off the connect path.

        The task is held in ``_announce_tasks`` until it finishes so it is
        not garbage-collected mid-flight; failures are logged, never raised.
        """
        tasks = getattr(self, "_announce_tasks", None)
        if tasks is None:
            tasks = self._announce_tasks = set()

        async def _run() -> None:
            try:
                await self._announce_block(block, block_hash)
            except Exception as e:
                logger.debug(f"announce of block {height} failed: {e}")

        task = asyncio.get_running_loop().create_task(_run())
        tasks.add(task)
        task.add_done_callback(tasks.discard)
        return task

    def schedule_tip_announce(
        self, blocks: list, *, inv_only: bool = False,
    ) -> asyncio.Task | None:
        """Announce a tip change made outside the P2P drain, in the background.

        *blocks* are ``(Block, hash)`` pairs, oldest first, ending at the new
        tip (already capped by the caller, rpc.announce_tip_change).  One
        block is announced exactly as the drain announces it; several (a
        reorg) go as one ``headers`` message to a header-preferring peer and
        as an ``inv`` of the new tip to every other peer — Core SendMessages
        sends a cmpctblock only for a single-block change and otherwise
        reverts to an inv of the tip (fRevertToInv).  *inv_only* (a change
        longer than the cap, whose first header would not connect for the
        peer) sends that inv to every peer.
        """
        if not blocks:
            return None
        if len(blocks) == 1 and not inv_only:
            block, block_hash = blocks[0]
            return self._schedule_announce(block, block_hash, -1)
        tasks = getattr(self, "_announce_tasks", None)
        if tasks is None:
            tasks = self._announce_tasks = set()

        async def _run() -> None:
            try:
                await self._announce_blocks(blocks, inv_only=inv_only)
            except Exception as e:
                logger.debug(f"announce of {len(blocks)}-block tip change failed: {e}")

        task = asyncio.get_running_loop().create_task(_run())
        tasks.add(task)
        task.add_done_callback(tasks.discard)
        return task

    async def _announce_blocks(self, blocks: list, *, inv_only: bool = False) -> None:
        """Announce a multi-block tip change (see ``schedule_tip_announce``)."""
        if not hasattr(self.peer_manager, 'get_all_ready_peers'):
            return
        network = getattr(self.peer_manager, 'network', 'mainnet')
        headers_msg = HeadersMessage(headers=[
            BlockHeader(
                version=b.version,
                prev_blockhash=b.prev_blockhash,
                merkle_root=b.merkle_root,
                timestamp=b.timestamp,
                bits=b.bits,
                nonce=b.nonce,
            )
            for b, _ in blocks
        ]).to_network_message(network)
        inv_msg = InvMessage(
            inventory=[(INV_TYPE_BLOCK, blocks[-1][1])]
        ).to_network_message(network)

        async def _announce_to(p) -> None:
            try:
                use_headers = p.wants_headers and not inv_only
                await p.send_message(headers_msg if use_headers else inv_msg)
            except Exception as e:
                logger.debug(f"Failed to announce tip to {p.host}:{p.port}: {e}")

        targets = list(self.peer_manager.get_all_ready_peers())
        if targets:
            await asyncio.gather(*(_announce_to(p) for p in targets))

    async def _announce_block(
        self, block: Block, block_hash: bytes, exclude_peer: Peer | None = None,
    ) -> None:
        """Announce a validated block to peers based on their preferences.

        Peers are sent to concurrently, so one peer whose socket is not
        draining (bounded by Peer.SEND_STALL_TIMEOUT) cannot delay the
        announcement to every peer after it in the list.
        """
        if not hasattr(self.peer_manager, 'get_all_ready_peers'):
            return
        network = getattr(self.peer_manager, 'network', 'mainnet')

        async def _announce_to(p) -> None:
            try:
                if p.wants_cmpctblock:
                    import os

                    from ouroboros.compact_blocks import CompactBlock
                    nonce = int.from_bytes(os.urandom(8), 'little')
                    cb = CompactBlock.from_block(block, nonce)
                    msg = CmpctBlockMessage(payload_bytes=cb.serialize())
                    await p.send_message(msg.to_network_message(network))
                elif p.wants_headers:
                    hdr = BlockHeader(
                        version=block.version,
                        prev_blockhash=block.prev_blockhash,
                        merkle_root=block.merkle_root,
                        timestamp=block.timestamp,
                        bits=block.bits,
                        nonce=block.nonce,
                    )
                    msg = HeadersMessage(headers=[hdr])
                    await p.send_message(msg.to_network_message(network))
                else:
                    inv = InvMessage(inventory=[(INV_TYPE_BLOCK, block_hash)])
                    await p.send_message(inv.to_network_message(network))
            except Exception as e:
                logger.debug(f"Failed to announce block to {p.host}:{p.port}: {e}")

        targets = [
            p for p in self.peer_manager.get_all_ready_peers()
            if p is not exclude_peer
        ]
        if targets:
            await asyncio.gather(*(_announce_to(p) for p in targets))

    async def _process_orphans(self, applied_block_hash: bytes) -> None:
        """Process orphan blocks that may now have their parent in our chain.

        ``validator.validate_block`` and ``validator.apply_block`` are
        synchronous and CPU-heavy (per-input script verification + UTXO
        mutation in the legacy Python path).  Run them in a worker
        thread so the event loop is not blocked for the orphan-drain
        window, mirroring the off-load done on the IBD drain path.
        """
        to_process = [
            (h, b) for h, b in self.orphan_blocks.items()
            if b.prev_blockhash == applied_block_hash
        ]

        for block_hash, block in to_process:
            del self.orphan_blocks[block_hash]
            blk_prev = getattr(block, "prev_blockhash", None)
            if self.is_block_failed(block_hash) or (
                isinstance(blk_prev, (bytes, bytearray))
                and self.is_block_failed(bytes(blk_prev))
            ):
                if not self.is_block_failed(block_hash) and isinstance(
                    blk_prev, (bytes, bytearray)
                ):
                    self._mark_block_failed(block_hash, bytes(blk_prev))
                logger.warning(
                    f"Refusing orphan block {block_hash.hex()[:16]}...: "
                    f"marked failed (duplicate-invalid)"
                )
                continue

            valid, error = await asyncio.to_thread(
                self.validator.validate_block, block,
                force_check_scripts=self.force_full_scripts,
            )
            if not valid:
                logger.warning(f"Orphan block {block_hash.hex()[:16]}... invalid: {error}")
                continue

            # Orphan extends the block we just applied; check if it matches current tip
            current_hash, _ = self.db.get_best_block()
            if block.prev_blockhash != current_hash:
                # Orphan's parent is not current tip; might need reorg
                reorg_success = await self._handle_reorg(block, block_hash)
                if not reorg_success:
                    logger.error("Failed to handle reorg for orphan")
                else:
                    await self._process_orphans(block_hash)
            else:
                await asyncio.to_thread(self.validator.apply_block, block)
                block_height = block.height if hasattr(block, 'height') and block.height else 0
                logger.info(f"✓ Connected orphan block {block_height}: {block_hash.hex()[:16]}...")

                await self._announce_block(block, block_hash)
                await self._process_orphans(block_hash)

    async def _catch_up(self, peer: Peer, our_height: int):
        try:
            # A peer in low-work PRESYNC drives its own header walk from the
            # last header it served (Core ProcessNextHeaders).  Re-sending the
            # tip-anchored locator here would restart that stream from our tip
            # every tick and the walk could never get past the first batch.
            key = self._peer_key(peer)
            state = self._lowwork_presync.get(key)
            if state is not None:
                asked = state.get("asked_at", 0.0)
                if time.time() - asked < self._lowwork_presync_stall_secs:
                    return
                # The peer stopped answering the walk: abandon it and fall
                # through to an ordinary getheaders so sync can re-arm.
                logger.warning(
                    "low-work headers PRESYNC on %s stalled (no batch for 60s "
                    "after %d headers) — abandoning the walk", key,
                    state.get("headers", 0),
                )
                self._lowwork_presync.pop(key, None)

            # Already have every header this peer has advertised: the
            # remaining work is block download, not another getheaders.
            # Pre-fix this ran every IBD tick (1s) from the *block* tip,
            # which is the 2026-09-18 resume loop (same 1171 headers
            # forever, never getdata).
            try:
                _, block_height = self.db.get_best_block()
            except Exception:
                block_height = our_height
            header_height = int(block_height or 0) + len(self._validated_headers)
            if self._validated_headers and self._peer_known_height(peer) <= header_height:
                return

            # Build locator
            locator = self._build_locator(our_height)

            if not locator:
                logger.warning("Could not build locator for catch-up")
                return

            # Request headers
            getheaders = GetHeadersMessage(
                version=70015,
                locator_hashes=locator,
                hash_stop=b'\x00' * 32
            )

            network = self.peer_manager.network if hasattr(self.peer_manager, 'network') else "mainnet"
            getheaders_msg = getheaders.to_network_message(network)

            await peer.send_message(getheaders_msg)
            logger.info(f"Requested headers from {peer.host}:{peer.port} (locator: {len(locator)} hashes)")

        except Exception as e:
            logger.error(f"Error in catch_up: {e}")
            peer.adjust_score(-2)

    async def _maybe_start_header_backfill(self) -> None:
        """Arm the pre-snapshot header backfill if the block index has a floor.

        Cheap and idempotent: after the first call it either holds a driver or
        has latched ``_backfill_done``. On a genesis-synced node the floor is 0
        and this is a single index probe, once.
        """
        from ouroboros.header_backfill import HeaderBackfill, find_missing_range

        if self._backfill_done or self._header_backfill is not None:
            return
        try:
            _, tip_height = self.db.get_best_block()
            gap = find_missing_range(self.db, int(tip_height))
        except Exception as exc:
            # Do NOT latch: the drain stays held (fail closed) and the survey
            # is retried on the next tick.  Latching here used to mean "skip
            # the backfill forever and validate with missing ancestors".
            _now = time.time()
            if _now - getattr(self, "_last_backfill_survey_err_log", 0.0) > 60.0:
                self._last_backfill_survey_err_log = _now
                logger.warning(
                    "header backfill: could not survey the block index: %s "
                    "(block connection held; retrying)", exc,
                )
            return

        if gap is None:
            self._backfill_done = True
            self._prebase_headers_complete = True
            return

        start_height, end_height = gap

        # Upper pin: the block already known AT end_height.
        anchor = self.db.get_block_hash_by_height(end_height)
        if not isinstance(anchor, (bytes, bytearray)) or len(anchor) != 32:
            logger.warning(
                "header backfill: no anchor hash at height %d — a range cannot "
                "be verified without one; not starting", end_height,
            )
            self._backfill_done = True
            return

        # Lower pin: the block already known at start_height - 1. Only genesis
        # ranges may omit it.
        prev_anchor = None
        if start_height > 0:
            prev_anchor = self.db.get_block_hash_by_height(start_height - 1)
            if not isinstance(prev_anchor, (bytes, bytearray)) or len(prev_anchor) != 32:
                logger.warning(
                    "header backfill: no anchor hash at height %d — the range's "
                    "lower end would be unpinned; not starting", start_height - 1,
                )
                self._backfill_done = True
                return
            prev_anchor = bytes(prev_anchor)

        network = getattr(self.peer_manager, "network", "mainnet")
        try:
            self._header_backfill = HeaderBackfill(
                start_height, end_height, bytes(anchor), prev_anchor, network,
            )
        except Exception as exc:
            logger.warning("header backfill: refused to start: %s", exc)
            self._backfill_done = True
            return

        logger.warning(
            "header backfill ARMED: the block index is MISSING heights %d..%d "
            "(%d blocks). median-time-past cannot be computed there, so every "
            "BIP-68 relative TIME lock on a coin confirmed in that range is "
            "currently being SKIPPED. Walking headers to rebuild it.",
            start_height, end_height - 1, end_height - start_height,
        )

    async def _index_header_fill_tick(self) -> None:
        """One step of the online index header fill per sync_loop tick.

        A local step (bounded: ``index_header_fill.STEP_MAX_SCAN`` entries,
        ``STEP_BUDGET_MS`` ms) runs under the chain lock, so it never
        interleaves with a connect, a reorg or invalidate/reconsider (the
        drain hands the lock over between blocks).  While a run of entries
        waits on a peer, the tick (re)sends its getheaders instead.  Never
        raises: the fill is best effort and must not stall sync.
        """
        from ouroboros import index_header_fill as ihf

        try:
            fill = self._index_fill
            if fill is None:
                raw = getattr(self.db, "_db", None)
                if not ihf.enabled() or raw is None or not ihf.supported(raw):
                    self._index_fill_off = True
                    return
                fill = ihf.IndexHeaderFill(raw)
                self._index_fill = fill
                logger.info(
                    "index header fill: starting at height %d (key pass %s)",
                    fill.next_height, "done" if fill.key_done else "pending",
                )
            if fill.is_complete():
                if not fill._logged_done:
                    fill._logged_done = True
                    logger.warning("index header fill COMPLETE: %s", fill.summary())
                self._index_fill_off = True
                return
            if fill.waiting_on_peer():
                await self._request_index_fill_headers(fill)
                return
            counts = await ihf.run_step(fill, self._chain_lock())
            done = counts.get("from_headers", 0) + counts.get("from_body", 0)
            if done:
                logger.debug("index header fill: %d local headers, next height %d",
                             done, fill.next_height)
            if fill.waiting_on_peer():
                await self._request_index_fill_headers(fill)
        except Exception as exc:  # pragma: no cover - defensive
            _now = time.time()
            if _now - getattr(self, "_last_index_fill_err", 0.0) > 60.0:
                self._last_index_fill_err = _now
                logger.warning("index header fill: step failed (%s); retrying", exc)

    async def _request_index_fill_headers(self, fill) -> None:
        """Send the getheaders for the fill's outstanding run: one request in
        flight, re-sent to ANOTHER peer after ``RESPONSE_TIME`` without a
        reply (the #52 walk's rotation rule)."""
        from ouroboros import index_header_fill as ihf

        locator = fill.locator()
        if locator is None:
            return
        now = time.time()
        prev_peer = fill.req_peer
        if locator == fill.req_locator and prev_peer is not None:
            alive = not hasattr(prev_peer, "is_connected") or prev_peer.is_connected()
            if alive and now - fill.req_time < ihf.RESPONSE_TIME:
                return
        peers = self.peer_manager.get_all_ready_peers()
        if not peers:
            return
        # Rotate through EVERY ready peer: the one after the last asked, so
        # two peers that never answer (e.g. in their own IBD) cannot hold
        # the run while others could serve it.
        idx = next((i for i, p in enumerate(peers) if p is prev_peer), -1)
        peer = peers[(idx + 1) % len(peers)]
        try:
            msg = GetHeadersMessage(version=70015, locator_hashes=locator,
                                    hash_stop=fill.hash_stop())
            network = getattr(self.peer_manager, "network", "mainnet")
            await peer.send_message(msg.to_network_message(network))
        except Exception as exc:
            logger.debug("index header fill: getheaders send failed: %s", exc)
            return
        fill.req_locator, fill.req_time, fill.req_peer = list(locator), now, peer

    async def _consume_index_fill_headers(self, raw_headers: list[bytes], peer) -> None:
        from ouroboros import index_header_fill as ihf

        fill = self._index_fill
        try:
            counts = await ihf.run_accept(fill, raw_headers, self._chain_lock())
        except Exception as exc:
            logger.warning("index header fill: attach failed (%s)", exc)
            return
        if fill.waiting_on_peer():
            # The peer did not serve (all of) the run: ask someone else.
            fill.req_locator = None
            fill.req_peer = peer
        if fill.counts["attached"] % 50000 < counts.get("attached", 0):
            logger.info("index header fill: %s", fill.summary())

    # Core HEADERS_RESPONSE_TIME (net_processing.cpp:100): how long a sent
    # getheaders counts as in flight before the same request may be re-sent.
    _BACKFILL_RESPONSE_TIME = 120.0

    async def _request_backfill_headers(self, peer=None) -> None:
        """Send the getheaders that advances the backfill walk.

        At most one request per walk position is in flight (Core
        MaybeSendGetHeaders).  The sync_loop tick calls this every second; it
        only re-sends the same locator once ``_BACKFILL_RESPONSE_TIME`` has
        passed without progress or the peer it went to is gone.  A new
        position (the walk advanced) always goes out immediately.
        """
        bf = self._header_backfill
        if bf is None or bf.is_complete():
            return
        try:
            locator = bf.start_locator()
        except Exception as exc:
            logger.debug("header backfill: no locator: %s", exc)
            return
        if locator == self._backfill_req_locator:
            prev_peer = self._backfill_req_peer
            prev_alive = prev_peer is not None and (
                not hasattr(prev_peer, "is_connected") or prev_peer.is_connected()
            )
            if (
                prev_alive
                and time.time() - self._backfill_req_time < self._BACKFILL_RESPONSE_TIME
            ):
                return  # the same request is still in flight
        if peer is None:
            peers = self.peer_manager.get_all_ready_peers()
            if not peers:
                return
            # ROTATE on a retry: the same position re-sent after
            # _BACKFILL_RESPONSE_TIME went unanswered, so asking that peer
            # again (peers[0] every time) can hold block connection forever —
            # the drain is gated on this walk.  Also skip the peer whose batch
            # was last rejected.  lunarblock e4b11ef / blockbrew needed the
            # same rotation.
            avoid = {id(self._backfill_bad_peer)} if self._backfill_bad_peer is not None else set()
            if locator == self._backfill_req_locator and self._backfill_req_peer is not None:
                avoid.add(id(self._backfill_req_peer))
            others = [p for p in peers if id(p) not in avoid]
            peer = others[0] if others else peers[0]
            if (
                locator == self._backfill_req_locator
                and self._backfill_req_peer is not None
                and peer is not self._backfill_req_peer
            ):
                logger.warning(
                    "header backfill: no reply from %s in %.0fs, rotating to %s",
                    getattr(self._backfill_req_peer, "host", "?"),
                    self._BACKFILL_RESPONSE_TIME, getattr(peer, "host", "?"),
                )
        try:
            getheaders = GetHeadersMessage(
                version=70015,
                locator_hashes=locator,
                hash_stop=b"\x00" * 32,
            )
            network = getattr(self.peer_manager, "network", "mainnet")
            await peer.send_message(getheaders.to_network_message(network))
        except Exception as exc:
            logger.debug("header backfill: getheaders send failed: %s", exc)
            return
        self._backfill_req_locator = list(locator)
        self._backfill_req_time = time.time()
        self._backfill_req_peer = peer
        if locator and locator[0] not in self._backfill_sent_anchors:
            self._backfill_sent_anchors.append(bytes(locator[0]))

    def _is_stale_backfill_reply(self, raw_headers: list[bytes]) -> bool:
        """True iff this batch answers a backfill getheaders we already moved past."""
        if not raw_headers or not self._backfill_sent_anchors:
            return False
        first = raw_headers[0]
        if len(first) < 36:
            return False
        return bytes(first[4:36]) in self._backfill_sent_anchors

    async def _consume_backfill_headers(self, raw_headers: list[bytes], peer) -> bool:
        """Route a below-floor batch into the backfill. True if consumed.

        Returns True only when the batch belongs to the backfill, so ordinary
        sync batches are never swallowed.
        """
        bf = self._header_backfill
        if bf is None or not bf.wants(raw_headers):
            if self._is_stale_backfill_reply(raw_headers):
                # A duplicate answer to a backfill locator the walk has
                # already advanced past (or completed).  It is ours, not an
                # unconnecting tip batch: drop it without scoring the peer.
                logger.debug(
                    "header backfill: dropping stale duplicate reply "
                    "(%d headers) from %s", len(raw_headers),
                    getattr(peer, "host", "?"),
                )
                return True
            return False
        try:
            bf.accept(raw_headers)
        except Exception as exc:
            # A peer that cannot serve our chain from genesis is useless for
            # this walk; drop the partial buffer and re-arm from scratch rather
            # than committing anything derived from it.
            logger.warning("header backfill: rejected a batch (%s); restarting the walk", exc)
            self._header_backfill = None
            self._backfill_bad_peer = peer
            # The answered request is no longer in flight: let the restarted
            # walk ask (another peer) at once instead of waiting out
            # _BACKFILL_RESPONSE_TIME on an identical first locator.
            self._backfill_req_locator = None
            return True

        buffered, target = bf.progress()
        if buffered % 20000 < len(raw_headers):
            logger.info("header backfill: %d/%d headers", buffered, target)

        if bf.is_complete():
            # Seed cumulative chainwork from the row BELOW the range, so the
            # backfilled rows continue the real chain total instead of
            # accumulating from zero. base_chainwork=0 is what caused the
            # 2026-08-25 incident: the row written at snap_h+1 (944184) came
            # out near-canonical-minus-epsilon, which flipped
            # detect_snapshot_chainwork_offset's single-height probe to "no
            # offset needed" while the legacy rows ABOVE the base still
            # depended on that offset — tip chainwork then read ~9x low and
            # the G8 gate refused every header batch.
            base_cw = 0
            if bf.start_height > 0:
                try:
                    base_cw = int(self.db.get_chainwork_by_height(bf.start_height - 1))
                except Exception:
                    base_cw = 0
                if base_cw <= 0:
                    logger.error(
                        "header backfill: no stored chainwork at height %d to "
                        "seed from — refusing to commit rows that would "
                        "accumulate from zero", bf.start_height - 1,
                    )
                    self._header_backfill = None
                    return True
            try:
                written = bf.commit(self.db, base_chainwork=base_cw)
            except Exception as exc:
                logger.error(
                    "header backfill: COMMIT REFUSED (%s) — no rows written; "
                    "BIP-68 time locks below the floor remain unevaluated", exc,
                )
                self._header_backfill = None
                return True
            self._header_backfill = None
            self._backfill_done = True
            self._prebase_headers_complete = True
            logger.warning(
                "header backfill COMPLETE: wrote %d per-height metadata rows; "
                "median-time-past is now computable below the snapshot base and "
                "BIP-68 relative time locks are enforced there.", written,
            )
        else:
            await self._request_backfill_headers(peer)
        return True

    def _build_locator(self, height: int) -> list[bytes]:
        """Build block locator (exponential spacing).

        Mirrors Bitcoin Core's ``LocatorEntries`` (chain.cpp:26):
        the FIRST entry is the header-chain tip (queued headers, else the
        connected block tip), and the rest walk back exponentially.  The
        peer iterates the locator front-to-back and sends headers starting
        from the child of the FIRST hash it recognises on its best chain —
        so if our tip is missing, the peer falls back to a much older
        block and we get a stream of headers whose ``prev_blockhash`` does
        not match our actual tip.

        Uses the cheap Rust-side ``get_block_hash_by_height`` which returns the
        32-byte hash directly, instead of the full block (which would force a
        complete tx-by-tx deserialisation of a ~1MB block through PyO3 just to
        read ``block.hash``). The locator is rebuilt every ``sync_loop`` tick
        (1s during IBD) so the savings are substantial at high tip heights.

        IMPORTANT (post-snapshot wedge fix, 2026-05-02): after a
        ``loadtxoutset`` recovery, ``BLOCK_INDEX_CF`` is empty for all
        snapshot-loaded heights — only META_CF gets ``best_block_hash`` /
        ``best_height`` updated.  ``get_block_hash_by_height(944183)`` then
        returns ``None`` and the old code silently dropped the entry,
        producing a locator full of stale low-height hashes from before
        the snapshot.  Every peer matched one of those tiny hashes
        instead of our tip, so the resulting headers' ``prev`` was
        ``ebf2a133...`` (height ~999) rather than our tip
        ``17d8ce98...`` (height 944183), and every batch was rejected
        with "does not connect".  Fix: anchor the locator on
        ``get_best_block().hash`` from META_CF — this is the
        authoritative tip and is always present.
        """
        locator: list[bytes] = []

        # Header-chain tip first (Core LocatorEntries from pindexBestHeader,
        # chain.cpp:26).  After a long offline gap the connected *block* tip
        # is 1000+ headers behind; starting the locator there makes every
        # peer re-send the same gap forever (the 2026-09-18 resume loop).
        # The queued header tip is what we already have — the peer's first
        # recognised hash then yields headers AFTER the queue, or an empty
        # batch if they have nothing more.
        if self._validated_headers and self._queue_anchored_to_tip():
            hdr_tip = self._validated_headers[-1][0]
            if isinstance(hdr_tip, (bytes, bytearray)) and len(hdr_tip) == 32:
                locator.append(bytes(hdr_tip))

        # Block-tip anchor (Bitcoin Core chain.cpp:34).  This is the
        # authoritative tip from META_CF, NOT a BLOCK_INDEX_CF lookup, so
        # it survives snapshot loads and rollbacks where the per-height
        # index is stale or missing.  Second in the locator so a peer that
        # does not have our header-queue tip falls back to the connected
        # chain rather than an ancient hash.
        try:
            best_hash, best_height = self.db.get_best_block()
        except Exception:
            best_hash, best_height = None, height
        if isinstance(best_hash, (bytes, bytearray)) and len(best_hash) == 32:
            if bytes(best_hash) not in locator:
                locator.append(bytes(best_hash))

        # Use the authoritative tip height as the start of the walk so we
        # don't walk past it from a stale ``height`` argument.
        if isinstance(best_height, int) and best_height >= 0:
            height = max(int(best_height), int(height))

        step = 1
        current_height = height - 1  # tip already added above
        probes = 0

        while current_height > 0:
            block_hash = self.db.get_block_hash_by_height(current_height)
            if isinstance(block_hash, bytes) and len(block_hash) == 32:
                if block_hash not in locator:
                    locator.append(block_hash)
            probes += 1

            # Exponential spacing: 1, 2, 4, 8, 16, 32, 64, 128, 256, 512, ...
            #
            # Gate the doubling on PROBES, not on len(locator). Core doubles
            # on vHave.size() (chain.cpp:34) and the two are the same there
            # because Core's block index is complete, so every step appends.
            # Ours is not: right after a `loadtxoutset` the BLOCK_INDEX_CF has
            # no rows for snapshot-loaded heights (see the note above), so
            # every lookup returns None, the locator never reaches 10 entries,
            # `step` stays 1 forever, and this loop walks EVERY height from the
            # tip to genesis — ~950k database probes per locator, rebuilt once
            # a second during IBD. Counting probes keeps the walk O(log height)
            # no matter how sparse the index is.
            if probes >= 10:
                step *= 2

            # Belt and braces: a locator is ~32 entries by construction, so a
            # walk that has probed far past that is malformed however sparse
            # the index is. Bound it rather than scanning the whole chain.
            if probes > MAX_LOCATOR_PROBES:
                logger.warning(
                    "block locator walk hit the probe cap (%d) at height %d "
                    "with %d entries — block index is sparse below the tip",
                    MAX_LOCATOR_PROBES, current_height, len(locator),
                )
                break

            current_height -= step

            # Limit to reasonable depth
            if current_height < 0:
                break

        # Always include genesis
        genesis_hash = self.db.get_block_hash_by_height(0)
        if isinstance(genesis_hash, bytes) and len(genesis_hash) == 32:
            if genesis_hash not in locator:
                locator.append(genesis_hash)

        return locator

    @staticmethod
    def _peer_known_height(p: Peer) -> int:
        """Best-known chain height for a peer — runtime-tracked, not frozen.

        Returns ``max(best_known_height, start_height)`` so we always have a
        usable estimate: ``best_known_height`` is the live value advanced
        whenever the peer reveals a higher tip (headers/inv/block — Core's
        ``CNodeState::pindexBestKnownBlock``, net_processing.cpp:441), while
        ``start_height`` is the one-shot handshake snapshot that goes stale.
        Using the frozen snapshot alone starves header sync once a peer that
        was level with us at connect advances past us (the lunarblock
        stale-start_height pattern).
        """
        return max(
            int(getattr(p, 'best_known_height', 0) or 0),
            int(getattr(p, 'start_height', 0) or 0),
        )

    def _get_sync_peer(self, our_height: int) -> Peer | None:
        """Pick a random peer that's ahead of us for header requests."""
        if hasattr(self.peer_manager, 'get_all_ready_peers'):
            peers = self.peer_manager.get_all_ready_peers()
        else:
            peers = getattr(self.peer_manager, 'peers', [])
            if isinstance(peers, dict):
                peers = list(peers.values())
        candidates = [
            p for p in peers
            if isinstance(p, Peer) and hasattr(p, 'start_height')
            and self._peer_known_height(p) > our_height and p.is_connected()
        ]
        if not candidates:
            return None
        return random.choice(candidates)

    def _get_peer_with_highest_block(self) -> Peer | None:
        if hasattr(self.peer_manager, 'get_all_ready_peers'):
            peers = self.peer_manager.get_all_ready_peers()
        else:
            peers = getattr(self.peer_manager, 'peers', [])
            if isinstance(peers, dict):
                peers = [p for p in peers.values() if hasattr(p, 'is_connected') and p.is_connected()]
            elif not isinstance(peers, list):
                peers = []

        if not peers:
            return None

        # Filter to Peer instances with start_height
        valid_peers = [p for p in peers if isinstance(p, Peer) and hasattr(p, 'start_height')]
        if not valid_peers:
            return None

        # Rank by the live best-known height, not the frozen handshake
        # snapshot — see _peer_known_height.
        return max(valid_peers, key=self._peer_known_height)

    def _w76_record_phases(
        self, deserialize_ns: int, validate_ns: int, connect_ns: int
    ) -> None:
        """W76-PHASE: roll a per-block phase-timing tuple into the
        cross-impl phase-table rollup.

        Splitting this out of `_drain_block_buffer_locked` keeps the
        telemetry independently testable (mirrors the W77 pattern).
        Tracks sum + max per phase; max surfaces tail latency
        independently of the average.  Emits one log line every
        `_w76_log_every` blocks, then zeroes all counters.
        """
        self._w76_blocks += 1
        self._w76_deserialize_sum_ns += deserialize_ns
        self._w76_validate_sum_ns += validate_ns
        self._w76_connect_sum_ns += connect_ns
        if deserialize_ns > self._w76_deserialize_max_ns:
            self._w76_deserialize_max_ns = deserialize_ns
        if validate_ns > self._w76_validate_max_ns:
            self._w76_validate_max_ns = validate_ns
        if connect_ns > self._w76_connect_max_ns:
            self._w76_connect_max_ns = connect_ns
        if self._w76_blocks >= self._w76_log_every:
            n = self._w76_blocks
            ds_ms = self._w76_deserialize_sum_ns / n / 1_000_000
            va_ms = self._w76_validate_sum_ns / n / 1_000_000
            co_ms = self._w76_connect_sum_ns / n / 1_000_000
            ds_max_ms = self._w76_deserialize_max_ns / 1_000_000
            va_max_ms = self._w76_validate_max_ns / 1_000_000
            co_max_ms = self._w76_connect_max_ns / 1_000_000
            total_ms = ds_ms + va_ms + co_ms
            rate = (3600_000 / total_ms) if total_ms > 0 else 0
            logger.info(
                "[W76-PHASE] blocks=%d "
                "deserialize_avg_ms=%.1f deserialize_max_ms=%.0f "
                "validate_avg_ms=%.1f validate_max_ms=%.0f "
                "connect_avg_ms=%.1f connect_max_ms=%.0f "
                "total_avg_ms=%.1f (~%.0f blk/hr)",
                n, ds_ms, ds_max_ms, va_ms, va_max_ms, co_ms, co_max_ms,
                total_ms, rate,
            )
            self._w76_blocks = 0
            self._w76_deserialize_sum_ns = 0
            self._w76_validate_sum_ns = 0
            self._w76_connect_sum_ns = 0
            self._w76_deserialize_max_ns = 0
            self._w76_validate_max_ns = 0
            self._w76_connect_max_ns = 0

    def _w90_record_validate(
        self,
        validate_ns: int,
        via_rust: bool,
        skip_scripts: bool,
        tx_count: int,
        height: int,
    ) -> None:
        """W90: per-block validation-path breakdown.

        W76-PHASE pins ~90% of per-block wall-clock on 'validate' but
        doesn't reveal which validator ran or how the cost scales with
        tx count.  W90 splits validate by path (Rust vs Python),
        records whether assumevalid's skip_scripts applied, and emits a
        per-100-block rollup.  Outlier blocks (>8s validate) also log
        inline with height + tx_count for post-hoc correlation.
        """
        self._w90_blocks += 1
        self._w90_validate_sum_ns += validate_ns
        self._w90_tx_count_sum += tx_count
        if via_rust:
            self._w90_rust_used += 1
        else:
            self._w90_python_used += 1
        if skip_scripts:
            self._w90_skip_scripts_true += 1
        if validate_ns > self._w90_validate_max_ns:
            self._w90_validate_max_ns = validate_ns
        if validate_ns > self._w90_slow_threshold_ns:
            self._w90_slow_blocks += 1
            logger.info(
                "[W90-SLOW] h=%d validate_ms=%.0f tx_count=%d "
                "via_rust=%s skip_scripts=%s",
                height,
                validate_ns / 1_000_000,
                tx_count,
                via_rust,
                skip_scripts,
            )
        if self._w90_blocks >= self._w90_log_every:
            n = self._w90_blocks
            va_avg_ms = self._w90_validate_sum_ns / n / 1_000_000
            va_max_ms = self._w90_validate_max_ns / 1_000_000
            avg_tx = self._w90_tx_count_sum / n
            us_per_tx = (
                (self._w90_validate_sum_ns / self._w90_tx_count_sum) / 1000
                if self._w90_tx_count_sum > 0
                else 0.0
            )
            logger.info(
                "[W90-VAL] blocks=%d rust=%d python=%d skip_scripts=%d "
                "slow=%d validate_avg_ms=%.1f validate_max_ms=%.0f "
                "avg_tx=%.0f us_per_tx=%.0f",
                n,
                self._w90_rust_used,
                self._w90_python_used,
                self._w90_skip_scripts_true,
                self._w90_slow_blocks,
                va_avg_ms,
                va_max_ms,
                avg_tx,
                us_per_tx,
            )
            self._w90_blocks = 0
            self._w90_rust_used = 0
            self._w90_python_used = 0
            self._w90_skip_scripts_true = 0
            self._w90_tx_count_sum = 0
            self._w90_validate_sum_ns = 0
            self._w90_validate_max_ns = 0
            self._w90_slow_blocks = 0

    def _w91_record_connect(
        self, deserialize_ns: int, validate_ns: int, connect_ns: int
    ) -> None:
        """W91: per-block wall-clock + intra-drain gap.

        'wallclock_ns' is the time between this connect and the
        previous one (on any drain invocation).  'work_ns' is the sum
        of deserialize + validate + connect timers, i.e. actual
        compute for this block.  The difference is 'gap_ns' — async
        overhead (to_thread round-trip, asyncio.sleep(0), W76/W77/W90
        bookkeeping, mempool/fee/zmq post-processing) PLUS any time
        the drain loop was idle between exit and re-entry.

        Paired with the drain-level idle tracking in
        `_drain_block_buffer_locked`, this lets us separate 'drain
        loop is slow per block' (high gap, low drain_idle) from 'drain
        loop waits for peers' (low gap, high drain_idle).
        """
        now = time.perf_counter_ns()
        work_ns = deserialize_ns + validate_ns + connect_ns
        if self._w91_last_connect_perf_ns:
            wall_ns = now - self._w91_last_connect_perf_ns
            if wall_ns > 0:
                self._w91_blocks += 1
                self._w91_wallclock_sum_ns += wall_ns
                self._w91_work_sum_ns += work_ns
                if wall_ns > self._w91_wallclock_max_ns:
                    self._w91_wallclock_max_ns = wall_ns
        self._w91_last_connect_perf_ns = now
        if self._w91_blocks >= self._w91_log_every:
            n = self._w91_blocks
            wall_avg_ms = self._w91_wallclock_sum_ns / n / 1_000_000
            wall_max_ms = self._w91_wallclock_max_ns / 1_000_000
            work_avg_ms = self._w91_work_sum_ns / n / 1_000_000
            gap_avg_ms = max(0.0, wall_avg_ms - work_avg_ms)
            drain_entries = self._w91_drain_entries
            drain_noprog = self._w91_drain_noprogress
            drains_per_blk = drain_entries / n if n else 0.0
            buf_avg_entry = (
                self._w91_buffer_on_entry_sum / drain_entries
                if drain_entries else 0.0
            )
            # drain_idle averaged over drain entries that HAD a prior
            # exit (skip the very first).  Use drain_entries as
            # denominator (close enough; the −1 off-by-one is
            # negligible at N=100+).
            idle_avg_ms = (
                self._w91_drain_idle_sum_ns / drain_entries / 1_000_000
                if drain_entries else 0.0
            )
            idle_max_ms = self._w91_drain_idle_max_ns / 1_000_000
            rate = 3600_000 / wall_avg_ms if wall_avg_ms > 0 else 0
            logger.info(
                "[W91-WALL] blocks=%d wallclock_avg_ms=%.0f "
                "wallclock_max_ms=%.0f work_avg_ms=%.0f gap_avg_ms=%.0f "
                "drains=%d noprog=%d drains_per_blk=%.2f "
                "buffer_avg_on_entry=%.0f drain_idle_avg_ms=%.0f "
                "drain_idle_max_ms=%.0f (~%.0f blk/hr)",
                n, wall_avg_ms, wall_max_ms, work_avg_ms, gap_avg_ms,
                drain_entries, drain_noprog, drains_per_blk,
                buf_avg_entry, idle_avg_ms, idle_max_ms, rate,
            )
            self._w91_blocks = 0
            self._w91_wallclock_sum_ns = 0
            self._w91_wallclock_max_ns = 0
            self._w91_work_sum_ns = 0
            self._w91_drain_entries = 0
            self._w91_drain_noprogress = 0
            self._w91_drain_idle_sum_ns = 0
            self._w91_drain_idle_max_ns = 0
            self._w91_buffer_on_entry_sum = 0

    def _flush_record_commit(self, height: int, commit_ns: int) -> None:
        """M0 flush/commit attribution (OUROBOROS-RUST-TRACK-SPEC §M0 item 4).

        Emits one DEBUG line per block commit with its duration, and a
        throttled INFO rollup every ``_flush_log_every`` commits (avg / max /
        total commit ms + the implied commit-bound blk/hr).  ``commit_ns`` is
        the wall time of ``connect_block_from_bytes`` — the durable RocksDB
        WriteBatch-apply boundary, which is the first flush/commit timing
        ouroboros has ever recorded.  Pure instrumentation: no behavior
        change, and a logging fault must never stall IBD.
        """
        commit_ms = commit_ns / 1_000_000
        # Literal "one log line per commit with duration" (DEBUG so it never
        # spams production INFO; enable ouroboros DEBUG for per-block detail).
        logger.debug("[FLUSH] block=%d commit_ms=%.2f", height, commit_ms)

        self._flush_commits += 1
        self._flush_commit_sum_ns += commit_ns
        if commit_ns > self._flush_commit_max_ns:
            self._flush_commit_max_ns = commit_ns
        if self._flush_commits >= self._flush_log_every:
            n = self._flush_commits
            avg_ms = self._flush_commit_sum_ns / n / 1_000_000
            max_ms = self._flush_commit_max_ns / 1_000_000
            total_ms = self._flush_commit_sum_ns / 1_000_000
            rate = 3600_000 / avg_ms if avg_ms > 0 else 0
            logger.info(
                "[FLUSH-ATTR] commits=%d commit_avg_ms=%.2f commit_max_ms=%.2f "
                "commit_total_ms=%.0f (~%.0f blk/hr commit-bound)",
                n, avg_ms, max_ms, total_ms, rate,
            )
            self._flush_commits = 0
            self._flush_commit_sum_ns = 0
            self._flush_commit_max_ns = 0

    def _w77_record_connect(self, block_hash: bytes, connect_time: float) -> None:
        """W77: roll a successful connect into the 100-block timeout rollup.

        Splitting this out of `_drain_block_buffer_locked` keeps the
        telemetry independently testable.  Uses the ORIGINAL request time
        (first getdata) so a block re-requested three times before
        arriving is billed for the full elapsed wall-clock, not just the
        last hop.  Missing entries (pre-instrumentation restart, or a
        compact-block fast path that skips the request map) are treated
        as 0 so a missing baseline is not counted as infinite latency.
        """
        first_req = self._w77_first_request_time.pop(block_hash, None)
        # The block connected to the active chain — its in-flight bookkeeping
        # is done.  Drop the attempt counter so it cannot accrete across the
        # process lifetime (it is bumped per timeout in _handle_timeouts).
        self._block_request_attempts.pop(block_hash, None)
        self._last_stalled_peer.pop(block_hash, None)
        self._tip_hedged_peers.pop(block_hash, None)
        self._tip_full_fallback_sent.discard(block_hash)
        if first_req is not None:
            lat_s = connect_time - first_req
            if lat_s < 0:
                lat_s = 0.0
            self._w77_latency_sum_s += lat_s
            if lat_s > self._w77_latency_max_s:
                self._w77_latency_max_s = lat_s
        self._w77_blocks += 1
        if self._w77_blocks >= 100:
            n = self._w77_blocks
            avg_ms = (self._w77_latency_sum_s / n) * 1000.0
            max_ms = self._w77_latency_max_s * 1000.0
            cycles = self._w77_timeout_cycles
            t_per_cycle = (self._w77_timeouts_total / cycles) if cycles else 0.0
            rr_total = sum(self._w77_rerequest_peer_counts.values())
            top_peers = self._w77_rerequest_peer_counts.most_common(3)
            top_str = ",".join(f"{p}={c}" for p, c in top_peers) or "-"
            logger.info(
                "[W77-TIMEOUT] blocks=%d req_connect_avg_ms=%.1f "
                "req_connect_max_ms=%.0f timeout_cycles=%d timeouts=%d "
                "t_per_cycle=%.1f failed_peers=%d rerequests=%d top3=%s",
                n, avg_ms, max_ms, cycles, self._w77_timeouts_total,
                t_per_cycle, len(self._w77_failed_peers), rr_total, top_str,
            )
            self._w77_blocks = 0
            self._w77_timeouts_total = 0
            self._w77_timeout_cycles = 0
            self._w77_failed_peers.clear()
            self._w77_rerequest_peer_counts.clear()
            self._w77_latency_sum_s = 0.0
            self._w77_latency_max_s = 0.0

    @staticmethod
    def _compute_head_timeout(avg_mb: float) -> float:
        """Size-aware HOL download timeout.

        Must be strictly longer than the time to fetch a block of
        ``avg_mb`` at ``MIN_LIVE_BLOCK_THROUGHPUT``, and for mainnet-size
        blocks never shorter than a max-serialized body at that rate
        (``HEAD_TIMEOUT_MAX_WEIGHT`` = 128 s).  Mute-peer rotation still
        happens; it just waits long enough that a live body is not aborted.

        Small IBD blocks (ema < 1 MB) keep a tight timeout so a mute peer
        is rotated in seconds, not minutes.
        """
        mb = max(0.1, float(avg_mb))
        fetch_s = (mb * 1_000_000.0) / float(MIN_LIVE_BLOCK_THROUGHPUT)
        # 2× so a body arriving at exactly 32 KiB/s is not aborted on the
        # last byte (blockbrew soak worst 56 s vs 1.54 MB ≈ 47 s raw).
        sized = max(HEAD_TIMEOUT_MIN, 2.0 * fetch_s)
        if mb >= 1.0:
            return max(sized, HEAD_TIMEOUT_MAX_WEIGHT)
        return min(sized, HEAD_TIMEOUT_MAX_WEIGHT)

    @staticmethod
    def _w95_compute_general_timeout(avg_mb: float, n_in_flight: int) -> float:
        """W95: size-aware general-path block-download timeout.

        Extracted so the arithmetic is unit-testable without spinning the
        full timeout loop.  See `_handle_timeouts` for the tuning rationale
        and the parameter rollout history (W82 60s uniform → W95 scaled).
        """
        W95_BASE_TIMEOUT_S = 20.0
        W95_PER_MB_S = 30.0
        W95_PER_IN_FLIGHT_S = 3.0
        W95_MIN_TIMEOUT = 20.0
        W95_MAX_TIMEOUT = 240.0
        mb = max(0.1, avg_mb)
        t = (
            W95_BASE_TIMEOUT_S
            + W95_PER_MB_S * mb
            + W95_PER_IN_FLIGHT_S * max(0, n_in_flight - 1)
        )
        if t < W95_MIN_TIMEOUT:
            return W95_MIN_TIMEOUT
        if t > W95_MAX_TIMEOUT:
            return W95_MAX_TIMEOUT
        return t

    async def _handle_timeouts(self):
        """Re-request blocks that timed out, rotating to a different peer each time."""
        now = time.time()
        # W92: split into a tight head-of-window rescue and the general
        # timeout path.  The W91 probe showed 98% of drains found no
        # next-expected block with the buffer holding 150-290 future
        # blocks — the chain-closest slot was held hostage by a slow
        # peer while later blocks piled up.  Rescue the first 8 unfetched
        # slots at HEAD_TIMEOUT so the drain can advance.  HOL stallers
        # are penalised too — HEAD_TIMEOUT is sized for a real body at a
        # real byte rate (128 s floor for mainnet-size), not the old 2s
        # optimistic reroute.
        # HEAD_TIMEOUT=2s matches Bitcoin Core's BLOCK_STALLING_TIMEOUT
        # (net_processing.cpp).  Tightened from 10s in W94b (fc63a2f).
        #
        # W95: replace the uniform 60s general TIMEOUT with a size-aware
        # budget.  History: W82 had to restore 60s after a 20s regression
        # (rate 1117 → 580 blk/hr at h=817k) — big blocks plus saturated
        # per-peer queues need more time; small blocks don't.  60s is a
        # one-size-fits-all value that is too lenient for the early chain
        # (<500k, blocks <100 KB) and still too aggressive for 2 MB blocks
        # when MAX_BLOCKS_IN_FLIGHT_PER_PEER=16.  Formula below scales
        # with the recent-payload EMA and the per-peer in-flight count;
        # clamped to [MIN,MAX] so an outlier block can't wedge the loop.
        HEAD_OF_WINDOW = 8
        # HOL timeout is sized for a real body at a real byte rate
        # (``_compute_head_timeout``): 2 s floor for small IBD blocks,
        # 128 s floor for mainnet-size (4 MiB @ 32 KiB/s).  The previous
        # ``ema*25`` cap at Core's BLOCK_STALLING_TIMEOUT_MAX=64 s aborted
        # healthy 1.54 MB fetches at ~37 s (campaign wedge 866210;
        # blockbrew 09695ad soak p90 38.1 s / worst 56.0 s).
        HEAD_TIMEOUT = self._compute_head_timeout(self._w95_block_mb_ema)

        # Build the head-of-window set: the first HEAD_OF_WINDOW headers
        # that are NOT yet on the active chain.  Active-chain membership
        # via get_block_hash_by_height (NOT has_block_hash) so orphaned
        # blocks don't make us skip the genuine head-of-window — same
        # rationale as `_first_unconnected_header_idx`.
        _, current_height = self.db.get_best_block()
        head_set: set[bytes] = set()
        for i, (bh, hdr) in enumerate(self._validated_headers):
            hdr_prev = getattr(hdr, "prev_blockhash", None)
            if self.is_block_failed(bh) or (
                isinstance(hdr_prev, (bytes, bytearray))
                and self.is_block_failed(bytes(hdr_prev))
            ):
                self._invalid_block_found(
                    bh, "duplicate-invalid in timeout", verdict=False
                )
                break
            if self.db.get_block_hash_by_height(current_height + 1 + i) == bh:
                continue
            head_set.add(bh)
            if len(head_set) >= HEAD_OF_WINDOW:
                break

        # Abandon any stale in-flight request whose hash has since been marked
        # failed or permanently rejected so timeout handling never re-requests it.
        perm_rejected = getattr(self, "_perm_rejected_blocks", ())
        failed_inflight = [
            bh
            for bh in list(self.requested_blocks)
            if self.is_block_failed(bh) or bh in perm_rejected
        ]
        for bh in failed_inflight:
            self._abandon_block_request(bh)

        # W95: snapshot per-peer in-flight counts before any reassignment
        # so the timeout scaling uses the true current load, not the
        # adjusted post-reassignment one recomputed later in this method.
        peer_load_snapshot: Counter = Counter(self._block_request_peer.values())
        avg_mb = max(0.1, self._w95_block_mb_ema)

        head_timed_out: list[bytes] = []
        general_timed_out: list[bytes] = []
        for block_hash, request_time in self.requested_blocks.items():
            elapsed = now - request_time
            if block_hash in head_set:
                if elapsed > HEAD_TIMEOUT:
                    head_timed_out.append(block_hash)
                continue
            req_peer = self._block_request_peer.get(block_hash)
            n_in_flight = peer_load_snapshot.get(req_peer, 1) if req_peer is not None else 1
            timeout = self._w95_compute_general_timeout(avg_mb, n_in_flight)
            if elapsed > timeout:
                general_timed_out.append(block_hash)
        timed_out = head_timed_out + general_timed_out

        if not timed_out:
            # At-tip fast hedge: when synced at tip (<= HEAD_OF_WINDOW queued)
            # and tip+1 has waited >= TIP_HEDGE_DELAY on one announcer while
            # another peer has ALSO announced tip+1, hedge a single getdata to
            # that second announcer so a slow/congested peer cannot cause a
            # 30-128 s tail stall.  Never fires during IBD or with a single peer.
            if (
                1 <= len(self._validated_headers) <= HEAD_OF_WINDOW
                and hasattr(self.peer_manager, "get_all_ready_peers")
            ):
                frontier_hash = self._validated_headers[0][0]
                frontier_height = int(current_height or 0) + 1
                req_ts = self.requested_blocks.get(frontier_hash)
                if (
                    req_ts is not None
                    and (now - req_ts) >= TIP_HEDGE_DELAY
                    and frontier_hash not in self._ibd_block_buffer
                    and frontier_hash not in self._connecting_hashes
                    and not self.is_block_failed(frontier_hash)
                ):
                    current_peer = self._block_request_peer.get(frontier_hash)
                    already_hedged = self._tip_hedged_peers.get(frontier_hash, set())
                    # At most ONE hedged getdata per frontier hash so the 1 s
                    # sync_loop tick never fans out across every connected peer.
                    if not already_hedged:
                        hedge_candidates = [
                            p for p in self.peer_manager.get_all_ready_peers()
                            if isinstance(p, Peer)
                            and p.is_connected()
                            and p is not current_peer
                            and _can_serve_block_at(p, frontier_height)
                            and getattr(p, "synced_headers", -1) >= frontier_height
                        ]
                        if hedge_candidates:
                            hedge_candidates.sort(
                                key=lambda p: _tip_peer_sort_key(p, self.peer_manager)
                            )
                            hedge_peer = hedge_candidates[0]
                            network = getattr(self.peer_manager, "network", "mainnet")
                            req_inv_type = (
                                INV_TYPE_COMPACT_BLOCK
                                if self._should_request_compact_block(
                                    hedge_peer, frontier_hash, True
                                )
                                else MSG_WITNESS_BLOCK
                            )
                            # Reserve before awaiting send_message to prevent
                            # concurrent ticks from issuing duplicate hedges.
                            hedged_set = self._tip_hedged_peers.setdefault(frontier_hash, set())
                            hedged_set.add(hedge_peer)
                            try:
                                self.note_block_requested(frontier_hash)
                                getdata = GetDataMessage(
                                    inventory=[(req_inv_type, frontier_hash)]
                                )
                                await hedge_peer.send_message(
                                    getdata.to_network_message(network)
                                )
                                if req_inv_type == MSG_WITNESS_BLOCK:
                                    self._record_tip_full_fallback_sent(frontier_hash)
                                logger.info(
                                    "At-tip hedge: requested tip+1 %s (inv_type=%d) from second "
                                    "announcer %s:%s after %.1fs on primary",
                                    frontier_hash.hex()[:12],
                                    req_inv_type,
                                    hedge_peer.host,
                                    hedge_peer.port,
                                    now - req_ts,
                                )
                            except Exception as e:
                                hedged_set.discard(hedge_peer)
                                if not hedged_set:
                                    self._tip_hedged_peers.pop(frontier_hash, None)
                                logger.debug(
                                    "At-tip hedge send to %s:%s failed: %s",
                                    hedge_peer.host, hedge_peer.port, e,
                                )
                    elif (
                        (now - req_ts) >= (2.0 * TIP_HEDGE_DELAY)
                        and frontier_hash not in self._tip_full_fallback_sent
                    ):
                        # Airtight full-block fallback: if tip+1 was hedged with
                        # INV_TYPE_COMPACT_BLOCK and is still neither buffered nor
                        # connecting after 2*TIP_HEDGE_DELAY (e.g., compact block
                        # or blocktxn stalled/dropped), allow ONE MSG_WITNESS_BLOCK
                        # fallback getdata to the best outbound/announcer peer.
                        fallback_candidates = [
                            p for p in self.peer_manager.get_all_ready_peers()
                            if isinstance(p, Peer)
                            and p.is_connected()
                            and p is not current_peer
                            and _can_serve_block_at(p, frontier_height)
                            and getattr(p, "synced_headers", -1) >= frontier_height
                        ]
                        if fallback_candidates:
                            fallback_candidates.sort(
                                key=lambda p: (
                                    1 if getattr(p, "inbound", False) else 0,
                                    1 if p in already_hedged else 0,
                                    _tip_peer_sort_key(p, self.peer_manager),
                                )
                            )
                            fb_peer = fallback_candidates[0]
                            network = getattr(self.peer_manager, "network", "mainnet")
                            # Reserve before awaiting send_message so concurrent
                            # ticks cannot issue a second fallback.
                            self._record_tip_full_fallback_sent(frontier_hash)
                            try:
                                self.note_block_requested(frontier_hash)
                                getdata = GetDataMessage(
                                    inventory=[(MSG_WITNESS_BLOCK, frontier_hash)]
                                )
                                await fb_peer.send_message(
                                    getdata.to_network_message(network)
                                )
                                logger.info(
                                    "At-tip full-block fallback: requested tip+1 %s "
                                    "(MSG_WITNESS_BLOCK) from %s:%s after %.1fs",
                                    frontier_hash.hex()[:12],
                                    fb_peer.host,
                                    fb_peer.port,
                                    now - req_ts,
                                )
                            except Exception as e:
                                self._tip_full_fallback_sent.discard(frontier_hash)
                                logger.debug(
                                    "At-tip full-block fallback send to %s:%s failed: %s",
                                    fb_peer.host, fb_peer.port, e,
                                )
            return

        # Inv-shortcut fetches (handle_inv) of a hash that still has no
        # validated header are dropped at their FIRST timeout, not re-routed
        # to another peer.  Core never requested them at all (an unknown
        # block inv only triggers getheaders); re-routing let one peer's
        # random announces migrate onto honest peers and fill their per-peer
        # caps cycle after cycle.  If the header does arrive, the block is a
        # queued header and the normal download path fetches it.
        if self._inv_fetched_blocks and any(
            h in self._inv_fetched_blocks for h in timed_out
        ):
            queued_hdrs = {bh for bh, _ in self._validated_headers}
            inv_drop = [
                h for h in timed_out
                if h in self._inv_fetched_blocks and h not in queued_hdrs
            ]
            # Header arrived meanwhile: an ordinary queued block from now on.
            for h in timed_out:
                if h in queued_hdrs:
                    self._inv_fetched_blocks.discard(h)
            if inv_drop:
                drop_set = set(inv_drop)
                timed_out = [h for h in timed_out if h not in drop_set]
                head_timed_out = [h for h in head_timed_out if h not in drop_set]
                general_timed_out = [
                    h for h in general_timed_out if h not in drop_set
                ]
                for h in inv_drop:
                    self._abandon_block_request(h)
                logger.info(
                    "Dropped %d timed-out inv-announced block request(s) "
                    "with no header (not re-requested)", len(inv_drop),
                )
            if not timed_out:
                return

        # Bound the retry queue: count a re-request attempt for every timed-out
        # block and ABANDON a general-timeout block that has exceeded
        # BLOCK_REQUEST_MAX_ATTEMPTS only when it is NOT in the
        # validated-header queue.  Such a hash is an off-chain announce
        # (stale / fork / competing tip a peer threw at us via inv) that no
        # peer delivers; pre-fix it was re-requested forever, leaking one
        # entry each in requested_blocks / _block_request_peer /
        # _w77_first_request_time (the at-tip RSS leak), so it is dropped
        # from the in-flight maps.
        #
        # A hash that IS in _validated_headers is a block of the header
        # chain we are downloading (slots 9..window during IBD / catch-up
        # are "general", not head-of-window).  It keeps being re-requested:
        # giving it up wedges the drain on that slot.  And a timeout is never
        # a verdict on the block, so nothing is perm-rejected here — Core's
        # SendMessages stall / download timeouts only disconnect the peer and
        # FindNextBlocksToDownload re-requests the block elsewhere.
        head_set_for_attempts = set(head_timed_out)
        over_limit: list[bytes] = []
        for block_hash in timed_out:
            n = self._block_request_attempts.get(block_hash, 0) + 1
            self._block_request_attempts[block_hash] = n
            if (
                block_hash not in head_set_for_attempts
                and n > BLOCK_REQUEST_MAX_ATTEMPTS
            ):
                over_limit.append(block_hash)
        abandoned: list[bytes] = []
        if over_limit:
            # Built only when something is over the limit, so the common
            # timeout pass never walks a long IBD header queue.
            queued = {bh for bh, _ in self._validated_headers}
            abandoned = [h for h in over_limit if h not in queued]
        if abandoned:
            ab_set = set(abandoned)
            timed_out = [h for h in timed_out if h not in ab_set]
            general_timed_out = [h for h in general_timed_out if h not in ab_set]
            for block_hash in abandoned:
                self._abandon_block_request(block_hash)
            logger.warning(
                "Abandoned %d block request(s) after %d failed attempts "
                "(off-chain announces never delivered) — dropped from "
                "in-flight maps",
                len(abandoned), BLOCK_REQUEST_MAX_ATTEMPTS,
            )

        if not timed_out:
            return

        # Get all connected peers once for the whole batch
        if hasattr(self.peer_manager, 'get_all_ready_peers'):
            all_peers = [p for p in self.peer_manager.get_all_ready_peers()
                         if isinstance(p, Peer)]
        else:
            raw = getattr(self.peer_manager, 'peers', [])
            if isinstance(raw, dict):
                raw = list(raw.values())
            all_peers = [p for p in raw if isinstance(p, Peer)]

        # Penalize each failed peer only ONCE per cycle (not per block).
        # HEAD_TIMEOUT is sized for a real body at 32 KiB/s (128 s floor
        # for mainnet-size; Core BLOCK_DOWNLOAD_TIMEOUT_BASE is 600 s) —
        # a miss at that budget is a stall, not an optimistic 2s reroute,
        # so HOL holders are penalised too.
        failed_peers: set[Peer] = set()
        for block_hash in timed_out:
            failed_peer = self._block_request_peer.get(block_hash)
            if failed_peer is not None:
                failed_peers.add(failed_peer)
                self._last_stalled_peer[block_hash] = failed_peer
        penalized = 0
        for peer in failed_peers:
            # Pinned-peer exemption (Core NoBan parity) — same rationale as
            # the header-stall path above: a manually-pinned (-connect /
            # -addnode / whitelisted) peer is never scored for slowness; a
            # slow loopback block fetch from a busy archival Core is not
            # misbehaviour, and under --connect it is the ONLY peer.
            if (getattr(self.peer_manager, "_connect_only", False)
                    or getattr(peer, "is_manual", False)
                    or getattr(peer, "noban", False)):
                continue
            peer.adjust_score(-1)
            penalized += 1

        # Re-requests are block getdata (MSG_WITNESS_BLOCK) too, so the same
        # CanServeBlocks ∩ CanServeWitnesses ∩ height gate applies — never
        # re-route a timed-out block to a peer that cannot serve the frontier.
        timeout_frontier_height = int(current_height or 0) + 1
        connected_peers = [
            p for p in all_peers
            if p.is_connected() and _can_serve_block_at(p, timeout_frontier_height)
        ]

        # Reclaim every timed-out slot BEFORE reassignment so the per-peer
        # cap and the global 256 window reflect live downloads only.  Pre-fix
        # deferred HOL re-requests stayed in `_block_request_peer` on the
        # staller ("all peers at cap", 137 deferred, zero blocks connected).
        for block_hash in timed_out:
            self._reclaim_inflight_slot(block_hash)

        # If no peers available, leave slots free so they re-queue on reconnect
        if not connected_peers:
            logger.warning(
                f"{len(timed_out)} block requests timed out with 0 available peers, "
                f"clearing in-flight requests for re-queue"
            )
            for block_hash in timed_out:
                # Re-queue resets the retry budget; drop the attempt counter so
                # it cannot orphan-accrete across repeated no-peer windows.
                # _w77_first_request_time is left as the latency baseline (it is
                # FIFO-capped by _record_first_request_time as a backstop).
                self._block_request_attempts.pop(block_hash, None)
            return

        logger.warning(
            f"{len(timed_out)} block requests timed out "
            f"(head={len(head_timed_out)}/{len(head_set)}@{HEAD_TIMEOUT:.0f}s, "
            f"general={len(general_timed_out)} [W95 avg_mb={avg_mb:.2f}], "
            f"failed peers: {len(failed_peers)}, "
            f"penalized: {penalized}, "
            f"available peers: {len(connected_peers)})"
        )

        # W77: roll up timeout cycle into the 100-block window.
        self._w77_timeouts_total += len(timed_out)
        self._w77_timeout_cycles += 1
        for fp in failed_peers:
            self._w77_failed_peers.add(f"{fp.host}:{fp.port}")

        preferred = [p for p in connected_peers if p not in failed_peers]
        if not preferred:
            preferred = list(connected_peers)
        preferred.sort(key=lambda p: -getattr(p, 'score', 100))

        peer_batches: dict = defaultdict(list)

        # HOL: must land on a DIFFERENT peer than the staller.  This is a
        # stall-timeout reassignment (Core BLOCK_STALLING_TIMEOUT), the one
        # case where a head block is re-requested; the timed-out slot was
        # reclaimed above so it is not a duplicate of a live request.  If
        # every other peer is at the per-peer cap, the head takes one slot
        # above it rather than evicting (and so re-downloading) anything
        # already on the wire.
        for bh in head_timed_out:
            old = self._last_stalled_peer.get(bh)
            others = [p for p in connected_peers if p is not old]
            others.sort(key=lambda p: -getattr(p, 'score', 100))
            target = self._pick_peer_for_head(others, head_set)
            if target is None:
                target = self._pick_peer_for_head(
                    others, head_set, allow_over_cap=True,
                )
            if target is None and old is not None and old in connected_peers:
                # Single-peer catch-up: retry the only peer.
                target = self._pick_peer_for_head(
                    [old], head_set, allow_over_cap=True,
                )
            if target is None:
                target = self._pick_peer_for_head(
                    connected_peers, head_set, allow_over_cap=True,
                )
            if target is None:
                continue
            peer_batches[target].append(bh)
            self.requested_blocks[bh] = now
            self._block_request_peer[bh] = target

        # GENERAL: assign to preferred under cap; unreassigned hashes stay
        # reclaimed (they do not occupy the window).  Avoid handing a hash
        # straight back to the peer that just timed it out.
        general_items = [(MSG_WITNESS_BLOCK, bh) for bh in general_timed_out]
        peer_load = Counter(self._block_request_peer.values())
        per_peer, assigned = _distribute_blocks_round_robin(
            general_items, preferred, peer_load, MAX_BLOCKS_IN_FLIGHT_PER_PEER,
            avoid=self._last_stalled_peer,
        )
        for target_peer, items in per_peer.items():
            for _, bh in items:
                peer_batches[target_peer].append(bh)
                self.requested_blocks[bh] = now
                self._block_request_peer[bh] = target_peer

        assigned_count = sum(len(v) for v in peer_batches.values())
        deferred_count = len(timed_out) - assigned_count
        if deferred_count:
            logger.debug(
                "Reclaimed %d timed-out block(s) that could not be re-sent "
                "(peers at per-peer cap %d); slots freed",
                deferred_count, MAX_BLOCKS_IN_FLIGHT_PER_PEER,
            )

        network = self.peer_manager.network if hasattr(self.peer_manager, 'network') else "mainnet"

        for peer, block_hashes in peer_batches.items():
            if not block_hashes:
                continue
            try:
                inventory = [(MSG_WITNESS_BLOCK, bh) for bh in block_hashes]
                getdata = GetDataMessage(inventory=inventory)
                getdata_msg = getdata.to_network_message(network)
                await peer.send_message(getdata_msg)
                # W77: track re-request distribution across peers.
                self._w77_rerequest_peer_counts[f"{peer.host}:{peer.port}"] += len(block_hashes)
                logger.info(f"Re-requested {len(block_hashes)} blocks from {peer.host}:{peer.port}")
            except Exception as e:
                logger.error(f"Failed to re-request {len(block_hashes)} blocks from {peer.host}:{peer.port}: {e}")
                for bh in block_hashes:
                    self.requested_blocks.pop(bh, None)
                    self._block_request_peer.pop(bh, None)
                    self._h1_last_issue.pop(bh, None)

    async def _handle_reorg(self, new_block: Block, new_chain_tip: bytes):
        """Handle chain reorganization.

        Disconnect side delegates to the Rust crate's
        ``disconnect_block_at_height`` (exposed as ``db.disconnect_block``):
        it loads the per-block undo record from SPENT_CF / UNDO_CF and
        restores each spent UTXO with its full ``Coin`` metadata
        (``height`` and ``is_coinbase`` are preserved — both were dropped
        on the floor by the previous Python implementation, breaking the
        coinbase-maturity rule for any tx that spent a coinbase across a
        reorg).  Reference: Bitcoin Core ``DisconnectBlock`` /
        ``ApplyTxInUndo`` (validation.cpp:2149+, 2179+).

        Connect side feeds the raw side-chain block bytes (witnesses
        included) back through ``connect_block_from_bytes`` so that the
        reorg leaves the chainstate, tx-index, and SPENT_CF undo records
        in the same shape as a fresh forward sync would have produced —
        important for any subsequent re-reorg that needs to disconnect
        the freshly connected blocks.

        Mempool refill: the disconnected blocks' non-coinbase txs go
        through ``mempool.update_for_reorg`` (Core
        MaybeUpdateMempoolForReorg): re-accepted earliest first at the new
        tip, in-pool descendants of a tx that cannot return removed with
        it, re-added parents linked to their in-pool children, then
        removeForReorg over the whole pool.
        """
        logger.warning(f"Handling chain reorganization to new tip: {new_chain_tip.hex()[:16]}...")
        new_tip_prev = getattr(new_block, "prev_blockhash", None)
        if self.is_block_failed(new_chain_tip) or (
            isinstance(new_tip_prev, (bytes, bytearray))
            and self.is_block_failed(bytes(new_tip_prev))
        ):
            if not self.is_block_failed(new_chain_tip) and isinstance(
                new_tip_prev, (bytes, bytearray)
            ):
                self._mark_block_failed(new_chain_tip, bytes(new_tip_prev))
            logger.warning(
                f"Refusing reorg to {new_chain_tip.hex()[:16]}...: "
                f"marked failed (duplicate-invalid)"
            )
            return False

        # Clear signature cache on reorg to prevent stale entries from invalidated chain
        SIG_CACHE.clear()

        try:
            # Get current best block
            current_hash, current_height = self.db.get_best_block()

            if current_hash == new_chain_tip:
                # No reorg needed - we're already on this chain
                return True

            # Walk back chains to find common ancestor
            current_chain: list[tuple[bytes, Block, int]] = []
            new_chain: list[tuple[bytes, Block, int]] = []

            # Build current chain back to reasonable depth (e.g., 100 blocks)
            # Also track heights for transaction search.  Each get_block
            # call deserializes a full ~1 MB block over PyO3; the chain
            # walk can do up to 100 of them.  Off-load to a worker thread
            # so the asyncio loop stays responsive during the walk.
            temp_hash = current_hash
            temp_height = current_height
            for _ in range(MAX_REORG_DEPTH):
                if temp_hash is None:
                    break
                block = await asyncio.to_thread(self.db.get_block, temp_hash)
                if not block:
                    break
                # Store with height for easier lookup
                current_chain.append((temp_hash, block, temp_height))
                temp_hash = block.prev_blockhash
                temp_height -= 1
                if temp_hash == bytes(32):  # Genesis block
                    break

            # Build new chain back (new_block is the tip we received, may not be in db yet)
            temp_hash = new_chain_tip
            temp_height = current_height
            for _ in range(MAX_REORG_DEPTH):
                if temp_hash is None:
                    break
                # Use the block we received if it's the tip; otherwise get from db
                if temp_hash == new_chain_tip and getattr(new_block, "hash", new_chain_tip) == new_chain_tip:
                    block = new_block
                else:
                    block = await asyncio.to_thread(self.db.get_block, temp_hash)
                if not block:
                    logger.warning(
                        f"Block {temp_hash.hex()[:16]}... not in database, cannot complete reorg"
                    )
                    return False
                new_chain.append((temp_hash, block, temp_height))
                # Check if we found common ancestor
                if temp_hash in [h for h, _, _ in current_chain]:
                    # Found common ancestor - update height estimate
                    for curr_h, _, curr_ht in current_chain:
                        if curr_h == temp_hash:
                            temp_height = curr_ht
                            break
                    break
                temp_hash = block.prev_blockhash
                temp_height -= 1
                if temp_hash == bytes(32):  # Genesis block
                    break

            # Find common ancestor
            common_ancestor = None
            common_ancestor_height = 0
            for curr_hash, _, curr_height in current_chain:
                for new_hash, _, _new_height in new_chain:
                    if curr_hash == new_hash:
                        common_ancestor = curr_hash
                        # Use the height from current_chain
                        common_ancestor_height = curr_height
                        break
                if common_ancestor:
                    break

            if not common_ancestor:
                # No common ancestor found - this is a major reorg
                # May need to re-validate entire chain
                logger.warning("Major reorg detected - no common ancestor found within %d blocks", MAX_REORG_DEPTH)
                return False

            blocks_to_disconnect = [
                (h, b, ht) for h, b, ht in current_chain
                if h != common_ancestor
            ]
            blocks_to_connect = list(reversed([
                (h, b, ht) for h, b, ht in new_chain
                if h != common_ancestor
            ]))

            if self.is_block_failed(common_ancestor):
                if blocks_to_connect:
                    self._invalid_block_found(
                        blocks_to_connect[0][0],
                        "bad-prevblk in reorg",
                        descendants=[
                            (
                                blocks_to_connect[_j][0],
                                getattr(blocks_to_connect[_j][1], "prev_blockhash", None)
                                if isinstance(
                                    getattr(blocks_to_connect[_j][1], "prev_blockhash", None),
                                    (bytes, bytearray),
                                )
                                else blocks_to_connect[_j - 1][0],
                            )
                            for _j in range(1, len(blocks_to_connect))
                        ],
                        verdict=False,
                        prev=common_ancestor,
                    )
                logger.warning(
                    f"Refusing reorg: common ancestor {common_ancestor.hex()[:16]}... "
                    f"is marked failed (bad-prevblk)"
                )
                return False
            for _idx_c, (_nh, _nb, _nht) in enumerate(blocks_to_connect):
                _nb_prev = getattr(_nb, "prev_blockhash", None)
                if self.is_block_failed(_nh) or (
                    isinstance(_nb_prev, (bytes, bytearray))
                    and self.is_block_failed(bytes(_nb_prev))
                ):
                    self._invalid_block_found(
                        _nh,
                        "duplicate-invalid in reorg",
                        descendants=[
                            (
                                blocks_to_connect[_j][0],
                                getattr(blocks_to_connect[_j][1], "prev_blockhash", None)
                                if isinstance(
                                    getattr(blocks_to_connect[_j][1], "prev_blockhash", None),
                                    (bytes, bytearray),
                                )
                                else blocks_to_connect[_j - 1][0],
                            )
                            for _j in range(_idx_c + 1, len(blocks_to_connect))
                        ],
                        verdict=False,
                        prev=bytes(_nb_prev)
                        if isinstance(_nb_prev, (bytes, bytearray))
                        else (
                            common_ancestor
                            if _idx_c == 0
                            else blocks_to_connect[_idx_c - 1][0]
                        ),
                    )
                    logger.warning(
                        f"Refusing reorg: block {_nh.hex()[:16]}... "
                        f"is marked failed (duplicate-invalid)"
                    )
                    return False

            logger.info(
                f"Reorg: common ancestor at height {common_ancestor_height}, "
                f"disconnecting {len(blocks_to_disconnect)} blocks, "
                f"connecting {len(blocks_to_connect)} blocks"
            )

            # ----------------------------------------------------------
            # Disconnect side: tip → fork point.
            #
            # ATOMICITY (CORE-PARITY-AUDIT/_chainstate-atomicity-family-
            # 2026-05-26.md): the chainstate disconnect now runs as a
            # SINGLE Rust ``WriteBatch`` via ``db.disconnect_blocks_atomic``
            # (matches the submitblock-driven reorg in ``rpc.py``).  Per-
            # block ``db.disconnect_block`` is NOT atomic — it issues N×
            # delete + M× put + 2× best-block-pointer puts as separate
            # RocksDB writes, with no HEAD_BLOCKS recovery marker.  A
            # process kill mid-disconnect (multi-block reorg or even a
            # single block with many txs) left CHAINSTATE_CF / SPENT_CF /
            # TX_INDEX_CF / META_CF in an inconsistent intermediate state
            # with no marker for ``recover_from_crash`` to detect.
            # Reference: storage/db.rs::disconnect_block_at_height_checked
            # (~300 LOC of separate writes) vs disconnect_blocks_atomic
            # (single batch).
            #
            # FIX-74 / W121 BUG-1: filter-index removal runs AFTER the
            # atomic chainstate disconnect lands.  Filter-index updates
            # were always best-effort (errors logged, never aborting the
            # reorg); preserving them in a separate post-disconnect loop
            # keeps the same hook semantics while making the chainstate
            # half atomic.  Mirrors Bitcoin Core's BlockFilterIndex::
            # CustomRewind via the CValidationInterface BlockDisconnected
            # callback (src/index/blockfilterindex.cpp + src/index/base.cpp).
            # ----------------------------------------------------------
            tip_height_at_disconnect = (
                common_ancestor_height + len(blocks_to_disconnect)
            )
            if hasattr(self.db, "disconnect_blocks_atomic") and blocks_to_disconnect:
                try:
                    await asyncio.to_thread(
                        self.db.disconnect_blocks_atomic,
                        tip_height_at_disconnect,
                        common_ancestor_height,
                    )
                except Exception as e:
                    logger.error(
                        f"Reorg disconnect_blocks_atomic("
                        f"{tip_height_at_disconnect}→{common_ancestor_height}) "
                        f"failed: {e}"
                    )
                    return False
            else:
                # Compatibility fallback: older Rust extensions without the
                # atomic helper retain the pre-Pattern-D per-block path
                # (per-block-non-atomic, multi-block sequential).
                disconnect_height = tip_height_at_disconnect
                for curr_hash, _curr_block, _ in reversed(blocks_to_disconnect):
                    logger.debug(
                        f"Disconnecting block {curr_hash.hex()[:16]}... at height {disconnect_height}"
                    )
                    try:
                        await asyncio.to_thread(
                            self.db.disconnect_block, disconnect_height
                        )
                    except Exception as e:
                        logger.error(
                            f"Failed to disconnect block at height {disconnect_height} "
                            f"(hash {curr_hash.hex()[:16]}...): {e}"
                        )
                        return False
                    disconnect_height -= 1

            # FIX-74 / W121 BUG-1: remove each disconnected block from the
            # BIP-157/158 filter index.  Non-fatal: an index fault must
            # never abort the reorg (matches the linear-connect hook's
            # "log and continue" policy at line ~1370).  Activates
            # FIX-71's best_indexed_height rollback machinery (wired into
            # PersistentBlockFilterIndex.remove() but never called pre-
            # FIX-74 because the reorg loop didn't hook it).
            if self.block_filter_index is not None:
                disconnect_height = tip_height_at_disconnect
                for curr_hash, _curr_block, _ in reversed(blocks_to_disconnect):
                    try:
                        await asyncio.to_thread(
                            self.block_filter_index.remove,
                            curr_hash,
                            disconnect_height,
                        )
                    except TypeError:
                        # In-memory BlockFilterIndex.remove() does not take
                        # a height kwarg; it rolls back best_indexed_height
                        # internally via the _height_to_hash mapping.
                        try:
                            await asyncio.to_thread(
                                self.block_filter_index.remove, curr_hash
                            )
                        except Exception as e:
                            logger.warning(
                                f"block_filter_index.remove failed at "
                                f"height {disconnect_height} "
                                f"(hash {curr_hash.hex()[:16]}...): {e}"
                            )
                    except Exception as e:
                        logger.warning(
                            f"block_filter_index.remove failed at "
                            f"height {disconnect_height} "
                            f"(hash {curr_hash.hex()[:16]}...): {e}"
                        )
                    disconnect_height -= 1

            # -coinstatsindex — drop each disconnected height's per-height
            # snapshot (reorg disconnect side).  The running state for the new
            # tip is the already-persisted height-1 snapshot, so disconnect is
            # just a delete + best_indexed_height rollback (no recomputation).
            # Same primary disconnect path Core's CoinStatsIndex::CustomRewind
            # runs on via BlockDisconnected.  Non-fatal.
            if self.coinstats_index is not None:
                disconnect_height = tip_height_at_disconnect
                for curr_hash, _curr_block, _ in reversed(blocks_to_disconnect):
                    try:
                        await asyncio.to_thread(
                            self.coinstats_index.remove,
                            curr_hash,
                            disconnect_height,
                        )
                    except Exception as e:
                        logger.warning(
                            f"coinstats_index.remove failed at "
                            f"height {disconnect_height} "
                            f"(hash {curr_hash.hex()[:16]}...): {e}"
                        )
                    disconnect_height -= 1

            # -txospenderindex — erase each disconnected block's spend keys,
            # re-derived from the block's OWN inputs (no undo data needed).
            # Same primary disconnect path Core's TxoSpenderIndex::CustomRemove
            # runs on via BlockDisconnected.  Non-fatal.
            if self.txospender_index is not None:
                disconnect_height = tip_height_at_disconnect
                for curr_hash, curr_block, _ in reversed(blocks_to_disconnect):
                    try:
                        await asyncio.to_thread(
                            self.txospender_index.remove_block,
                            curr_block,
                            disconnect_height,
                            self.db,
                        )
                    except Exception as e:
                        logger.warning(
                            f"txospender_index.remove_block failed at "
                            f"height {disconnect_height} "
                            f"(hash {curr_hash.hex()[:16]}...): {e}"
                        )
                    disconnect_height -= 1

            # Wallet block-disconnect (Core CWallet::blockDisconnected). Roll
            # the per-block credit/debit history back so a reorged-away receive
            # disappears from listtransactions. Non-fatal — a wallet fault must
            # never abort the reorg (matches the filter-index "log and continue"
            # policy above; the wallet can always be rebuilt via rescan).
            if self.wallet_notifier is not None:
                disconnect_height = tip_height_at_disconnect
                for _curr_hash, _curr_block, _ in reversed(blocks_to_disconnect):
                    try:
                        await asyncio.to_thread(
                            self.wallet_notifier.notify_block_disconnected,
                            disconnect_height,
                        )
                    except Exception as e:
                        logger.warning(
                            f"wallet notify_block_disconnected failed at "
                            f"height {disconnect_height}: {e}"
                        )
                    disconnect_height -= 1

            # Sanity: tip should now be at the common ancestor height.
            tip_hash, tip_height = self.db.get_best_block()
            if tip_hash != common_ancestor:
                logger.error(
                    f"Reorg disconnect left tip at {tip_hash.hex()[:16]}... "
                    f"(height {tip_height}); expected common ancestor "
                    f"{common_ancestor.hex()[:16]}... at {common_ancestor_height}"
                )
                return False

            # FIX-74 / W121 BUG-1: rebase the filter header chain on the
            # common ancestor's filter header so subsequent ``add_block``
            # calls compute ``H_new = dSHA256(filter_hash_new || H_ancestor)``
            # — matching the active chain.  When the index has no header for
            # the common ancestor (e.g. it pre-dates the index, or genesis),
            # fall back to all-zeros, which is the canonical Core "genesis
            # prev" sentinel.  Non-fatal on lookup error: a stale tip_header
            # at worst forks the filter chain (BUG-1 worst case) but never
            # breaks consensus.
            if self.block_filter_index is not None:
                try:
                    ancestor_header = self.block_filter_index.get_header(
                        common_ancestor
                    )
                    if ancestor_header is None:
                        ancestor_header = b"\x00" * 32
                    await asyncio.to_thread(
                        self.block_filter_index.set_tip_header, ancestor_header
                    )
                except Exception as e:
                    logger.warning(
                        f"block_filter_index.set_tip_header rollback "
                        f"failed at common ancestor "
                        f"{common_ancestor.hex()[:16]}...: {e}"
                    )

            # ----------------------------------------------------------
            # Connect side: fork point + 1 → new tip.  Feed the raw
            # block bytes (witnesses included) into the Rust connect
            # path so that SPENT_CF undo records are written for the new
            # chain — required for a clean disconnect if we re-reorg
            # later.
            #
            # FIX-74 / W121 BUG-2: after each successful connect we also
            # call ``block_filter_index.add_block(block, height)`` so the
            # index re-builds filters along the new active chain.  This
            # mirrors the linear connect hook at line ~1362 and Core's
            # BlockFilterIndex::CustomAppend via the BlockConnected
            # callback (src/index/blockfilterindex.cpp +
            # src/index/base.cpp).
            # ----------------------------------------------------------
            for new_hash, new_block_obj, _new_height in blocks_to_connect:
                connect_height = self.db.get_best_block()[1] + 1
                logger.debug(
                    f"Connecting block {new_hash.hex()[:16]}... at height {connect_height}"
                )

                raw_bytes: bytes | None = None
                if hasattr(self.db, "get_block_bytes"):
                    try:
                        raw_bytes = self.db.get_block_bytes(new_hash)
                    except Exception as e:
                        logger.warning(
                            f"get_block_bytes failed for {new_hash.hex()[:16]}...: {e}"
                        )
                        raw_bytes = None

                if raw_bytes is None and getattr(new_block_obj, "raw_payload", None):
                    raw_bytes = new_block_obj.raw_payload

                if raw_bytes is None:
                    # Last-ditch fallback: re-serialize from the Python
                    # Block object.  This drops witness data, so consensus
                    # checks on segwit blocks may misbehave under this
                    # branch.  Keep the path so a missing-bytes case fails
                    # loudly rather than silently committing wrong state.
                    logger.error(
                        f"Reorg connect: no raw bytes available for "
                        f"{new_hash.hex()[:16]}... at height {connect_height}; "
                        f"refusing to fall back to witness-stripped serialize()"
                    )
                    return False

                try:
                    if hasattr(self.db, "connect_block_from_bytes"):
                        _reorg_net = (
                            self.peer_manager.network
                            if hasattr(self.peer_manager, "network")
                            else "mainnet"
                        )
                        await asyncio.to_thread(
                            self.db.connect_block_from_bytes,
                            raw_bytes,
                            connect_height,
                            _reorg_net,
                        )
                    else:
                        # Last-resort path used only when the Rust
                        # extension is not built (e.g. pure-Python tests).
                        valid, error = self.validator.validate_block(new_block_obj)
                        if not valid:
                            logger.error(
                                f"Invalid block in reorg: {new_hash.hex()[:16]}... - {error}"
                            )
                            return False
                        self.validator.apply_block(new_block_obj)
                        self.db.update_best_block(new_hash, connect_height)
                except Exception as e:
                    logger.error(
                        f"Error connecting block {new_hash.hex()[:16]}... "
                        f"at height {connect_height} during reorg: {e}"
                    )
                    return False

                # FIX-74 / W121 BUG-2: re-index the newly connected block
                # in the BIP-157/158 filter index.  Mirrors the off-thread
                # hook from the linear connect path at line ~1362.  Errors
                # are non-fatal so an index fault never aborts the reorg.
                if self.block_filter_index is not None:
                    try:
                        await asyncio.to_thread(
                            self.block_filter_index.add_block,
                            new_block_obj,
                            connect_height,
                            self.db,
                        )
                    except Exception as e:
                        logger.warning(
                            f"block_filter_index.add_block failed at "
                            f"height {connect_height} during reorg "
                            f"(hash {new_hash.hex()[:16]}...): {e}"
                        )

                # -coinstatsindex — re-index the newly connected block along
                # the new active chain (reorg connect side).  add_block loads
                # the running state from height-1 (which was just rolled back
                # by the disconnect loop above) and applies this block's delta,
                # so the per-height MuHash commitment follows the new chain.
                # Same primary connect path as the linear hook.  Non-fatal.
                if self.coinstats_index is not None:
                    try:
                        await asyncio.to_thread(
                            self.coinstats_index.add_block,
                            new_block_obj,
                            connect_height,
                            self.db,
                        )
                    except Exception as e:
                        logger.warning(
                            f"coinstats_index.add_block failed at "
                            f"height {connect_height} during reorg "
                            f"(hash {new_hash.hex()[:16]}...): {e}"
                        )

                # -txospenderindex — record this block's spend keys along the
                # new active chain (reorg connect side).  Same primary connect
                # path as the linear hook (Core TxoSpenderIndex::CustomAppend).
                # Non-fatal.
                if self.txospender_index is not None:
                    try:
                        await asyncio.to_thread(
                            self.txospender_index.add_block,
                            new_block_obj,
                            connect_height,
                            self.db,
                        )
                    except Exception as e:
                        logger.warning(
                            f"txospender_index.add_block failed at "
                            f"height {connect_height} during reorg "
                            f"(hash {new_hash.hex()[:16]}...): {e}"
                        )

                # Wallet block-connect along the new active chain (mirrors the
                # linear-connect hook and Core CWallet::blockConnected). Errors
                # non-fatal so a wallet fault never aborts the reorg.
                if self.wallet_notifier is not None:
                    try:
                        await asyncio.to_thread(
                            self.wallet_notifier.notify_block_connected,
                            new_block_obj,
                            connect_height,
                        )
                    except Exception as e:
                        logger.warning(
                            f"wallet notify_block_connected failed at "
                            f"height {connect_height} during reorg "
                            f"(hash {new_hash.hex()[:16]}...): {e}"
                        )

                # Remove transactions now in block from mempool.
                if self.mempool:
                    self.mempool.remove_block_transactions(new_block_obj)

                # Process orphans that may now have their parent
                await self._process_orphans(new_hash)

            final_hash, final_height = self.db.get_best_block()

            # ----------------------------------------------------------
            # Mempool refill: Core MaybeUpdateMempoolForReorg after the
            # disconnects and connects (ConnectTip's removeForBlock already
            # ran per connected block above).  ``update_for_reorg`` re-accepts
            # the disconnected txs EARLIEST FIRST against the new tip
            # (bypass_limits), removeRecursive's the in-pool descendants of
            # one that cannot return, links a re-added parent to its existing
            # in-pool children (UpdateTransactionsFromBlock + cluster Trim),
            # then removeForReorg over the whole pool — the per-tx
            # add_transaction loop this replaces did none of those, so a
            # child of a tx the new branch double-spent stayed in the pool.
            #
            # Off the event loop: a deep reorg re-accepts hundreds of txs.
            # ----------------------------------------------------------
            if self.mempool is not None and hasattr(self.mempool, "update_for_reorg"):
                disconnected_txs = [
                    tx
                    for _, curr_block, _ in reversed(blocks_to_disconnect)
                    for tx in curr_block.transactions
                    if not tx.is_coinbase
                ]
                try:
                    await asyncio.to_thread(
                        self.mempool.update_for_reorg,
                        disconnected_txs, int(final_height),
                    )
                except Exception as e:
                    if is_system_error(e):
                        raise
                    logger.warning(f"Reorg mempool refill failed: {e}")

            logger.info(f"Reorg handled: new tip at height {final_height}")
            self.reorg_depth += 1

            # Wake the wait-family RPCs — a reorg is a tip change (Core
            # KernelNotifications blockTip / WaitTipChanged fires on reorg too).
            if self._tip_notifier is not None:
                try:
                    self._tip_notifier.notify()
                except Exception:
                    pass

            return True

        except Exception as e:
            logger.error(f"Error handling reorg: {e}", exc_info=True)
            return False
