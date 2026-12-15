"""Regression tests for DONE 1b: steady-state RSS growth and tip-follow latency.

Covers:
  RSS bounds (steady-state mainnet +5.1%/day):
    1. on_cmpctblock skips already-known blocks instead of leaking into buffer / partial map.
    2. _sweep_ibd_block_buffer reclaims _compact_origin_hashes and un-timestamped entries.
    3. Successful block connect discards the hash from _compact_origin_hashes.
    4. BlockSync.cleanup_peer scrubs _last_stalled_peer and _block_request_attempts.
    5. Peer.disconnect() clears message_handlers and _v2_recv_buffer.
    6. Failed outbound dial eviction clears retry_counts / last_retry_time.
    7. TrickleQueue bounds pending maps under high BIP-133 feefilter.
    8. PeerManager.remove_confirmed_txs prunes confirmed txs from trickle queues.

  Tip-follow latency (10 s median boundary, 95 s tail):
    9. handle_headers immediately drains a block that is already in _ibd_block_buffer.
   10. on_notfound for a block hash clears the stalled peer and immediately rotates getdata.
   11. PeerManager promotes up to 3 high-bandwidth compact-block peers post-IBD (sendcmpct(1, 2)),
       and promotes 0 while in IBD.
   12. Compact-block delivery for an unqueued tip+1 enqueues its header, timestamps the buffer,
       and triggers immediate drain without waiting for sync_loop.
   13. At-tip slow announcer hedges tip+1 to a second announcing peer after TIP_HEDGE_DELAY
       (without hedging during IBD).
   14. BlockSync.cleanup_peer schedules immediate re-request for a dropped frontier block.
   15. _drain_block_buffer re-drains when a second wakeup arrives while _drain_lock is held.
"""

from __future__ import annotations

import asyncio
import hashlib
import time
from unittest.mock import AsyncMock, MagicMock

import pytest

from ouroboros.block_sync import IBD_BUFFER_ORPHAN_TTL, MSG_WITNESS_BLOCK, BlockSync
from ouroboros.compact_blocks import CompactBlock, PrefilledTransaction
from ouroboros.database import Transaction, TxIn, TxOut
from ouroboros.p2p import PeerManager, TrickleQueue
from ouroboros.p2p_messages import (
    NODE_NETWORK,
    NODE_WITNESS,
    BlockHeader,
    GetDataMessage,
    HeadersMessage,
    NetworkMessage,
    NotFoundMessage,
    SendCmpctMessage,
)
from ouroboros.peer import Peer, PeerState


class _StubBlk:
    def __init__(self, bits: int, timestamp: int):
        self.bits = bits
        self.timestamp = timestamp
        self.prev_blockhash = b"\x00" * 32


GENESIS_BE = bytes.fromhex(
    "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
)
GENESIS_LE = GENESIS_BE[::-1]
BLOCK_ONE_HASH = bytes.fromhex(
    "00000000839a8e6886ab5951d76f411475428afc90947ee320161bbf18eb6048"
)[::-1]


def _block_one_header() -> BlockHeader:
    merkle_be = bytes.fromhex(
        "0e3e2357e806b6cdb1f70b54c3a3a17b6714ee1f0e68bebb44a74b1efd512098"
    )
    return BlockHeader(
        version=1,
        prev_blockhash=GENESIS_LE,
        merkle_root=merkle_be[::-1],
        timestamp=1_231_469_665,
        bits=0x1D00FFFF,
        nonce=2_573_394_689,
    )


def _dummy_tx(seed: int) -> Transaction:
    return Transaction(
        txid=b"",
        version=2,
        locktime=seed,
        inputs=[
            TxIn(
                prev_txid=bytes([seed & 0xFF]) * 32,
                prev_vout=0,
                script_sig=b"\x04\x01\x00\x00\x00",
                sequence=0xFFFFFFFF,
                witness=[],
            )
        ],
        outputs=[TxOut(value=50_0000_0000, script_pubkey=b"\x51")],
        has_witness=False,
    )


def _tip_sync(monkeypatch) -> BlockSync:
    import sync as _sync_for_test

    db = MagicMock()
    db.get_best_block.return_value = (GENESIS_LE, 0)
    db.has_block_hash.return_value = False
    db.get_block_hash_by_height.return_value = None
    db.get_median_time_past.return_value = 1_700_000_000
    db.get_block_by_height.return_value = _StubBlk(0x1D00FFFF, 1_700_000_000)
    db.get_block.return_value = _StubBlk(0x1D00FFFF, 1_700_000_000)
    min_work = int(_sync_for_test.get_minimum_chain_work("mainnet"), 16)
    db.get_chainwork_by_height = MagicMock(return_value=min_work + (1 << 80))

    pm = MagicMock()
    pm.network = "mainnet"
    pm.cmpct_peers = set()
    pm.misbehaving = MagicMock()
    bs = BlockSync(db=db, validator=MagicMock(), peer_manager=pm)
    bs._prebase_headers_complete = True
    monkeypatch.setattr(bs, "_get_presync_state", lambda _peer: None)
    return bs


def _ready_peer(host: str, port: int = 8333, score: int = 100) -> Peer:
    p = Peer(host, port, "mainnet")
    p.state = PeerState.READY
    p.version = 70016
    p.services = NODE_NETWORK | NODE_WITNESS
    p.score = score
    p.send_message = AsyncMock()
    p.is_connected = lambda: True
    return p


def _block_getdata_hashes(peer: Peer) -> list[bytes]:
    hashes: list[bytes] = []
    for call in peer.send_message.await_args_list:
        netmsg = call.args[0]
        if netmsg.command != "getdata":
            continue
        inv = GetDataMessage.from_payload(netmsg.payload).inventory
        for inv_type, h in inv:
            if inv_type in (MSG_WITNESS_BLOCK, 2, 4):
                hashes.append(h)
    return hashes


# =========================================================================
# RSS LEAK REGRESSION TESTS
# =========================================================================


@pytest.mark.asyncio
async def test_on_cmpctblock_skips_already_known_block():
    """Already-stored blocks arriving via cmpctblock must be ignored so they
    neither allocate partial state nor leak into _ibd_block_buffer."""
    pm = PeerManager(network="mainnet", listen=False, dns_seed=False)
    db = MagicMock()
    db.get_best_block.return_value = (GENESIS_LE, 100)
    db.has_block_hash.return_value = True
    db.get_block.return_value = None
    pm.set_database(db)

    delivered = []
    pm.set_compact_block_handler(lambda bh, hdr, txs: delivered.append(bh))

    peer = _ready_peer("198.51.100.10")
    addr = f"{peer.host}:{peer.port}"
    pm._register_compact_handlers(peer, addr)

    hdr = _block_one_header().serialize()
    cb = CompactBlock(
        header=hdr,
        nonce=42,
        short_ids=[],
        prefilled_txs=[PrefilledTransaction(index=0, tx=_dummy_tx(1))],
    )
    msg = NetworkMessage(magic=0xD9B4BEF9, command="cmpctblock", payload=cb.serialize())

    await peer.message_handlers["cmpctblock"](msg)

    assert delivered == [], "already-known block was forwarded to compact block handler"
    assert cb.block_hash not in pm._partial_cmpct_blocks


@pytest.mark.asyncio
async def test_sweep_ibd_block_buffer_reclaims_compact_origin_and_untimestamped():
    """_sweep_ibd_block_buffer must discard expired hashes from
    _compact_origin_hashes and must backfill timestamps for any buffer entry
    that bypassed _buffer_put so nothing can pin RAM forever."""
    db = MagicMock()
    db.get_best_block.return_value = (GENESIS_LE, 800_000)
    bs = BlockSync(db=db, validator=MagicMock(), peer_manager=MagicMock())
    bs._validated_headers = []

    h_aged = b"\xaa" * 32
    bs._buffer_put(h_aged, (None, b"x" * 128))
    bs._compact_origin_hashes.add(h_aged)
    bs._ibd_block_buffer_ts[h_aged] = time.monotonic() - (IBD_BUFFER_ORPHAN_TTL + 5)

    # Also simulate an entry written directly into _ibd_block_buffer without a timestamp
    h_nots = b"\xbb" * 32
    bs._ibd_block_buffer[h_nots] = (None, b"y" * 128)
    bs._compact_origin_hashes.add(h_nots)

    swept = await bs._sweep_ibd_block_buffer()
    assert swept >= 1
    assert h_aged not in bs._ibd_block_buffer
    assert h_aged not in bs._compact_origin_hashes, (
        "expired compact-origin hash leaked in _compact_origin_hashes"
    )
    assert h_nots in bs._ibd_block_buffer_ts, (
        "un-timestamped buffer entry was never adopted into _ibd_block_buffer_ts"
    )


def test_cleanup_peer_scrubs_last_stalled_peer_and_request_attempts():
    """cleanup_peer must release Peer references in _last_stalled_peer and
    drop orphaned counters in _block_request_attempts."""
    db = MagicMock()
    db.get_best_block.return_value = (GENESIS_LE, 800_000)
    bs = BlockSync(db=db, validator=MagicMock(), peer_manager=MagicMock())

    peer = _ready_peer("198.51.100.20")
    addr = f"{peer.host}:{peer.port}"
    h1 = b"\x11" * 32
    h2 = b"\x22" * 32

    bs.requested_blocks[h1] = time.time()
    bs._block_request_peer[h1] = peer
    bs._block_request_attempts[h1] = 3
    bs._last_stalled_peer[h2] = peer

    bs.cleanup_peer(addr)

    assert h2 not in bs._last_stalled_peer, (
        "_last_stalled_peer retained disconnected Peer reference"
    )
    assert h1 not in bs._block_request_attempts, (
        "_block_request_attempts retained dropped block entry"
    )


@pytest.mark.asyncio
async def test_peer_disconnect_releases_handlers_and_v2_buffer():
    """Peer.disconnect() must clear handler closures and transport recv buffers."""
    peer = _ready_peer("198.51.100.30")
    peer.register_handler("inv", AsyncMock())
    peer.register_handler("headers", AsyncMock())
    peer._v2_recv_buffer = b"\xff" * 4096

    await peer.disconnect()

    assert len(peer.message_handlers) == 0, (
        "Peer.disconnect() retained message_handlers closures"
    )
    assert peer._v2_recv_buffer == b"", (
        "Peer.disconnect() retained _v2_recv_buffer bytes"
    )


@pytest.mark.asyncio
async def test_failed_dial_eviction_clears_retry_maps(monkeypatch):
    """After 3 failed outbound dials evict an addr from known_addrs, its
    retry_counts and last_retry_time entries must not leak forever."""
    pm = PeerManager(network="mainnet", listen=False, dns_seed=False)
    addr = "203.0.113.55:8333"
    pm._add_known_addr(addr)
    pm.retry_counts[addr] = 2
    pm.last_retry_time[addr] = 0.0

    monkeypatch.setattr(pm, "_dial_outbound", AsyncMock(return_value=None))

    await pm.connect_to_peers(0)

    assert addr not in pm.known_addrs
    assert addr not in pm.retry_counts, "evicted addr leaked in retry_counts"
    assert addr not in pm.last_retry_time, "evicted addr leaked in last_retry_time"


def test_trickle_queue_bounded_under_high_feefilter():
    """TrickleQueue must bound pending_wtxids/wtxid_to_txid/wtxid_to_entry even
    when a peer sets a high feefilter that suppresses all announcements."""
    q = TrickleQueue(is_inbound=False, wtxid_relay=True)
    for i in range(12_000):
        h = hashlib.sha256(i.to_bytes(4, "little")).digest()
        q.add_tx(h, h, fee=100, vsize=200)  # 500 sat/kvB

    invs = q.get_invs_to_send(feefilter=10_000)
    assert invs == []
    assert q.pending_count <= 10_000, (
        f"TrickleQueue grew unbounded to {q.pending_count} under high feefilter"
    )
    assert len(q.wtxid_to_txid) == q.pending_count
    assert len(q.wtxid_to_entry) == q.pending_count


def test_trickle_queue_prunes_confirmed_txs():
    """Confirmed block transactions must be pruned from every peer's TrickleQueue."""
    pm = PeerManager(network="mainnet", listen=False, dns_seed=False)
    q = TrickleQueue(is_inbound=False, wtxid_relay=True)
    txid = b"\x33" * 32
    wtxid = b"\x44" * 32
    q.add_tx(txid, wtxid, fee=100, vsize=200)
    pm._trickle_queues["198.51.100.40:8333"] = q

    pruner = getattr(pm, "remove_confirmed_txs", None)
    assert callable(pruner), "PeerManager.remove_confirmed_txs missing"
    removed = pruner([txid])
    assert removed == 1
    assert q.pending_count == 0
    assert wtxid not in q.wtxid_to_txid
    assert wtxid not in q.wtxid_to_entry


# =========================================================================
# TIP-FOLLOW LATENCY REGRESSION TESTS
# =========================================================================


@pytest.mark.asyncio
async def test_handle_headers_immediately_drains_already_buffered_block(monkeypatch):
    """If tip+1's body arrived in _ibd_block_buffer before its header,
    handle_headers must immediately trigger _drain_block_buffer instead of
    stranding the block on sync_loop's 10 s idle sleep."""
    bs = _tip_sync(monkeypatch)
    peer = _ready_peer("192.0.2.10")
    bs.peer_manager.get_all_ready_peers.return_value = [peer]

    # Body already buffered before header arrives.
    bs._buffer_put(BLOCK_ONE_HASH, (None, _block_one_header().serialize()))

    drain_mock = AsyncMock(return_value=1)
    monkeypatch.setattr(bs, "_drain_block_buffer", drain_mock)

    hdr_msg = MagicMock()
    hdr_msg.payload = HeadersMessage(headers=[_block_one_header()]).serialize_payload()
    await bs.handle_headers(hdr_msg, peer, min_pow_checked=False)

    assert drain_mock.await_count >= 1, (
        "handle_headers did not immediately drain an already-buffered frontier block"
    )


@pytest.mark.asyncio
async def test_on_notfound_for_block_rotates_immediately_to_other_announcer(monkeypatch):
    """A peer answering getdata with notfound for tip+1 must immediately rotate
    the request to another announcing peer rather than waiting 128 s HEAD_TIMEOUT."""
    bs = _tip_sync(monkeypatch)
    pm = PeerManager(network="mainnet", listen=False, dns_seed=False)
    pm.block_sync = bs
    bs.peer_manager = pm

    peer_a = _ready_peer("192.0.2.11")
    peer_b = _ready_peer("192.0.2.12")
    peer_a.update_synced_headers(1)
    peer_b.update_synced_headers(1)
    pm.peers[f"{peer_a.host}:{peer_a.port}"] = peer_a
    pm.peers[f"{peer_b.host}:{peer_b.port}"] = peer_b
    pm._register_compact_handlers(peer_a, f"{peer_a.host}:{peer_a.port}")

    bs._validated_headers = [(BLOCK_ONE_HASH, _block_one_header())]
    bs.requested_blocks[BLOCK_ONE_HASH] = time.time()
    bs._block_request_peer[BLOCK_ONE_HASH] = peer_a

    nf = NotFoundMessage(inventory=[(MSG_WITNESS_BLOCK, BLOCK_ONE_HASH)])
    await peer_a.message_handlers["notfound"](nf.to_network_message("mainnet"))

    assert BLOCK_ONE_HASH in _block_getdata_hashes(peer_b), (
        "notfound for tip+1 did not immediately rotate getdata to peer_b"
    )


@pytest.mark.asyncio
async def test_high_bandwidth_compact_block_peers_promoted_post_ibd():
    """Post-IBD, PeerManager promotes up to 3 witness peers to high-bandwidth
    compact-block relay (sendcmpct announce=True, version=2); 0 during IBD."""
    # During IBD: must NOT promote any peer to announce=True.
    pm_ibd = PeerManager(
        network="mainnet", listen=False, dns_seed=False, is_ibd=lambda: True
    )
    p_ibd = _ready_peer("192.0.2.20")
    addr_ibd = f"{p_ibd.host}:{p_ibd.port}"
    pm_ibd.peers[addr_ibd] = p_ibd
    pm_ibd._register_compact_handlers(p_ibd, addr_ibd)
    sc_msg = SendCmpctMessage(announce=False, version=2).to_network_message("mainnet")
    await p_ibd.message_handlers["sendcmpct"](sc_msg)

    hb_sent_ibd = [
        SendCmpctMessage.from_payload(c.args[0].payload).announce
        for c in p_ibd.send_message.await_args_list
        if c.args[0].command == "sendcmpct"
    ]
    assert not any(hb_sent_ibd), "HB sendcmpct(announce=True) sent during IBD"

    # Post-IBD: promote up to 3 peers to announce=True, not the 4th.
    pm = PeerManager(
        network="mainnet", listen=False, dns_seed=False, is_ibd=lambda: False
    )
    peers = [_ready_peer(f"192.0.2.{30 + i}") for i in range(4)]
    for p in peers:
        addr = f"{p.host}:{p.port}"
        pm.peers[addr] = p
        pm._register_compact_handlers(p, addr)
        await p.message_handlers["sendcmpct"](sc_msg)

    promoted = 0
    for p in peers:
        for c in p.send_message.await_args_list:
            if c.args[0].command == "sendcmpct":
                if SendCmpctMessage.from_payload(c.args[0].payload).announce:
                    promoted += 1
                    break

    assert promoted == 3, (
        f"Expected 3 HB compact-block peers post-IBD (Core parity), got {promoted}"
    )

    # Concurrent promotion calls must not duplicate peers in _hb_compact_peers.
    pm_conc = PeerManager(
        network="mainnet", listen=False, dns_seed=False, is_ibd=lambda: False
    )
    conc_peers = [_ready_peer(f"192.0.2.{90 + i}") for i in range(4)]
    for p in conc_peers:
        async def _slow_send(msg, _p=p):
            await asyncio.sleep(0)
            _p._hb_sent.append(msg)
        p._hb_sent = []
        p.send_message = AsyncMock(side_effect=_slow_send)
        addr = f"{p.host}:{p.port}"
        pm_conc.peers[addr] = p
        pm_conc._register_compact_handlers(p, addr)
    await asyncio.gather(*(p.message_handlers["sendcmpct"](sc_msg) for p in conc_peers))
    assert len(pm_conc._hb_compact_peers) == 3
    assert len(set(pm_conc._hb_compact_peers)) == 3


@pytest.mark.asyncio
async def test_compact_block_enqueues_header_timestamps_and_drains(monkeypatch):
    """A complete cmpctblock arriving for tip+1 before headers must enqueue the
    header in _validated_headers, record a buffer timestamp, and trigger drain."""
    bs = _tip_sync(monkeypatch)
    pm = PeerManager(
        network="mainnet", listen=False, dns_seed=False, is_ibd=lambda: False
    )
    pm.set_database(bs.db)
    pm.block_sync = bs
    bs.peer_manager = pm

    peer = _ready_peer("192.0.2.40")
    addr = f"{peer.host}:{peer.port}"
    pm.peers[addr] = peer
    pm._register_compact_handlers(peer, addr)

    drain_mock = AsyncMock(return_value=1)
    monkeypatch.setattr(bs, "_drain_block_buffer", drain_mock)

    # Wire the same handler helper node.py uses.
    accept_cb = getattr(bs, "accept_compact_block", None)
    assert callable(accept_cb), "BlockSync.accept_compact_block missing"
    pm.set_compact_block_handler(accept_cb)

    hdr = _block_one_header().serialize()
    cb = CompactBlock(
        header=hdr,
        nonce=7,
        short_ids=[],
        prefilled_txs=[PrefilledTransaction(index=0, tx=_dummy_tx(1))],
    )
    msg = NetworkMessage(magic=0xD9B4BEF9, command="cmpctblock", payload=cb.serialize())
    await peer.message_handlers["cmpctblock"](msg)
    await asyncio.sleep(0)

    assert [h for h, _ in bs._validated_headers] == [BLOCK_ONE_HASH], (
        "compact block did not enqueue its header into _validated_headers"
    )
    assert BLOCK_ONE_HASH in bs._ibd_block_buffer_ts, (
        "compact block buffered without a timestamp in _ibd_block_buffer_ts"
    )
    assert drain_mock.await_count >= 1, (
        "compact block did not trigger immediate _drain_block_buffer"
    )


@pytest.mark.asyncio
async def test_at_tip_slow_announcer_hedges_to_second_announcer(monkeypatch):
    """At tip, if announcer A has not delivered tip+1 after TIP_HEDGE_DELAY,
    _handle_timeouts must hedge tip+1 to a second announcing peer B without
    waiting out the 128 s mainnet HEAD_TIMEOUT."""
    bs = _tip_sync(monkeypatch)
    bs._w95_block_mb_ema = 1.5  # mainnet-sized blocks => 128 s HEAD_TIMEOUT
    peer_a = _ready_peer("192.0.2.50")
    peer_b = _ready_peer("192.0.2.51")
    peer_c = _ready_peer("192.0.2.52")
    peer_a.update_synced_headers(1)
    peer_b.update_synced_headers(1)
    peer_c.update_synced_headers(1)
    bs.peer_manager.get_all_ready_peers.return_value = [peer_a, peer_b, peer_c]

    bs._validated_headers = [(BLOCK_ONE_HASH, _block_one_header())]
    bs.requested_blocks[BLOCK_ONE_HASH] = time.time() - 8.0  # > 5 s hedge, << 128 s HEAD_TIMEOUT
    bs._block_request_peer[BLOCK_ONE_HASH] = peer_a

    await bs._handle_timeouts()
    await bs._handle_timeouts()  # Second 1 s tick must NOT fan out to peer_c

    assert BLOCK_ONE_HASH in _block_getdata_hashes(peer_b), (
        "at-tip slow announcer did not hedge tip+1 to second announcing peer"
    )
    assert _block_getdata_hashes(peer_c) == [], (
        "at-tip hedge fanned out to a third peer on subsequent sync_loop tick"
    )


@pytest.mark.asyncio
async def test_cleanup_peer_schedules_immediate_rerequest_for_dropped_frontier(monkeypatch):
    """When the peer holding tip+1 disconnects, cleanup_peer must immediately
    schedule _request_next_blocks instead of waiting for sync_loop."""
    bs = _tip_sync(monkeypatch)
    peer_a = _ready_peer("192.0.2.60")
    peer_b = _ready_peer("192.0.2.61")
    peer_b.update_synced_headers(1)
    bs.peer_manager.get_all_ready_peers.return_value = [peer_b]

    bs._validated_headers = [(BLOCK_ONE_HASH, _block_one_header())]
    bs.requested_blocks[BLOCK_ONE_HASH] = time.time()
    bs._block_request_peer[BLOCK_ONE_HASH] = peer_a

    bs.cleanup_peer(f"{peer_a.host}:{peer_a.port}")
    await asyncio.sleep(0)
    await asyncio.sleep(0)

    assert BLOCK_ONE_HASH in _block_getdata_hashes(peer_b), (
        "cleanup_peer did not immediately schedule tip+1 re-request on peer_b"
    )


@pytest.mark.asyncio
async def test_drain_lock_contention_redrains_pending_block(monkeypatch):
    """If _drain_block_buffer is invoked while a drain is already running, the
    active drain must run a follow-up pass before releasing the lock."""
    bs = _tip_sync(monkeypatch)
    passes = 0
    first_entered = asyncio.Event()
    release_first = asyncio.Event()

    async def _fake_locked():
        nonlocal passes
        passes += 1
        if passes == 1:
            first_entered.set()
            await release_first.wait()
        return 0

    monkeypatch.setattr(bs, "_drain_block_buffer_locked", _fake_locked)

    t1 = asyncio.create_task(bs._drain_block_buffer())
    await first_entered.wait()
    # Second caller arrives while lock is held.
    await bs._drain_block_buffer()
    release_first.set()
    await t1

    assert passes == 2, (
        f"Expected 2 drain passes (initial + contended re-drain), got {passes}"
    )
