"""Deterministic unit tests for at-tip outbound compact-block hedging,
sync_loop wakeup on at-tip request arming, 2*TIP_HEDGE_DELAY full-block
fallback, and slow-primary score demotion (1b(a) < 4 s median).
"""

from __future__ import annotations

import asyncio
import hashlib
import time
from unittest.mock import AsyncMock, MagicMock

import pytest

from ouroboros.block_sync import (
    AT_TIP_INFLIGHT_SLEEP,
    IDLE_SYNC_LOOP_SLEEP,
    TIP_HEDGE_DELAY,
    BlockSync,
)
from ouroboros.database import Transaction, TxIn, TxOut
from ouroboros.mempool import Mempool, MempoolEntry
from ouroboros.p2p_messages import (
    INV_TYPE_COMPACT_BLOCK,
    MSG_WITNESS_BLOCK,
    NODE_NETWORK,
    NODE_WITNESS,
    BlockHeader,
    GetDataMessage,
    NetworkMessage,
    encode_varint,
)
from ouroboros.peer import Peer, PeerState

GENESIS_LE = bytes.fromhex(
    "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
)[::-1]
BLOCK_ONE_HASH = bytes.fromhex(
    "00000000839a8e6886ab5951d76f411475428afc90947ee320161bbf18eb6048"
)[::-1]


class _StubBlk:
    def __init__(self, bits: int = 0x1D00FFFF, ts: int = 1_700_000_000):
        self.bits = bits
        self.timestamp = ts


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


def _block_two_header() -> tuple[bytes, BlockHeader]:
    hdr = BlockHeader(
        version=1,
        prev_blockhash=BLOCK_ONE_HASH,
        merkle_root=b"\x22" * 32,
        timestamp=1_231_469_725,
        bits=0x1D00FFFF,
        nonce=42,
    )
    raw = hdr.serialize()
    h = hashlib.sha256(hashlib.sha256(raw).digest()).digest()
    return h, hdr


def _make_mempool_tx(seed: int) -> Transaction:
    tx = Transaction(
        txid=b"",
        version=2,
        locktime=seed,
        inputs=[
            TxIn(
                prev_txid=(seed + 1_000_000).to_bytes(32, "little"),
                prev_vout=0,
                script_sig=b"",
                sequence=0xFFFFFFFD,
                witness=[],
            )
        ],
        outputs=[TxOut(value=10_000, script_pubkey=b"\x51")],
        has_witness=False,
    )
    tx.txid = hashlib.sha256(hashlib.sha256(tx.serialize()).digest()).digest()
    return tx


def _make_block_payload(hdr: BlockHeader, tx: Transaction) -> bytes:
    raw = bytearray(hdr.serialize())
    raw.extend(encode_varint(1))
    raw.extend(tx.serialize_with_witness())
    return bytes(raw)


def _tip_sync(monkeypatch, *, with_compact_mempool: bool = True) -> BlockSync:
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
    pm._connect_only = False
    pm.cmpct_peers = set()
    pm._hb_compact_peers = []
    pm._on_compact_block = None
    pm.misbehaving = MagicMock()

    bs = BlockSync(db=db, validator=MagicMock(), peer_manager=pm)
    bs._prebase_headers_complete = True
    monkeypatch.setattr(bs, "_get_presync_state", lambda _peer: None)

    if with_compact_mempool:
        mp = Mempool(MagicMock(), require_standard=False)
        seed_tx = _make_mempool_tx(1)
        mp.transactions[seed_tx.get_txid()] = MempoolEntry(
            tx=seed_tx, fee=500, fee_rate=2.5, size=200, time_added=0.0, height_added=0
        )
        bs.mempool = mp
        pm._on_compact_block = bs.accept_compact_block

    return bs


def _ready_peer(
    host: str,
    port: int = 8333,
    score: int = 100,
    *,
    inbound: bool = False,
    latency: float | None = 0.05,
) -> Peer:
    p = Peer(host, port, "mainnet", inbound=inbound)
    p.state = PeerState.READY
    p.version = 70016
    p.services = NODE_NETWORK | NODE_WITNESS
    p.score = score
    p.latency = latency
    p.min_ping = latency
    p.send_message = AsyncMock()
    p.is_connected = lambda: True
    return p


def _block_getdata_items(peer: Peer) -> list[tuple[int, bytes]]:
    items: list[tuple[int, bytes]] = []
    for call in peer.send_message.await_args_list:
        netmsg = call.args[0]
        if netmsg.command != "getdata":
            continue
        inv = GetDataMessage.from_payload(netmsg.payload).inventory
        for inv_type, h in inv:
            if inv_type in (MSG_WITNESS_BLOCK, 2, INV_TYPE_COMPACT_BLOCK):
                items.append((inv_type, h))
    return items


@pytest.mark.asyncio
async def test_immediate_outbound_compact_hedge_on_inbound_held_tip_plus_one(monkeypatch):
    """Test 1 (1 ms inbound-then-outbound header race):
    When an inbound peer announces tip+1 first and wins H1, and an outbound
    compact-v2 peer announces tip+1 1 ms later, _request_next_blocks() must
    immediately (< 50 ms, without waiting TIP_HEDGE_DELAY) dispatch a single
    hedged GetDataMessage with INV_TYPE_COMPACT_BLOCK to the outbound peer.
    """
    bs = _tip_sync(monkeypatch, with_compact_mempool=True)

    peer_in = _ready_peer("172.93.102.235", port=35814, score=100, inbound=True, latency=0.10)
    peer_out = _ready_peer("66.151.242.154", port=8335, score=100, inbound=False, latency=0.04)
    peer_out_2 = _ready_peer("47.189.255.11", port=8333, score=100, inbound=False, latency=0.06)

    out_addr = f"{peer_out.host}:{peer_out.port}"
    out2_addr = f"{peer_out_2.host}:{peer_out_2.port}"
    bs.peer_manager.cmpct_peers = {out_addr, out2_addr}
    bs.peer_manager._hb_compact_peers = [out_addr]
    bs.peer_manager.get_all_ready_peers.return_value = [peer_in, peer_out, peer_out_2]

    # t = 0 ms: inbound crawler announces tip+1 first; outbound peers have not yet.
    peer_in.update_synced_headers(1)
    bs._validated_headers = [(BLOCK_ONE_HASH, _block_one_header())]
    await bs._request_next_blocks()

    assert bs._block_request_peer.get(BLOCK_ONE_HASH) is peer_in
    assert _block_getdata_items(peer_out) == []

    # t = 1 ms: outbound compact-v2 peer announces the same tip+1 header.
    peer_out.update_synced_headers(1)
    t0 = time.monotonic()
    await bs._request_next_blocks()
    elapsed_ms = (time.monotonic() - t0) * 1000.0

    assert elapsed_ms < 50.0, f"Immediate outbound hedge took {elapsed_ms:.1f} ms"
    out_items = _block_getdata_items(peer_out)
    assert out_items == [(INV_TYPE_COMPACT_BLOCK, BLOCK_ONE_HASH)], (
        f"Expected immediate INV_TYPE_COMPACT_BLOCK hedge to outbound peer, got {out_items}"
    )
    assert bs._recently_requested(BLOCK_ONE_HASH)
    assert peer_out in bs._tip_hedged_peers.get(BLOCK_ONE_HASH, set())
    # Primary stays peer_in so slow-primary demotion can still attribute the stall.
    assert bs._block_request_peer.get(BLOCK_ONE_HASH) is peer_in

    # Second outbound peer arriving 1 ms later must NOT trigger a second hedge.
    peer_out_2.update_synced_headers(1)
    await bs._request_next_blocks()
    assert _block_getdata_items(peer_out_2) == [], (
        "Immediate outbound hedge fanned out to a second outbound peer"
    )

    # Guard: if tip+1 is already held by an outbound primary, a second outbound
    # announcer must NOT trigger a 0 ms duplicate hedge.
    bs_out = _tip_sync(monkeypatch, with_compact_mempool=True)
    peer_out_a = _ready_peer("66.151.242.154", port=8335, score=100, inbound=False, latency=0.04)
    peer_out_b = _ready_peer("47.189.255.11", port=8333, score=100, inbound=False, latency=0.06)
    bs_out.peer_manager.cmpct_peers = {
        f"{peer_out_a.host}:{peer_out_a.port}",
        f"{peer_out_b.host}:{peer_out_b.port}",
    }
    bs_out.peer_manager.get_all_ready_peers.return_value = [peer_out_a, peer_out_b]
    peer_out_a.update_synced_headers(1)
    bs_out._validated_headers = [(BLOCK_ONE_HASH, _block_one_header())]
    await bs_out._request_next_blocks()
    assert bs_out._block_request_peer.get(BLOCK_ONE_HASH) is peer_out_a
    peer_out_b.update_synced_headers(1)
    await bs_out._request_next_blocks()
    assert _block_getdata_items(peer_out_b) == []
    assert BLOCK_ONE_HASH not in bs_out._tip_hedged_peers


@pytest.mark.asyncio
async def test_at_tip_hedge_uses_compact_block_and_falls_back_to_witness_block(monkeypatch):
    """Test 2: _handle_timeouts At-tip hedge must issue INV_TYPE_COMPACT_BLOCK
    when the hedge peer supports compact blocks (and mempool is non-empty), and
    issue ONE MSG_WITNESS_BLOCK full-block fallback at 2 * TIP_HEDGE_DELAY if
    tip+1 is still neither buffered nor connecting."""
    bs = _tip_sync(monkeypatch, with_compact_mempool=True)
    bs._w95_block_mb_ema = 1.5  # 128 s HEAD_TIMEOUT

    peer_primary = _ready_peer("198.51.100.1", port=8333, score=100, inbound=False, latency=0.20)
    peer_hedge = _ready_peer("203.0.113.10", port=8333, score=100, inbound=False, latency=0.03)
    peer_fb = _ready_peer("203.0.113.11", port=8333, score=95, inbound=False, latency=0.05)

    for p in (peer_primary, peer_hedge, peer_fb):
        p.update_synced_headers(1)

    hedge_addr = f"{peer_hedge.host}:{peer_hedge.port}"
    fb_addr = f"{peer_fb.host}:{peer_fb.port}"
    bs.peer_manager.cmpct_peers = {hedge_addr, fb_addr}
    bs.peer_manager._hb_compact_peers = [hedge_addr]
    bs.peer_manager.get_all_ready_peers.return_value = [peer_primary, peer_hedge, peer_fb]

    bs._validated_headers = [(BLOCK_ONE_HASH, _block_one_header())]
    bs.requested_blocks[BLOCK_ONE_HASH] = time.time() - (TIP_HEDGE_DELAY + 0.1)
    bs._block_request_peer[BLOCK_ONE_HASH] = peer_primary

    # Tick 1 (>= TIP_HEDGE_DELAY, < 2*TIP_HEDGE_DELAY): compact-block hedge only.
    await bs._handle_timeouts()
    assert _block_getdata_items(peer_hedge) == [(INV_TYPE_COMPACT_BLOCK, BLOCK_ONE_HASH)], (
        f"Expected INV_TYPE_COMPACT_BLOCK at-tip hedge, got {_block_getdata_items(peer_hedge)}"
    )
    assert _block_getdata_items(peer_fb) == []

    # Tick 2 (still < 2*TIP_HEDGE_DELAY): no duplicate hedge and no premature fallback.
    await bs._handle_timeouts()
    assert len(_block_getdata_items(peer_hedge)) == 1
    assert _block_getdata_items(peer_fb) == []

    # Advance past 2 * TIP_HEDGE_DELAY with compact hedge still stalled:
    # must send ONE MSG_WITNESS_BLOCK full-block fallback.
    bs.requested_blocks[BLOCK_ONE_HASH] = time.time() - (2.0 * TIP_HEDGE_DELAY + 0.1)
    await bs._handle_timeouts()
    assert _block_getdata_items(peer_fb) == [(MSG_WITNESS_BLOCK, BLOCK_ONE_HASH)], (
        f"Expected MSG_WITNESS_BLOCK fallback at 2*TIP_HEDGE_DELAY, got {_block_getdata_items(peer_fb)}"
    )
    assert BLOCK_ONE_HASH in bs._tip_full_fallback_sent

    # Subsequent tick must NOT send another fallback.
    await bs._handle_timeouts()
    assert len(_block_getdata_items(peer_fb)) == 1
    assert len(_block_getdata_items(peer_hedge)) == 1

    # Abandon / connect cleanup leaves zero stale entries in _tip_full_fallback_sent.
    bs._abandon_block_request(BLOCK_ONE_HASH)
    assert BLOCK_ONE_HASH not in bs._tip_full_fallback_sent
    assert BLOCK_ONE_HASH not in bs._tip_hedged_peers


@pytest.mark.asyncio
async def test_at_tip_compact_fallback_works_with_two_peers_only(monkeypatch):
    """If only the stalled primary and one compact-hedged outbound peer exist,
    the 2*TIP_HEDGE_DELAY fallback sends MSG_WITNESS_BLOCK to that outbound peer
    rather than giving up."""
    bs = _tip_sync(monkeypatch, with_compact_mempool=True)
    bs._w95_block_mb_ema = 1.5

    peer_in = _ready_peer("198.51.100.5", port=41000, score=100, inbound=True)
    peer_out = _ready_peer("203.0.113.20", port=8333, score=100, inbound=False)
    peer_in.update_synced_headers(1)
    peer_out.update_synced_headers(1)
    bs.peer_manager.cmpct_peers = {f"{peer_out.host}:{peer_out.port}"}
    bs.peer_manager.get_all_ready_peers.return_value = [peer_in, peer_out]

    bs._validated_headers = [(BLOCK_ONE_HASH, _block_one_header())]
    bs.requested_blocks[BLOCK_ONE_HASH] = time.time() - (TIP_HEDGE_DELAY + 0.1)
    bs._block_request_peer[BLOCK_ONE_HASH] = peer_in

    await bs._handle_timeouts()
    assert _block_getdata_items(peer_out) == [(INV_TYPE_COMPACT_BLOCK, BLOCK_ONE_HASH)]

    bs.requested_blocks[BLOCK_ONE_HASH] = time.time() - (2.0 * TIP_HEDGE_DELAY + 0.1)
    await bs._handle_timeouts()
    assert _block_getdata_items(peer_out) == [
        (INV_TYPE_COMPACT_BLOCK, BLOCK_ONE_HASH),
        (MSG_WITNESS_BLOCK, BLOCK_ONE_HASH),
    ]


@pytest.mark.asyncio
async def test_sync_wakeup_set_on_at_tip_request_and_breaks_idle_sleep(monkeypatch):
    """Test 3a: arming an at-tip request in requested_blocks must set
    _sync_wakeup immediately so sync_loop exits IDLE_SYNC_LOOP_SLEEP (2 s)
    and switches to AT_TIP_INFLIGHT_SLEEP (0.25 s)."""
    assert IDLE_SYNC_LOOP_SLEEP >= 1.5
    assert AT_TIP_INFLIGHT_SLEEP <= 0.5

    bs = _tip_sync(monkeypatch, with_compact_mempool=False)
    bs._backfill_done = True
    bs._index_fill_off = True

    peer_out = _ready_peer("203.0.113.30", port=8333, score=100, inbound=False)
    peer_out.update_synced_headers(1)
    bs.peer_manager.get_all_ready_peers.return_value = [peer_out]

    # Direct event assertion.
    bs._sync_wakeup = asyncio.Event()
    assert not bs._sync_wakeup.is_set()
    bs._validated_headers = [(BLOCK_ONE_HASH, _block_one_header())]
    await bs._request_next_blocks()
    assert BLOCK_ONE_HASH in bs.requested_blocks
    assert bs._sync_wakeup.is_set(), (
        "_request_next_blocks armed at-tip requested_blocks without setting _sync_wakeup"
    )

    # End-to-end sync_loop wakeup assertion: start idle so sync_loop sleeps
    # IDLE_SYNC_LOOP_SLEEP (2 s), then arm tip+1 and confirm wakeup < 0.5 s.
    bs2 = _tip_sync(monkeypatch, with_compact_mempool=False)
    bs2._backfill_done = True
    bs2._index_fill_off = True
    peer_out2 = _ready_peer("203.0.113.31", port=8333, score=100, inbound=False)
    peer_out2.start_height = 0
    peer_out2.best_known_height = 0
    bs2.peer_manager.get_all_ready_peers.return_value = [peer_out2]
    bs2._initial_getheaders_sent.add(peer_out2)

    tick_count = 0
    entered_idle = asyncio.Event()
    woke_after_arm = asyncio.Event()

    async def _track_timeouts():
        nonlocal tick_count
        tick_count += 1
        if tick_count == 1:
            entered_idle.set()
        elif tick_count >= 2:
            woke_after_arm.set()
            bs2.running = False

    monkeypatch.setattr(bs2, "_handle_timeouts", _track_timeouts)
    monkeypatch.setattr(bs2, "_drain_block_buffer", AsyncMock(return_value=0))
    monkeypatch.setattr(bs2, "_sweep_ibd_block_buffer", AsyncMock())
    monkeypatch.setattr(bs2, "_recheck_forks", AsyncMock())

    bs2.running = True
    loop_task = asyncio.create_task(bs2.sync_loop())
    try:
        await asyncio.wait_for(entered_idle.wait(), timeout=1.0)
        # Let sync_loop enter await asyncio.wait_for(_sync_wakeup.wait(), timeout=2.0).
        await asyncio.sleep(0.05)

        peer_out2.update_synced_headers(1)
        bs2._validated_headers = [(BLOCK_ONE_HASH, _block_one_header())]
        t_arm = time.monotonic()
        await bs2._request_next_blocks()
        await asyncio.wait_for(woke_after_arm.wait(), timeout=0.6)
        wake_s = time.monotonic() - t_arm
        assert wake_s < 0.5, (
            f"sync_loop took {wake_s:.2f}s to wake after at-tip request (expected < 0.5 s)"
        )
    finally:
        bs2.running = False
        if bs2._sync_wakeup is not None:
            bs2._sync_wakeup.set()
        await asyncio.wait_for(loop_task, timeout=2.0)


@pytest.mark.asyncio
async def test_non_delivering_primary_demoted_when_beaten_by_hedge_full_and_compact(monkeypatch):
    """Test 3b: when a hedged peer delivers tip+1 after the primary stalled
    (>= TIP_HEDGE_DELAY for any primary, or >= 0.5 s for an inbound primary),
    both handle_block and accept_compact_block must demote the primary via
    adjust_score(-5) so it no longer beats score-100 peers on tip+2."""
    # --- Part A: full block rescue via handle_block (>= TIP_HEDGE_DELAY) ---
    bs = _tip_sync(monkeypatch, with_compact_mempool=False)
    monkeypatch.setattr(bs, "_drain_block_buffer", AsyncMock(return_value=0))

    peer_in_silent = _ready_peer("172.93.102.235", port=35814, score=100, inbound=True, latency=0.05)
    peer_in_good = _ready_peer("198.51.100.99", port=35815, score=100, inbound=True, latency=0.08)
    peer_out_hedge = _ready_peer("66.151.242.154", port=8335, score=100, inbound=False, latency=0.04)
    for p in (peer_in_silent, peer_in_good, peer_out_hedge):
        p.update_synced_headers(1)
    bs.peer_manager.get_all_ready_peers.return_value = [
        peer_in_silent, peer_in_good, peer_out_hedge
    ]

    hdr1 = _block_one_header()
    tx1 = _make_mempool_tx(7)
    bs._validated_headers = [(BLOCK_ONE_HASH, hdr1)]
    bs.requested_blocks[BLOCK_ONE_HASH] = time.time() - (TIP_HEDGE_DELAY + 0.2)
    bs._block_request_peer[BLOCK_ONE_HASH] = peer_in_silent
    bs._tip_hedged_peers[BLOCK_ONE_HASH] = {peer_out_hedge}
    if hasattr(bs, "_tip_full_fallback_sent"):
        bs._tip_full_fallback_sent.add(BLOCK_ONE_HASH)

    payload = _make_block_payload(hdr1, tx1)
    await bs.handle_block(NetworkMessage("block", payload), peer_out_hedge)

    assert peer_in_silent.score == 95, (
        f"Expected silent primary score to drop to 95 after hedge rescue, got {peer_in_silent.score}"
    )
    assert peer_out_hedge.score == 100
    assert BLOCK_ONE_HASH not in bs._tip_hedged_peers
    assert BLOCK_ONE_HASH not in bs._tip_full_fallback_sent

    # On tip+2, peer_in_silent (score=95) must no longer beat score-100 peer_in_good.
    block_two_hash, hdr2 = _block_two_header()
    bs.db.get_best_block.return_value = (BLOCK_ONE_HASH, 1)
    bs.db.get_block_hash_by_height.return_value = None
    peer_in_silent.update_synced_headers(2)
    peer_in_good.update_synced_headers(2)
    bs.peer_manager.get_all_ready_peers.return_value = [peer_in_silent, peer_in_good]
    bs._validated_headers = [(block_two_hash, hdr2)]
    await bs._request_next_blocks()

    assert bs._block_request_peer.get(block_two_hash) is peer_in_good, (
        "Demoted silent primary still won H1 over score-100 peer on tip+2"
    )

    # --- Part B: compact block rescue via accept_compact_block (>= 0.5 s inbound) ---
    bs_c = _tip_sync(monkeypatch, with_compact_mempool=True)
    monkeypatch.setattr(bs_c, "_drain_block_buffer", AsyncMock(return_value=0))
    peer_in_c = _ready_peer("172.93.102.235", port=35814, score=100, inbound=True)
    peer_out_c = _ready_peer("66.151.242.154", port=8335, score=100, inbound=False)
    bs_c._validated_headers = [(BLOCK_ONE_HASH, hdr1)]
    bs_c.requested_blocks[BLOCK_ONE_HASH] = time.time() - 0.6
    bs_c._block_request_peer[BLOCK_ONE_HASH] = peer_in_c
    bs_c._tip_hedged_peers[BLOCK_ONE_HASH] = {peer_out_c}

    accepted = bs_c.accept_compact_block(
        BLOCK_ONE_HASH, hdr1.serialize(), [tx1], peer=peer_out_c
    )
    assert accepted is True
    assert peer_in_c.score == 95, (
        f"Expected inbound primary score=95 after >=0.5s compact hedge rescue, got {peer_in_c.score}"
    )
    assert BLOCK_ONE_HASH not in bs_c._tip_hedged_peers

    # --- Part C: fast < 0.5 s race must NOT demote an honest inbound primary ---
    bs_fast = _tip_sync(monkeypatch, with_compact_mempool=True)
    monkeypatch.setattr(bs_fast, "_drain_block_buffer", AsyncMock(return_value=0))
    peer_in_fast = _ready_peer("198.51.100.77", port=35814, score=100, inbound=True)
    peer_out_fast = _ready_peer("66.151.242.154", port=8335, score=100, inbound=False)
    bs_fast._validated_headers = [(BLOCK_ONE_HASH, hdr1)]
    bs_fast.requested_blocks[BLOCK_ONE_HASH] = time.time() - 0.1
    bs_fast._block_request_peer[BLOCK_ONE_HASH] = peer_in_fast
    bs_fast._tip_hedged_peers[BLOCK_ONE_HASH] = {peer_out_fast}

    assert bs_fast.accept_compact_block(
        BLOCK_ONE_HASH, hdr1.serialize(), [tx1], peer=peer_out_fast
    ) is True
    assert peer_in_fast.score == 100, (
        "Honest inbound peer was demoted despite losing a < 0.5 s race"
    )
