"""Regression tests for DONE 1b(d) fast boot and 1b(a) tip-follow median delay.

Covers:
  1b(d) Fast <30 s RPC/P2P startup:
    1. BitcoinNode.start() starts PeerManager, BlockSync, and RPCServer without
       blocking on a slow Mempool.load_from_file().
    2. Stopping BitcoinNode mid-load cancels background load cleanly and does
       NOT overwrite an existing mempool.dat with an empty/partial dump.
    3. Background Mempool.load_from_file() supports cooperative cancellation
       (leaving mempool.dat intact on cancel) and dynamic height / concurrent
       block-spend skips without corrupting mempool state.

  1b(a) Sub-5 s live tip-block relay & connect:
    4. At-tip hedge fires within <= 1.5 s (not 5 s), prefers outbound/HB peers
       over inbound peers, and remains capped to a single hedge request.
    5. At-tip primary tip+1 request prefers outbound/compact-block announcers
       over inbound announcers and uses BIP-152 INV_TYPE_COMPACT_BLOCK (4)
       when mempool is populated (falling back to MSG_WITNESS_BLOCK after a
       compact validation failure).
    6. Idle sync_loop at tip clears a caught-up _header_sync_peer instead of
       spamming getheaders every 2 s.
    7. Mempool.remove_block_transactions() on a 4,000-tx block against a
       50,000-tx mempool completes in < 0.5 s while keeping by_fee_rate sorted
       and removing conflicting txs + descendants.
    8. BlockValidator.validate_block() fetches block input UTXOs in a single
       batch (no per-input get_utxo loop in _validate_block_limits or per-tx
       get_utxo_batch in validate_transaction) while preserving consensus
       rejection of in-block double-spends/missing inputs and acceptance of
       intra-block parent->child spends.
"""

from __future__ import annotations

import asyncio
import hashlib
import inspect
import os
import threading
import time
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from ouroboros.block_sync import (
    MSG_WITNESS_BLOCK,
    TIP_HEDGE_DELAY,
    BlockSync,
)
from ouroboros.database import Block, Transaction, TxIn, TxOut
from ouroboros.mempool import Mempool, MempoolEntry
from ouroboros.node import BitcoinNode
from ouroboros.p2p_messages import (
    INV_TYPE_COMPACT_BLOCK,
    NODE_NETWORK,
    NODE_WITNESS,
    BlockHeader,
    GetDataMessage,
)
from ouroboros.peer import Peer, PeerState
from ouroboros.validation import BlockValidator


class _StubBlk:
    def __init__(self, bits: int, timestamp: int, height: int = 0):
        self.bits = bits
        self.timestamp = timestamp
        self.prev_blockhash = b"\x00" * 32
        self.height = height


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
    pm._hb_compact_peers = []
    pm._on_compact_block = None
    pm.misbehaving = MagicMock()
    bs = BlockSync(db=db, validator=MagicMock(), peer_manager=pm)
    bs._prebase_headers_complete = True
    monkeypatch.setattr(bs, "_get_presync_state", lambda _peer: None)
    return bs


def _ready_peer(
    host: str,
    port: int = 8333,
    score: int = 100,
    *,
    inbound: bool = False,
    latency: float | None = None,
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


def _make_mempool_tx(seed: int, prev_seed: int | None = None, segwit: bool = True) -> Transaction:
    prev = (prev_seed if prev_seed is not None else seed + 1_000_000).to_bytes(32, "little")
    tx = Transaction(
        txid=b"",
        version=2,
        locktime=seed,
        inputs=[
            TxIn(
                prev_txid=prev,
                prev_vout=0,
                script_sig=b"",
                sequence=0xFFFFFFFD,
                witness=[b"\x30" + b"\x22" * 71, b"\x02" + b"\x33" * 32] if segwit else [],
            )
        ],
        outputs=[TxOut(value=10_000, script_pubkey=b"\x00\x14" + bytes([seed & 0xFF]) * 20)],
        has_witness=segwit,
    )
    tx.txid = hashlib.sha256(hashlib.sha256(tx.serialize()).digest()).digest()
    return tx


class _StubUtxoDB:
    def __init__(self, utxos: dict[tuple[bytes, int], dict]):
        self._utxos = utxos

    def get_utxo(self, txid: bytes, vout: int):
        return self._utxos.get((txid, vout))

    def get_utxo_batch(self, outpoints):
        return [self._utxos.get(op) for op in outpoints]

    def get_best_block(self):
        return (GENESIS_LE, 100)


class _SimpleValidator:
    def __init__(self, db: _StubUtxoDB):
        self.db = db
        self.network = "regtest"

    def validate_transaction(self, tx, height, *_args, **_kwargs):
        total_in = 0
        for inp in tx.inputs:
            u = self.db.get_utxo(inp.prev_txid, inp.prev_vout)
            if u is None:
                return False, "Input not found"
            total_in += u["value"]
        total_out = sum(o.value for o in tx.outputs)
        if total_in < total_out:
            return False, "bad-txns-in-belowout"
        return True, ""


# =========================================================================
# 1b(d): FAST STARTUP (ASYNC MEMPOOL LOAD + SHUTDOWN GUARD)
# =========================================================================


@pytest.mark.asyncio
async def test_startup_does_not_block_rpc_p2p_on_slow_mempool_load(tmp_path):
    """BitcoinNode.start() must bring up P2P, BlockSync, and RPC immediately
    without blocking on a slow Mempool.load_from_file()."""
    mempool_path = tmp_path / "mempool.dat"
    mempool_path.write_bytes(b"\x02\x00\x00\x00\x00\x00\x00\x00" + b"\x00" * 16)

    load_entered = threading.Event()
    release_load = threading.Event()
    p2p_started = asyncio.Event()
    rpc_started = asyncio.Event()

    def _slow_load(self, filepath, height, **kwargs):
        load_entered.set()
        cancel_ev = kwargs.get("cancel_event")
        deadline = time.monotonic() + 2.0
        while not release_load.is_set() and time.monotonic() < deadline:
            if cancel_ev is not None and cancel_ev.is_set():
                return 0
            time.sleep(0.01)
        return 0

    fake_db = MagicMock()
    fake_db.get_best_block.return_value = (GENESIS_LE, 100)
    fake_db.get_block.return_value = _StubBlk(0x1D00FFFF, int(time.time()), height=100)
    fake_db.get_block_by_height.return_value = _StubBlk(0x1D00FFFF, int(time.time()), height=100)

    fake_pm = MagicMock()
    fake_pm.get_all_ready_peers.return_value = []
    fake_pm.stop = AsyncMock()

    async def _pm_start(*_args, **_kwargs):
        p2p_started.set()

    fake_pm.start = AsyncMock(side_effect=_pm_start)

    fake_bs = MagicMock()
    fake_bs.start = AsyncMock()
    fake_bs.stop = AsyncMock()

    fake_rpc = MagicMock()

    async def _rpc_start():
        rpc_started.set()
        await asyncio.sleep(60)

    fake_rpc.start = AsyncMock(side_effect=_rpc_start)

    node = BitcoinNode(
        data_dir=str(tmp_path),
        network="regtest",
        config={
            "datadir": str(tmp_path),
            "network": "regtest",
            "listen": False,
            "dnsseed": False,
            "metrics_port": 0,
        },
    )

    with (
        patch("ouroboros.node.BlockchainDatabase", return_value=fake_db),
        patch("ouroboros.node.PeerManager", return_value=fake_pm),
        patch("ouroboros.node.BlockSync", return_value=fake_bs),
        patch("ouroboros.node.RPCServer", return_value=fake_rpc),
        patch.object(Mempool, "load_from_file", _slow_load),
        patch.object(BitcoinNode, "_main_loop", new_callable=AsyncMock) as mock_loop,
        patch.dict(os.environ, {"OUROBOROS_LOOP_WATCHDOG": "0"}),
    ):
        stop_main = asyncio.Event()

        async def _hold_main():
            await stop_main.wait()

        mock_loop.side_effect = _hold_main

        t0 = time.monotonic()
        start_task = asyncio.create_task(node.start(rpc_port=18443, p2p_port=18444))
        try:
            # RPC and P2P must come up well under 1.0 s while load_from_file is
            # still blocked on release_load.
            await asyncio.wait_for(p2p_started.wait(), timeout=1.0)
            await asyncio.wait_for(rpc_started.wait(), timeout=1.0)
            elapsed_boot = time.monotonic() - t0
            assert elapsed_boot < 1.0, (
                f"Startup blocked {elapsed_boot:.2f}s on mempool.load_from_file before RPC/P2P"
            )
            assert not release_load.is_set()
            assert hasattr(node.mempool, "is_loaded")
            assert node.mempool.is_loaded() is False

            # Release the slow load and verify it completes cleanly.
            release_load.set()
            load_task = getattr(node, "_mempool_load_task", None)
            assert load_task is not None
            await asyncio.wait_for(load_task, timeout=2.0)
            assert node.mempool.is_loaded() is True
        finally:
            release_load.set()
            stop_main.set()
            await node.stop()
            await asyncio.wait_for(start_task, timeout=2.0)


@pytest.mark.asyncio
async def test_stop_during_mempool_load_preserves_existing_mempool_dat(tmp_path):
    """If the node stops before background mempool.dat load finishes, stop()
    must NOT overwrite the existing mempool.dat with an empty/partial dump."""
    mempool_path = tmp_path / "mempool.dat"
    original_bytes = b"PRESERVE-EXISTING-VALID-MEMPOOL-DAT-SENTINEL" * 4
    mempool_path.write_bytes(original_bytes)

    load_entered = threading.Event()
    release_load = threading.Event()
    rpc_started = asyncio.Event()

    def _blocking_load(self, filepath, height, **kwargs):
        load_entered.set()
        cancel_ev = kwargs.get("cancel_event")
        deadline = time.monotonic() + 2.0
        while not release_load.is_set() and time.monotonic() < deadline:
            if cancel_ev is not None and cancel_ev.is_set():
                return 0
            time.sleep(0.01)
        return 0

    fake_db = MagicMock()
    fake_db.get_best_block.return_value = (GENESIS_LE, 100)
    fake_db.get_block.return_value = _StubBlk(0x1D00FFFF, int(time.time()), height=100)
    fake_db.get_block_by_height.return_value = _StubBlk(0x1D00FFFF, int(time.time()), height=100)

    fake_pm = MagicMock()
    fake_pm.get_all_ready_peers.return_value = []
    fake_pm.start = AsyncMock()
    fake_pm.stop = AsyncMock()

    fake_bs = MagicMock()
    fake_bs.start = AsyncMock()
    fake_bs.stop = AsyncMock()

    fake_rpc = MagicMock()

    async def _rpc_start():
        rpc_started.set()
        await asyncio.sleep(60)

    fake_rpc.start = AsyncMock(side_effect=_rpc_start)

    node = BitcoinNode(
        data_dir=str(tmp_path),
        network="regtest",
        config={
            "datadir": str(tmp_path),
            "network": "regtest",
            "listen": False,
            "dnsseed": False,
            "metrics_port": 0,
        },
    )

    with (
        patch("ouroboros.node.BlockchainDatabase", return_value=fake_db),
        patch("ouroboros.node.PeerManager", return_value=fake_pm),
        patch("ouroboros.node.BlockSync", return_value=fake_bs),
        patch("ouroboros.node.RPCServer", return_value=fake_rpc),
        patch.object(Mempool, "load_from_file", _blocking_load),
        patch.object(BitcoinNode, "_main_loop", new_callable=AsyncMock) as mock_loop,
        patch.dict(os.environ, {"OUROBOROS_LOOP_WATCHDOG": "0"}),
    ):
        stop_main = asyncio.Event()

        async def _hold_main():
            await stop_main.wait()

        mock_loop.side_effect = _hold_main

        start_task = asyncio.create_task(node.start(rpc_port=18443, p2p_port=18444))
        try:
            await asyncio.wait_for(rpc_started.wait(), timeout=1.0)
            # Wait briefly for the background load task to enter _blocking_load.
            for _ in range(50):
                if load_entered.is_set():
                    break
                await asyncio.sleep(0.01)
            assert load_entered.is_set(), "background mempool load never started"

            # Stop while load is still in progress.
            stop_main.set()
            await asyncio.wait_for(node.stop(), timeout=2.0)
            await asyncio.wait_for(start_task, timeout=2.0)
        finally:
            release_load.set()

    assert mempool_path.exists(), "mempool.dat was deleted during aborted load"
    assert mempool_path.read_bytes() == original_bytes, (
        "mempool.dat was overwritten with a partial/empty dump on mid-load stop"
    )


def test_background_mempool_load_skips_spent_tx_and_honors_cancel(tmp_path):
    """Mempool.load_from_file() must support cooperative cancellation (preserving
    mempool.dat on cancel) and skip txs whose inputs were spent mid-load."""
    sig = inspect.signature(Mempool.load_from_file)
    assert "cancel_event" in sig.parameters, (
        "Mempool.load_from_file missing cooperative cancel_event parameter"
    )
    assert "height_provider" in sig.parameters, (
        "Mempool.load_from_file missing dynamic height_provider parameter"
    )

    utxos: dict[tuple[bytes, int], dict] = {}
    txs: list[Transaction] = []
    for i in range(6):
        tx = _make_mempool_tx(i + 1, segwit=False)
        txs.append(tx)
        inp = tx.inputs[0]
        utxos[(inp.prev_txid, inp.prev_vout)] = {
            "txid": inp.prev_txid,
            "vout": inp.prev_vout,
            "value": 50_000,
            "script_pubkey": b"\x51",
            "height": 1,
            "is_coinbase": False,
        }

    db = _StubUtxoDB(utxos)
    src_mp = Mempool(_SimpleValidator(db), require_standard=False)
    for tx in txs:
        ok, err = src_mp.add_transaction(tx, height=100)
        assert ok, err

    path = str(tmp_path / "mempool.dat")
    assert src_mp.dump_to_file(path, use_xor=False) == 6

    # Part A: cancel immediately -> returns 0 and leaves mempool.dat on disk.
    cancel_ev = threading.Event()
    cancel_ev.set()
    mp_cancel = Mempool(_SimpleValidator(db), require_standard=False)
    loaded_cancel = mp_cancel.load_from_file(path, 100, cancel_event=cancel_ev)
    assert loaded_cancel == 0
    assert os.path.exists(path), "cancelled load_from_file deleted mempool.dat"

    # Part B: spend tx #3's UTXO before loading and advance height dynamically.
    spent_inp = txs[2].inputs[0]
    utxos.pop((spent_inp.prev_txid, spent_inp.prev_vout))
    current_h = [101]
    mp_live = Mempool(_SimpleValidator(db), require_standard=False)
    loaded = mp_live.load_from_file(
        path,
        100,
        cancel_event=threading.Event(),
        height_provider=lambda: current_h[0],
        yield_every=2,
        yield_sleep=0.0,
    )
    assert loaded == 5
    assert txs[2].get_txid() not in mp_live.transactions
    for i, tx in enumerate(txs):
        if i != 2:
            entry = mp_live.transactions[tx.get_txid()]
            assert entry.height_added == 101


# =========================================================================
# 1b(a): SUB-5 S TIP-BLOCK RELAY, PEER PREFERENCE, HEDGE & MEMPOOL REMOVAL
# =========================================================================


@pytest.mark.asyncio
async def test_at_tip_hedge_fires_within_1_5s_and_prefers_outbound_hb_peer(monkeypatch):
    """At tip, a slow primary announcer must hedge within <= 1.5 s, preferring
    an outbound/HB compact-block announcer over an inbound announcer, and
    staying capped to ONE hedge request."""
    assert 1.0 <= TIP_HEDGE_DELAY <= 1.5, (
        f"TIP_HEDGE_DELAY={TIP_HEDGE_DELAY}s must be within 1.0..1.5 s"
    )

    bs = _tip_sync(monkeypatch)
    bs._w95_block_mb_ema = 1.5

    peer_in_slow = _ready_peer("198.51.100.1", port=43656, inbound=True, latency=0.25)
    peer_in_other = _ready_peer("198.51.100.2", port=43657, inbound=True, latency=0.10)
    peer_out_hb = _ready_peer("203.0.113.10", port=8333, inbound=False, latency=0.05)

    for p in (peer_in_slow, peer_in_other, peer_out_hb):
        p.update_synced_headers(1)

    out_addr = f"{peer_out_hb.host}:{peer_out_hb.port}"
    bs.peer_manager.cmpct_peers = {out_addr}
    bs.peer_manager._hb_compact_peers = [out_addr]
    # Deliberately place the inbound peer BEFORE the outbound peer in the list.
    bs.peer_manager.get_all_ready_peers.return_value = [
        peer_in_slow,
        peer_in_other,
        peer_out_hb,
    ]

    bs._validated_headers = [(BLOCK_ONE_HASH, _block_one_header())]
    bs.requested_blocks[BLOCK_ONE_HASH] = time.time() - 1.5
    bs._block_request_peer[BLOCK_ONE_HASH] = peer_in_slow

    await bs._handle_timeouts()
    await bs._handle_timeouts()  # Second tick must NOT fan out.

    out_items = _block_getdata_items(peer_out_hb)
    assert any(h == BLOCK_ONE_HASH for _, h in out_items), (
        "at-tip hedge did not fire at 1.5 s or failed to prefer outbound HB peer"
    )
    assert _block_getdata_items(peer_in_other) == [], (
        "at-tip hedge fanned out to a second peer or picked inbound over outbound"
    )


@pytest.mark.asyncio
async def test_at_tip_primary_request_prefers_outbound_and_uses_cmpctblock(monkeypatch):
    """At tip, _request_next_blocks must prefer an outbound compact-block
    announcer over an inbound announcer and issue INV_TYPE_COMPACT_BLOCK (4)
    when mempool is non-empty (falling back to MSG_WITNESS_BLOCK after a
    compact reconstruction failure)."""
    bs = _tip_sync(monkeypatch)
    # Give BlockSync a non-empty mempool and wired compact-block handler.
    mp = Mempool(MagicMock(), require_standard=False)
    seed_tx = _make_mempool_tx(1, segwit=False)
    mp.transactions[seed_tx.get_txid()] = MempoolEntry(
        tx=seed_tx, fee=500, fee_rate=2.5, size=200, time_added=0.0, height_added=0
    )
    bs.mempool = mp
    bs.peer_manager._on_compact_block = bs.accept_compact_block

    peer_in = _ready_peer("198.51.100.20", port=50001, inbound=True, score=100)
    peer_out = _ready_peer("203.0.113.20", port=8333, inbound=False, score=100)
    peer_in.update_synced_headers(1)
    peer_out.update_synced_headers(1)

    out_addr = f"{peer_out.host}:{peer_out.port}"
    bs.peer_manager.cmpct_peers = {out_addr}
    bs.peer_manager._hb_compact_peers = [out_addr]
    bs.peer_manager.get_all_ready_peers.return_value = [peer_in, peer_out]

    bs._validated_headers = [(BLOCK_ONE_HASH, _block_one_header())]
    await bs._request_next_blocks()

    out_items = _block_getdata_items(peer_out)
    assert out_items == [(INV_TYPE_COMPACT_BLOCK, BLOCK_ONE_HASH)], (
        f"Expected outbound peer to receive INV_TYPE_COMPACT_BLOCK, got {out_items}"
    )
    assert _block_getdata_items(peer_in) == [], (
        "Inbound peer was selected ahead of outbound compact-block peer"
    )

    # After a compact-block validation failure, re-request must use MSG_WITNESS_BLOCK.
    peer_out.send_message.reset_mock()
    bs._abandon_block_request(BLOCK_ONE_HASH)
    bs._compact_failed_hashes.add(BLOCK_ONE_HASH)
    bs._h1_last_issue.pop(BLOCK_ONE_HASH, None)
    await bs._request_next_blocks()

    retry_items = _block_getdata_items(peer_out)
    assert retry_items == [(MSG_WITNESS_BLOCK, BLOCK_ONE_HASH)], (
        f"Expected MSG_WITNESS_BLOCK fallback after compact failure, got {retry_items}"
    )


@pytest.mark.asyncio
async def test_idle_at_tip_does_not_spam_getheaders(monkeypatch):
    """When synced at tip and _header_sync_peer is no longer ahead of us,
    sync_loop must release _header_sync_peer instead of sending getheaders
    every IDLE_SYNC_LOOP_SLEEP tick."""
    bs = _tip_sync(monkeypatch)
    bs.db.get_best_block.return_value = (GENESIS_LE, 100)
    bs.db.get_block_hash_by_height.return_value = GENESIS_LE
    bs._backfill_done = True
    bs._index_fill_off = True

    peer = _ready_peer("203.0.113.30", port=8333, inbound=False)
    peer.start_height = 100
    peer.best_known_height = 100
    bs.peer_manager.get_all_ready_peers.return_value = [peer]
    bs._header_sync_peer = peer
    bs._header_sync_time = time.time()
    bs._initial_getheaders_sent.add(peer)

    # Run a single iteration of sync_loop then stop.
    async def _stop_after_one_tick():
        bs.running = False

    monkeypatch.setattr(bs, "_handle_timeouts", _stop_after_one_tick)
    monkeypatch.setattr(bs, "_drain_block_buffer", AsyncMock(return_value=0))
    monkeypatch.setattr(bs, "_sweep_ibd_block_buffer", AsyncMock())
    monkeypatch.setattr(bs, "_request_next_blocks", AsyncMock())
    monkeypatch.setattr(bs, "_recheck_forks", AsyncMock())

    bs.running = True
    await bs.sync_loop()

    getheaders_calls = [
        call for call in peer.send_message.await_args_list
        if call.args[0].command == "getheaders"
    ]
    assert getheaders_calls == [], (
        f"Idle sync_loop spammed {len(getheaders_calls)} getheaders to caught-up peer"
    )
    assert bs._header_sync_peer is None


def test_remove_block_transactions_4k_of_50k_under_half_second():
    """Removing a 4,000-tx block from a 50,000-tx mempool (including top-fee
    SegWit txs and a conflicting double-spend + descendant) must finish in
    < 0.5 s and preserve by_fee_rate ordering."""
    mp = Mempool(MagicMock(), max_size=300 * 1024 * 1024)
    n_pool = 50_000
    n_blk = 4_000

    confirmed_txs: list[Transaction] = []
    for i in range(n_pool):
        txid = (i + 1).to_bytes(32, "little")
        prev = (i + 1_000_000).to_bytes(32, "little")
        tx = Transaction(
            txid=txid,
            version=2,
            locktime=0,
            inputs=[
                TxIn(
                    prev_txid=prev,
                    prev_vout=0,
                    script_sig=b"",
                    sequence=0xFFFFFFFD,
                    witness=[b"\x30" + b"\x22" * 71, b"\x02" + b"\x33" * 32],
                )
            ],
            outputs=[TxOut(value=1000, script_pubkey=b"\x00\x14" + b"\x51" * 20)],
            has_witness=True,
        )
        entry = MempoolEntry(
            tx=tx,
            fee=1000 + i,
            fee_rate=(1000 + i) / 200.0,
            size=200,
            time_added=0.0,
            height_added=100,
        )
        mp.transactions[txid] = entry
        mp.by_fee_rate.append(txid)
        mp.spent_outputs.add((prev, 0))
        mp.spender_by_outpoint[(prev, 0)] = txid
        wtxid = txid[::-1]  # distinct synthetic wtxid
        mp.wtxid_to_txid[wtxid] = txid
        if hasattr(entry, "wtxid"):
            entry.wtxid = wtxid
        mp._cluster_manager.add_transaction(txid)
        if i >= n_pool - n_blk:
            confirmed_txs.append(tx)

    # Add a conflicting mempool tx + child spending the same outpoint as a new
    # block-only tx so we also verify indexed conflict + descendant removal.
    conflict_prev = (9_999_999).to_bytes(32, "little")
    conflict_txid = (9_000_001).to_bytes(32, "little")
    child_txid = (9_000_002).to_bytes(32, "little")
    conflict_tx = Transaction(
        txid=conflict_txid,
        version=2,
        locktime=0,
        inputs=[TxIn(prev_txid=conflict_prev, prev_vout=0, script_sig=b"", sequence=0xFFFFFFFD, witness=[])],
        outputs=[TxOut(value=900, script_pubkey=b"\x51")],
        has_witness=False,
    )
    child_tx = Transaction(
        txid=child_txid,
        version=2,
        locktime=0,
        inputs=[TxIn(prev_txid=conflict_txid, prev_vout=0, script_sig=b"", sequence=0xFFFFFFFD, witness=[])],
        outputs=[TxOut(value=800, script_pubkey=b"\x51")],
        has_witness=False,
    )
    mp.transactions[conflict_txid] = MempoolEntry(
        tx=conflict_tx, fee=100, fee_rate=0.5, size=200, time_added=0.0, height_added=100,
        children={child_txid},
    )
    mp.transactions[child_txid] = MempoolEntry(
        tx=child_tx, fee=100, fee_rate=0.5, size=200, time_added=0.0, height_added=100,
        parents={conflict_txid},
    )
    mp.spent_outputs.add((conflict_prev, 0))
    mp.spender_by_outpoint[(conflict_prev, 0)] = conflict_txid
    mp.spent_outputs.add((conflict_txid, 0))
    mp.spender_by_outpoint[(conflict_txid, 0)] = child_txid
    mp._cluster_manager.add_transaction(conflict_txid)
    mp._cluster_manager.add_transaction(child_txid)

    block_winner = Transaction(
        txid=(9_000_003).to_bytes(32, "little"),
        version=2,
        locktime=0,
        inputs=[TxIn(prev_txid=conflict_prev, prev_vout=0, script_sig=b"", sequence=0xFFFFFFFD, witness=[])],
        outputs=[TxOut(value=950, script_pubkey=b"\x51")],
        has_witness=False,
    )

    cb = Transaction(
        txid=b"\xff" * 32,
        version=2,
        locktime=0,
        inputs=[
            TxIn(
                prev_txid=b"\x00" * 32,
                prev_vout=0xFFFFFFFF,
                script_sig=b"\x01\x01",
                sequence=0xFFFFFFFF,
                witness=[],
            )
        ],
        outputs=[TxOut(value=50_0000_0000, script_pubkey=b"\x51")],
        has_witness=False,
    )
    blk = Block(
        version=2,
        prev_blockhash=b"\x00" * 32,
        merkle_root=b"\x00" * 32,
        timestamp=0,
        bits=0,
        nonce=0,
        transactions=[cb, block_winner] + confirmed_txs,
    )

    t0 = time.perf_counter()
    mp.remove_block_transactions(blk)
    elapsed = time.perf_counter() - t0

    assert elapsed < 0.5, (
        f"remove_block_transactions(4k of 50k) took {elapsed:.3f}s (limit < 0.5 s)"
    )
    assert len(mp.transactions) == n_pool - n_blk
    assert conflict_txid not in mp.transactions
    assert child_txid not in mp.transactions
    # Reading by_fee_rate must still return all surviving txids sorted lowest->highest.
    sorted_ids = mp.by_fee_rate
    assert len(sorted_ids) == n_pool - n_blk
    assert mp.transactions[sorted_ids[0]].fee_rate <= mp.transactions[sorted_ids[-1]].fee_rate


def test_validate_block_single_utxo_batch_preserves_consensus():
    """validate_block() must batch block input UTXO lookups (avoiding per-input
    get_utxo in _validate_block_limits and per-tx get_utxo_batch in
    validate_transaction) while preserving consensus acceptance of intra-block
    spends and rejection of in-block double-spends and missing inputs."""
    from ouroboros.check_block import compute_merkle_root

    prev_blk = _StubBlk(0x207FFFFF, 1_700_000_000, height=1)
    prev_hash = b"\x11" * 32

    utxo_prev = b"\x22" * 32
    utxos = {
        (utxo_prev, 0): {
            "txid": utxo_prev,
            "vout": 0,
            "value": 50_000,
            "script_pubkey": b"\x51",  # OP_TRUE
            "height": 1,
            "is_coinbase": False,
        }
    }

    class _CountingDB:
        def __init__(self):
            self.get_utxo_calls = 0
            self.batch_calls = 0

        def get_block(self, h):
            return prev_blk if h == prev_hash else None

        def get_block_header(self, h):
            return prev_blk if h == prev_hash else None

        def get_best_block(self):
            return (prev_hash, 1)

        def get_median_time_past(self, _h):
            return 1_700_000_000

        def get_block_hash_by_height(self, _h):
            return None

        def get_utxo(self, txid, vout):
            self.get_utxo_calls += 1
            return utxos.get((txid, vout))

        def get_utxo_batch(self, outpoints):
            self.batch_calls += 1
            return [utxos.get(op) for op in outpoints]

    def _build_block(txs: list[Transaction]) -> Block:
        for t in txs:
            t.txid = hashlib.sha256(hashlib.sha256(t.serialize()).digest()).digest()
        mr, _ = compute_merkle_root([t.txid for t in txs])
        blk = Block(
            version=0x20000000,
            prev_blockhash=prev_hash,
            merkle_root=mr,
            timestamp=1_700_000_600,
            bits=0x207FFFFF,
            nonce=0,
            transactions=txs,
            hash=b"\x00" * 32,
        )
        blk.hash = hashlib.sha256(hashlib.sha256(blk.serialize()[:80]).digest()).digest()
        return blk

    cb = Transaction(
        txid=b"",
        version=2,
        locktime=0,
        inputs=[
            TxIn(
                prev_txid=b"\x00" * 32,
                prev_vout=0xFFFFFFFF,
                script_sig=b"\x52\x00",
                sequence=0xFFFFFFFF,
                witness=[],
            )
        ],
        outputs=[TxOut(value=50_0000_0000, script_pubkey=b"\x51")],
        has_witness=False,
    )
    parent = Transaction(
        txid=b"",
        version=2,
        locktime=0,
        inputs=[
            TxIn(
                prev_txid=utxo_prev,
                prev_vout=0,
                script_sig=b"",
                sequence=0xFFFFFFFF,
                witness=[],
            )
        ],
        outputs=[
            TxOut(value=40_000, script_pubkey=b"\x51"),
            TxOut(value=0, script_pubkey=b"\x6a\x02hi"),  # OP_RETURN (unspendable)
        ],
        has_witness=False,
    )
    parent.txid = hashlib.sha256(hashlib.sha256(parent.serialize()).digest()).digest()

    child = Transaction(
        txid=b"",
        version=2,
        locktime=0,
        inputs=[
            TxIn(
                prev_txid=parent.txid,
                prev_vout=0,
                script_sig=b"",
                sequence=0xFFFFFFFF,
                witness=[],
            )
        ],
        outputs=[TxOut(value=30_000, script_pubkey=b"\x51")],
        has_witness=False,
    )

    # 1) Valid block with intra-block parent -> child spend: must pass with 1 batch call
    #    and 0 per-input get_utxo calls from _validate_block_limits/validate_transaction.
    db = _CountingDB()
    bv = BlockValidator(db, network="regtest")
    ok, err = bv.validate_block(
        _build_block([cb, parent, child]),
        known_height=2,
        skip_pow=True,
        assumed_valid=True,
    )
    assert ok, f"Valid intra-block spend rejected: {err}"
    assert db.batch_calls == 1, f"Expected 1 block-level get_utxo_batch call, got {db.batch_calls}"
    # BIP30 still probes outputs on regtest (BIP34Hash==0), so check only that
    # _validate_block_limits + validate_transaction did NOT call get_utxo for inputs.
    assert db.get_utxo_calls <= sum(len(t.outputs) for t in (cb, parent, child)), (
        f"Unexpected per-input get_utxo calls: {db.get_utxo_calls}"
    )

    # 2) In-block double-spend of utxo_prev: must still be rejected.
    dbl = Transaction(
        txid=b"",
        version=2,
        locktime=1,
        inputs=[
            TxIn(
                prev_txid=utxo_prev,
                prev_vout=0,
                script_sig=b"",
                sequence=0xFFFFFFFF,
                witness=[],
            )
        ],
        outputs=[TxOut(value=40_000, script_pubkey=b"\x51")],
        has_witness=False,
    )
    db2 = _CountingDB()
    bv2 = BlockValidator(db2, network="regtest")
    ok2, err2 = bv2.validate_block(
        _build_block([cb, parent, dbl]),
        known_height=2,
        skip_pow=True,
        assumed_valid=True,
    )
    assert not ok2 and "bad-txns-inputs-missingorspent" in err2

    # 3) Spending an OP_RETURN output created earlier in the block: must still be rejected.
    spend_opret = Transaction(
        txid=b"",
        version=2,
        locktime=2,
        inputs=[
            TxIn(
                prev_txid=parent.txid,
                prev_vout=1,
                script_sig=b"",
                sequence=0xFFFFFFFF,
                witness=[],
            )
        ],
        outputs=[TxOut(value=0, script_pubkey=b"\x51")],
        has_witness=False,
    )
    db3 = _CountingDB()
    bv3 = BlockValidator(db3, network="regtest")
    ok3, err3 = bv3.validate_block(
        _build_block([cb, parent, spend_opret]),
        known_height=2,
        skip_pow=True,
        assumed_valid=True,
    )
    assert not ok3 and "Input not found" in err3


@pytest.mark.asyncio
async def test_concurrent_mempool_reads_safe_during_background_load(tmp_path):
    """Concurrent RPC/mempool reads (get_mempool_info, by_fee_rate,
    get_all_transactions, rpc_getmempoolinfo, rpc_getrawmempool) must never
    raise RuntimeError/KeyError while background load_from_file mutates the
    mempool on a worker thread."""
    from ouroboros.rpc import RPCServer

    utxos: dict[tuple[bytes, int], dict] = {}
    txs: list[Transaction] = []
    for i in range(120):
        tx = _make_mempool_tx(i + 1, segwit=False)
        txs.append(tx)
        inp = tx.inputs[0]
        utxos[(inp.prev_txid, inp.prev_vout)] = {
            "txid": inp.prev_txid,
            "vout": inp.prev_vout,
            "value": 50_000 + i,
            "script_pubkey": b"\x51",
            "height": 1,
            "is_coinbase": False,
        }

    db = _StubUtxoDB(utxos)
    src_mp = Mempool(_SimpleValidator(db), require_standard=False)
    for tx in txs:
        ok, err = src_mp.add_transaction(tx, height=100)
        assert ok, err

    path = str(tmp_path / "mempool.dat")
    assert src_mp.dump_to_file(path, use_xor=False) == len(txs)

    mp = Mempool(_SimpleValidator(db), require_standard=False)
    assert hasattr(mp, "set_loaded"), "Mempool missing set_loaded() for async load state"
    mp.set_loaded(False)
    stub_node = MagicMock()
    stub_node.mempool = mp
    stub_node.db = db
    rpc = RPCServer.__new__(RPCServer)
    rpc.node = stub_node

    load_task = asyncio.create_task(
        asyncio.to_thread(
            mp.load_from_file,
            path,
            100,
            cancel_event=threading.Event(),
            yield_every=5,
            yield_sleep=0.0005,
        )
    )

    reads = 0
    while not load_task.done():
        info = await rpc.rpc_getmempoolinfo()
        assert info["size"] >= 0
        raw_ids = await rpc.rpc_getrawmempool(verbose=False)
        assert isinstance(raw_ids, list)
        _ = mp.get_mempool_info()
        _ = mp.get_all_transactions()
        _ = list(mp.by_fee_rate)
        reads += 1
        await asyncio.sleep(0.002)

    loaded = await load_task
    assert loaded == len(txs)
    assert reads >= 1
    assert len(mp.by_fee_rate) == len(txs)
    # Verbose getrawmempool / _format_mempool_entry must also succeed cleanly.
    verbose = await rpc.rpc_getrawmempool(verbose=True)
    assert len(verbose) == len(txs)


@pytest.mark.asyncio
async def test_stop_racing_load_completion_never_loses_mempool_dat(tmp_path):
    """If stop() fires right after background load_from_file finishes consuming
    and unlinking mempool.dat (before _bg_mempool_load resumes on the event
    loop), _stop_impl must still dump the loaded mempool so mempool.dat is
    never lost."""
    utxos: dict[tuple[bytes, int], dict] = {}
    tx = _make_mempool_tx(42, segwit=False)
    inp = tx.inputs[0]
    utxos[(inp.prev_txid, inp.prev_vout)] = {
        "txid": inp.prev_txid,
        "vout": inp.prev_vout,
        "value": 50_000,
        "script_pubkey": b"\x51",
        "height": 1,
        "is_coinbase": False,
    }
    db = _StubUtxoDB(utxos)
    src_mp = Mempool(_SimpleValidator(db), require_standard=False)
    ok, err = src_mp.add_transaction(tx, height=100)
    assert ok, err

    mempool_path = tmp_path / "mempool.dat"
    assert src_mp.dump_to_file(str(mempool_path), use_xor=False) == 1

    unlinked = threading.Event()
    allow_return = threading.Event()
    rpc_started = asyncio.Event()
    orig_load = Mempool.load_from_file

    def _race_load(self, filepath, height, **kwargs):
        # Run real load_from_file to completion (which unlinks mempool.dat),
        # then pause right before returning so stop() sets self.running=False
        # and cancel_ev.set() before _bg_mempool_load resumes.
        self.require_standard = False
        n = orig_load(self, filepath, height, **kwargs)
        unlinked.set()
        allow_return.wait(timeout=2.0)
        return n

    fake_db = MagicMock()
    fake_db.get_best_block.return_value = (GENESIS_LE, 100)
    fake_db.get_block.return_value = _StubBlk(0x1D00FFFF, int(time.time()), height=100)
    fake_db.get_block_by_height.return_value = _StubBlk(0x1D00FFFF, int(time.time()), height=100)
    fake_db.get_utxo.side_effect = db.get_utxo
    fake_db.get_utxo_batch.side_effect = db.get_utxo_batch

    fake_pm = MagicMock()
    fake_pm.get_all_ready_peers.return_value = []
    fake_pm.start = AsyncMock()
    fake_pm.stop = AsyncMock()

    fake_bs = MagicMock()
    fake_bs.start = AsyncMock()
    fake_bs.stop = AsyncMock()

    fake_rpc = MagicMock()

    async def _rpc_start():
        rpc_started.set()
        await asyncio.sleep(60)

    fake_rpc.start = AsyncMock(side_effect=_rpc_start)

    node = BitcoinNode(
        data_dir=str(tmp_path),
        network="regtest",
        config={
            "datadir": str(tmp_path),
            "network": "regtest",
            "listen": False,
            "dnsseed": False,
            "metrics_port": 0,
        },
    )

    with (
        patch("ouroboros.node.BlockchainDatabase", return_value=fake_db),
        patch("ouroboros.node.TransactionValidator", return_value=_SimpleValidator(db)),
        patch("ouroboros.node.PeerManager", return_value=fake_pm),
        patch("ouroboros.node.BlockSync", return_value=fake_bs),
        patch("ouroboros.node.RPCServer", return_value=fake_rpc),
        patch.object(Mempool, "load_from_file", _race_load),
        patch.object(BitcoinNode, "_main_loop", new_callable=AsyncMock) as mock_loop,
        patch.dict(os.environ, {"OUROBOROS_LOOP_WATCHDOG": "0"}),
    ):
        stop_main = asyncio.Event()

        async def _hold_main():
            await stop_main.wait()

        mock_loop.side_effect = _hold_main

        start_task = asyncio.create_task(node.start(rpc_port=18443, p2p_port=18444))
        try:
            await asyncio.wait_for(rpc_started.wait(), timeout=1.0)
            for _ in range(100):
                if unlinked.is_set():
                    break
                await asyncio.sleep(0.01)
            assert unlinked.is_set(), "loader did not finish consuming mempool.dat"
            assert not mempool_path.exists(), "expected loader to have unlinked mempool.dat"
            assert tx.get_txid() in node.mempool.transactions

            # Trigger stop() right in the window after unlink and before return.
            stop_main.set()
            stop_task = asyncio.create_task(node.stop())
            await asyncio.sleep(0.02)
            allow_return.set()
            await asyncio.wait_for(stop_task, timeout=2.0)
            await asyncio.wait_for(start_task, timeout=2.0)
        finally:
            allow_return.set()

    # Shutdown MUST have re-dumped the loaded mempool instead of losing it.
    assert mempool_path.exists(), (
        "mempool.dat was permanently lost when stop() raced load completion"
    )
    verify_mp = Mempool(_SimpleValidator(db), require_standard=False)
    assert verify_mp.load_from_file(str(mempool_path), height=100) == 1
    assert tx.get_txid() in verify_mp.transactions


@pytest.mark.asyncio
async def test_drop_unbound_compact_body_falls_back_to_witness_block(monkeypatch):
    """If a compact-reconstructed block is dropped via _drop_unbound_body
    (merkle/coinbase mismatch before validate_block), it must be recorded in
    _compact_failed_hashes so the retry requests MSG_WITNESS_BLOCK instead of
    looping on INV_TYPE_COMPACT_BLOCK."""
    bs = _tip_sync(monkeypatch)
    mp = Mempool(MagicMock(), require_standard=False)
    seed_tx = _make_mempool_tx(1, segwit=False)
    mp.transactions[seed_tx.get_txid()] = MempoolEntry(
        tx=seed_tx, fee=500, fee_rate=2.5, size=200, time_added=0.0, height_added=0
    )
    bs.mempool = mp
    bs.peer_manager._on_compact_block = bs.accept_compact_block

    peer_out = _ready_peer("203.0.113.45", port=8333, inbound=False, score=100)
    peer_out.update_synced_headers(1)
    out_addr = f"{peer_out.host}:{peer_out.port}"
    bs.peer_manager.cmpct_peers = {out_addr}
    bs.peer_manager._hb_compact_peers = [out_addr]
    bs.peer_manager.get_all_ready_peers.return_value = [peer_out]
    bs._validated_headers = [(BLOCK_ONE_HASH, _block_one_header())]

    # Mark the block as coming from compact-block reconstruction and drop it
    # via the pre-validation unbound-body path.
    bs._compact_origin_hashes.add(BLOCK_ONE_HASH)
    bs._drop_unbound_body(BLOCK_ONE_HASH, "bad-txnmrklroot")

    assert BLOCK_ONE_HASH not in bs._compact_origin_hashes
    assert hasattr(bs, "_compact_failed_hashes"), "BlockSync missing _compact_failed_hashes"
    assert BLOCK_ONE_HASH in bs._compact_failed_hashes

    # Re-requesting the frontier must now use MSG_WITNESS_BLOCK, not compact.
    await bs._request_next_blocks()
    items = _block_getdata_items(peer_out)
    assert items == [(MSG_WITNESS_BLOCK, BLOCK_ONE_HASH)], (
        f"Expected MSG_WITNESS_BLOCK after _drop_unbound_body on compact block, got {items}"
    )


@pytest.mark.asyncio
async def test_savemempool_rejected_while_loading_and_dump_threadsafe(tmp_path):
    """rpc_savemempool/rpc_dumpmempool must refuse while mempool.is_loaded() is
    False (preserving existing mempool.dat), and dump_to_file() must snapshot
    under _lock so concurrent inserts cannot raise RuntimeError or corrupt
    tx_count."""
    from ouroboros.rpc import RPC_MISC_ERROR, RpcError, RPCServer

    utxos: dict[tuple[bytes, int], dict] = {}
    txs: list[Transaction] = []
    for i in range(100):
        tx = _make_mempool_tx(i + 500, segwit=False)
        txs.append(tx)
        inp = tx.inputs[0]
        utxos[(inp.prev_txid, inp.prev_vout)] = {
            "txid": inp.prev_txid,
            "vout": inp.prev_vout,
            "value": 50_000 + i,
            "script_pubkey": b"\x51",
            "height": 1,
            "is_coinbase": False,
        }

    db = _StubUtxoDB(utxos)
    src_mp = Mempool(_SimpleValidator(db), require_standard=False)
    for tx in txs:
        ok, err = src_mp.add_transaction(tx, height=100)
        assert ok, err

    existing_path = tmp_path / "mempool.dat"
    assert src_mp.dump_to_file(str(existing_path), use_xor=False) == len(txs)
    original_bytes = existing_path.read_bytes()

    # Part A: rpc_savemempool / rpc_dumpmempool refused while is_loaded() is False.
    mp = Mempool(_SimpleValidator(db), require_standard=False)
    assert hasattr(mp, "set_loaded"), "Mempool missing set_loaded()"
    mp.set_loaded(False)
    stub_node = MagicMock()
    stub_node.data_dir = str(tmp_path)
    stub_node.mempool = mp
    stub_node.db = db
    rpc = RPCServer.__new__(RPCServer)
    rpc.node = stub_node

    with pytest.raises(RpcError) as exc_info:
        await rpc.rpc_savemempool()
    assert exc_info.value.code == RPC_MISC_ERROR
    assert "not loaded" in exc_info.value.message.lower()
    assert existing_path.read_bytes() == original_bytes

    # Part B: dump_to_file() running concurrently with background load_from_file()
    # must never raise RuntimeError and must always write a consistent dump.
    alt_dump = tmp_path / "snapshot.dat"
    load_task = asyncio.create_task(
        asyncio.to_thread(
            mp.load_from_file,
            str(existing_path),
            100,
            cancel_event=threading.Event(),
            yield_every=4,
            yield_sleep=0.001,
        )
    )
    dumps = 0
    while not load_task.done():
        written = mp.dump_to_file(str(alt_dump), use_xor=False)
        if written > 0:
            check_mp = Mempool(_SimpleValidator(db), require_standard=False)
            reloaded = check_mp.load_from_file(str(alt_dump), height=100)
            assert reloaded == written, (
                f"Inconsistent dump_to_file header/body: wrote {written}, reloaded {reloaded}"
            )
            dumps += 1
        await asyncio.sleep(0.002)
    assert await load_task == len(txs)
    assert dumps >= 1


