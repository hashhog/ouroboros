"""Regression tests for BLOCK_FAILED_VALID / BLOCK_FAILED_CHILD handling.

Covers item ``fix-ouroboros-failed-block-rerequested-and-connected``
(2026-11-26 perf run incident at mainnet height 91,842):

1. When ``_invalid_block_found`` marks a block failed with >10,000 queued
   header descendants (50,158 in the live run), the root and its descendants
   must NOT self-evict from ``_failed_blocks``, must be refused as
   ``duplicate-invalid`` on subsequent ``headers`` batches, must never be
   re-requested via ``getdata``, and must never be connected if redelivered.
2. Every block-request path (H1 frontier priority, window HEAD/TAIL passes,
   download timeouts, header-stall-guard forced getdata, ``inv`` direct-fetch,
   fork-bridge download, and compact-block ``getdata`` fallbacks) must skip
   hashes where ``is_block_failed`` is true (for the block or its parent) and
   drop any stale in-flight tracking for failed blocks.
3. Every block-receive and connect path (``handle_block``, IBD buffer drain
   including mid-validation races, orphan connect, ``_complete_fork_bridge``,
   and ``_handle_reorg``) must refuse hashes in ``_failed_blocks`` or
   ``_rpc_invalidated`` (``duplicate-invalid``) as well as blocks building on a
   failed parent (``bad-prevblk``).
4. ``reconsider_from_rpc`` (``reconsiderblock``) after a >10,000-descendant
   cascade or after any ``bad-prevblk`` gate clears every failed descendant so
   valid blocks are never permanently wedged as ``duplicate-invalid``.
"""

from __future__ import annotations

import hashlib
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from ouroboros.block_sync import (
    FRONTIER_REQUEST_INTERVAL,
    INV_TYPE_BLOCK,
    BlockSync,
)
from ouroboros.compact_blocks import (
    BlockTransactions,
    CompactBlock,
    PrefilledTransaction,
)
from ouroboros.database import Transaction, TxIn, TxOut
from ouroboros.p2p import (
    MAX_CMPCT_IN_FLIGHT_PER_PEER,
    PARTIAL_CMPCT_TTL,
    PeerManager,
)
from ouroboros.p2p_messages import (
    NODE_NETWORK,
    NODE_WITNESS,
    BlockHeader,
    GetDataMessage,
    HeadersMessage,
    InvMessage,
    NetworkMessage,
)
from ouroboros.peer import Peer

REGTEST_BITS = 0x207FFFFF


def _dsha256(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def _mine_regtest_header(
    prev_hash: bytes, timestamp: int = 1_700_000_000, start_nonce: int = 0
) -> tuple[BlockHeader, bytes, bytes]:
    """Build an 80-byte header meeting regtest PoW (target ~ 0x7fffff << 232)."""
    merkle = hashlib.sha256(prev_hash + timestamp.to_bytes(4, "little")).digest()
    target = 0x7FFFFF << (8 * (0x20 - 3))
    nonce = start_nonce
    while True:
        hdr = BlockHeader(
            version=0x20000000,
            prev_blockhash=prev_hash,
            merkle_root=merkle,
            timestamp=timestamp,
            bits=REGTEST_BITS,
            nonce=nonce,
        )
        raw = hdr.serialize()
        bh = _dsha256(raw)
        if int.from_bytes(bh, "little") <= target:
            # Minimal valid-shaped wire payload: 80-byte header + 0 tx varint.
            return hdr, bh, raw + b"\x00"
        nonce += 1


def _dummy_coinbase_tx(tag: int = 1) -> Transaction:
    tx = Transaction(
        txid=bytes(32),
        version=2,
        locktime=0,
        inputs=[
            TxIn(
                prev_txid=bytes(32),
                prev_vout=0xFFFFFFFF,
                script_sig=b"\x02" + tag.to_bytes(2, "little"),
                sequence=0xFFFFFFFF,
            )
        ],
        outputs=[TxOut(value=5_000_000_000, script_pubkey=b"\x51")],
    )
    raw = tx.serialize()
    tx.txid = _dsha256(raw)
    return tx


def _synthetic_chain_hashes(
    tip_hash: bytes, count: int
) -> list[tuple[bytes, MagicMock]]:
    """Fast synthetic header tuples ``(block_hash, header_mock)`` for 15k+ queues."""
    out: list[tuple[bytes, MagicMock]] = []
    prev = tip_hash
    for i in range(count):
        bh = hashlib.sha256(f"chain-slot-{i}".encode()).digest()
        hdr = MagicMock()
        hdr.prev_blockhash = prev
        hdr.bits = REGTEST_BITS
        hdr.timestamp = 1_700_000_000 + i
        out.append((bh, hdr))
        prev = bh
    return out


def _make_block_sync(tip_hash: bytes, tip_height: int = 100) -> BlockSync:
    db = MagicMock()
    db.get_best_block.return_value = (tip_hash, tip_height)
    db.get_block_hash_by_height.return_value = None
    db.find_height_of_hash.return_value = None
    db.has_block_hash.return_value = False
    db.has_block_data.return_value = False
    db.get_block_bytes.return_value = None
    db.get_chainwork_by_height.return_value = 1
    pm = MagicMock()
    pm.network = "regtest"
    pm.misbehaving = MagicMock(return_value=True)
    bs = BlockSync(db=db, validator=MagicMock(), peer_manager=pm)
    bs._prebase_headers_complete = True
    return bs


def _make_ready_peer(
    host: str = "127.0.0.1", port: int = 8333, score: int = 100
) -> MagicMock:
    peer = MagicMock(spec=Peer)
    peer.host = host
    peer.port = port
    peer.inbound = False
    peer.score = score
    peer.is_connected.return_value = True
    peer.services = NODE_NETWORK | NODE_WITNESS
    peer.start_height = 0
    peer.best_known_height = 0
    peer.send_message = AsyncMock()
    peer.adjust_score = MagicMock()
    handlers: dict[str, object] = {}

    def _reg(cmd: str, fn):
        handlers[cmd] = fn

    peer.register_handler = MagicMock(side_effect=_reg)
    peer.message_handlers = handlers
    return peer


def _getdata_hashes(peer: MagicMock) -> list[bytes]:
    hashes: list[bytes] = []
    for call in peer.send_message.await_args_list:
        netmsg = call.args[0]
        if getattr(netmsg, "command", None) == "getdata":
            gd = GetDataMessage.from_payload(netmsg.payload)
            hashes.extend(bh for _inv_type, bh in gd.inventory)
    return hashes


def _sent_commands(peer: MagicMock) -> list[str]:
    return [
        getattr(call.args[0], "command", "")
        for call in peer.send_message.await_args_list
    ]


@pytest.mark.asyncio
async def test_invalid_block_found_with_many_descendants_not_rerequested_or_connected(
    monkeypatch,
):
    """Exact reproduction of the 2026-11-26 height-91842 incident:
    marking a block failed with >10,000 queued header descendants must NOT
    evict the failed root, re-admit its header, re-request it via H1 frontier,
    or connect it on redelivery when the other validator would accept."""
    monkeypatch.setenv("OUROBOROS_DISABLE_RUST_VALIDATE", "1")

    tip_hash = hashlib.sha256(b"tip-91841").digest()
    bs = _make_block_sync(tip_hash, tip_height=100)
    peer = _make_ready_peer("127.0.0.1", score=90)
    bs.peer_manager.get_all_ready_peers.return_value = [peer]

    # Mine 8 real regtest headers above tip, followed by 50,151 synthetic
    # descendants (matching the exact 50,158 descendant count from height 91,842,
    # far exceeding _perm_rejected_max == 10,000).
    real_headers: list[BlockHeader] = []
    real_hashes: list[bytes] = []
    real_payloads: list[bytes] = []
    prev = tip_hash
    for i in range(8):
        hdr, bh, payload = _mine_regtest_header(
            prev, 1_700_000_000 + i, start_nonce=i * 100
        )
        real_headers.append(hdr)
        real_hashes.append(bh)
        real_payloads.append(payload)
        prev = bh

    tail_descendants = _synthetic_chain_hashes(prev, 50_151)
    bs._validated_headers = (
        list(zip(real_hashes, real_headers, strict=True)) + tail_descendants
    )

    bad_hash = real_hashes[0]
    marked = bs._invalid_block_found(bad_hash, "BIP30: duplicate unspent txid")
    assert marked == 50_159
    assert bs.is_block_failed(bad_hash), (
        "failed root was FIFO-evicted by its own descendants"
    )
    assert all(bs.is_block_failed(h) for h in real_hashes), (
        "early failed descendants were FIFO-evicted during InvalidBlockFound"
    )
    assert bad_hash in bs._failed_blocks

    # Peer re-sends headers starting at bad_hash (just as Core did 10s later):
    # handle_headers must reject bad_hash at index 0 as duplicate-invalid.
    hdr_msg = HeadersMessage(headers=real_headers).to_network_message("regtest")
    await bs.handle_headers(hdr_msg, peer, min_pow_checked=True)
    assert bs._validated_headers == [], (
        "failed header was re-admitted into _validated_headers after descendant cascade"
    )

    # Drive H1 frontier / block request loop: zero getdata for bad_hash.
    await bs._request_next_blocks()
    assert _getdata_hashes(peer) == []

    # Even if peer redelivers bad_hash's raw block bytes and Python validator
    # would accept (True, ""), the block must be dropped and never connected.
    stub_blk = MagicMock()
    stub_blk.transactions = []
    stub_blk.prev_blockhash = tip_hash
    stub_blk.timestamp = 1_700_000_000
    monkeypatch.setattr("ouroboros.block_sync.Block.deserialize", lambda _p: stub_blk)
    bs.validator.validate_block.return_value = (True, "")

    await bs.handle_block(
        NetworkMessage(command="block", payload=real_payloads[0]), peer
    )
    assert bad_hash not in bs._ibd_block_buffer
    await bs._drain_block_buffer_locked()
    bs.db.connect_block_from_bytes.assert_not_called()
    bs.validator.apply_block.assert_not_called()


@pytest.mark.asyncio
async def test_h1_frontier_and_window_requests_skip_failed_blocks(monkeypatch):
    """Mark a hash failed via ``_invalid_block_found``, then drive the H1
    frontier path and the connect drain directly:
      (1) no getdata is sent for the failed hash (or its queued descendants),
      (2) a redelivery of its bytes is not connected."""
    monkeypatch.setenv("OUROBOROS_DISABLE_RUST_VALIDATE", "1")

    tip_hash = hashlib.sha256(b"tip-h1").digest()
    bs = _make_block_sync(tip_hash, tip_height=50)

    hdr1, bad_hash, bad_payload = _mine_regtest_header(tip_hash, 1_700_001_000, 1)
    hdr2, child_hash, _ = _mine_regtest_header(bad_hash, 1_700_001_010, 2)

    # Mark bad_hash failed via _invalid_block_found.
    bs._invalid_block_found(bad_hash, "BIP30: duplicate unspent txid")
    assert bs.is_block_failed(bad_hash)

    # Stage bad_hash + child_hash on _validated_headers with both a departed
    # holder (triggering H1 frontier re-request rotation) and a live peer.
    bs._validated_headers = [(bad_hash, hdr1), (child_hash, hdr2)]
    dead_holder = _make_ready_peer("10.0.0.1", score=100)
    dead_holder.is_connected.return_value = False
    live_peer = _make_ready_peer("127.0.0.1", score=90)
    bs.peer_manager.get_all_ready_peers.return_value = [live_peer]

    stale = time.time() - (FRONTIER_REQUEST_INTERVAL + 5.0)
    bs.requested_blocks[bad_hash] = stale
    bs._block_request_peer[bad_hash] = dead_holder

    # (1) Drive H1 frontier + HEAD/TAIL request path: no getdata for bad_hash or child_hash.
    await bs._request_next_blocks()
    assert _getdata_hashes(live_peer) == [], (
        f"H1/window sent getdata for failed chain: {_getdata_hashes(live_peer)}"
    )
    assert bad_hash not in bs.requested_blocks
    assert child_hash not in bs.requested_blocks

    # (2) Drive redelivery + connect drain even if _perm_rejected_blocks rotated
    # past bad_hash and the second validator would return (True, "").
    bs._perm_rejected_blocks.discard(bad_hash)
    stub_blk = MagicMock()
    stub_blk.transactions = []
    stub_blk.prev_blockhash = tip_hash
    stub_blk.timestamp = 1_700_001_000
    monkeypatch.setattr("ouroboros.block_sync.Block.deserialize", lambda _p: stub_blk)
    bs.validator.validate_block.return_value = (True, "")

    await bs.handle_block(
        NetworkMessage(command="block", payload=bad_payload), live_peer
    )
    assert bad_hash not in bs._ibd_block_buffer

    # Also test drain directly with bytes present in buffer / disk fallback:
    bs._validated_headers = [(bad_hash, hdr1)]
    bs._buffer_put(bad_hash, (stub_blk, bad_payload))
    await bs._drain_block_buffer_locked()
    bs.db.connect_block_from_bytes.assert_not_called()
    bs.validator.apply_block.assert_not_called()


@pytest.mark.asyncio
async def test_timeouts_abandon_failed_inflight_blocks_without_getdata():
    """In-flight blocks (head-of-window and general) marked failed via
    ``_invalid_block_found`` or ``_rpc_invalidated`` must be dropped from
    in-flight maps and never re-requested on download timeout."""
    tip_hash = hashlib.sha256(b"tip-timeout").digest()
    bs = _make_block_sync(tip_hash, tip_height=200)

    p1 = _make_ready_peer("10.0.0.1", score=100)
    p2 = _make_ready_peer("10.0.0.2", score=95)
    bs.peer_manager.get_all_ready_peers.return_value = [p1, p2]

    chain = _synthetic_chain_hashes(tip_hash, 4)
    bs._validated_headers = list(chain)
    bad_hash = chain[0][0]
    child1 = chain[1][0]
    child2 = chain[2][0]
    rpc_bad = hashlib.sha256(b"rpc-invalidated-inflight").digest()

    very_old = time.time() - 1_000.0
    for bh in (bad_hash, child1, child2, rpc_bad):
        bs.requested_blocks[bh] = very_old
        bs._block_request_peer[bh] = p1

    bs._invalid_block_found(bad_hash, "BIP30: duplicate unspent txid")
    bs._rpc_invalidated.add(rpc_bad)

    await bs._handle_timeouts()

    assert _getdata_hashes(p1) == []
    assert _getdata_hashes(p2) == []
    for bh in (bad_hash, child1, child2, rpc_bad):
        assert bh not in bs.requested_blocks
        assert bh not in bs._block_request_peer


@pytest.mark.asyncio
async def test_stall_guard_inv_fork_and_cmpct_fallback_skip_failed_blocks():
    """Forced stall-guard getdata, ``inv`` direct-fetch, fork-bridge download,
    and compact-block TTL fallback must all skip failed hashes."""
    tip_hash = hashlib.sha256(b"tip-other-paths").digest()
    bs = _make_block_sync(tip_hash, tip_height=50)
    peer = _make_ready_peer("127.0.0.1", score=100)
    bs.peer_manager.get_all_ready_peers.return_value = [peer]

    hdr1, bad_hash, _ = _mine_regtest_header(tip_hash, 1_700_002_000, 1)
    bs._invalid_block_found(bad_hash, "Coinbase amount invalid")
    rpc_hash = hashlib.sha256(b"rpc-inv-root").digest()
    bs._rpc_invalidated.add(rpc_hash)

    # (a) Header-stall-guard forced tip+1 getdata.
    bs._validated_headers = [(bad_hash, hdr1)]
    await bs._force_block_download_from(peer)
    assert _getdata_hashes(peer) == []
    assert bad_hash not in bs.requested_blocks

    # (b) handle_inv when hash is in _failed_blocks (even if evicted from
    # _perm_rejected_blocks) or in _rpc_invalidated.
    bs._perm_rejected_blocks.discard(bad_hash)
    inv_msg = InvMessage(
        inventory=[(INV_TYPE_BLOCK, bad_hash), (INV_TYPE_BLOCK, rpc_hash)]
    ).to_network_message("regtest")
    await bs.handle_inv(inv_msg, peer)
    assert _getdata_hashes(peer) == []
    assert bad_hash not in bs.requested_blocks
    assert rpc_hash not in bs.requested_blocks

    # (c) _request_fork_blocks when a fork bridge contains a failed hash.
    ancestor_hash = hashlib.sha256(b"fork-ancestor").digest()
    bs.db.find_height_of_hash.side_effect = (
        lambda h, *_a: 49 if h == ancestor_hash else None
    )
    fh1, fb1, _ = _mine_regtest_header(ancestor_hash, 1_700_002_100, 10)
    fh2, fb2, _ = _mine_regtest_header(fb1, 1_700_002_110, 20)
    bs._fork_headers[fb1] = fh1
    bs._fork_header_prev[fb1] = ancestor_hash
    bs._fork_headers[fb2] = fh2
    bs._fork_header_prev[fb2] = fb1
    bs._rpc_invalidated.add(fb1)
    await bs._request_fork_blocks(fb2, peer)
    assert _getdata_hashes(peer) == []
    assert fb1 not in bs.requested_blocks
    assert fb2 not in bs.requested_blocks

    # (d) PeerManager partial-cmpctblock TTL sweep fallback getdata (both when
    # block_hash itself is failed and when only cb.header[4:36] parent is failed).
    pm = PeerManager(network="regtest", listen=False)
    pm.block_sync = bs
    pm.peers["127.0.0.1:8333"] = peer
    child_on_bad, child_on_bad_hash, _ = _mine_regtest_header(
        bad_hash, 1_700_002_200, 30
    )
    cb_bad = CompactBlock(
        header=hdr1.serialize(),
        nonce=1,
        short_ids=[0x010203040506],
        prefilled_txs=[PrefilledTransaction(index=0, tx=_dummy_coinbase_tx(1))],
    )
    cb_child_of_bad = CompactBlock(
        header=child_on_bad.serialize(),
        nonce=2,
        short_ids=[0x060504030201],
        prefilled_txs=[PrefilledTransaction(index=0, tx=_dummy_coinbase_tx(2))],
    )
    pm._partial_cmpct_blocks[bad_hash] = (
        "127.0.0.1:8333",
        cb_bad,
        [cb_bad.prefilled_txs[0].tx, None],
        time.monotonic() - PARTIAL_CMPCT_TTL - 10.0,
    )
    pm._partial_cmpct_blocks[child_on_bad_hash] = (
        "127.0.0.1:8333",
        cb_child_of_bad,
        [cb_child_of_bad.prefilled_txs[0].tx, None],
        time.monotonic() - PARTIAL_CMPCT_TTL - 10.0,
    )
    await pm._sweep_partial_cmpct_blocks()
    assert _getdata_hashes(peer) == []
    assert bs.is_block_failed(child_on_bad_hash)


@pytest.mark.asyncio
async def test_cmpctblock_intake_eviction_and_blocktxn_skip_failed_block_and_parent(
    monkeypatch,
):
    """All compact-block handlers in ``p2p.py`` (``on_cmpctblock`` intake,
    ``on_cmpctblock`` per-peer cap eviction fallback, ``on_blocktxn``
    incomplete-fill fallbacks, and ``on_blocktxn`` assembled delivery) must
    ignore blocks that are failed or whose parent is failed."""
    tip_hash = hashlib.sha256(b"tip-cmpct").digest()
    bs = _make_block_sync(tip_hash, tip_height=50)
    pm = PeerManager(network="regtest", listen=False)
    pm.block_sync = bs
    assembled: list[bytes] = []
    pm.set_compact_block_handler(lambda bh, _hdr, _txs: assembled.append(bh))

    peer = _make_ready_peer("127.0.0.1", score=100)
    addr = "127.0.0.1:8333"
    pm.peers[addr] = peer
    pm._register_compact_handlers(peer, addr)
    on_cmpctblock = peer.message_handlers["cmpctblock"]
    on_blocktxn = peer.message_handlers["blocktxn"]

    failed_parent_hdr, failed_parent, _ = _mine_regtest_header(
        tip_hash, 1_700_005_000, 1
    )
    bs._invalid_block_found(failed_parent, "Coinbase amount invalid")

    # (1) on_cmpctblock intake: failed block itself and child of failed parent
    # must both be ignored without storing partial state, sending getblocktxn,
    # or invoking _on_compact_block.
    child_hdr, child_hash, _ = _mine_regtest_header(failed_parent, 1_700_005_010, 2)
    cb_self_failed = CompactBlock(
        header=failed_parent_hdr.serialize(),
        nonce=11,
        short_ids=[],
        prefilled_txs=[PrefilledTransaction(index=0, tx=_dummy_coinbase_tx(11))],
    )
    cb_parent_failed = CompactBlock(
        header=child_hdr.serialize(),
        nonce=12,
        short_ids=[0x112233445566],
        prefilled_txs=[PrefilledTransaction(index=0, tx=_dummy_coinbase_tx(12))],
    )
    await on_cmpctblock(
        NetworkMessage(command="cmpctblock", payload=cb_self_failed.serialize())
    )
    await on_cmpctblock(
        NetworkMessage(command="cmpctblock", payload=cb_parent_failed.serialize())
    )
    assert assembled == []
    assert pm._partial_cmpct_blocks == {}
    assert _sent_commands(peer) == []

    # (2) on_cmpctblock per-peer cap eviction: if an older partial entry's
    # parent failed while waiting for blocktxn, evicting it must NOT send getdata.
    parent_later_bad_hdr, parent_later_bad, _ = _mine_regtest_header(
        tip_hash, 1_700_005_020, 3
    )
    evict_child_hdr, evict_child_hash, _ = _mine_regtest_header(
        parent_later_bad, 1_700_005_030, 4
    )
    cb_evict = CompactBlock(
        header=evict_child_hdr.serialize(),
        nonce=13,
        short_ids=[0xAABBCCDDEEFF],
        prefilled_txs=[PrefilledTransaction(index=0, tx=_dummy_coinbase_tx(13))],
    )
    now_m = time.monotonic()
    pm._partial_cmpct_blocks[evict_child_hash] = (
        addr,
        cb_evict,
        [cb_evict.prefilled_txs[0].tx, None],
        now_m - 50.0,
    )
    for k in range(MAX_CMPCT_IN_FLIGHT_PER_PEER - 1):
        filler_hdr, filler_hash, _ = _mine_regtest_header(
            tip_hash, 1_700_005_100 + k, 50 + k
        )
        filler_cb = CompactBlock(
            header=filler_hdr.serialize(),
            nonce=20 + k,
            short_ids=[0x010101010100 + k],
            prefilled_txs=[
                PrefilledTransaction(index=0, tx=_dummy_coinbase_tx(20 + k))
            ],
        )
        pm._partial_cmpct_blocks[filler_hash] = (
            addr,
            filler_cb,
            [filler_cb.prefilled_txs[0].tx, None],
            now_m - 10.0 + k,
        )
    bs._invalid_block_found(parent_later_bad, "BIP30: duplicate unspent txid")

    valid_hdr, _valid_hash, _ = _mine_regtest_header(tip_hash, 1_700_005_200, 90)
    cb_new_valid = CompactBlock(
        header=valid_hdr.serialize(),
        nonce=99,
        short_ids=[0x123456789ABC],
        prefilled_txs=[PrefilledTransaction(index=0, tx=_dummy_coinbase_tx(99))],
    )
    await on_cmpctblock(
        NetworkMessage(command="cmpctblock", payload=cb_new_valid.serialize())
    )
    assert _getdata_hashes(peer) == []

    # (3) on_blocktxn StopIteration fallback, unfilled-slots fallback, and
    # full assembly when parent became failed while getblocktxn was in flight.
    peer.send_message.reset_mock()
    for idx_case, txs_reply, partial_template in (
        # StopIteration fallback: 1 missing slot, 0 txs returned
        (1, [], [_dummy_coinbase_tx(31), None]),
        # Full assembly: 1 missing slot, 1 tx returned
        (2, [_dummy_coinbase_tx(32)], [_dummy_coinbase_tx(33), None]),
    ):
        c_hdr, c_hash, _ = _mine_regtest_header(
            failed_parent, 1_700_005_300 + idx_case, 120 + idx_case
        )
        cb_inflight = CompactBlock(
            header=c_hdr.serialize(),
            nonce=40 + idx_case,
            short_ids=[0x222222222220 + idx_case],
            prefilled_txs=[
                PrefilledTransaction(index=0, tx=_dummy_coinbase_tx(40 + idx_case))
            ],
        )
        pm._partial_cmpct_blocks[c_hash] = (
            addr,
            cb_inflight,
            list(partial_template),
            time.monotonic(),
        )
        bt_payload = BlockTransactions(
            block_hash=c_hash, transactions=txs_reply
        ).serialize()
        await on_blocktxn(NetworkMessage(command="blocktxn", payload=bt_payload))
        assert _getdata_hashes(peer) == []
        assert assembled == []

    # Unfilled-slots fallback (`any(tx is None for tx in partial_txs)`):
    c3_hdr, c3_hash, _ = _mine_regtest_header(failed_parent, 1_700_005_310, 125)
    cb3 = CompactBlock(
        header=c3_hdr.serialize(),
        nonce=45,
        short_ids=[0x222222222299],
        prefilled_txs=[PrefilledTransaction(index=0, tx=_dummy_coinbase_tx(45))],
    )
    pm._partial_cmpct_blocks[c3_hash] = (
        addr,
        cb3,
        [_dummy_coinbase_tx(34), None],
        time.monotonic(),
    )
    monkeypatch.setattr(
        BlockTransactions,
        "deserialize",
        staticmethod(lambda _p: SimpleNamespace(block_hash=c3_hash, transactions=[None])),
    )
    await on_blocktxn(NetworkMessage(command="blocktxn", payload=b"\x00" * 33))
    assert _getdata_hashes(peer) == []
    assert assembled == []


@pytest.mark.asyncio
async def test_connect_paths_refuse_failed_and_rpc_invalidated_blocks(monkeypatch):
    """Refuse to connect any hash in ``_failed_blocks`` or ``_rpc_invalidated``
    (and any child building on one) across ``handle_block``, the drain's
    post-validation connect gate, ``_process_orphans``, and ``_handle_reorg``."""
    monkeypatch.setenv("OUROBOROS_DISABLE_RUST_VALIDATE", "1")

    tip_hash = hashlib.sha256(b"tip-connect-gates").digest()
    bs = _make_block_sync(tip_hash, tip_height=50)
    peer = _make_ready_peer("127.0.0.1", score=100)

    hdr1, b1_hash, b1_payload = _mine_regtest_header(tip_hash, 1_700_003_000, 1)
    hdr2, b2_hash, b2_payload = _mine_regtest_header(b1_hash, 1_700_003_010, 2)

    # (a) Drain mid-validation race: b1_hash becomes failed (e.g. RPC
    # invalidateblock or concurrent verdict) while validate_block runs and
    # returns (True, ""). The post-validation connect gate must refuse it.
    bs._validated_headers = [(b1_hash, hdr1)]
    stub_b1 = MagicMock()
    stub_b1.transactions = []
    stub_b1.prev_blockhash = tip_hash
    stub_b1.timestamp = 1_700_003_000
    bs._buffer_put(b1_hash, (stub_b1, b1_payload))

    def _validate_and_mark_failed(*_args, **_kwargs):
        bs._rpc_invalidated.add(b1_hash)
        return True, ""

    bs.validator.validate_block.side_effect = _validate_and_mark_failed
    await bs._drain_block_buffer_locked()
    bs.db.connect_block_from_bytes.assert_not_called()
    bs.validator.apply_block.assert_not_called()

    # (b) handle_block with a child whose parent (b1_hash) is failed: must be
    # dropped as bad-prevblk and marked failed, never buffered.
    await bs.handle_block(NetworkMessage(command="block", payload=b2_payload), peer)
    assert b2_hash not in bs._ibd_block_buffer
    assert bs.is_block_failed(b2_hash)

    # (c) _process_orphans must not validate or apply a failed orphan.
    bs.validator.validate_block = MagicMock(return_value=(True, ""))
    orphan_blk = SimpleNamespace(
        prev_blockhash=tip_hash, height=51, transactions=[]
    )
    orphan_hash = hashlib.sha256(b"failed-orphan").digest()
    bs._mark_block_failed(orphan_hash, tip_hash)
    bs.orphan_blocks[orphan_hash] = orphan_blk
    await bs._process_orphans(tip_hash)
    bs.validator.apply_block.assert_not_called()

    # (d) _handle_reorg must refuse to connect a branch containing a failed hash.
    fork_parent = hashlib.sha256(b"reorg-common-ancestor").digest()
    bs.db.get_best_block.return_value = (tip_hash, 50)
    tip_blk = SimpleNamespace(prev_blockhash=fork_parent, height=50, transactions=[])
    bad_fork_hash = hashlib.sha256(b"failed-reorg-block").digest()
    bad_fork_blk = SimpleNamespace(
        prev_blockhash=fork_parent,
        height=50,
        transactions=[],
        raw_payload=b1_payload,
    )
    bs._rpc_invalidated.add(bad_fork_hash)
    bs.db.get_block.side_effect = (
        lambda h: tip_blk
        if h == tip_hash
        else (
            SimpleNamespace(prev_blockhash=b"\x00" * 32, height=49, transactions=[])
            if h == fork_parent
            else None
        )
    )
    bs.db.get_block_bytes.return_value = b1_payload
    ok = await bs._handle_reorg(bad_fork_blk, bad_fork_hash)
    assert ok is False
    bs.db.connect_block_from_bytes.assert_not_called()


@pytest.mark.asyncio
async def test_bad_prevblk_gates_and_fork_bridge_preserve_reconsiderblock_links(
    monkeypatch,
):
    """Consensus safety: when valid children are refused because their parent
    was failed (across ``_complete_fork_bridge``, ``_request_next_blocks``,
    the post-validation drain gate, and ``_handle_reorg``), ``_failed_prev``
    links must be recorded so ``reconsider_from_rpc(parent)`` clears the entire
    descendant branch; and a mismatched failed payload under a valid header key
    must NOT poison the valid header."""
    monkeypatch.setenv("OUROBOROS_DISABLE_RUST_VALIDATE", "1")

    tip_hash = hashlib.sha256(b"tip-prev-links").digest()
    bs = _make_block_sync(tip_hash, tip_height=50)
    peer = _make_ready_peer("127.0.0.1", score=100)
    bs.peer_manager.get_all_ready_peers.return_value = [peer]

    # (1) _complete_fork_bridge refuses both failed ancestor ("bad-prevblk")
    # and failed bridge block ("duplicate-invalid") without calling attach,
    # while recording _failed_prev links so reconsider_from_rpc clears all.
    bs._attach_side_branch_block = AsyncMock(return_value=None)
    bs._reorg_db = bs.db
    anc_hash = hashlib.sha256(b"bridge-anc").digest()
    bs.db.find_height_of_hash.side_effect = lambda h, *_a: 49 if h == anc_hash else None
    fh1, fb1, fp1 = _mine_regtest_header(anc_hash, 1_700_006_000, 1)
    fh2, fb2, fp2 = _mine_regtest_header(fb1, 1_700_006_010, 2)
    bs._fork_headers[fb1] = fh1
    bs._fork_header_prev[fb1] = anc_hash
    bs._fork_block_bytes[fb1] = fp1
    bs._fork_headers[fb2] = fh2
    bs._fork_header_prev[fb2] = fb1
    bs._fork_block_bytes[fb2] = fp2
    bs._rpc_invalidated.add(anc_hash)

    res_anc = await bs._complete_fork_bridge(fb2)
    assert res_anc == "bad-prevblk"
    bs._attach_side_branch_block.assert_not_awaited()
    assert bs.is_block_failed(fb1) and bs.is_block_failed(fb2)
    cleared_anc = bs.reconsider_from_rpc(anc_hash)
    assert {anc_hash, fb1, fb2} <= cleared_anc
    assert not bs.is_block_failed(fb1) and not bs.is_block_failed(fb2)

    # Also test _complete_fork_bridge when fb1 itself is failed:
    bs._fork_headers[fb1] = fh1
    bs._fork_header_prev[fb1] = anc_hash
    bs._fork_block_bytes[fb1] = fp1
    bs._fork_headers[fb2] = fh2
    bs._fork_header_prev[fb2] = fb1
    bs._fork_block_bytes[fb2] = fp2
    bs._rpc_invalidated.add(fb1)
    res_mid = await bs._complete_fork_bridge(fb2)
    assert res_mid == "duplicate-invalid"
    bs._attach_side_branch_block.assert_not_awaited()
    cleared_mid = bs.reconsider_from_rpc(fb1)
    assert {fb1, fb2} <= cleared_mid

    # (2) _request_next_blocks bad-prevblk gate records _failed_prev[c1] = p_bad
    # so reconsider_from_rpc(p_bad) clears c1 and c2.
    p_bad_hdr, p_bad, _ = _mine_regtest_header(tip_hash, 1_700_006_100, 10)
    c1_hdr, c1, _ = _mine_regtest_header(p_bad, 1_700_006_110, 11)
    c2_hdr, c2, _ = _mine_regtest_header(c1, 1_700_006_120, 12)
    bs._invalid_block_found(p_bad, "Coinbase amount invalid", prev=tip_hash)
    bs._validated_headers = [(c1, c1_hdr), (c2, c2_hdr)]
    await bs._request_next_blocks()
    assert _getdata_hashes(peer) == []
    assert bs.is_block_failed(c1) and bs.is_block_failed(c2)
    cleared_req = bs.reconsider_from_rpc(p_bad)
    assert {p_bad, c1, c2} <= cleared_req
    assert not bs.is_block_failed(c1) and not bs.is_block_failed(c2)

    # (3) Drain post-validation gate:
    #   (i) mismatched failed payload staged under valid header `good_hash`
    #       must NOT connect AND must NOT poison `good_hash`;
    #   (ii) child `c_race` whose parent `p_race` becomes failed during
    #        validate_block must record `_failed_prev[c_race] = p_race` so
    #        reconsider_from_rpc(p_race) clears `c_race`.
    good_hdr, good_hash, _ = _mine_regtest_header(tip_hash, 1_700_006_200, 20)
    _, wrong_failed_hash, wrong_failed_payload = _mine_regtest_header(
        tip_hash, 1_700_006_210, 21
    )
    bs._invalid_block_found(wrong_failed_hash, "Coinbase amount invalid")
    stub_good = MagicMock()
    stub_good.transactions = []
    stub_good.prev_blockhash = tip_hash
    stub_good.timestamp = 1_700_006_200
    bs.validator.validate_block = MagicMock(return_value=(True, ""))
    bs._validated_headers = [(good_hash, good_hdr)]
    bs._buffer_put(good_hash, (stub_good, wrong_failed_payload))
    await bs._drain_block_buffer_locked()
    bs.db.connect_block_from_bytes.assert_not_called()
    assert not bs.is_block_failed(good_hash), (
        "mismatched failed payload poisoned valid queued header"
    )

    p_race = hashlib.sha256(b"race-parent").digest()
    c_race_hdr, c_race, c_race_payload = _mine_regtest_header(
        p_race, 1_700_006_300, 30
    )
    bs.db.get_best_block.return_value = (p_race, 50)
    bs._validated_headers = [(c_race, c_race_hdr)]
    stub_race = MagicMock()
    stub_race.transactions = []
    stub_race.prev_blockhash = p_race
    stub_race.timestamp = 1_700_006_300
    bs._buffer_put(c_race, (stub_race, c_race_payload))

    def _invalidate_parent_mid_validate(*_a, **_kw):
        bs.invalidate_from_rpc(p_race, prev=tip_hash)
        return True, ""

    bs.validator.validate_block.side_effect = _invalidate_parent_mid_validate
    await bs._drain_block_buffer_locked()
    bs.db.connect_block_from_bytes.assert_not_called()
    assert bs.is_block_failed(c_race)
    cleared_race = bs.reconsider_from_rpc(p_race)
    assert {p_race, c_race} <= cleared_race
    assert not bs.is_block_failed(c_race)

    # (4) _handle_reorg records _failed_prev across blocks_to_connect so
    # reconsider_from_rpc clears unstored reorg descendants.
    reorg_anc = hashlib.sha256(b"reorg-anc-link").digest()
    active_tip = hashlib.sha256(b"reorg-active-tip").digest()
    bs.db.get_best_block.return_value = (active_tip, 50)
    r1_hash = hashlib.sha256(b"reorg-r1").digest()
    r2_hash = hashlib.sha256(b"reorg-r2").digest()
    r1_blk = SimpleNamespace(
        hash=r1_hash, prev_blockhash=reorg_anc, height=50, transactions=[]
    )
    r2_blk = SimpleNamespace(
        hash=r2_hash, prev_blockhash=r1_hash, height=51, transactions=[]
    )
    active_blk = SimpleNamespace(
        hash=active_tip, prev_blockhash=reorg_anc, height=50, transactions=[]
    )
    anc_blk = SimpleNamespace(
        hash=reorg_anc, prev_blockhash=bytes(32), height=49, transactions=[]
    )
    block_map = {
        active_tip: active_blk,
        reorg_anc: anc_blk,
        r1_hash: r1_blk,
    }
    bs.db.get_block.side_effect = lambda h: block_map.get(h)
    bs._rpc_invalidated.add(r1_hash)
    ok_reorg = await bs._handle_reorg(r2_blk, r2_hash)
    assert ok_reorg is False
    assert bs.is_block_failed(r2_hash)
    cleared_reorg = bs.reconsider_from_rpc(r1_hash)
    assert {r1_hash, r2_hash} <= cleared_reorg
    assert not bs.is_block_failed(r2_hash)


@pytest.mark.asyncio
async def test_reconsiderblock_after_large_descendant_cascade_restores_sync(
    monkeypatch,
):
    """Consensus safety: if a valid block was marked failed with >10,000 queued
    descendants (or invalidated via RPC), ``reconsider_from_rpc`` must clear
    every descendant so no orphaned ``duplicate-invalid`` entry wedges the
    chain, and must allow the block to be requested and connected."""
    monkeypatch.setenv("OUROBOROS_DISABLE_RUST_VALIDATE", "1")

    tip_hash = hashlib.sha256(b"tip-reconsider").digest()
    bs = _make_block_sync(tip_hash, tip_height=50)
    peer = _make_ready_peer("127.0.0.1", score=100)
    bs.peer_manager.get_all_ready_peers.return_value = [peer]

    hdr0, root_hash, root_payload = _mine_regtest_header(tip_hash, 1_700_004_000, 1)
    descendants = _synthetic_chain_hashes(root_hash, 15_000)
    bs._validated_headers = [(root_hash, hdr0)] + descendants

    bs._invalid_block_found(root_hash, "BIP30: duplicate unspent txid")
    assert bs.is_block_failed(root_hash)
    assert bs.is_block_failed(descendants[-1][0])

    cleared = bs.reconsider_from_rpc(root_hash)
    assert len(cleared) == 15_001
    assert not bs.is_block_failed(root_hash)
    assert root_hash not in bs._perm_rejected_blocks
    for dh, _ in descendants:
        assert not bs.is_block_failed(dh)
        assert dh not in bs._perm_rejected_blocks

    # Now re-deliver header + request + block + drain: must request and connect!
    await bs.handle_headers(
        HeadersMessage(headers=[hdr0]).to_network_message("regtest"),
        peer,
        min_pow_checked=True,
    )
    assert [h for h, _ in bs._validated_headers] == [root_hash]

    await bs._request_next_blocks()
    assert root_hash in _getdata_hashes(peer)

    stub_blk = MagicMock()
    stub_blk.transactions = []
    stub_blk.prev_blockhash = tip_hash
    stub_blk.timestamp = 1_700_004_000
    monkeypatch.setattr("ouroboros.block_sync.Block.deserialize", lambda _p: stub_blk)
    bs.validator.validate_block.return_value = (True, "")

    def _on_connect(_raw, height, _net):
        bs.db.get_best_block.return_value = (root_hash, height)

    bs.db.connect_block_from_bytes.side_effect = _on_connect

    await bs.handle_block(NetworkMessage(command="block", payload=root_payload), peer)
    if bs.db.connect_block_from_bytes.call_count == 0:
        await bs._drain_block_buffer_locked()
    bs.db.connect_block_from_bytes.assert_called_once()
    assert bs.db.get_best_block() == (root_hash, 51)
