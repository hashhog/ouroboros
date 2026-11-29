"""A bare pay-to-pubkey output is a standard type, so spending it is standard.

R3 generating differential fuzzer, night 1 (seed 739943, Core v31.1), triage
group G2 for ouroboros: ``_is_standard_output_type`` had no PUBKEY arm, so a
``<33|65-byte pubkey> OP_CHECKSIG`` scriptPubKey was NONSTANDARD.  Spending one
was refused ``bad-txns-nonstandard-inputs`` before the script ran (row R51:
Core accepts a validly signed P2PK spend; rows R33/R37/R44/R48/R49: Core runs
the script and reports the script error, ouroboros stopped at input
standardness), and creating one was refused ``scriptpubkey``.

Core v31.1:

* ``script/solver.cpp`` ``MatchPayToPubkey``: the script is exactly
  ``0x41 <65 bytes> OP_CHECKSIG`` or ``0x21 <33 bytes> OP_CHECKSIG`` and the
  pushed key passes ``CPubKey::ValidSize`` (``pubkey.h``: the header byte
  fixes the length, 0x02/0x03 -> 33, 0x04/0x06/0x07 -> 65).  ``Solver``
  returns ``TxoutType::PUBKEY``.
* ``policy/policy.cpp`` ``IsStandard`` accepts PUBKEY outputs;
  ``ValidateInputsStandardness`` refuses only NONSTANDARD and WITNESS_UNKNOWN
  prevouts.

The mempool cases run the REAL ``Mempool`` (``require_standard=True``) over
the REAL ``TransactionValidator``; only the UTXO database is a stub.  The
signature is computed here from Core's legacy ``SignatureHash`` algorithm,
independent of ouroboros' own sighash code.
"""
from __future__ import annotations

import hashlib
import struct

import pytest
from coincurve import PrivateKey

import tests.conftest  # noqa: F401  (installs the sync stub first)
from ouroboros.database import Transaction, TxIn, TxOut
from ouroboros.mempool import Mempool, _is_standard_output_type
from ouroboros.validation import TransactionValidator

OP_CHECKSIG = 0xAC
SIGHASH_ALL = 0x01
FUND_VALUE = 100_000
SCRIPT_FAILED = "Invalid signature for input 0"
HEIGHT = 500_000

KEY = PrivateKey(b"\x11" * 32)
PUB_C = KEY.public_key.format(compressed=True)     # 33 bytes, 0x02/0x03
PUB_U = KEY.public_key.format(compressed=False)    # 65 bytes, 0x04

P2PK_C = bytes([33]) + PUB_C + bytes([OP_CHECKSIG])
P2PK_U = bytes([65]) + PUB_U + bytes([OP_CHECKSIG])
# A standard destination for the spend's own output (P2WSH, as the fuzzer's
# minimised case pays).
P2WSH_OUT = b"\x00\x20" + bytes.fromhex(
    "4ae81572f06e1b88fd5ced7a1a000945432e83e1551e6f721ee9c00b8cc33260")

# R3 night-1 (seed 739943) minimised case for row R51
# ``mempool/verdict/accept|nonstandard``.
R51_MINIMISED_HEX = (
    "0200000001961be011e5bda0341f755865db16b609e2560d9e790402b5b53e4de48a7a"
    "e0b90000000048473044022004f9ee154e209bc895de1e35996ebc90685b47c269fa9a"
    "3ee32113920fd8a43602205974482c4509c0ca774cc67ac5f8ed6e3304fd01256e1ef1"
    "1466aa6596320edf01feffffff01d07e0100000000002200204ae81572f06e1b88fd5c"
    "ed7a1a000945432e83e1551e6f721ee9c00b8cc3326000000000"
)


def _dsha(b: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def _push(data: bytes) -> bytes:
    assert len(data) < 0x4C
    return bytes([len(data)]) + data


class _StubDB:
    def __init__(self, utxos):
        self._utxos = utxos

    def get_utxo(self, txid, vout):
        return self._utxos.get((txid, vout))

    def get_utxo_batch(self, outpoints):
        return [self._utxos.get(op) for op in outpoints]

    def get_median_time_past(self, height):
        return 1_700_000_000


def _fund_txid(spk: bytes) -> bytes:
    return _dsha(b"fund" + spk)


def _pool(spk: bytes) -> Mempool:
    db = _StubDB({
        (_fund_txid(spk), 0): {"value": FUND_VALUE, "script_pubkey": spk,
                               "height": HEIGHT - 1_000,
                               "is_coinbase": False},
    })
    v = TransactionValidator(db=db, network="regtest")
    return Mempool(validator=v, max_size=300_000_000, require_standard=True,
                   full_rbf=True)


def _unsigned(spk: bytes, out_spk: bytes = P2WSH_OUT,
              out_value: int = FUND_VALUE - 10_000) -> Transaction:
    return Transaction(
        txid=b"", version=2, locktime=0,
        inputs=[TxIn(prev_txid=_fund_txid(spk), prev_vout=0, script_sig=b"",
                     sequence=0xFFFFFFFE)],
        outputs=[TxOut(value=out_value, script_pubkey=out_spk)],
    )


def _legacy_sighash(tx: Transaction, script_code: bytes,
                    hashtype: int) -> bytes:
    """Core ``SignatureHash`` (SIGVERSION_BASE) for a one-input tx: the
    input's scriptSig is replaced by the scriptCode, the hashtype is appended
    as a little-endian uint32 and the result is double-SHA256'd."""
    copy = Transaction(
        txid=b"", version=tx.version, locktime=tx.locktime,
        inputs=[TxIn(prev_txid=i.prev_txid, prev_vout=i.prev_vout,
                     script_sig=script_code, sequence=i.sequence)
                for i in tx.inputs],
        outputs=list(tx.outputs),
    )
    return _dsha(copy.serialize() + struct.pack("<I", hashtype))


def _finish(tx: Transaction, script_sig: bytes) -> Transaction:
    tx.inputs[0].script_sig = script_sig
    tx.txid = _dsha(tx.serialize())
    return tx


def _signed_p2pk_spend(spk: bytes, *, out_spk: bytes = P2WSH_OUT,
                       hashtype: int = SIGHASH_ALL) -> Transaction:
    tx = _unsigned(spk, out_spk)
    sighash = _legacy_sighash(tx, spk, hashtype)
    der = KEY.sign(sighash, hasher=None)  # coincurve emits low-S DER
    return _finish(tx, _push(der + bytes([hashtype])))


# --------------------------------------------------------------------------
# Output type recognition (Solver -> TxoutType::PUBKEY)
# --------------------------------------------------------------------------

@pytest.mark.parametrize("spk", [
    pytest.param(P2PK_C, id="compressed_02_03"),
    pytest.param(P2PK_U, id="uncompressed_04"),
    pytest.param(bytes([65, 0x06]) + b"\x55" * 64 + bytes([OP_CHECKSIG]),
                 id="hybrid_06"),
    pytest.param(bytes([65, 0x07]) + b"\x55" * 64 + bytes([OP_CHECKSIG]),
                 id="hybrid_07"),
])
def test_p2pk_output_is_standard_type(spk: bytes) -> None:
    """Core's MatchPayToPubkey accepts a 33- or 65-byte push whose header
    byte matches its length (CPubKey::ValidSize); no point-on-curve check."""
    assert _is_standard_output_type(spk) is True


@pytest.mark.parametrize("spk", [
    # Length/header mismatch: CPubKey::ValidSize fails.
    pytest.param(bytes([33, 0x04]) + b"\x55" * 32 + bytes([OP_CHECKSIG]),
                 id="33_bytes_header_04"),
    pytest.param(bytes([65, 0x02]) + b"\x55" * 64 + bytes([OP_CHECKSIG]),
                 id="65_bytes_header_02"),
    pytest.param(bytes([33, 0x05]) + b"\x55" * 32 + bytes([OP_CHECKSIG]),
                 id="33_bytes_header_05"),
    # Right total length (35 / 67), valid-size key slice and OP_CHECKSIG,
    # but first byte is OP_DUP (0x76) instead of the push length (33 / 65):
    # pins script_pubkey[0] == n_spk - 2 in MatchPayToPubkey.
    pytest.param(b"\x76" + PUB_C + bytes([OP_CHECKSIG]),
                 id="bad_push_opcode_35_compressed"),
    pytest.param(b"\x76" + PUB_U + bytes([OP_CHECKSIG]),
                 id="bad_push_opcode_67_uncompressed"),
    # Wrong trailing opcode (CHECKSIGVERIFY).
    pytest.param(bytes([33]) + PUB_C + b"\xad", id="checksigverify"),
    pytest.param(bytes([65]) + PUB_U + b"\xad", id="checksigverify_67"),
    # Key pushed with PUSHDATA1 (36 bytes total).
    pytest.param(b"\x4c\x21" + PUB_C + bytes([OP_CHECKSIG]),
                 id="pushdata1_push"),
    # Trailing byte after OP_CHECKSIG / truncated key.
    pytest.param(P2PK_C + b"\x00", id="trailing_byte"),
    pytest.param(bytes([33]) + PUB_C[:32] + bytes([OP_CHECKSIG]),
                 id="short_key"),
    # Other key sizes are never PUBKEY.
    pytest.param(bytes([32]) + b"\x02" * 32 + bytes([OP_CHECKSIG]),
                 id="32_byte_key"),
])
def test_p2pk_lookalikes_stay_nonstandard(spk: bytes) -> None:
    """Control: only Core's two exact shapes with a valid-size key are PUBKEY."""
    assert _is_standard_output_type(spk) is False


# --------------------------------------------------------------------------
# Mempool admission
# --------------------------------------------------------------------------

@pytest.mark.parametrize("spk", [
    pytest.param(P2PK_C, id="compressed"),
    pytest.param(P2PK_U, id="uncompressed"),
])
def test_signed_p2pk_spend_is_accepted(spk: bytes) -> None:
    """R51: Core accepts a validly signed spend of a bare P2PK output."""
    pool = _pool(spk)
    tx = _signed_p2pk_spend(spk)
    ok, err = pool.add_transaction(tx, HEIGHT)
    assert (ok, err) == (True, ""), err
    assert tx.txid in pool.transactions


def test_r51_minimised_case_is_accepted() -> None:
    """The fuzzer's minimised R51 spend, byte for byte (166 B, ``bare
    script=[<pk> CHECKSIG] sig=[<sig>]``).  The generator's ``<pk>`` is the
    secp256k1 generator point (private key 1), compressed; the coin is
    100 000 sat.  Core v31.1 accepts it; master refused it
    ``bad-txns-nonstandard-inputs``."""
    from ouroboros.p2p_messages import TxMessage

    tx = TxMessage.from_payload(bytes.fromhex(R51_MINIMISED_HEX)).transaction
    prevout = tx.inputs[0]
    g = PrivateKey((1).to_bytes(32, "big")).public_key.format(compressed=True)
    spk = bytes([33]) + g + bytes([OP_CHECKSIG])
    db = _StubDB({
        (prevout.prev_txid, prevout.prev_vout): {
            "value": FUND_VALUE, "script_pubkey": spk,
            "height": HEIGHT - 1_000, "is_coinbase": False},
    })
    pool = Mempool(validator=TransactionValidator(db=db, network="regtest"),
                   max_size=300_000_000, require_standard=True, full_rbf=True)
    ok, err = pool.add_transaction(tx, HEIGHT)
    assert (ok, err) == (True, ""), err


def test_creating_p2pk_output_is_standard() -> None:
    """IsStandard accepts a PUBKEY output, so a tx paying one is not
    refused ``scriptpubkey``."""
    pool = _pool(P2PK_C)
    tx = _signed_p2pk_spend(P2PK_C, out_spk=P2PK_U)
    ok, err = pool.add_transaction(tx, HEIGHT)
    assert (ok, err) == (True, ""), err


def _bad_sig_cases():
    # (id, scriptSig builder) — each is a P2PK spend Core refuses in the
    # script check, not in input standardness.
    def non_der(tx):  # R33 SIG_DER
        return _push(b"\x30\x01\x00" + bytes([SIGHASH_ALL]))

    def bad_hashtype(tx):  # R37 SIG_HASHTYPE (STRICTENC)
        sighash = _legacy_sighash(tx, P2PK_C, 0x05)
        return _push(KEY.sign(sighash, hasher=None) + b"\x05")

    def nullfail(tx):  # R44 NULLFAIL: a well-formed sig over the wrong hash
        return _push(KEY.sign(b"\x00" * 32, hasher=None)
                     + bytes([SIGHASH_ALL]))

    def empty_sig(tx):  # R48 EVAL_FALSE: empty sig, CHECKSIG pushes false
        return b"\x00"

    return [
        pytest.param(non_der, id="sig_der"),
        pytest.param(bad_hashtype, id="sig_hashtype"),
        pytest.param(nullfail, id="nullfail"),
        pytest.param(empty_sig, id="eval_false"),
    ]


@pytest.mark.parametrize("build_sig", _bad_sig_cases())
def test_bad_p2pk_spend_reaches_the_script_check(build_sig) -> None:
    """R33/R37/R44/R48: the P2PK prevout is standard, so a bad spend is
    refused by the script check, not as ``bad-txns-nonstandard-inputs``."""
    pool = _pool(P2PK_C)
    tx = _finish(_unsigned(P2PK_C), b"")
    tx = _finish(tx, build_sig(tx))
    ok, err = pool.add_transaction(tx, HEIGHT)
    assert ok is False
    # The validator's script-failure token.  Mapping it to Core's
    # mempool-script-verify-flag-failed (...) wording is triage group G1, a
    # separate item; here it only proves the script check ran.
    assert err == SCRIPT_FAILED, err


def test_pubkeytype_p2pk_spend_reaches_the_script_check() -> None:
    """R49 PUBKEYTYPE: a hybrid (0x06) key has a valid size, so the output is
    PUBKEY and standard; STRICTENC then refuses the key in the script check."""
    hybrid = bytearray(PUB_U)
    hybrid[0] = 0x06 | (PUB_U[64] & 1)
    spk = bytes([65]) + bytes(hybrid) + bytes([OP_CHECKSIG])
    pool = _pool(spk)
    tx = _unsigned(spk)
    sighash = _legacy_sighash(tx, spk, SIGHASH_ALL)
    tx = _finish(tx, _push(KEY.sign(sighash, hasher=None)
                           + bytes([SIGHASH_ALL])))
    ok, err = pool.add_transaction(tx, HEIGHT)
    assert ok is False
    assert err == SCRIPT_FAILED, err


@pytest.mark.parametrize("spk", [
    pytest.param(bytes([33, 0x04]) + b"\x55" * 32 + bytes([OP_CHECKSIG]),
                 id="33_bytes_header_04"),
    pytest.param(b"\x76" + PUB_C + bytes([OP_CHECKSIG]),
                 id="bad_push_opcode_35_compressed"),
    pytest.param(b"\x76" + PUB_U + bytes([OP_CHECKSIG]),
                 id="bad_push_opcode_67_uncompressed"),
    pytest.param(bytes([33]) + PUB_C + b"\xad", id="checksigverify"),
])
def test_nonstandard_p2pk_lookalike_spend_still_refused(spk: bytes) -> None:
    """Control: non-PUBKEY lookalikes (wrong key header, wrong leading push
    opcode at length 35/67, or OP_CHECKSIGVERIFY) are NONSTANDARD in Core, so
    spending any of them is refused ``bad-txns-nonstandard-inputs``."""
    pool = _pool(spk)
    tx = _finish(_unsigned(spk), _push(b"\x30\x01\x00\x01"))
    ok, err = pool.add_transaction(tx, HEIGHT)
    assert ok is False
    assert err.startswith("bad-txns-nonstandard-inputs"), err
