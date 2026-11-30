"""Tests for --prune and --metrics-port CLI/config wiring in ``ouroboros start``.

Covers:
- ``ouroboros start --prune <MiB>`` and ``prune=`` in ``ouroboros.conf``
  (plus ``OUROBOROS_PRUNE``), following Bitcoin Core ``-prune=<n>`` semantics:
  0 disables pruning, 1 enables manual pruning (``pruneblockchain`` RPC),
  >=550 enables automatic pruning to ``<n>`` MiB, negative and 2..549 are
  rejected.
- ``ouroboros start --metrics-port <port>`` and ``metrics_port=`` /
  ``metricsport=`` in ``ouroboros.conf`` (plus ``OUROBOROS_METRICS_PORT``):
  0 disables the Prometheus HTTP listener (port 9332 is not bound),
  1..65535 binds the requested port, default remains 9332.
"""

from __future__ import annotations

import asyncio
import socket
import urllib.request
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from click.testing import CliRunner

import ouroboros.cli as cli_mod
import ouroboros.metrics as metrics_mod
import ouroboros.node as node_mod
from ouroboros.cli import cli
from ouroboros.config import NodeConfig
from ouroboros.node import BitcoinNode


@pytest.fixture
def runner():
    return CliRunner()


@pytest.fixture(autouse=True)
def _restore_event_loop():
    """Click + asyncio.run() helpers can affect the current event loop."""
    yield
    try:
        asyncio.set_event_loop(asyncio.new_event_loop())
    except Exception:
        pass


def _invoke_start_capturing_config(
    runner: CliRunner,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    extra_args: list[str],
):
    """Run ``ouroboros start`` with BitcoinNode stubbed, returning (result, captured_config)."""
    captured: list[dict] = []

    class _StubNode:
        def __init__(self, *args, config=None, **kwargs):
            captured.append(dict(config) if config is not None else {})

        async def run(self):
            return

        async def stop(self):
            return

    monkeypatch.setattr(cli_mod, "BitcoinNode", _StubNode)
    monkeypatch.setattr(
        cli_mod,
        "SyncManager",
        lambda *a, **kw: type("S", (), {"is_synced": lambda self: True})(),
    )
    monkeypatch.setattr(cli_mod.asyncio, "run", lambda coro: (coro.close(), None)[1])

    res = runner.invoke(
        cli,
        [
            "--data-dir",
            str(tmp_path),
            "--network",
            "regtest",
            "start",
            "--force",
            "--rpc-port",
            "0",
            "--p2p-port",
            "0",
            *extra_args,
        ],
    )
    return res, (captured[0] if captured else None)


async def _start_stubbed_node(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    config: dict,
    *,
    init_metrics_spy=None,
) -> BitcoinNode:
    """Run real ``BitcoinNode.start()`` with network/RPC/DB I/O stubbed out.

    Exercises the actual pruner and metrics startup code in ``node.py``
    without opening real P2P/RPC sockets or spawning background watchdog
    threads.
    """
    monkeypatch.setenv("OUROBOROS_LOOP_WATCHDOG", "0")

    class _FakeDB:
        def __init__(self, *_a, **_kw):
            pass

        def get_best_block(self):
            return (b"\x01" * 32, 1)

        def get_block(self, *_a, **_kw):
            return None

        def get_block_by_height(self, *_a, **_kw):
            return None

        def get_prune_height(self):
            return 0

        def close(self):
            pass

    class _FakeWalletManager:
        def __init__(self, *_a, **_kw):
            pass

        def set_database(self, _db):
            pass

        def set_mempool(self, _mp):
            pass

        def load_startup_wallets(self):
            pass

        def get_default_wallet(self):
            return None

        def reconcile_on_load(self):
            pass

    class _FakePeerManager:
        def __init__(self, *_a, **_kw):
            self.peers = {}
            self.inbound_peers = {}
            self.node_network_limited = _kw.get("node_network_limited", False)

        async def start(self, *_a, **_kw):
            pass

        async def stop(self):
            pass

        def register_handler(self, *_a, **_kw):
            pass

        def set_block_sync(self, *_a, **_kw):
            pass

        def set_mempool(self, *_a, **_kw):
            pass

        def set_database(self, *_a, **_kw):
            pass

        def set_compact_block_handler(self, *_a, **_kw):
            pass

        def get_all_peers(self):
            return []

        def get_all_ready_peers(self):
            return []

    class _FakeBlockSync:
        def __init__(self, *_a, **_kw):
            self.pruning_enabled = _kw.get("pruning_enabled", False)

        async def start(self):
            pass

        async def stop(self):
            pass

        def load_rpc_invalidated(self, *_a, **_kw):
            pass

        def load_header_index(self, *_a, **_kw):
            pass

        def set_tip_notifier(self, *_a, **_kw):
            pass

        def set_reorg_handler(self, *_a, **_kw):
            pass

        def set_zmq_publisher(self, *_a, **_kw):
            pass

        def set_block_filter_index(self, *_a, **_kw):
            pass

        def set_coinstats_index(self, *_a, **_kw):
            pass

        def set_txospender_index(self, *_a, **_kw):
            pass

        def set_block_connected_callback(self, *_a, **_kw):
            pass

    class _FakeRPCServer:
        def __init__(self, *_a, **_kw):
            pass

        async def start(self):
            pass

        async def stop(self):
            pass

    class _FakeZMQ:
        def __init__(self, *_a, **_kw):
            self._topic_endpoints = {}

        def configure_endpoint(self, *_a, **_kw):
            pass

        async def start(self):
            pass

        async def stop(self):
            pass

    monkeypatch.setattr(node_mod, "BlockchainDatabase", _FakeDB)
    monkeypatch.setattr(node_mod, "WalletManager", _FakeWalletManager)
    monkeypatch.setattr(node_mod, "PeerManager", _FakePeerManager)
    monkeypatch.setattr(node_mod, "BlockSync", _FakeBlockSync)
    monkeypatch.setattr(node_mod, "RPCServer", _FakeRPCServer)
    monkeypatch.setattr(node_mod, "ZMQNotifier", _FakeZMQ)
    async def _noop_main_loop(self):
        return

    monkeypatch.setattr(BitcoinNode, "_heal_snapshot_base_index", lambda self: None)
    monkeypatch.setattr(BitcoinNode, "_check_synced", lambda self: True)
    monkeypatch.setattr(BitcoinNode, "_register_handlers", lambda self: None)
    monkeypatch.setattr(BitcoinNode, "_main_loop", _noop_main_loop)
    if init_metrics_spy is not None:
        monkeypatch.setattr(node_mod, "init_metrics", init_metrics_spy)

    full_cfg = {
        "datadir": str(tmp_path),
        "network": "regtest",
        "rpc_port": 0,
        "p2p_port": 0,
        "listen": False,
        "dnsseed": False,
        "discover": False,
        "config_path": str(tmp_path / "ouroboros.conf"),
        **config,
    }
    node = BitcoinNode(data_dir=str(tmp_path), network="regtest", config=full_cfg)
    await node.start()
    return node


def _free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


# ---------------------------------------------------------------------------
# CLI --help surface
# ---------------------------------------------------------------------------


def test_start_help_lists_prune_and_metrics_port(runner):
    res = runner.invoke(cli, ["start", "--help"])
    assert res.exit_code == 0, res.output
    assert "--prune" in res.output
    assert "--metrics-port" in res.output


# ---------------------------------------------------------------------------
# --prune CLI parsing, validation, and config precedence
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("value", [0, 1, 550, 10000])
def test_cli_start_accepts_valid_prune_values(runner, tmp_path, monkeypatch, value):
    res, cfg = _invoke_start_capturing_config(
        runner, tmp_path, monkeypatch, ["--prune", str(value)]
    )
    assert res.exit_code == 0, res.output
    assert cfg is not None
    assert cfg["prune"] == value


def test_cli_start_rejects_negative_and_below_minimum_prune(runner, tmp_path, monkeypatch):
    for bad in (-1, 2, 100, 549):
        res, cfg = _invoke_start_capturing_config(
            runner, tmp_path, monkeypatch, ["--prune", str(bad)]
        )
        assert res.exit_code != 0, f"--prune {bad} should be rejected"
        assert "no such option" not in res.output.lower(), res.output
        assert cfg is None


def test_conf_file_prune_loaded_and_cli_precedence(runner, tmp_path, monkeypatch):
    monkeypatch.delenv("OUROBOROS_PRUNE", raising=False)
    conf = tmp_path / "ouroboros.conf"

    # Default when no conf file exists
    default_cfg = NodeConfig(config_path=str(conf), data_dir=str(tmp_path)).to_dict()
    assert default_cfg["prune"] == 0

    # Conf file sets prune=550
    conf.write_text("[network]\nprune=550\n")
    loaded = NodeConfig(config_path=str(conf), data_dir=str(tmp_path)).to_dict()
    assert loaded["prune"] == 550

    # CLI omitting --prune leaves conf value intact in BitcoinNode
    res, cli_cfg = _invoke_start_capturing_config(runner, tmp_path, monkeypatch, [])
    assert res.exit_code == 0, res.output
    assert "prune" not in cli_cfg
    node_from_conf = BitcoinNode(data_dir=str(tmp_path), network="regtest", config=cli_cfg)
    assert node_from_conf.config["prune"] == 550

    # Explicit CLI --prune 0 overrides conf prune=550
    res, cli_cfg_zero = _invoke_start_capturing_config(
        runner, tmp_path, monkeypatch, ["--prune", "0"]
    )
    assert res.exit_code == 0, res.output
    assert cli_cfg_zero["prune"] == 0
    node_overridden = BitcoinNode(
        data_dir=str(tmp_path), network="regtest", config=cli_cfg_zero
    )
    assert node_overridden.config["prune"] == 0

    # Environment variable OUROBOROS_PRUNE overrides conf file
    monkeypatch.setenv("OUROBOROS_PRUNE", "2048")
    env_cfg = NodeConfig(config_path=str(conf), data_dir=str(tmp_path)).to_dict()
    assert env_cfg["prune"] == 2048


# ---------------------------------------------------------------------------
# BitcoinNode.start() pruner initialization from CLI and ouroboros.conf
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_node_start_pruner_from_conf_and_cli_values(tmp_path, monkeypatch):
    monkeypatch.delenv("OUROBOROS_PRUNE", raising=False)
    spy = MagicMock(return_value=False)

    # 1. prune=550 from ouroboros.conf (not in CLI override dict) -> pruner initialized
    d1 = tmp_path / "conf550"
    d1.mkdir()
    (d1 / "ouroboros.conf").write_text("[network]\nprune=550\n")
    node1 = await _start_stubbed_node(d1, monkeypatch, {"metrics_port": 0}, init_metrics_spy=spy)
    try:
        assert node1.pruner is not None
        assert node1.pruner.manual is False
        assert node1.pruner.target_size == 550 * 1024 * 1024
        assert node1.peer_manager.node_network_limited is True
        assert node1.block_sync.pruning_enabled is True
    finally:
        if getattr(node1, "_wallet_reconcile_task", None):
            await node1._wallet_reconcile_task

    # 2. prune=10000 -> pruner initialized with 10000 MiB target
    d2 = tmp_path / "cli10000"
    d2.mkdir()
    node2 = await _start_stubbed_node(
        d2, monkeypatch, {"prune": 10000, "metrics_port": 0}, init_metrics_spy=spy
    )
    try:
        assert node2.pruner is not None
        assert node2.pruner.manual is False
        assert node2.pruner.target_size == 10000 * 1024 * 1024
    finally:
        if getattr(node2, "_wallet_reconcile_task", None):
            await node2._wallet_reconcile_task

    # 3. prune=1 -> manual mode pruner initialized
    d3 = tmp_path / "cli1"
    d3.mkdir()
    node3 = await _start_stubbed_node(
        d3, monkeypatch, {"prune": 1, "metrics_port": 0}, init_metrics_spy=spy
    )
    try:
        assert node3.pruner is not None
        assert node3.pruner.manual is True
    finally:
        if getattr(node3, "_wallet_reconcile_task", None):
            await node3._wallet_reconcile_task

    # 4. prune=0, prune="0", and omitted -> pruner stays None
    for name, extra in [
        ("zero_int", {"prune": 0}),
        ("zero_str", {"prune": "0"}),
        ("omitted", {}),
    ]:
        dn = tmp_path / name
        dn.mkdir()
        node_n = await _start_stubbed_node(
            dn, monkeypatch, {**extra, "metrics_port": 0}, init_metrics_spy=spy
        )
        try:
            assert node_n.pruner is None, f"expected pruner=None for {name}"
            assert node_n.peer_manager.node_network_limited is False
            assert node_n.block_sync.pruning_enabled is False
        finally:
            if getattr(node_n, "_wallet_reconcile_task", None):
                await node_n._wallet_reconcile_task


@pytest.mark.asyncio
@pytest.mark.parametrize("bad_prune", [-1, 100, 549])
async def test_node_start_rejects_invalid_conf_prune(tmp_path, monkeypatch, bad_prune):
    monkeypatch.delenv("OUROBOROS_PRUNE", raising=False)
    (tmp_path / "ouroboros.conf").write_text(f"[network]\nprune={bad_prune}\n")
    with pytest.raises(ValueError):
        await _start_stubbed_node(
            tmp_path,
            monkeypatch,
            {"metrics_port": 0},
            init_metrics_spy=MagicMock(return_value=False),
        )


# ---------------------------------------------------------------------------
# --metrics-port CLI parsing, validation, and config precedence
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("port", [0, 9332, 19332, 65535])
def test_cli_start_accepts_valid_metrics_port(runner, tmp_path, monkeypatch, port):
    res, cfg = _invoke_start_capturing_config(
        runner, tmp_path, monkeypatch, ["--metrics-port", str(port)]
    )
    assert res.exit_code == 0, res.output
    assert cfg is not None
    assert cfg["metrics_port"] == port


def test_cli_start_rejects_invalid_metrics_port(runner, tmp_path, monkeypatch):
    for bad in (-1, 65536):
        res, cfg = _invoke_start_capturing_config(
            runner, tmp_path, monkeypatch, ["--metrics-port", str(bad)]
        )
        assert res.exit_code != 0, f"--metrics-port {bad} should be rejected"
        assert "no such option" not in res.output.lower(), res.output
        assert cfg is None


def test_conf_file_metrics_port_loaded_and_cli_precedence(runner, tmp_path, monkeypatch):
    monkeypatch.delenv("OUROBOROS_METRICS_PORT", raising=False)
    monkeypatch.delenv("OUROBOROS_METRICSPORT", raising=False)
    conf = tmp_path / "ouroboros.conf"

    # Default is 9332 when unset
    default_cfg = NodeConfig(config_path=str(conf), data_dir=str(tmp_path)).to_dict()
    assert default_cfg["metrics_port"] == 9332

    # Conf file metrics_port=0
    conf.write_text("[network]\nmetrics_port=0\n")
    assert NodeConfig(config_path=str(conf), data_dir=str(tmp_path)).to_dict()["metrics_port"] == 0

    # Conf file metricsport=19332 alias
    conf.write_text("[network]\nmetricsport=19332\n")
    assert (
        NodeConfig(config_path=str(conf), data_dir=str(tmp_path)).to_dict()["metrics_port"]
        == 19332
    )

    # CLI omitting --metrics-port preserves conf value
    res, cli_cfg = _invoke_start_capturing_config(runner, tmp_path, monkeypatch, [])
    assert res.exit_code == 0, res.output
    assert "metrics_port" not in cli_cfg
    node_conf = BitcoinNode(data_dir=str(tmp_path), network="regtest", config=cli_cfg)
    assert node_conf.config["metrics_port"] == 19332

    # CLI --metrics-port 0 overrides conf value
    res, cli_zero = _invoke_start_capturing_config(
        runner, tmp_path, monkeypatch, ["--metrics-port", "0"]
    )
    assert res.exit_code == 0, res.output
    node_zero = BitcoinNode(data_dir=str(tmp_path), network="regtest", config=cli_zero)
    assert node_zero.config["metrics_port"] == 0

    # Env OUROBOROS_METRICS_PORT overrides conf
    monkeypatch.setenv("OUROBOROS_METRICS_PORT", "19444")
    assert (
        NodeConfig(config_path=str(conf), data_dir=str(tmp_path)).to_dict()["metrics_port"]
        == 19444
    )


def test_conf_file_default_and_chain_sections_prune_and_metrics_port(tmp_path, monkeypatch):
    """[DEFAULT]-only and chain-section ouroboros.conf entries must be read
    (configparser.has_section('DEFAULT') is always False)."""
    monkeypatch.delenv("OUROBOROS_PRUNE", raising=False)
    monkeypatch.delenv("OUROBOROS_METRICS_PORT", raising=False)
    monkeypatch.delenv("OUROBOROS_METRICSPORT", raising=False)

    # [DEFAULT]-only config file (no [network]/[rpc] section)
    conf_default = tmp_path / "default_only.conf"
    conf_default.write_text("[DEFAULT]\nprune=550\nmetrics_port=0\n")
    d_default = NodeConfig(config_path=str(conf_default), data_dir=str(tmp_path)).to_dict()
    assert d_default["prune"] == 550
    assert d_default["metrics_port"] == 0

    # [DEFAULT] network=regtest selects [regtest] chain section
    conf_chain = tmp_path / "chain_section.conf"
    conf_chain.write_text(
        "[DEFAULT]\nnetwork=regtest\n[regtest]\nprune=1000\nmetricsport=19335\n"
    )
    d_chain = NodeConfig(config_path=str(conf_chain), data_dir=str(tmp_path)).to_dict()
    assert d_chain["prune"] == 1000
    assert d_chain["metrics_port"] == 19335


# ---------------------------------------------------------------------------
# Prometheus HTTP listener behavior for metrics_port=0 vs custom port
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_node_start_metrics_port_0_disables_listener(tmp_path, monkeypatch):
    spy = MagicMock(return_value=True)
    node = await _start_stubbed_node(
        tmp_path, monkeypatch, {"metrics_port": 0}, init_metrics_spy=spy
    )
    try:
        spy.assert_not_called()
    finally:
        if getattr(node, "_wallet_reconcile_task", None):
            await node._wallet_reconcile_task


@pytest.mark.asyncio
async def test_node_start_metrics_port_custom_calls_init_metrics_with_port(
    tmp_path, monkeypatch
):
    monkeypatch.delenv("OUROBOROS_METRICS_PORT", raising=False)
    monkeypatch.delenv("OUROBOROS_METRICSPORT", raising=False)

    # 1. Explicit config metrics_port=19332
    d1 = tmp_path / "cli_port"
    d1.mkdir()
    spy1 = MagicMock(return_value=False)
    node1 = await _start_stubbed_node(
        d1, monkeypatch, {"metrics_port": 19332}, init_metrics_spy=spy1
    )
    try:
        spy1.assert_called_once_with(port=19332)
    finally:
        for t in (getattr(node1, "_wallet_reconcile_task", None), getattr(node1, "_rpc_task", None)):
            if t is not None:
                await t

    # 2. Conf file metrics_port=19334 when CLI omits --metrics-port
    d2 = tmp_path / "conf_port"
    d2.mkdir()
    (d2 / "ouroboros.conf").write_text("[network]\nmetrics_port=19334\n")
    spy2 = MagicMock(return_value=False)
    node2 = await _start_stubbed_node(d2, monkeypatch, {}, init_metrics_spy=spy2)
    try:
        spy2.assert_called_once_with(port=19334)
    finally:
        for t in (getattr(node2, "_wallet_reconcile_task", None), getattr(node2, "_rpc_task", None)):
            if t is not None:
                await t


def test_init_metrics_port_0_does_not_bind_http_server(monkeypatch):
    if not metrics_mod._HAS_PROMETHEUS:
        pytest.skip("prometheus_client not installed")

    start_spy = MagicMock()
    monkeypatch.setattr(metrics_mod, "start_http_server", start_spy)
    prev_started = getattr(metrics_mod, "_server_started", False)
    if hasattr(metrics_mod, "_server_started"):
        monkeypatch.setattr(metrics_mod, "_server_started", False)

    ok = metrics_mod.init_metrics(port=0)
    assert ok is True
    start_spy.assert_not_called()
    if hasattr(metrics_mod, "_server_started"):
        assert metrics_mod._server_started is False
        monkeypatch.setattr(metrics_mod, "_server_started", prev_started)


def test_init_metrics_custom_port_binds_and_serves_metrics(monkeypatch):
    if not metrics_mod._HAS_PROMETHEUS:
        pytest.skip("prometheus_client not installed")

    port = _free_tcp_port()
    servers = []
    real_start = metrics_mod.start_http_server

    def _capture_start(p, *args, **kwargs):
        res = real_start(p, *args, **kwargs)
        if isinstance(res, tuple) and res:
            servers.append(res[0])
        return res

    monkeypatch.setattr(metrics_mod, "start_http_server", _capture_start)
    if hasattr(metrics_mod, "_server_started"):
        monkeypatch.setattr(metrics_mod, "_server_started", False)

    try:
        ok = metrics_mod.init_metrics(port=port)
        assert ok is True
        assert servers, "expected start_http_server to bind the requested port"
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/metrics", timeout=5) as resp:
            body = resp.read().decode("utf-8")
            assert resp.status == 200
            assert "ouroboros_block_height" in body
    finally:
        for srv in servers:
            srv.shutdown()
            srv.server_close()
