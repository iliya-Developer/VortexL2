import logging
import subprocess
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import vortexl2.config as cfg_mod
import vortexl2.easytier_manager as et_mod
import vortexl2.haproxy_manager as hap_mod
import vortexl2.socat_manager as socat_mod
import vortexl2.tunnel as tun_mod
import vortexl2.cron_manager as cron_mod
import vortexl2.dns_manager as dns_mod
import vortexl2.ui as ui_mod
import vortexl2.monitoring as mon_mod


@pytest.fixture
def isolated_dirs(tmp_path, monkeypatch):
    conf_dir = tmp_path / "etc_vortexl2"
    tunnels_dir = conf_dir / "tunnels"
    global_file = conf_dir / "config.yaml"
    dns_file = conf_dir / "dns_config.yaml"

    monkeypatch.setattr(cfg_mod, "CONFIG_DIR", conf_dir)
    monkeypatch.setattr(cfg_mod, "TUNNELS_DIR", tunnels_dir)
    monkeypatch.setattr(cfg_mod, "GLOBAL_CONFIG_FILE", global_file)

    monkeypatch.setattr(et_mod, "CONFIG_DIR", conf_dir)
    monkeypatch.setattr(et_mod, "TUNNELS_DIR", tunnels_dir)

    monkeypatch.setattr(dns_mod, "DNS_CONFIG_FILE", dns_file)
    return conf_dir, tunnels_dir


def test_haproxy_import_does_not_configure_root_logger():
    # Importing haproxy_manager must not call logging.basicConfig()
    assert "basicConfig" not in Path(hap_mod.__file__).read_text()


def test_tunnel_name_validation_blocks_traversal(isolated_dirs):
    with pytest.raises(ValueError):
        cfg_mod.validate_tunnel_name("../etc/passwd")
    with pytest.raises(ValueError):
        cfg_mod.validate_tunnel_name("bad/name")
    assert cfg_mod.validate_tunnel_name("iran-node_1") == "iran-node_1"


def test_mutable_defaults_isolated(isolated_dirs):
    t1 = cfg_mod.TunnelConfig("t1", auto_save=False)
    t2 = cfg_mod.TunnelConfig("t2", auto_save=False)
    t1.add_port(443)
    assert t2.forwarded_ports == []
    assert cfg_mod.TunnelConfig.DEFAULTS["forwarded_ports"] == []

    e1 = et_mod.EasyTierConfig("e1", auto_save=False)
    e2 = et_mod.EasyTierConfig("e2", auto_save=False)
    e1.add_port(8443)
    assert e2.forwarded_ports == []
    assert et_mod.EasyTierConfig.DEFAULTS["forwarded_ports"] == []


def test_l2tp_and_easytier_config_isolation_and_unique_allocation(isolated_dirs):
    cm = cfg_mod.ConfigManager()
    em = et_mod.EasyTierConfigManager()

    l1 = cm.create_tunnel("l2tp-one")
    l1.local_ip = "1.1.1.1"
    l1.remote_ip = "2.2.2.2"
    l1.save()

    l2 = cm.create_tunnel("l2tp-two")
    assert l2.interface_index == 1
    assert l2.tunnel_id != l1.tunnel_id
    assert l2.peer_tunnel_id != l1.peer_tunnel_id
    assert l2.session_id != l1.session_id
    assert l2.interface_ip != l1.interface_ip
    assert l2.remote_forward_ip != l1.remote_forward_ip
    l2.local_ip = "1.1.1.1"
    l2.remote_ip = "3.3.3.3"
    l2.save()

    e1 = em.create_tunnel("very-long-tunnel-name-alpha")
    e1.peer_ip = "4.4.4.4"
    e1.save()

    e2 = em.create_tunnel("very-long-tunnel-name-beta")
    e2.peer_ip = "2001:db8::1"
    e2.save()

    # Cross-mode isolation
    assert cm.list_tunnels() == ["l2tp-one", "l2tp-two"]
    assert em.list_tunnels() == ["very-long-tunnel-name-alpha", "very-long-tunnel-name-beta"]
    assert cm.get_tunnel("very-long-tunnel-name-alpha") is None
    assert em.get_tunnel("l2tp-one") is None

    # Unique EasyTier interface names, ports, RPC ports, and subnets
    assert len(e1.interface_name) <= 15
    assert len(e2.interface_name) <= 15
    assert e1.interface_name != e2.interface_name
    assert e1.port != e2.port
    assert e1.rpc_port != e2.rpc_port
    assert e1.local_ip != e2.local_ip

    # IPv6 peer formatting and shlex quoting
    e2.network_secret = "sec with space"
    cmd_str = e2.get_command_string()
    assert "'sec with space'" in cmd_str
    assert "tcp://[2001:db8::1]:" in cmd_str
    assert f"127.0.0.1:{e2.rpc_port}" in cmd_str
    assert "-m very-long-tunnel-name-beta" in cmd_str


def test_easytier_peer_table_preserves_empty_columns(isolated_dirs, tmp_path, monkeypatch):
    dummy_cli = tmp_path / "easytier-cli"
    dummy_cli.write_text("#!/bin/sh\n")
    monkeypatch.setattr(et_mod, "EASYTIER_CLI", dummy_cli)

    e1 = et_mod.EasyTierConfig("et1", auto_save=False)
    e1.rpc_port = 15899
    mgr = et_mod.EasyTierManager(e1)

    sample_table = """┌────────────┬──────────┬───────┬─────────┬──────┬────────┬────────┬────────┬─────┐
│ ipv4       │ hostname │ cost  │ latency │ loss │ rx     │ tx     │ tunnel │ nat │
├────────────┼──────────┼───────┼─────────┼──────┼────────┼────────┼────────┼─────┤
│ 10.155.0.2 │          │ p2p   │ 12.3ms  │ 0.0% │ 1.2 MB │ 3.4 MB │ tcp    │     │
└────────────┴──────────┴───────┴─────────┴──────┴────────┴────────┴────────┴─────┘"""

    with patch.object(mgr, "_run_command", return_value=(True, sample_table, "")) as mock_run:
        peers = mgr.get_peer_info()

    mock_run.assert_called_once_with([str(dummy_cli), "-p", "127.0.0.1:15899", "peer"])
    assert len(peers) == 1
    assert peers[0]["ipv4"] == "10.155.0.2"
    assert peers[0]["hostname"] == "-"
    assert peers[0]["cost"] == "p2p"
    assert peers[0]["latency"] == "12.3ms"
    assert peers[0]["loss"] == "0.0%"
    assert peers[0]["tunnel"] == "tcp"


def test_haproxy_multi_tunnel_batch_and_rollback(isolated_dirs, tmp_path, monkeypatch):
    cfg_mod.GlobalConfig().tunnel_mode = "l2tpv3"
    cm = cfg_mod.ConfigManager()
    t1 = cm.create_tunnel("tun-a")
    t1.local_ip = "1.1.1.1"
    t1.remote_ip = "2.2.2.2"
    t1.save()

    t2 = cm.create_tunnel("tun-b")
    t2.local_ip = "1.1.1.1"
    t2.remote_ip = "3.3.3.3"
    t2.save()

    hap_file = tmp_path / "haproxy.cfg"
    hap_bak = tmp_path / "haproxy.cfg.bak"
    monkeypatch.setattr(hap_mod, "HAPROXY_CONFIG_DIR", tmp_path)
    monkeypatch.setattr(hap_mod, "HAPROXY_CONFIG_FILE", hap_file)
    monkeypatch.setattr(hap_mod, "HAPROXY_BACKUP_FILE", hap_bak)

    hm = hap_mod.HAProxyManager(t1)
    with patch.object(hm, "_is_port_listening", return_value=False), \
         patch.object(hm, "_validate_config_content", return_value=(True, "OK")), \
         patch.object(hm, "_reload_haproxy", return_value=True) as mock_reload:
        ok, msg = hm.add_multiple_forwards("443, 8443-8444")
        assert ok
        # Single reload for all 3 ports!
        assert mock_reload.call_count == 1

    assert t1.forwarded_ports == [443, 8443, 8444]
    content = hap_file.read_text()
    assert "frontend frontend_tun_a_443" in content
    assert "frontend frontend_tun_a_8443" in content

    # Duplicate port on tunnel 2 rejected
    hm2 = hap_mod.HAProxyManager(t2)
    ok2, msg2 = hm2.create_forward(443)
    assert not ok2
    assert "tun-a" in msg2

    # Rollback if reload fails
    with patch.object(hm2, "_is_port_listening", return_value=False), \
         patch.object(hm2, "_validate_config_content", return_value=(True, "OK")), \
         patch.object(hm2, "_reload_haproxy", return_value=False):
        ok3, _ = hm2.add_multiple_forwards("9000,9001")
        assert not ok3
    assert t2.forwarded_ports == []

    # Invalid port specs rejected
    with pytest.raises(ValueError):
        hap_mod.parse_ports_spec("0")
    with pytest.raises(ValueError):
        hap_mod.parse_ports_spec("500-400")
    with pytest.raises(ValueError):
        hap_mod.parse_ports_spec("1-1000")


def test_socat_port_listening_exact_match_and_safe_stop(isolated_dirs):
    sm = socat_mod.SocatManager()
    ss_out = "LISTEN 0 128 0.0.0.0:4430 0.0.0.0:*\nLISTEN 0 128 [::]:8443 [::]:*\n"
    with patch.object(socat_mod, "run_command", return_value=(True, ss_out, "")):
        assert sm._is_port_listening(443) is False
        assert sm._is_port_listening(4430) is True
        assert sm._is_port_listening(8443) is True


def test_tunnel_manager_exact_checks_and_rp_filter(isolated_dirs):
    cm = cfg_mod.ConfigManager()
    t = cm.create_tunnel("tun1")
    t.local_ip = "1.1.1.1"
    t.remote_ip = "2.2.2.2"
    t.tunnel_id = 10
    t.session_id = 1
    t.encap_type = "udp"
    t.udp_port = 55555
    tm = tun_mod.TunnelManager(t)

    # Tunnel 100 must NOT match tunnel 10
    with patch.object(tun_mod, "run_command", return_value=tun_mod.CommandResult(True, "Tunnel 100, encap IP", "", 0)):
        assert tm.check_tunnel_exists() is False
    with patch.object(tun_mod, "run_command", return_value=tun_mod.CommandResult(True, "Session 1 in tunnel 100", "", 0)):
        assert tm.check_session_exists() is False

    # configure_routing must set rp_filter=0 and NOT overwrite with 2
    calls = []
    def fake_run(cmd, check=False):
        calls.append(cmd)
        return tun_mod.CommandResult(True, "", "", 0)

    with patch.object(tun_mod, "run_command", side_effect=fake_run):
        tm.configure_routing()
    sysctl_cmds = [" ".join(c) for c in calls if isinstance(c, list) and c[0] == "sysctl"]
    assert any("net.ipv4.conf.all.rp_filter=0" in s for s in sysctl_cmds)
    assert any("net.ipv4.conf.l2tpeth0.rp_filter=0" in s for s in sysctl_cmds)
    assert not any("rp_filter=2" in s for s in sysctl_cmds)

    # assign_ip must NOT treat 10.30.30.10 as 10.30.30.1
    t.interface_ip = "10.30.30.1/30"
    ip_calls = []
    def fake_ip_run(cmd, check=False):
        ip_calls.append(cmd)
        if cmd[:3] == ["ip", "addr", "show"]:
            return tun_mod.CommandResult(True, "inet 10.30.30.10/30 scope global l2tpeth0", "", 0)
        return tun_mod.CommandResult(True, "", "", 0)

    with patch.object(tun_mod, "run_command", side_effect=fake_ip_run):
        ok, _ = tm.assign_ip()
    assert ok
    assert any(c[:4] == ["ip", "addr", "add", "10.30.30.1/30"] for c in ip_calls)

    # configure_firewall must check iptables -C before -I
    fw_calls = []
    def fake_fw_run(cmd, check=False):
        fw_calls.append(cmd)
        if cmd[:2] == ["iptables", "-C"]:
            return tun_mod.CommandResult(True, "", "", 0)
        return tun_mod.CommandResult(True, "", "", 0)

    with patch.object(tun_mod, "run_command", side_effect=fake_fw_run):
        ok, _ = tm.configure_firewall()
    assert ok
    assert not any(c[:2] == ["iptables", "-I"] for c in fw_calls)


def test_cron_manager_quotes_and_schedule():
    assert cron_mod._build_cron_schedule(120) == ("0 */2 * * *", "every 2 hours")
    assert cron_mod._build_cron_schedule(1440) == ("0 0 * * *", "every 24 hours")
    with pytest.raises(ValueError):
        cron_mod._build_cron_schedule(0)

    written = []
    with patch.object(cron_mod, "get_cron_jobs", return_value=""), \
         patch.object(cron_mod, "_write_crontab", side_effect=lambda c: (written.append(c), (True, ""))[1]):
        ok, _ = cron_mod.add_easytier_cron(30)
        assert ok
    assert '\\"' not in written[0]
    assert '[ -f "$svc" ]' in written[0]


def test_dns_manager_answer_validation_and_cron(isolated_dirs):
    nxdomain_out = "Server:\t\t1.1.1.1\nAddress:\t1.1.1.1#53\n\n** server can't find bad.example: NXDOMAIN\n"
    valid_out = "Server:\t\t1.1.1.1\nAddress:\t1.1.1.1#53\n\nNon-authoritative answer:\nName:\tone.one.one.one\nAddress: 1.1.1.1\n"
    assert dns_mod._nslookup_has_answer(nxdomain_out, "") is False
    assert dns_mod._nslookup_has_answer(valid_out, "") is True

    ok, _ = dns_mod.set_check_interval(0)
    assert not ok
    ok, _ = dns_mod.set_check_interval(25)
    assert not ok


def test_ui_ip_and_cidr_validation():
    assert ui_mod.is_valid_ip("10.30.30.1") is True
    assert ui_mod.is_valid_ip("10.30.30.1/30") is False
    assert ui_mod.is_valid_ip_or_cidr("10.30.30.1/30") is True
    assert ui_mod.is_valid_ip_or_cidr("10.30.30.1/999") is False
    assert ui_mod.is_valid_ip_or_cidr("10.30.30.1/abc") is False


def test_monitoring_idle_status_and_ping_parse(tmp_path):
    am = mon_mod.AlertManager(log_dir=tmp_path)
    tm = mon_mod.TunnelMonitor(am)
    assert tm._get_connection_status(True, 0.0, 15.0, 0.0) == "IDLE"
    assert tm._get_connection_status(False, 0.0, 15.0, 0.0) == "DISCONNECTED"
    assert tm._get_connection_status(True, 0.0, -1.0, 0.0) == "DISCONNECTED"

    with patch.object(mon_mod.MetricsCollector, "run_command", return_value=(True, "64 bytes from 10.30.30.2: icmp_seq=1 ttl=64 time=14.2 ms")):
        assert mon_mod.MetricsCollector.measure_latency("10.30.30.2") == 14.2
