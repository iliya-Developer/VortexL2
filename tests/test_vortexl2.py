import logging
import subprocess
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import vortexl2.config as cfg_mod
import vortexl2.easytier_manager as et_mod
import vortexl2.paqet_manager as pq_mod
import vortexl2.haproxy_manager as hap_mod
import vortexl2.socat_manager as socat_mod
import vortexl2.tunnel as tun_mod
import vortexl2.cron_manager as cron_mod
import vortexl2.dns_manager as dns_mod
import vortexl2.ui as ui_mod
import vortexl2.monitoring as mon_mod
import vortexl2.nft_manager as nft_mod
import vortexl2.network_check as net_mod
import vortexl2.forward as fwd_mod
import vortexl2.live_monitor as live_mod
import vortexl2.main as main_mod
import vortexl2.web_server as web_mod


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

    monkeypatch.setattr(pq_mod, "CONFIG_DIR", conf_dir)
    monkeypatch.setattr(pq_mod, "TUNNELS_DIR", tunnels_dir)
    monkeypatch.setattr(pq_mod, "PAQET_CONF_DIR", conf_dir / "paqet")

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

    # IP encap must use MTU 1420 and configure proto 115 + interface rules
    t.encap_type = "ip"
    ip_encap_calls = []
    def fake_ip_encap_run(cmd, check=False):
        ip_encap_calls.append(cmd)
        if cmd[:2] == ["iptables", "-C"]:
            return tun_mod.CommandResult(False, "", "", 1)
        return tun_mod.CommandResult(True, "", "", 0)

    with patch.object(tun_mod, "run_command", side_effect=fake_ip_encap_run):
        ok_ip, _ = tm.assign_ip()
        ok_fw, _ = tm.configure_firewall()
    assert ok_ip and ok_fw
    assert any(c == ["ip", "link", "set", "dev", "l2tpeth0", "mtu", "1420"] for c in ip_encap_calls)
    assert any(c == ["iptables", "-I", "INPUT", "-p", "115", "-j", "ACCEPT"] for c in ip_encap_calls)
    assert any(c == ["iptables", "-I", "FORWARD", "-i", "l2tpeth0", "-j", "ACCEPT"] for c in ip_encap_calls)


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


def test_nftables_tcp_udp_both_and_rollback(isolated_dirs, tmp_path, monkeypatch):
    cfg_mod.GlobalConfig().tunnel_mode = "l2tpv3"
    cfg_mod.GlobalConfig().forward_mode = "nftables"
    assert isinstance(fwd_mod.get_forward_manager(), nft_mod.NftablesManager)

    cm = cfg_mod.ConfigManager()
    t1 = cm.create_tunnel("tun-nft")
    t1.local_ip = "1.1.1.1"
    t1.remote_ip = "2.2.2.2"
    t1.save()

    rules_file = tmp_path / "vortexl2-forward.nft"
    monkeypatch.setattr(nft_mod, "NFT_RULES_FILE", rules_file)

    nm = nft_mod.NftablesManager(t1)
    with patch.object(nm, "is_available", return_value=True), \
         patch.object(nft_mod, "_run_cmd", return_value=(True, "", "")):
        ok, msg = nm.add_multiple_forwards("443, 51820", protocol="both")
        assert ok
        assert "BOTH" in msg

    assert t1.forwarded_ports == [443, 51820]
    assert t1.get_port_protocol(443) == "both"
    ruleset = rules_file.read_text()
    assert 'iifname != "l2tpeth0" tcp dport 443 dnat to 10.30.30.2:443' in ruleset
    assert 'iifname != "l2tpeth0" udp dport 443 dnat to 10.30.30.2:443' in ruleset
    assert 'iifname != "l2tpeth0" udp dport 51820 dnat to 10.30.30.2:51820' in ruleset
    assert 'oifname "l2tpeth0" ip daddr 10.30.30.2 masquerade' in ruleset

    # Rollback on nft validation failure
    with patch.object(nm, "is_available", return_value=True), \
         patch.object(nm, "_apply_ruleset", return_value=(False, "syntax error")):
        ok2, _ = nm.create_forward(9999, protocol="udp")
        assert not ok2
    assert 9999 not in t1.forwarded_ports


def test_haproxy_rejects_udp_and_socat_supports_udp(isolated_dirs):
    cfg_mod.GlobalConfig().tunnel_mode = "l2tpv3"
    cm = cfg_mod.ConfigManager()
    t1 = cm.create_tunnel("tun-proto")
    t1.local_ip = "1.1.1.1"
    t1.remote_ip = "2.2.2.2"
    t1.save()

    hm = hap_mod.HAProxyManager(t1)
    ok, msg = hm.create_forward(51820, protocol="udp")
    assert not ok
    assert "nftables" in msg or "socat" in msg

    sm = socat_mod.SocatManager(t1)
    assert sm._get_service_name(51820, "udp") == "vortexl2-socat-udp-51820"
    assert sm._get_service_name(443, "tcp") == "vortexl2-socat-443"

    ss_udp = "UNCONN 0 0 0.0.0.0:51820 0.0.0.0:*\n"
    with patch.object(socat_mod, "run_command", return_value=(True, ss_udp, "")):
        assert sm._is_port_listening(51820, "udp") is True
        assert sm._is_port_listening(5182, "udp") is False


def test_easytier_protocol_encryption_latency_and_mtu(isolated_dirs):
    e = et_mod.EasyTierConfig("et-ws", auto_save=False)
    e.peer_ip = "2001:db8::2"
    e.port = 8443
    e.protocol = "wss"
    e.disable_encryption = True
    e.latency_first = True
    e.mtu = 1380

    args = e.get_command_args()
    assert "--default-protocol" in args and args[args.index("--default-protocol") + 1] == "wss"
    assert "wss://[::]:8443" in args
    assert "wss://[2001:db8::2]:8443" in args
    assert "-u" in args
    assert "--latency-first" in args
    assert "--mtu" in args and args[args.index("--mtu") + 1] == "1380"


def test_network_check_route_conflict_and_probe():
    import ipaddress
    fake_routes = [
        (ipaddress.IPv4Network("172.17.0.0/16"), "docker0"),
        (ipaddress.IPv4Network("10.30.30.0/30"), "l2tpeth0"),
    ]
    with patch.object(net_mod, "get_system_routes", return_value=fake_routes):
        conflict = net_mod.check_subnet_conflict("172.17.5.1/30")
        assert conflict is not None and "docker0" in conflict
        assert net_mod.check_subnet_conflict("10.30.30.1/30", exclude_ifaces={"l2tpeth0"}) is None
        free = net_mod.suggest_free_subnets(count=2, prefix=30)
        assert len(free) == 2
        assert not any(ipaddress.IPv4Network(s).overlaps(fake_routes[0][0]) for s in free)

    fake_ping = subprocess.CompletedProcess(
        args=["ping"], returncode=0, stdout="64 bytes from 10.30.30.2: icmp_seq=1 ttl=64 time=8.75 ms", stderr=""
    )
    with patch.object(net_mod.subprocess, "run", return_value=fake_ping):
        probe = net_mod.probe_tunnel_connectivity("10.30.30.2")
        assert probe["reachable"] is True
        assert probe["latency_ms"] == 8.75


def test_easytier_backup_peers_and_external_node(isolated_dirs):
    e = et_mod.EasyTierConfig("et-relay", auto_save=False)
    e.peer_ip = "1.2.3.4"
    e.port = 2070
    e.protocol = "tcp"
    e.backup_peers = ["5.6.7.8", "wss://relay.example.com:443", "1.2.3.4", "2001:db8::9"]
    e.external_node = "public.easytier.top:11010"

    args = e.get_command_args()
    assert "-e" in args
    assert args[args.index("-e") + 1] == "tcp://public.easytier.top:11010"
    peers_idx = args.index("--peers")
    peer_list = args[peers_idx + 1:]
    assert peer_list == [
        "tcp://1.2.3.4:2070",
        "tcp://5.6.7.8:2070",
        "wss://relay.example.com:443",
        "tcp://[2001:db8::9]:2070",
    ]


def test_live_monitor_snapshot_rates_and_connections(isolated_dirs):
    assert live_mod.format_rate_mbps(1_250_000, 1.0) == "10.00 Mbps"
    assert live_mod.format_rate_mbps(5_000, 1.0) == "40.0 Kbps"

    ss_est = (
        "0 0 1.2.3.4:443 9.9.9.9:51234\n"
        "0 0 1.2.3.4:443 8.8.8.8:51235\n"
        "0 0 [::]:8443 [::1]:40000\n"
    )
    fake_ss = subprocess.CompletedProcess(args=["ss"], returncode=0, stdout=ss_est, stderr="")
    with patch.object(live_mod.subprocess, "run", return_value=fake_ss):
        counts = live_mod.count_active_port_connections([443, 8443, 2053])
    assert counts == {443: 2, 8443: 1, 2053: 0}

    cfg_mod.GlobalConfig().forward_mode = "none"
    cm = cfg_mod.ConfigManager()
    t = cm.create_tunnel("live-tun")
    t.local_ip = "1.1.1.1"
    t.remote_ip = "2.2.2.2"
    t.save()

    em = et_mod.EasyTierConfigManager()
    e = em.create_tunnel("live-et")
    e.peer_ip = "3.3.3.3"
    e.save()

    with patch.object(live_mod, "get_interface_traffic", return_value=(1000, 2000)), \
         patch.object(live_mod, "probe_tunnel_connectivity", return_value={"reachable": True, "latency_ms": 11.5, "rx_bytes": 1000, "tx_bytes": 2000}), \
         patch.object(et_mod.EasyTierManager, "get_status", return_value=(True, "Running")):
        snap, samples = live_mod.collect_live_snapshot({})
    assert snap["engines"] == ["l2tpv3", "easytier", "paqet"]
    assert len(snap["tunnels"]) == 2
    types_by_name = {row["name"]: row["type"] for row in snap["tunnels"]}
    assert types_by_name == {"live-tun": "l2tpv3", "live-et": "easytier"}
    assert "live-tun" in samples and "live-et" in samples
    rendered = live_mod.render_live_dashboard(snap)
    assert rendered is not None


def test_cli_list_status_and_restart(isolated_dirs, capsys):
    import json
    cfg_mod.GlobalConfig().forward_mode = "none"
    cm = cfg_mod.ConfigManager()
    l2 = cm.create_tunnel("cli-l2")
    l2.local_ip = "1.1.1.1"
    l2.remote_ip = "2.2.2.2"
    l2.save()

    em = et_mod.EasyTierConfigManager()
    e = em.create_tunnel("cli-et")
    e.peer_ip = "9.9.9.9"
    e.backup_peers = ["8.8.8.8"]
    e.save()

    with patch.object(et_mod.EasyTierManager, "get_status", return_value=(True, "Running")), \
         patch.object(tun_mod.TunnelManager, "check_tunnel_exists", return_value=True), \
         patch.object(tun_mod.TunnelManager, "check_session_exists", return_value=True):
        rc = main_mod.cmd_list(as_json=True)
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["engines"] == ["l2tpv3", "easytier", "paqet"]
    assert out["counts"] == {"l2tpv3": 1, "easytier": 1, "paqet": 0}
    by_name = {t["name"]: t for t in out["tunnels"]}
    assert by_name["cli-l2"]["type"] == "l2tpv3"
    assert by_name["cli-et"]["type"] == "easytier"
    assert by_name["cli-et"]["backup_peers"] == ["8.8.8.8"]

    fake_sc = subprocess.CompletedProcess(args=["systemctl"], returncode=0, stdout="active\n", stderr="")
    with patch.object(et_mod.EasyTierManager, "get_status", return_value=(True, "Running")), \
         patch.object(tun_mod.TunnelManager, "check_tunnel_exists", return_value=True), \
         patch.object(tun_mod.TunnelManager, "check_session_exists", return_value=True), \
         patch.object(live_mod, "probe_tunnel_connectivity", return_value={"reachable": True, "latency_ms": 9.2, "rx_bytes": 500, "tx_bytes": 600}), \
         patch.object(main_mod.subprocess, "run", return_value=fake_sc):
        rc2 = main_mod.cmd_status(as_json=True)
    assert rc2 == 0
    status_out = json.loads(capsys.readouterr().out)
    assert status_out["services"]["watchdog"] == "active"
    assert len(status_out["tunnels"]) == 2
    assert status_out["tunnels"][0]["latency_ms"] == 9.2

    with patch.object(main_mod, "_ensure_easytier_binaries", return_value=True), \
         patch.object(et_mod.EasyTierManager, "restart_tunnel", return_value=(True, "restarted")) as mock_rst:
        rc3 = main_mod.cmd_restart("cli-et")
    assert rc3 == 0
    mock_rst.assert_called_once()

    with patch.object(tun_mod.TunnelManager, "full_teardown", return_value=(True, "down")), \
         patch.object(tun_mod.TunnelManager, "load_kernel_modules", return_value=(True, "ok")), \
         patch.object(tun_mod.TunnelManager, "full_setup", return_value=(True, "up")) as mock_l2_up:
        rc4 = main_mod.cmd_restart("cli-l2")
    assert rc4 == 0
    mock_l2_up.assert_called_once()


def test_web_panel_auth_api_and_static_spa(isolated_dirs, monkeypatch):
    from fastapi.testclient import TestClient

    conf_dir, _ = isolated_dirs
    monkeypatch.setattr(web_mod, "CONFIG_DIR", conf_dir)
    monkeypatch.setattr(web_mod, "WEB_CONFIG_FILE", conf_dir / "web_config.yaml")
    web_mod.ensure_web_config(initial_password="test-secret-pass")

    client = TestClient(web_mod.app)

    # Health & SPA index
    r_health = client.get("/api/health")
    assert r_health.status_code == 200
    assert r_health.json()["ok"] is True

    r_spa = client.get("/")
    assert r_spa.status_code == 200
    assert "VortexL2" in r_spa.text

    # Unauthenticated overview rejected
    assert client.get("/api/overview").status_code == 401

    # Wrong password rejected
    assert client.post("/api/auth/login", json={"username": "admin", "password": "wrong"}).status_code == 401

    # Valid login sets cookie & returns token
    r_login = client.post("/api/auth/login", json={"username": "admin", "password": "test-secret-pass"})
    assert r_login.status_code == 200
    assert r_login.json()["ok"] is True

    # Authenticated endpoints work
    r_me = client.get("/api/auth/me")
    assert r_me.status_code == 200 and r_me.json()["authenticated"] is True

    r_ov = client.get("/api/overview")
    assert r_ov.status_code == 200
    ov_json = r_ov.json()
    assert ov_json["engines"] == ["l2tpv3", "easytier", "paqet"]
    assert "tunnel_counts" in ov_json
    assert "easytier" in ov_json["services"]
    assert "paqet" in ov_json["services"]

    # Mode switch endpoint removed (both engines run simultaneously)
    assert client.post("/api/mode/tunnel", json={"tunnel_mode": "easytier"}).status_code == 404

    r_def = client.get("/api/network/defaults?side=IRAN&mode=easytier")
    assert r_def.status_code == 200
    assert r_def.json()["mode"] == "easytier"

    r_dns = client.get("/api/dns")
    assert r_dns.status_code == 200

    # Change password and verify new password works
    r_pw = client.post("/api/auth/password", json={"current_password": "test-secret-pass", "new_password": "new-pass-99"})
    assert r_pw.status_code == 200
    client.post("/api/auth/logout")
    assert client.post("/api/auth/login", json={"username": "admin", "password": "new-pass-99"}).status_code == 200


def test_simultaneous_l2tp_and_easytier_forwards_and_apply(isolated_dirs, tmp_path, monkeypatch):
    cfg_mod.GlobalConfig().forward_mode = "nftables"
    cm = cfg_mod.ConfigManager()
    l2 = cm.create_tunnel("mix-l2")
    l2.local_ip = "1.1.1.1"
    l2.remote_ip = "2.2.2.2"
    l2.save()

    em = et_mod.EasyTierConfigManager()
    et = em.create_tunnel("mix-et")
    et.peer_ip = "3.3.3.3"
    et.save()

    rules_file = tmp_path / "vortexl2-forward.nft"
    monkeypatch.setattr(nft_mod, "NFT_RULES_FILE", rules_file)

    nm_l2 = nft_mod.NftablesManager(l2)
    nm_et = nft_mod.NftablesManager(et)
    with patch.object(nm_l2, "is_available", return_value=True), \
         patch.object(nm_et, "is_available", return_value=True), \
         patch.object(nft_mod, "_run_cmd", return_value=(True, "", "")):
        ok1, _ = nm_l2.create_forward(443, protocol="tcp")
        ok2, _ = nm_et.create_forward(8443, protocol="udp")
        # Cross-engine duplicate port must be rejected
        ok_dup, msg_dup = nm_et.create_forward(443, protocol="tcp")

    assert ok1 and ok2
    assert not ok_dup and "mix-l2" in msg_dup
    ruleset = rules_file.read_text()
    assert "tcp dport 443 dnat to 10.30.30.2:443" in ruleset
    assert "udp dport 8443 dnat to 10.155.155.2:8443" in ruleset

    # cmd_apply applies both L2TPv3 and EasyTier simultaneously
    with patch.object(tun_mod.TunnelManager, "load_kernel_modules", return_value=(True, "ok")), \
         patch.object(tun_mod.TunnelManager, "full_setup", return_value=(True, "l2 ok")) as mock_l2, \
         patch.object(main_mod, "_ensure_easytier_binaries", return_value=True), \
         patch.object(et_mod.EasyTierManager, "start_tunnel", return_value=(True, "et ok")) as mock_et:
        rc = main_mod.cmd_apply()
    assert rc == 0
    mock_l2.assert_called_once()
    mock_et.assert_called_once()


def test_tunnel_tester_two_way_and_one_way_and_api(isolated_dirs, tmp_path, monkeypatch):
    import vortexl2.tunnel_tester as tester_mod
    from fastapi.testclient import TestClient

    conf_dir, _ = isolated_dirs
    monkeypatch.setattr(web_mod, "CONFIG_DIR", conf_dir)
    monkeypatch.setattr(web_mod, "WEB_CONFIG_FILE", conf_dir / "web_config.yaml")
    web_mod.ensure_web_config(initial_password="tester-pass")

    srv = tester_mod.ProbeServer(host="127.0.0.1", port=0, token="tok-123", cert_dir=tmp_path)
    ok, msg = srv.start()
    assert ok, msg
    try:
        report = tester_mod.run_tunnel_test(
            target="127.0.0.1",
            port=srv.bound_port,
            token="tok-123",
            count=2,
            timeout_sec=1.0,
            speed_test=True,
            speed_duration_sec=0.25,
        )
        assert report["mode"] == "two_way"
        by_id = {r["id"]: r for r in report["results"]}
        for key in ("l2tpv3_udp", "easytier_tcp", "easytier_udp", "easytier_ws", "easytier_wg"):
            assert by_id[key]["status"] == "pass", f"{key} failed: {by_id[key]}"
            assert by_id[key]["reachable"] is True
            assert (by_id[key].get("tx_mbps") or 0) > 0, f"{key} missing tx_mbps: {by_id[key]}"
            assert (by_id[key].get("rx_mbps") or 0) > 0, f"{key} missing rx_mbps: {by_id[key]}"
            assert (by_id[key].get("throughput_mbps") or 0) > 0
        if srv.tls_supported:
            assert by_id["easytier_wss"]["status"] == "pass"
            assert (by_id["easytier_wss"].get("tx_mbps") or 0) > 0
            assert (by_id["easytier_wss"].get("rx_mbps") or 0) > 0
        assert "paqet_ready" in report["readiness"]
        assert "paqet_raw" in by_id
        if srv.raw_ip_supported:
            assert by_id["l2tpv3_ip"]["status"] == "pass"
            assert (by_id["l2tpv3_ip"].get("tx_mbps") or 0) > 0
            assert (by_id["l2tpv3_ip"].get("rx_mbps") or 0) > 0
        if srv.raw_tcp_supported:
            assert by_id["paqet_raw"]["status"] == "pass", f"paqet_raw failed: {by_id['paqet_raw']}"
            assert (by_id["paqet_raw"].get("tx_mbps") or 0) > 0, f"paqet_raw missing tx_mbps: {by_id['paqet_raw']}"
            assert (by_id["paqet_raw"].get("rx_mbps") or 0) > 0, f"paqet_raw missing rx_mbps: {by_id['paqet_raw']}"
        assert report["recommended"]["prefill"] is not None
        assert report["recommended"]["prefill"]["remote_ip"] == "127.0.0.1"
        assert (report["recommended"].get("throughput_mbps") or 0) > 0

        # Token mismatch should report explicit mismatch diagnostic
        mismatch = tester_mod.run_tunnel_test(
            target="127.0.0.1",
            port=srv.bound_port,
            token="wrong-tok",
            count=2,
            timeout_sec=0.6,
        )
        assert mismatch["mode"] == "one_way"
        assert "mismatch" in (mismatch.get("diag_summary") or "").lower()
    finally:
        closed_port = srv.bound_port
        srv.stop()

    # One-way fallback when no listener is running
    fallback = tester_mod.run_tunnel_test(
        target="127.0.0.1",
        port=closed_port,
        token="tok-123",
        count=2,
        timeout_sec=0.4,
    )
    assert fallback["mode"] == "one_way"
    assert fallback.get("diag_summary")
    assert any(r["id"] == "paqet_raw" and r["engine"] == "paqet" for r in fallback["results"])
    assert all(r["status"] == "untested" for r in fallback["results"])

    # Web API endpoints for listener & test run
    client = TestClient(web_mod.app)
    assert client.post("/api/auth/login", json={"username": "admin", "password": "tester-pass"}).status_code == 200
    r_st = client.get("/api/tester/listener")
    assert r_st.status_code == 200 and r_st.json()["running"] is False

    r_start = client.post("/api/tester/listener", json={"action": "start", "port": closed_port, "token": "api-tok"})
    assert r_start.status_code == 200 and r_start.json()["running"] is True
    try:
        r_run = client.post("/api/tester/run", json={"target_ip": "127.0.0.1", "port": closed_port, "token": "api-tok", "count": 2, "speed_test": True})
        assert r_run.status_code == 200
        d_run = r_run.json()
        assert d_run["mode"] == "two_way"
        by_id_api = {r["id"]: r for r in d_run["results"]}
        assert (by_id_api["easytier_tcp"].get("rx_mbps") or 0) > 0
        assert (by_id_api["easytier_udp"].get("tx_mbps") or 0) > 0

        # High packet count up to 1000 supported; >1000 rejected
        assert client.post("/api/tester/run", json={"target_ip": "127.0.0.1", "port": closed_port, "token": "api-tok", "count": 1001}).status_code == 422
        r_1000 = client.post("/api/tester/run", json={"target_ip": "127.0.0.1", "port": closed_port, "token": "api-tok", "count": 1000, "speed_test": False})
        assert r_1000.status_code == 200
        d_1000 = r_1000.json()
        assert d_1000["mode"] == "two_way"
        by_id_1000 = {r["id"]: r for r in d_1000["results"]}
        assert by_id_1000["easytier_tcp"]["sent"] == 1000 and by_id_1000["easytier_tcp"]["received"] == 1000
        assert by_id_1000["easytier_udp"]["sent"] == 1000 and by_id_1000["easytier_udp"]["received"] >= 950
        assert by_id_1000["easytier_ws"]["sent"] == 1000 and by_id_1000["easytier_ws"]["received"] == 1000
    finally:
        r_stop = client.post("/api/tester/listener", json={"action": "stop"})
        assert r_stop.status_code == 200 and r_stop.json()["running"] is False


def test_web_panel_port_config_api_and_cli(isolated_dirs, monkeypatch, capsys):
    import json
    import socket
    from fastapi.testclient import TestClient

    conf_dir, _ = isolated_dirs
    monkeypatch.setattr(web_mod, "CONFIG_DIR", conf_dir)
    monkeypatch.setattr(web_mod, "WEB_CONFIG_FILE", conf_dir / "web_config.yaml")
    monkeypatch.setattr(web_mod, "_service_state", lambda unit: "inactive")
    monkeypatch.setattr(web_mod, "_sync_web_systemd_unit", lambda: False)
    monkeypatch.setattr(web_mod, "_allow_ufw_tcp_port", lambda port: None)
    web_mod.ensure_web_config(initial_password="port-pass")

    client = TestClient(web_mod.app)
    assert client.post("/api/auth/login", json={"username": "admin", "password": "port-pass"}).status_code == 200

    # Default port is 8080
    r_get = client.get("/api/system/web-port")
    assert r_get.status_code == 200
    assert r_get.json()["port"] == 8080
    assert client.get("/api/overview").json()["web_port"] == 8080

    # Find a free ephemeral port and switch to it
    probe_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    probe_sock.bind(("127.0.0.1", 0))
    free_port = probe_sock.getsockname()[1]
    probe_sock.close()

    r_set = client.post("/api/system/web-port", json={"port": free_port})
    assert r_set.status_code == 200
    assert r_set.json()["port"] == free_port
    assert web_mod.get_web_port() == free_port
    assert client.get("/api/overview").json()["web_port"] == free_port

    # Invalid port rejected by Pydantic
    assert client.post("/api/system/web-port", json={"port": 70000}).status_code == 422

    # Occupied port rejected cleanly without overwriting saved port
    busy_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    busy_sock.bind(("0.0.0.0", 0))
    busy_sock.listen(1)
    busy_port = busy_sock.getsockname()[1]
    try:
        r_busy = client.post("/api/system/web-port", json={"port": busy_port})
        assert r_busy.status_code == 400
        assert "unavailable" in r_busy.json()["detail"].lower()
        assert web_mod.get_web_port() == free_port
    finally:
        busy_sock.close()

    # CLI web-port get & set
    assert main_mod.cmd_web_port(None, as_json=True) == 0
    out_get = json.loads(capsys.readouterr().out)
    assert out_get["port"] == free_port

    probe_sock2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    probe_sock2.bind(("127.0.0.1", 0))
    free_port2 = probe_sock2.getsockname()[1]
    probe_sock2.close()

    assert main_mod.cmd_web_port(str(free_port2), as_json=True) == 0
    out_set = json.loads(capsys.readouterr().out)
    assert out_set["ok"] is True and out_set["port"] == free_port2
    assert web_mod.get_web_port() == free_port2


def test_easytier_listener_only_mode_and_outbound_stall_diag(isolated_dirs, monkeypatch):
    import vortexl2.easytier_manager as et_mod
    import vortexl2.web_server as web_mod
    import vortexl2.tunnel_tester as tester_mod
    from fastapi.testclient import TestClient

    conf_dir, _ = isolated_dirs
    monkeypatch.setattr(web_mod, "CONFIG_DIR", conf_dir)
    monkeypatch.setattr(web_mod, "WEB_CONFIG_FILE", conf_dir / "web_config.yaml")
    web_mod.ensure_web_config(initial_password="et-pass")

    # Listener-only EasyTierConfig has is_configured() == True and omits --peers
    cfg = et_mod.EasyTierConfig("et-listen", auto_save=False)
    assert cfg.is_configured() is False
    cfg._config["peer_ip"] = None
    cfg._config["listener_only"] = True
    assert cfg.is_configured() is True
    args = cfg.get_command_args()
    assert "--peers" not in args
    assert "--listeners" in args

    # API create with blank peer_ip succeeds and sets listener_only=True
    client = TestClient(web_mod.app)
    assert client.post("/api/auth/login", json={"username": "admin", "password": "et-pass"}).status_code == 200
    with patch("vortexl2.main._ensure_easytier_binaries", return_value=True), \
         patch.object(et_mod.EasyTierManager, "start_tunnel", return_value=(True, "started")):
        r = client.post("/api/tunnels/easytier", json={
            "name": "et-rev",
            "side": "IRAN",
            "local_ip": "10.155.155.1",
            "peer_ip": "",
            "port": 2070,
            "protocol": "tcp",
            "network_secret": "sec",
            "remote_forward_ip": "10.155.155.2",
        })
    assert r.status_code == 200
    saved = et_mod.EasyTierConfigManager().get_tunnel("et-rev")
    assert saved is not None and saved.peer_ip is None and saved.is_configured() is True

    # Outbound upload stall diagnostic triggers when rx_mbps > 0 and all tx_mbps are None
    with patch.object(tester_mod, "_probe_tcp_hello", return_value=(True, {"raw115": "1", "tls": "1", "speed": "1"}, None)), \
         patch.object(tester_mod, "_probe_icmp", return_value={"reachable": True, "sent": 2, "received": 2, "loss_pct": 0.0, "avg_ms": 85.0, "min_ms": 84.0, "max_ms": 86.0, "jitter_ms": 1.0}), \
         patch.object(tester_mod, "_probe_raw_l2tp_ip", return_value={"reachable": False, "sent": 2, "received": 0, "loss_pct": 100.0, "avg_ms": None, "min_ms": None, "max_ms": None, "jitter_ms": None}), \
         patch.object(tester_mod, "_probe_udp_echo", return_value={"reachable": True, "sent": 2, "received": 2, "loss_pct": 0.0, "avg_ms": 86.0, "min_ms": 85.0, "max_ms": 87.0, "jitter_ms": 1.0}), \
         patch.object(tester_mod, "_probe_tcp_echo", return_value={"reachable": True, "sent": 2, "received": 2, "loss_pct": 0.0, "avg_ms": 85.0, "min_ms": 84.0, "max_ms": 86.0, "jitter_ms": 1.0}), \
         patch.object(tester_mod, "_probe_ws_echo", return_value={"reachable": True, "sent": 2, "received": 2, "loss_pct": 0.0, "avg_ms": 87.0, "min_ms": 86.0, "max_ms": 88.0, "jitter_ms": 1.0}), \
         patch.object(tester_mod, "_speed_test_udp", return_value=(None, None)), \
         patch.object(tester_mod, "_speed_test_tcp", return_value=(None, 120.0)), \
         patch.object(tester_mod, "_speed_test_ws", return_value=(None, 140.0)):
        rep = tester_mod.run_tunnel_test("1.2.3.4", port=20999, token="tok", count=2, speed_test=True)
    assert "reverse-connect" in (rep.get("diag_summary") or "").lower()


def test_tunnel_tester_paqet_hello_fallback(tmp_path):
    import vortexl2.tunnel_tester as tester_mod

    srv = tester_mod.ProbeServer(host="127.0.0.1", port=0, token="pq-tok", cert_dir=tmp_path)
    ok, msg = srv.start()
    assert ok, msg
    try:
        if not srv.raw_tcp_supported:
            return
        # Token mismatch over raw TCP PSH+ACK HELLO must report explicit mismatch
        ok_bad, _, err_bad = tester_mod._probe_raw_paqet_hello("127.0.0.1", srv.bound_port, "wrong-tok", timeout_sec=0.8)
        assert ok_bad is False and err_bad and "mismatch" in err_bad.lower()

        # When TCP/UDP/IP-115 HELLO all fail, Paqet raw TCP PSH+ACK HELLO still enters two_way mode
        with patch.object(tester_mod, "_probe_tcp_hello", return_value=(False, {}, "timed out")), \
             patch.object(tester_mod, "_probe_udp_hello", return_value=(False, {}, "timed out")), \
             patch.object(tester_mod, "_probe_raw_hello", return_value=(False, {})):
            rep = tester_mod.run_tunnel_test(
                "127.0.0.1",
                port=srv.bound_port,
                token="pq-tok",
                count=2,
                timeout_sec=0.8,
                speed_test=True,
                speed_duration_sec=0.25,
            )
        assert rep["mode"] == "two_way"
        assert "paqet bypass" in (rep.get("diag_summary") or "").lower()
        by_id = {r["id"]: r for r in rep["results"]}
        assert by_id["paqet_raw"]["status"] == "pass"
        assert (by_id["paqet_raw"].get("tx_mbps") or 0) > 0
        assert (by_id["paqet_raw"].get("rx_mbps") or 0) > 0
    finally:
        srv.stop()


def test_hole_punch_probe_and_api(isolated_dirs, monkeypatch):
    import socket
    from concurrent.futures import ThreadPoolExecutor
    from fastapi.testclient import TestClient
    import vortexl2.tunnel_tester as tester_mod

    conf_dir, _ = isolated_dirs
    monkeypatch.setattr(web_mod, "CONFIG_DIR", conf_dir)
    monkeypatch.setattr(web_mod, "WEB_CONFIG_FILE", conf_dir / "web_config.yaml")
    web_mod.ensure_web_config(initial_password="hp-pass")

    s1 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s1.bind(("127.0.0.1", 0))
    port1 = s1.getsockname()[1]
    s1.close()

    s2 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s2.bind(("127.0.0.1", 0))
    port2 = s2.getsockname()[1]
    s2.close()

    # Exact 2-host simultaneous hole-punch across distinct ports (UDP + Paqet Raw TCP + TCP)
    with ThreadPoolExecutor(max_workers=2) as pool:
        f1 = pool.submit(tester_mod.run_hole_punch_probe, "127.0.0.1", port2, "hp-tok", 0.8, port1)
        f2 = pool.submit(tester_mod.run_hole_punch_probe, "127.0.0.1", port1, "hp-tok", 0.8, port2)
        r1 = f1.result()
        r2 = f2.result()

    by1 = {x["id"]: x for x in r1["results"]}
    by2 = {x["id"]: x for x in r2["results"]}
    assert by1["udp_hp"]["status"] == "pass", by1["udp_hp"]
    assert by2["udp_hp"]["status"] == "pass", by2["udp_hp"]
    assert by1["tcp_hp"]["status"] == "pass", by1["tcp_hp"]
    assert by2["tcp_hp"]["status"] == "pass", by2["tcp_hp"]
    if by1["paqet_hp"]["status"] != "skipped":
        assert by1["paqet_hp"]["status"] == "pass", by1["paqet_hp"]
        assert by2["paqet_hp"]["status"] == "pass", by2["paqet_hp"]

    client = TestClient(web_mod.app)
    assert client.post("/api/auth/login", json={"username": "admin", "password": "hp-pass"}).status_code == 200
    r_api = client.post("/api/tester/hole-punch", json={
        "target_ip": "127.0.0.1",
        "port": port2,
        "token": "hp-tok",
        "duration_sec": 0.4,
    })
    assert r_api.status_code == 200
    assert len(r_api.json()["results"]) == 3


def test_paqet_config_isolation_yaml_parsers_and_api(isolated_dirs, monkeypatch):
    from fastapi.testclient import TestClient

    conf_dir, _ = isolated_dirs
    monkeypatch.setattr(web_mod, "CONFIG_DIR", conf_dir)
    monkeypatch.setattr(web_mod, "WEB_CONFIG_FILE", conf_dir / "web_config.yaml")
    web_mod.ensure_web_config(initial_password="paqet-pass")

    # 1. Mutable defaults isolation
    p1 = pq_mod.PaqetConfig("pq1", auto_save=False)
    p2 = pq_mod.PaqetConfig("pq2", auto_save=False)
    p1._config["forward_rules"] = [{"listen": "0.0.0.0:8443", "target": "127.0.0.1:443", "protocol": "tcp"}]
    assert p2.forward_rules == []

    # 2. Cross-engine isolation (ConfigManager must ignore Paqet YAMLs)
    cm = cfg_mod.ConfigManager()
    em = et_mod.EasyTierConfigManager()
    pm = pq_mod.PaqetConfigManager()

    l2 = cm.create_tunnel("iso-l2")
    l2.local_ip = "1.1.1.1"
    l2.remote_ip = "2.2.2.2"
    l2.save()

    et = em.create_tunnel("iso-et")
    et.peer_ip = "3.3.3.3"
    et.save()

    pq = pm.create_tunnel("iso-pq", role="client")
    pq._config["interface"] = "eth0"
    pq._config["local_ip"] = "203.0.113.10"
    pq._config["router_mac"] = "aa:bb:cc:dd:ee:ff"
    pq._config["server_addr"] = "198.51.100.20:9999"
    pq._config["kcp_key"] = "secret-key-123"
    pq._config["socks5_enabled"] = True
    pq._config["socks5_listen"] = "127.0.0.1:1080"
    pq._config["forward_rules"] = [{"listen": "0.0.0.0:8443", "target": "127.0.0.1:443", "protocol": "tcp"}]
    pq.save()

    assert cm.list_tunnels() == ["iso-l2"]
    assert em.list_tunnels() == ["iso-et"]
    assert pm.list_tunnels() == ["iso-pq"]
    assert cm.get_tunnel("iso-pq") is None
    assert em.get_tunnel("iso-pq") is None
    assert pm.get_tunnel("iso-l2") is None
    assert pm.get_tunnel("iso-et") is None

    # 3. YAML rendering (client & server)
    client_doc = pq.build_paqet_yaml()
    assert client_doc["role"] == "client"
    assert client_doc["network"]["interface"] == "eth0"
    assert client_doc["network"]["ipv4"]["addr"] == "203.0.113.10:0"
    assert client_doc["network"]["ipv4"]["router_mac"] == "aa:bb:cc:dd:ee:ff"
    assert client_doc["server"]["addr"] == "198.51.100.20:9999"
    assert client_doc["socks5"] == [{"listen": "127.0.0.1:1080"}]
    assert client_doc["forward"] == [{"listen": "0.0.0.0:8443", "target": "127.0.0.1:443", "protocol": "tcp"}]
    assert client_doc["transport"]["protocol"] == "kcp"
    assert client_doc["transport"]["key"] == "secret-key-123"
    assert "key" not in client_doc["transport"]["kcp"]

    srv = pq_mod.PaqetConfig("iso-srv", auto_save=False)
    srv._config.update({
        "role": "server",
        "interface": "ens3",
        "local_ip": "198.51.100.20",
        "router_mac": "11:22:33:44:55:66",
        "port": 9999,
        "kcp_key": "srv-key",
        "kcp_mode": "manual",
        "kcp_block": "aes-128-gcm",
    })
    srv_doc = srv.build_paqet_yaml()
    assert srv_doc["role"] == "server"
    assert srv_doc["listen"]["addr"] == ":9999"
    assert srv_doc["network"]["ipv4"]["addr"] == "198.51.100.20:9999"
    assert srv_doc["transport"]["key"] == "srv-key"
    assert srv_doc["transport"]["kcp"]["nodelay"] == 1
    assert srv_doc["transport"]["kcp"]["acknodelay"] is True

    # 4. Forward rules normalization
    norm_str = pq_mod.normalize_forward_rules("0.0.0.0:8080->127.0.0.1:80/tcp, 9000, invalid")
    assert norm_str == [
        {"listen": "0.0.0.0:8080", "target": "127.0.0.1:80", "protocol": "tcp"},
        {"listen": "0.0.0.0:9000", "target": "127.0.0.1:9000", "protocol": "tcp"},
    ]
    norm_dict = pq_mod.normalize_forward_rules([
        {"listen": "127.0.0.1:5353", "target": "8.8.8.8:53", "protocol": "udp"},
        {"listen": "0.0.0.0:99999", "target": "127.0.0.1:80", "protocol": "tcp"},
    ])
    assert norm_dict == [{"listen": "127.0.0.1:5353", "target": "8.8.8.8:53", "protocol": "udp"}]

    # 5. Server iptables rules builder
    cmds = pq_mod.build_server_iptables_commands(9999, "vortexl2-paqet-iso-srv")
    assert len(cmds) == 3
    assert cmds[0][0:2] == ["raw", "PREROUTING"] and "NOTRACK" in cmds[0] and "--dport" in cmds[0]
    assert cmds[1][0:2] == ["raw", "OUTPUT"] and "NOTRACK" in cmds[1] and "--sport" in cmds[1]
    assert cmds[2][0:2] == ["mangle", "OUTPUT"] and "RST" in cmds[2] and "DROP" in cmds[2]
    assert all("vortexl2-paqet-iso-srv" in c for c in cmds)

    # 6. Network parsers
    gw, dev = pq_mod.parse_default_route_output("default via 203.0.113.1 dev eth0 proto static\n")
    assert gw == "203.0.113.1" and dev == "eth0"
    ipv4 = pq_mod.parse_ip_addr_ipv4(
        "2: eth0    inet 127.0.0.1/8 scope host lo\n"
        "2: eth0    inet 203.0.113.10/24 brd 203.0.113.255 scope global eth0\n"
    )
    assert ipv4 == "203.0.113.10"
    mac = pq_mod.parse_neigh_mac(
        "203.0.113.1 dev eth0 lladdr AA:BB:CC:DD:EE:FF REACHABLE\n",
        target_ip="203.0.113.1",
    )
    assert mac == "aa:bb:cc:dd:ee:ff"

    # 7. FastAPI endpoints
    cfg_mod.GlobalConfig().forward_mode = "nftables"
    client = TestClient(web_mod.app)
    assert client.post("/api/auth/login", json={"username": "admin", "password": "paqet-pass"}).status_code == 200

    with patch.object(pq_mod.PaqetManager, "check_paqet_installed", return_value=True), \
         patch.object(pq_mod.PaqetManager, "get_paqet_version", return_value="v1.0.0-alpha.22"), \
         patch.object(pq_mod.PaqetManager, "get_status", return_value=(True, "Running")), \
         patch.object(pq_mod.PaqetManager, "start_tunnel", return_value=(True, "started")), \
         patch.object(pq_mod.PaqetManager, "full_teardown", return_value=(True, "stopped")), \
         patch.object(pq_mod.PaqetManager, "ping_test", return_value=(True, "pong 12ms")):
        r_st = client.get("/api/paqet/status")
        assert r_st.status_code == 200 and r_st.json()["installed"] is True

        r_sec = client.get("/api/paqet/generate-secret")
        assert r_sec.status_code == 200 and len(r_sec.json()["kcp_key"]) >= 16

        r_def = client.get("/api/network/defaults?side=IRAN&mode=paqet")
        assert r_def.status_code == 200 and r_def.json()["mode"] == "paqet"

        r_create = client.post("/api/tunnels/paqet", json={
            "name": "api-pq",
            "role": "client",
            "interface": "eth0",
            "local_ip": "203.0.113.10",
            "router_mac": "aa:bb:cc:dd:ee:ff",
            "port": 9999,
            "server_addr": "198.51.100.20:9999",
            "kcp_key": "api-kcp-key",
            "kcp_mode": "fast",
            "kcp_block": "aes",
            "conn": 2,
            "mtu": 1350,
            "socks5_enabled": True,
            "socks5_listen": "127.0.0.1:1080",
            "forward_rules": [{"listen": "0.0.0.0:8443", "target": "127.0.0.1:443", "protocol": "tcp"}],
        })
        assert r_create.status_code == 200, r_create.text

        r_list = client.get("/api/tunnels/paqet")
        assert r_list.status_code == 200
        names = [t["name"] for t in r_list.json()["tunnels"]]
        assert "api-pq" in names and "iso-pq" in names

        # External port forward API must reject Paqet tunnels
        r_fwd = client.post("/api/forwards/add", json={"tunnel_name": "api-pq", "ports": "443", "protocol": "tcp"})
        assert r_fwd.status_code == 400 and "built-in" in r_fwd.json()["detail"].lower()

        r_ping = client.post("/api/tunnels/paqet/api-pq/ping")
        assert r_ping.status_code == 200 and r_ping.json()["ok"] is True

        r_del = client.delete("/api/tunnels/paqet/api-pq")
        assert r_del.status_code == 200
        assert pm.get_tunnel("api-pq") is None


def test_systemd_start_limit_directives_in_unit_section(isolated_dirs, tmp_path, monkeypatch):
    import vortexl2.easytier_manager as et_mod
    import vortexl2.paqet_manager as pq_mod
    import vortexl2.socat_manager as socat_mod

    # Check Paqet unit generation
    pq = pq_mod.PaqetConfig("unit-pq", auto_save=False)
    pq._config.update({"role": "server", "port": 9999, "kcp_key": "k", "interface": "eth0", "local_ip": "1.2.3.4", "router_mac": "aa:bb:cc:dd:ee:ff"})
    pq_mgr = pq_mod.PaqetManager(pq)
    unit_file = tmp_path / "pq.service"
    real_path = pq_mod.Path

    class FakePath:
        def __new__(cls, p):
            if str(p).startswith("/etc/systemd/system/"):
                return unit_file
            return real_path(p)

    monkeypatch.setattr(pq_mod, "Path", FakePath)
    monkeypatch.setattr(pq_mgr, "_run_command", lambda *a, **kw: (True, "", ""))
    ok, _ = pq_mgr._create_service_file()
    assert ok
    text = unit_file.read_text()
    unit_sec, rest = text.split("[Service]", 1)
    assert "StartLimitIntervalSec=60" in unit_sec and "StartLimitBurst=5" in unit_sec
    assert "StartLimitIntervalSec" not in rest and "StartLimitBurst" not in rest

    # Also verify source templates in easytier_manager and socat_manager do not place StartLimit under [Service]
    for mod in (et_mod, socat_mod):
        mod_file = getattr(mod, "__file__", None)
        assert mod_file is not None
        src = Path(mod_file).read_text()
        assert "[Service]" in src
        for block in src.split("[Unit]")[1:]:
            u_part, s_part = block.split("[Service]", 1)
            assert "StartLimitIntervalSec" in u_part
            assert "StartLimitIntervalSec" not in s_part.split("[Install]", 1)[0]


def test_speed_test_accuracy_checksum_and_burst_clamping():
    import os
    import socket
    import threading
    import vortexl2.tunnel_tester as tester_mod

    # 1. C-speed RFC 1071 checksum matches byte-by-byte reference on odd and even lengths
    for n in (1, 17, 40, 1359, 1360):
        raw = os.urandom(n)
        padded = raw + (b"\x00" if n % 2 else b"")
        ref = sum(int.from_bytes(padded[i:i + 2], "big") for i in range(0, len(padded), 2))
        while ref >> 16:
            ref = (ref & 0xFFFF) + (ref >> 16)
        assert tester_mod._internet_checksum(raw) == ((~ref) & 0xFFFF)

    # 2. Truncated UDP download burst with DOWN_END span_ms prevents fake spike
    srv_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv_sock.bind(("127.0.0.1", 0))
    srv_port = srv_sock.getsockname()[1]
    srv_sock.settimeout(0.5)
    stop = threading.Event()

    def _mock_udp_burst():
        while not stop.is_set():
            try:
                data, addr = srv_sock.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                break
            text = data.decode("utf-8", errors="ignore")
            parts = text.split(":")
            if len(parts) >= 4 and parts[2] == "UP_START":
                srv_sock.sendto(f"VXUDP1:UP_READY:{parts[3]}".encode(), addr)
            elif len(parts) >= 4 and parts[2] == "UP_END":
                srv_sock.sendto(f"VXUDP1:UP_OK:{parts[3]}:1400:1:500.00".encode(), addr)
            elif len(parts) >= 4 and parts[2] == "DOWN_START":
                run_id = parts[3]
                # Send only 10KB over 10ms, but report real 700ms server span in DOWN_END
                for seq in range(10):
                    srv_sock.sendto(f"VXUDP1:D:{run_id}:{seq}:".encode() + (b"X" * 980), addr)
                srv_sock.sendto(f"VXUDP1:DOWN_END:{run_id}:10:700.00".encode(), addr)
                break

    th = threading.Thread(target=_mock_udp_burst, daemon=True)
    th.start()
    try:
        tx, rx = tester_mod._speed_test_udp("127.0.0.1", srv_port, "tok", "VXUDP1", 1000, duration_sec=0.7, timeout_sec=1.0)
    finally:
        stop.set()
        srv_sock.close()
        th.join(timeout=1.0)
    # 10KB over clamped >=630ms window must be < 0.5 Mbps (never spiked to ~16 Mbps!)
    assert tx is not None and rx is not None and rx < 0.5, f"fake spike rx={rx}"


def test_tunnel_benchmark_real_socks5_and_virtual_ip(isolated_dirs, tmp_path, monkeypatch):
    import socket
    import struct
    import threading
    from fastapi.testclient import TestClient
    import vortexl2.paqet_manager as pq_mod
    import vortexl2.tunnel_tester as tester_mod
    import vortexl2.easytier_manager as et_mod

    conf_dir, _ = isolated_dirs
    monkeypatch.setattr(web_mod, "CONFIG_DIR", conf_dir)
    monkeypatch.setattr(web_mod, "WEB_CONFIG_FILE", conf_dir / "web_config.yaml")
    web_mod.ensure_web_config(initial_password="bm-pass")

    # 1. Start real ProbeServer
    srv = tester_mod.ProbeServer(host="127.0.0.1", port=0, token="bm-tok", cert_dir=tmp_path)
    ok, msg = srv.start()
    assert ok, msg

    # 2. Spin up a minimal RFC 1928/1929 SOCKS5 proxy forwarding traffic inside itself to target
    proxy_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    proxy_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    proxy_sock.bind(("127.0.0.1", 0))
    proxy_port = proxy_sock.getsockname()[1]
    proxy_sock.listen(16)
    proxy_sock.settimeout(0.2)
    stop_ev = threading.Event()

    def _pipe(a: socket.socket, b: socket.socket):
        try:
            while True:
                buf = a.recv(65536)
                if not buf:
                    break
                b.sendall(buf)
        except OSError:
            pass
        finally:
            try:
                b.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    def _handle_socks(c: socket.socket):
        upstream = None
        try:
            c.settimeout(3.0)
            hdr = tester_mod._recv_exact_sock(c, 2)
            _methods = tester_mod._recv_exact_sock(c, hdr[1])
            c.sendall(b"\x05\x02")  # require user/pass auth
            av = tester_mod._recv_exact_sock(c, 2)
            u = tester_mod._recv_exact_sock(c, av[1]).decode()
            pl = tester_mod._recv_exact_sock(c, 1)[0]
            pw = tester_mod._recv_exact_sock(c, pl).decode()
            if u != "u1" or pw != "p1":
                c.sendall(b"\x01\x01")
                return
            c.sendall(b"\x01\x00")
            req = tester_mod._recv_exact_sock(c, 4)
            assert req[1] == 1  # CONNECT
            if req[3] == 1:
                dst_ip = socket.inet_ntoa(tester_mod._recv_exact_sock(c, 4))
            else:
                raise RuntimeError("unexpected atyp")
            dst_port = struct.unpack("!H", tester_mod._recv_exact_sock(c, 2))[0]
            upstream = socket.create_connection((dst_ip, dst_port), timeout=2.0)
            c.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            t1 = threading.Thread(target=_pipe, args=(c, upstream), daemon=True)
            t2 = threading.Thread(target=_pipe, args=(upstream, c), daemon=True)
            t1.start()
            t2.start()
            t1.join(timeout=5.0)
            t2.join(timeout=5.0)
        except Exception:
            pass
        finally:
            if upstream:
                upstream.close()
            c.close()

    def _socks_srv():
        while not stop_ev.is_set():
            try:
                cli, _ = proxy_sock.accept()
                threading.Thread(target=_handle_socks, args=(cli,), daemon=True).start()
            except socket.timeout:
                continue
            except OSError:
                break

    socks_th = threading.Thread(target=_socks_srv, daemon=True)
    socks_th.start()

    try:
        pq = pq_mod.PaqetConfig("bm-pq")
        pq._config.update({
            "role": "client",
            "socks5_enabled": True,
            "socks5_listen": f"127.0.0.1:{proxy_port}",
            "socks5_username": "u1",
            "socks5_password": "p1",
            "server_addr": f"127.0.0.1:{srv.bound_port}",
        })
        pq.save()

        client = TestClient(web_mod.app)
        assert client.post("/api/auth/login", json={"username": "admin", "password": "bm-pass"}).status_code == 200
        r_pq = client.post("/api/tester/tunnel-benchmark", json={
            "tunnel_type": "paqet",
            "tunnel_name": "bm-pq",
            "port": srv.bound_port,
            "token": "bm-tok",
            "count": 3,
            "speed_test": True,
        })
        assert r_pq.status_code == 200, r_pq.text
        body = r_pq.json()
        assert body["mode"] == "two_way"
        row = body["results"][0]
        assert row["status"] == "pass"
        assert row["avg_ms"] is not None and row["jitter_ms"] is not None
        assert (row.get("tx_mbps") or 0) > 0 and (row.get("rx_mbps") or 0) > 0

        # Also test EasyTier benchmark over virtual peer IP
        ecfg = et_mod.EasyTierConfig("bm-et")
        ecfg._config["remote_forward_ip"] = "127.0.0.1"
        ecfg.save()
        with patch.object(et_mod.EasyTierManager, "get_peer_info", return_value=[{"cost": "p2p", "tunnel": "tcp://x"}]):
            r_et = client.post("/api/tester/tunnel-benchmark", json={
                "tunnel_type": "easytier",
                "tunnel_name": "bm-et",
                "port": srv.bound_port,
                "token": "bm-tok",
                "count": 3,
                "speed_test": True,
            })
        assert r_et.status_code == 200, r_et.text
        ebody = r_et.json()
        assert ebody["mode"] == "two_way" and len(ebody["results"]) == 2
        assert "p2p" in ebody["recommended"]["reason"].lower()
    finally:
        stop_ev.set()
        proxy_sock.close()
        socks_th.join(timeout=1.0)
        srv.stop()
