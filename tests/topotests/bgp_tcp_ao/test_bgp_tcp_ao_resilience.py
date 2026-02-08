#!/usr/bin/env python
# SPDX-License-Identifier: GPL-2.0-or-later

#
# test_bgp_tcp_ao_resilience.py
# Part of NetDEF Topology Tests
#
# Copyright (c) 2026
#

"""
test_bgp_tcp_ao_resilience.py: Test BGP TCP-AO Session Resilience

                    +------+        +------+
                    |      |--------|      |
                    |  R1  |        |  R2  |
                    |      |--------|      |
                    +------+        +------+

Tests:
1. Interface flap recovery
2. BGP process restart recovery
3. Network partition recovery
4. Configuration reload
"""

import os
import sys
import json
import time

import pytest
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.common_config import retry

from helpers.tcp_ao_common import check_kernel_tcp_ao_support

pytestmark = [pytest.mark.bgpd, pytest.mark.tcp_ao]

CWD = os.path.dirname(os.path.realpath(__file__))
CONFIG_DIR = os.path.join(CWD, "configs", "basic")


def build_topo(tgen):
    """Build the test topology"""
    tgen.add_router("R1")
    tgen.add_router("R2")
    tgen.add_link(tgen.gears["R1"], tgen.gears["R2"])


def setup_module(mod):
    """Sets up the pytest environment"""
    supported, reason = check_kernel_tcp_ao_support()
    if not supported:
        pytest.skip(reason)

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    router_list = tgen.routers()

    for rname, router in router_list.items():
        router.load_config(
            TopoRouter.RD_ZEBRA,
            os.path.join(CONFIG_DIR, "{}/zebra.conf".format(rname)),
        )
        router.load_config(
            TopoRouter.RD_BGP,
            os.path.join(CONFIG_DIR, "{}/bgpd.conf".format(rname)),
        )

    tgen.start_router()


def teardown_module(mod):
    """Teardown the pytest environment"""
    tgen = get_topogen()
    tgen.stop_topology()


@retry(retry_timeout=60)
def check_bgp_peer_state(router, peer, expected_state):
    """Check if BGP peer is in expected state"""
    output = router.vtysh_cmd(f"show bgp neighbor {peer} json")
    result = json.loads(output)

    if peer not in result:
        return f"Peer {peer} not found in BGP neighbor output"

    actual_state = result[peer].get("bgpState", "Unknown")
    if actual_state == expected_state:
        return None
    return f"Peer {peer} state is {actual_state}, expected {expected_state}"


@retry(retry_timeout=120)
def check_bgp_peer_state_extended(router, peer, expected_state):
    """Check if BGP peer is in expected state with extended timeout"""
    output = router.vtysh_cmd(f"show bgp neighbor {peer} json")
    result = json.loads(output)

    if peer not in result:
        return f"Peer {peer} not found in BGP neighbor output"

    actual_state = result[peer].get("bgpState", "Unknown")
    if actual_state == expected_state:
        return None
    return f"Peer {peer} state is {actual_state}, expected {expected_state}"


def clear_tcp_ao_keys(r1, r2, key_ids=None):
    """Clear TCP-AO keys from both routers"""
    if key_ids is not None:
        for kid in key_ids:
            r1.vtysh_cmd(
                f"""
                configure terminal
                router bgp 65001
                no neighbor 10.0.0.2 tcp-ao-key key-id {kid}
                end
                """
            )
            r2.vtysh_cmd(
                f"""
                configure terminal
                router bgp 65002
                no neighbor 10.0.0.1 tcp-ao-key key-id {kid}
                end
                """
            )
    else:
        r1.vtysh_cmd(
            """
            configure terminal
            router bgp 65001
            no neighbor 10.0.0.2 tcp-ao-key
            end
            """
        )
        r2.vtysh_cmd(
            """
            configure terminal
            router bgp 65002
            no neighbor 10.0.0.1 tcp-ao-key
            end
            """
        )


def setup_tcp_ao_session(r1, r2, key="resilientkey"):
    """Setup TCP-AO session between R1 and R2"""
    clear_tcp_ao_keys(r1, r2)

    r1.vtysh_cmd(
        f"""
        configure terminal
        router bgp 65001
        neighbor 10.0.0.2 tcp-ao-key {key} algorithm hmac-sha256 key-id 1
        end
        """
    )

    r2.vtysh_cmd(
        f"""
        configure terminal
        router bgp 65002
        neighbor 10.0.0.1 tcp-ao-key {key} algorithm hmac-sha256 key-id 1
        end
        """
    )

    r1.vtysh_cmd("clear bgp *")
    r2.vtysh_cmd("clear bgp *")


def test_interface_flap_recovery():
    """
    Test that BGP session with TCP-AO recovers after interface flap.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    # Setup TCP-AO session
    setup_tcp_ao_session(r1, r2, "flaptest")

    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"Initial session: {result}"

    # Flap interface on R1
    r1.vtysh_cmd(
        """
        configure terminal
        interface R1-eth0
        shutdown
        end
        """
    )

    # Wait for session to drop
    time.sleep(5)

    # Bring interface back up
    r1.vtysh_cmd(
        """
        configure terminal
        interface R1-eth0
        no shutdown
        end
        """
    )

    # Verify session recovers
    result = check_bgp_peer_state_extended(r1, "10.0.0.2", "Established")
    assert result is None, f"Session after interface flap: {result}"


def test_multiple_interface_flaps():
    """
    Test recovery after multiple consecutive interface flaps.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    setup_tcp_ao_session(r1, r2, "multiflaptest")

    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"Initial session: {result}"

    # Multiple flaps
    for i in range(3):
        r1.vtysh_cmd(
            """
            configure terminal
            interface R1-eth0
            shutdown
            end
            """
        )
        time.sleep(2)
        r1.vtysh_cmd(
            """
            configure terminal
            interface R1-eth0
            no shutdown
            end
            """
        )
        time.sleep(3)

    # Verify session eventually recovers
    result = check_bgp_peer_state_extended(r1, "10.0.0.2", "Established")
    assert result is None, f"Session after multiple flaps: {result}"


def test_bgp_clear_recovery():
    """
    Test that session recovers properly after 'clear bgp' command.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    setup_tcp_ao_session(r1, r2, "cleartest")

    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"Initial session: {result}"

    # Clear BGP session
    r1.vtysh_cmd("clear bgp 10.0.0.2")

    # Verify session recovers
    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"Session after clear: {result}"


def test_bgp_soft_reset():
    """
    Test that soft reset works with TCP-AO session.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    setup_tcp_ao_session(r1, r2, "softresettest")

    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"Initial session: {result}"

    # Perform soft reset
    r1.vtysh_cmd("clear bgp 10.0.0.2 soft")

    time.sleep(3)

    # Session should remain established
    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"Session after soft reset: {result}"


def test_neighbor_shutdown():
    """
    Test that TCP-AO session recovers after neighbor shutdown/no shutdown.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    setup_tcp_ao_session(r1, r2, "shutdowntest")

    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"Initial session: {result}"

    # Shutdown neighbor
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 10.0.0.2 shutdown
        end
        """
    )

    time.sleep(5)

    # Verify session is down
    output = r1.vtysh_cmd("show bgp neighbor 10.0.0.2 json")
    result = json.loads(output)
    if "10.0.0.2" in result:
        state = result["10.0.0.2"].get("bgpState", "Unknown")
        assert state != "Established", f"Session should be down after shutdown: {state}"

    # Re-enable neighbor
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        no neighbor 10.0.0.2 shutdown
        end
        """
    )

    # Verify session recovers
    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"Session after no shutdown: {result}"


def test_configuration_reload():
    """
    Test that TCP-AO configuration survives write memory and is present
    in the saved config file.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    setup_tcp_ao_session(r1, r2, "reloadtest")

    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"Initial session: {result}"

    # Write config to disk
    r1.vtysh_cmd("write memory")
    r2.vtysh_cmd("write memory")

    # Verify TCP-AO is in running config
    output = r1.vtysh_cmd("show running-config")
    assert "tcp-ao-key" in output, "TCP-AO should be in running config"
    assert "reloadtest" in output, "Key secret should be in running config"
    assert "hmac-sha256" in output, "Algorithm should be in running config"

    # Verify the saved config file contains TCP-AO configuration.
    # In topotest, write memory saves per-daemon config files
    # (e.g. bgpd.conf), not the integrated frr.conf.
    saved_r1 = r1.run("cat /etc/frr/bgpd.conf")
    assert "tcp-ao-key" in saved_r1, "TCP-AO should be present in saved config file"
    assert "reloadtest" in saved_r1, "Key secret should be present in saved config file"

    saved_r2 = r2.run("cat /etc/frr/bgpd.conf")
    assert "tcp-ao-key" in saved_r2, "TCP-AO should be present in R2 saved config file"


def test_session_flap_with_key_intact():
    """
    Test that TCP-AO key configuration remains intact during session flap.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    setup_tcp_ao_session(r1, r2, "keyintact")

    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"Initial session: {result}"

    # Clear session multiple times
    for _ in range(3):
        r1.vtysh_cmd("clear bgp *")
        time.sleep(2)

    # Verify TCP-AO is still configured
    output = r1.vtysh_cmd("show running-config")
    assert "keyintact" in output, "TCP-AO key should still be configured"

    # Verify session re-establishes
    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"Session after multiple clears: {result}"


def test_timer_modification_during_session():
    """
    Test modifying BGP timers doesn't break TCP-AO session.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    setup_tcp_ao_session(r1, r2, "timertest")

    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"Initial session: {result}"

    # Modify timers
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 10.0.0.2 timers 10 30
        end
        """
    )

    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        neighbor 10.0.0.1 timers 10 30
        end
        """
    )

    time.sleep(5)

    # Session should remain established (or quickly recover)
    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"Session after timer change: {result}"


def test_description_change_during_session():
    """
    Test adding/changing neighbor description doesn't affect TCP-AO session.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    setup_tcp_ao_session(r1, r2, "desctest")

    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"Initial session: {result}"

    # Add description
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 10.0.0.2 description R2_peer_with_TCP-AO
        end
        """
    )

    time.sleep(3)

    # Session should remain established
    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"Session after adding description: {result}"


def test_graceful_restart_with_tcp_ao():
    """
    Test BGP graceful restart works with TCP-AO if enabled.
    This is a basic test that graceful restart config doesn't conflict.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    setup_tcp_ao_session(r1, r2, "grtest")

    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"Initial session: {result}"

    # Enable graceful restart
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        bgp graceful-restart
        end
        """
    )

    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        bgp graceful-restart
        end
        """
    )

    time.sleep(3)

    # Session should remain established
    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"Session after enabling GR: {result}"


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
