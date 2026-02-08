#!/usr/bin/env python
# SPDX-License-Identifier: GPL-2.0-or-later

#
# test_bgp_tcp_ao_performance.py
# Part of NetDEF Topology Tests
#
# Copyright (c) 2026
#

"""
test_bgp_tcp_ao_performance.py: Test BGP TCP-AO Performance and Scale

                    +------+        +------+
                    |      |--------|      |
                    |  R1  |        |  R2  |
                    |      |--------|      |
                    +------+        +------+

Tests:
1. Large route exchange with TCP-AO
2. Convergence time measurement
3. Session establishment timing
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
def check_route_count(router, expected_count, tolerance=5):
    """Check if router has expected number of routes"""
    output = router.vtysh_cmd("show bgp ipv4 unicast summary json")
    result = json.loads(output)

    prefix_count = result.get("totalPrefixCounter", 0)
    if abs(prefix_count - expected_count) <= tolerance:
        return None
    return f"Route count is {prefix_count}, expected {expected_count}"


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


def setup_tcp_ao_session(r1, r2, key="perfkey"):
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


def test_session_establishment_timing():
    """
    Measure time to establish BGP session with TCP-AO.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    clear_tcp_ao_keys(r1, r2)

    # Configure TCP-AO
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 10.0.0.2 tcp-ao-key timingkey algorithm hmac-sha256 key-id 1
        end
        """
    )

    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        neighbor 10.0.0.1 tcp-ao-key timingkey algorithm hmac-sha256 key-id 1
        end
        """
    )

    # Clear and time session establishment
    r1.vtysh_cmd("clear bgp *")
    r2.vtysh_cmd("clear bgp *")

    start_time = time.time()

    # Wait for session to establish
    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"Session establishment: {result}"

    elapsed = time.time() - start_time

    # Session should establish within reasonable time (60 seconds max)
    assert elapsed < 60, f"Session took too long to establish: {elapsed}s"


def test_route_injection_with_tcp_ao():
    """
    Test injecting routes and verifying they're exchanged with TCP-AO.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    setup_tcp_ao_session(r1, r2, "routetest")

    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"Session establishment: {result}"

    # Add some static routes on R2 and redistribute
    r2.vtysh_cmd(
        """
        configure terminal
        ip route 192.168.1.0/24 Null0
        ip route 192.168.2.0/24 Null0
        ip route 192.168.3.0/24 Null0
        ip route 192.168.4.0/24 Null0
        ip route 192.168.5.0/24 Null0
        router bgp 65002
        address-family ipv4 unicast
        redistribute static
        exit-address-family
        end
        """
    )

    # Wait for routes to be exchanged
    time.sleep(10)

    # Verify routes are received on R1
    output = r1.vtysh_cmd("show bgp ipv4 unicast json")
    result = json.loads(output)

    routes = result.get("routes", {})
    expected_routes = [
        "192.168.1.0/24",
        "192.168.2.0/24",
        "192.168.3.0/24",
        "192.168.4.0/24",
        "192.168.5.0/24",
    ]

    for route in expected_routes:
        assert route in routes, f"Route {route} should be received on R1"


def test_route_withdrawal_with_tcp_ao():
    """
    Test that route withdrawals work correctly with TCP-AO.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    setup_tcp_ao_session(r1, r2, "withdrawtest")

    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"Session establishment: {result}"

    # Add routes on R2
    r2.vtysh_cmd(
        """
        configure terminal
        ip route 192.168.10.0/24 Null0
        router bgp 65002
        address-family ipv4 unicast
        redistribute static
        exit-address-family
        end
        """
    )

    time.sleep(5)

    # Verify route is present
    output = r1.vtysh_cmd("show bgp ipv4 unicast 192.168.10.0/24 json")
    result = json.loads(output)
    assert "192.168.10.0/24" in str(result) or len(result.get("paths", [])) > 0, (
        "Route should be present"
    )

    # Withdraw route
    r2.vtysh_cmd(
        """
        configure terminal
        no ip route 192.168.10.0/24 Null0
        end
        """
    )

    time.sleep(10)

    # Verify route is withdrawn
    output = r1.vtysh_cmd("show bgp ipv4 unicast 192.168.10.0/24 json")
    result = json.loads(output)
    # Route should not be present or should show as withdrawn
    assert "error" in str(result).lower() or len(result.get("paths", [])) == 0, (
        "Route should be withdrawn"
    )


def test_session_recovery_time():
    """
    Measure session recovery time after a clear.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    setup_tcp_ao_session(r1, r2, "recoverytest")

    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"Initial session: {result}"

    # Clear and measure recovery
    recovery_times = []
    for i in range(3):
        r1.vtysh_cmd("clear bgp 10.0.0.2")
        start_time = time.time()

        result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
        assert result is None, f"Recovery iteration {i}: {result}"

        recovery_times.append(time.time() - start_time)
        time.sleep(2)

    avg_recovery = sum(recovery_times) / len(recovery_times)
    # Session recovery should be consistent and reasonably fast
    assert avg_recovery < 60, f"Average recovery time too slow: {avg_recovery}s"


def test_multiple_algorithm_performance():
    """
    Compare session establishment with different algorithms.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    algorithms = ["hmac-sha256", "hmac-sha512", "cmac-aes128"]
    establishment_times = {}

    for algo in algorithms:
        clear_tcp_ao_keys(r1, r2)

        r1.vtysh_cmd(
            f"""
            configure terminal
            router bgp 65001
            neighbor 10.0.0.2 tcp-ao-key algotest12345678 algorithm {algo} key-id 1
            end
            """
        )

        r2.vtysh_cmd(
            f"""
            configure terminal
            router bgp 65002
            neighbor 10.0.0.1 tcp-ao-key algotest12345678 algorithm {algo} key-id 1
            end
            """
        )

        r1.vtysh_cmd("clear bgp *")
        r2.vtysh_cmd("clear bgp *")

        start_time = time.time()
        result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
        assert result is None, f"{algo} session: {result}"

        establishment_times[algo] = time.time() - start_time

    # All algorithms should establish in reasonable time
    for algo, elapsed in establishment_times.items():
        assert elapsed < 60, f"{algo} took too long: {elapsed}s"


def test_rapid_clear_recovery():
    """
    Test rapid session clears don't cause issues.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    setup_tcp_ao_session(r1, r2, "rapidcleartest")

    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"Initial session: {result}"

    # Rapid clears
    for _ in range(5):
        r1.vtysh_cmd("clear bgp *")
        time.sleep(1)

    # Wait for final recovery
    time.sleep(10)

    # Verify session is stable
    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"Session after rapid clears: {result}"


def test_keepalive_under_tcp_ao():
    """
    Verify keepalives work correctly with TCP-AO authentication.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    setup_tcp_ao_session(r1, r2, "keepalivetest")

    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"Initial session: {result}"

    # Get initial message stats
    output = r1.vtysh_cmd("show bgp neighbor 10.0.0.2 json")
    result = json.loads(output)
    initial_keepalives = (
        result["10.0.0.2"].get("messageStats", {}).get("keepalivesRecv", 0)
    )

    # Wait for keepalives
    time.sleep(15)

    # Get updated message stats
    output = r1.vtysh_cmd("show bgp neighbor 10.0.0.2 json")
    result = json.loads(output)
    final_keepalives = (
        result["10.0.0.2"].get("messageStats", {}).get("keepalivesRecv", 0)
    )

    # Should have received more keepalives
    assert final_keepalives > initial_keepalives, (
        f"Keepalives should increase: {initial_keepalives} -> {final_keepalives}"
    )


def test_update_message_handling():
    """
    Verify UPDATE messages work correctly with TCP-AO.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    setup_tcp_ao_session(r1, r2, "updatetest")

    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"Session establishment: {result}"

    # Get initial update stats
    output = r1.vtysh_cmd("show bgp neighbor 10.0.0.2 json")
    result = json.loads(output)
    initial_updates = result["10.0.0.2"].get("messageStats", {}).get("updatesRecv", 0)

    # Inject routes to trigger updates
    r2.vtysh_cmd(
        """
        configure terminal
        ip route 192.168.100.0/24 Null0
        router bgp 65002
        address-family ipv4 unicast
        redistribute static
        exit-address-family
        end
        """
    )

    time.sleep(5)

    # Get updated stats
    output = r1.vtysh_cmd("show bgp neighbor 10.0.0.2 json")
    result = json.loads(output)
    final_updates = result["10.0.0.2"].get("messageStats", {}).get("updatesRecv", 0)

    # Should have received updates
    assert final_updates > initial_updates, (
        f"Updates should increase: {initial_updates} -> {final_updates}"
    )


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
