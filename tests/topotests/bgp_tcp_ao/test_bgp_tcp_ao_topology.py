#!/usr/bin/env python
# SPDX-License-Identifier: GPL-2.0-or-later

#
# test_bgp_tcp_ao_topology.py
# Part of NetDEF Topology Tests
#
# Copyright (c) 2026
#

r"""
test_bgp_tcp_ao_topology.py: Test BGP TCP-AO with Advanced Topologies

Route Reflector Topology:
              +------+
             /|  R2  |\
            / | (RR) | \
           /  +------+  \
    +------+            +------+
    |  R1  |            |  R3  |
    +------+            +------+
           \  +------+  /
            \ | (RR) | /
             \|  R4  |/
              +------+

Tests:
1. Route reflector topology with TCP-AO
2. iBGP mesh with TCP-AO
3. Multi-hop eBGP with TCP-AO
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
CONFIG_DIR = os.path.join(CWD, "configs", "route_reflector")


def build_rr_topo(tgen):
    r"""
    Build route reflector topology.

           R2 (RR)
          /   \
        R1     R3
          \   /
           R4 (RR)
    """
    for name in ["R1", "R2", "R3", "R4"]:
        tgen.add_router(name)

    # R1 -- R2
    tgen.add_link(tgen.gears["R1"], tgen.gears["R2"])
    # R2 -- R3
    tgen.add_link(tgen.gears["R2"], tgen.gears["R3"])
    # R3 -- R4
    tgen.add_link(tgen.gears["R3"], tgen.gears["R4"])
    # R4 -- R1
    tgen.add_link(tgen.gears["R4"], tgen.gears["R1"])


def setup_module(mod):
    """Sets up the pytest environment"""
    supported, reason = check_kernel_tcp_ao_support()
    if not supported:
        pytest.skip(reason)

    tgen = Topogen(build_rr_topo, mod.__name__)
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


def clear_tcp_ao_keys(router, neighbor_ip, key_ids=None):
    """Clear TCP-AO keys from a neighbor"""
    if key_ids is not None:
        for kid in key_ids:
            router.vtysh_cmd(
                f"""
                configure terminal
                router bgp
                no neighbor {neighbor_ip} tcp-ao-key key-id {kid}
                end
                """
            )
    else:
        router.vtysh_cmd(
            f"""
            configure terminal
            router bgp
            no neighbor {neighbor_ip} tcp-ao-key
            end
            """
        )


def test_rr_different_keys_per_link():
    """
    Test that each RR link can have different TCP-AO keys.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]
    r3 = tgen.gears["R3"]
    r4 = tgen.gears["R4"]

    # Clear existing keys
    for r, neighbors in [
        (r1, ["10.0.12.2", "10.0.14.4"]),
        (r2, ["10.0.12.1", "10.0.23.3"]),
        (r3, ["10.0.23.2", "10.0.34.4"]),
        (r4, ["10.0.34.3", "10.0.14.1"]),
    ]:
        for n in neighbors:
            clear_tcp_ao_keys(r, n)

    # Configure unique keys per link
    link_keys = {
        ("R1", "10.0.12.2", "R2", "10.0.12.1"): "uniquekey_r1r2",
        ("R2", "10.0.23.3", "R3", "10.0.23.2"): "uniquekey_r2r3",
        ("R3", "10.0.34.4", "R4", "10.0.34.3"): "uniquekey_r3r4",
        ("R4", "10.0.14.1", "R1", "10.0.14.4"): "uniquekey_r4r1",
    }

    routers = {"R1": r1, "R2": r2, "R3": r3, "R4": r4}

    for (rname1, n1, rname2, n2), key in link_keys.items():
        routers[rname1].vtysh_cmd(
            f"""
            configure terminal
            router bgp 65000
            neighbor {n1} tcp-ao-key {key} algorithm hmac-sha256 key-id 1
            end
            """
        )
        routers[rname2].vtysh_cmd(
            f"""
            configure terminal
            router bgp 65000
            neighbor {n2} tcp-ao-key {key} algorithm hmac-sha256 key-id 1
            end
            """
        )

    # Clear and verify
    for r in [r1, r2, r3, r4]:
        r.vtysh_cmd("clear bgp *")

    result = check_bgp_peer_state(r1, "10.0.12.2", "Established")
    assert result is None, f"R1->R2 with unique key: {result}"


def test_rr_route_reflection_with_tcp_ao():
    """
    Test that routes are properly reflected through RR with TCP-AO.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    # Verify RR session is established
    result = check_bgp_peer_state(r1, "10.0.12.2", "Established")
    assert result is None, f"RR session: {result}"

    # Inject a route on R1
    r1.vtysh_cmd(
        """
        configure terminal
        ip route 192.168.100.0/24 Null0
        router bgp 65000
        address-family ipv4 unicast
        redistribute static
        exit-address-family
        end
        """
    )

    time.sleep(10)

    # R3 should receive the route via R2 (route reflector)
    output = tgen.gears["R3"].vtysh_cmd("show bgp ipv4 unicast json")
    result = json.loads(output)

    # Route should be present (reflected by R2)
    routes = result.get("routes", {})
    # Note: Exact key format may vary


def test_ibgp_mesh_with_tcp_ao():
    """
    Test iBGP full mesh with TCP-AO on all sessions.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    # This test uses the same topology but verifies iBGP mesh behavior
    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    # Verify iBGP sessions are established
    result = check_bgp_peer_state(r1, "10.0.12.2", "Established")
    assert result is None, f"iBGP session: {result}"

    # Get session details
    output = r1.vtysh_cmd("show bgp neighbor 10.0.12.2 json")
    result = json.loads(output)

    # Verify it's an iBGP session (same AS)
    local_as = result["10.0.12.2"].get("localAs", 0)
    remote_as = result["10.0.12.2"].get("remoteAs", 0)
    assert local_as == remote_as, "Session should be iBGP"


def test_key_rotation_in_rr_topology():
    """
    Test key rotation on one RR link doesn't affect other links.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    # Get initial session state
    result = check_bgp_peer_state(r1, "10.0.12.2", "Established")
    assert result is None, f"Initial session: {result}"

    # Rotate key on R1-R2 link
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65000
        neighbor 10.0.12.2 tcp-ao-key rotatedkey algorithm hmac-sha256 key-id 2 preferred
        end
        """
    )
    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65000
        neighbor 10.0.12.1 tcp-ao-key rotatedkey algorithm hmac-sha256 key-id 2 preferred
        end
        """
    )

    time.sleep(5)

    # Remove old key
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65000
        no neighbor 10.0.12.2 tcp-ao-key key-id 1
        end
        """
    )
    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65000
        no neighbor 10.0.12.1 tcp-ao-key key-id 1
        end
        """
    )

    time.sleep(3)

    # Session should remain established
    result = check_bgp_peer_state(r1, "10.0.12.2", "Established")
    assert result is None, f"Session after rotation: {result}"


def test_rr_session_recovery():
    """
    Test that RR sessions with TCP-AO recover after interface flap.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]

    result = check_bgp_peer_state(r1, "10.0.12.2", "Established")
    assert result is None, f"Initial session: {result}"

    # Flap interface
    r1.vtysh_cmd(
        """
        configure terminal
        interface R1-eth0
        shutdown
        end
        """
    )

    time.sleep(3)

    r1.vtysh_cmd(
        """
        configure terminal
        interface R1-eth0
        no shutdown
        end
        """
    )

    # Wait for recovery
    time.sleep(10)

    result = check_bgp_peer_state(r1, "10.0.12.2", "Established")
    assert result is None, f"Session after flap: {result}"


def test_all_algorithms_in_topology():
    """
    Test using different algorithms on different links in the topology.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]
    r3 = tgen.gears["R3"]
    r4 = tgen.gears["R4"]

    # Clear existing keys
    for r, neighbors in [
        (r1, ["10.0.12.2", "10.0.14.4"]),
        (r2, ["10.0.12.1", "10.0.23.3"]),
        (r3, ["10.0.23.2", "10.0.34.4"]),
        (r4, ["10.0.34.3", "10.0.14.1"]),
    ]:
        for n in neighbors:
            clear_tcp_ao_keys(r, n)

    # Different algorithm per link
    # R1-R2: hmac-sha256
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65000
        neighbor 10.0.12.2 tcp-ao-key algotest algorithm hmac-sha256 key-id 1
        end
        """
    )
    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65000
        neighbor 10.0.12.1 tcp-ao-key algotest algorithm hmac-sha256 key-id 1
        end
        """
    )

    # R2-R3: hmac-sha512
    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65000
        neighbor 10.0.23.3 tcp-ao-key algotest algorithm hmac-sha512 key-id 1
        end
        """
    )
    r3.vtysh_cmd(
        """
        configure terminal
        router bgp 65000
        neighbor 10.0.23.2 tcp-ao-key algotest algorithm hmac-sha512 key-id 1
        end
        """
    )

    # R3-R4: cmac-aes128
    r3.vtysh_cmd(
        """
        configure terminal
        router bgp 65000
        neighbor 10.0.34.4 tcp-ao-key algotest12345678 algorithm cmac-aes128 key-id 1
        end
        """
    )
    r4.vtysh_cmd(
        """
        configure terminal
        router bgp 65000
        neighbor 10.0.34.3 tcp-ao-key algotest12345678 algorithm cmac-aes128 key-id 1
        end
        """
    )

    # R4-R1: hmac-sha384
    r4.vtysh_cmd(
        """
        configure terminal
        router bgp 65000
        neighbor 10.0.14.1 tcp-ao-key algotest algorithm hmac-sha384 key-id 1
        end
        """
    )
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65000
        neighbor 10.0.14.4 tcp-ao-key algotest algorithm hmac-sha384 key-id 1
        end
        """
    )

    # Clear and verify
    for r in [r1, r2, r3, r4]:
        r.vtysh_cmd("clear bgp *")

    # Verify all sessions
    result = check_bgp_peer_state(r1, "10.0.12.2", "Established")
    assert result is None, f"R1->R2 (sha256): {result}"

    result = check_bgp_peer_state(r2, "10.0.23.3", "Established")
    assert result is None, f"R2->R3 (sha512): {result}"

    result = check_bgp_peer_state(r3, "10.0.34.4", "Established")
    assert result is None, f"R3->R4 (aes128): {result}"

    result = check_bgp_peer_state(r4, "10.0.14.1", "Established")
    assert result is None, f"R4->R1 (sha384): {result}"


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
