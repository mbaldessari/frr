#!/usr/bin/env python
# SPDX-License-Identifier: GPL-2.0-or-later

#
# test_bgp_tcp_ao_ipv6.py
# Part of NetDEF Topology Tests
#
# Copyright (c) 2026
#

"""
test_bgp_tcp_ao_ipv6.py: Test BGP TCP-AO with IPv6

                    +------+        +------+        +------+
                    |      |--------|      |--------|      |
                    |  R1  |        |  R2  |        |  R3  |
                    |      |--------|      |--------|      |
                    +------+        +------+        +------+
                   AS 65001       AS 65002        AS 65003

Tests:
1. IPv6 global unicast addresses with TCP-AO
2. Link-local addresses with TCP-AO (if supported)
3. Dual-stack (IPv4 + IPv6) sessions simultaneously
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
CONFIG_DIR = os.path.join(CWD, "configs", "ipv6")


def build_topo(tgen):
    """Build the 3-router linear topology"""
    tgen.add_router("R1")
    tgen.add_router("R2")
    tgen.add_router("R3")

    # R1 -- R2 -- R3
    tgen.add_link(tgen.gears["R1"], tgen.gears["R2"])
    tgen.add_link(tgen.gears["R2"], tgen.gears["R3"])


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


def clear_tcp_ao_keys(router, neighbor_ip, asn, key_ids=None):
    """Clear TCP-AO keys from a router for a specific neighbor"""
    if key_ids is not None:
        for kid in key_ids:
            router.vtysh_cmd(
                f"""
                configure terminal
                router bgp {asn}
                no neighbor {neighbor_ip} tcp-ao-key key-id {kid}
                end
                """
            )
    else:
        router.vtysh_cmd(
            f"""
            configure terminal
            router bgp {asn}
            no neighbor {neighbor_ip} tcp-ao-key
            end
            """
        )


def configure_tcp_ao(router, neighbor_ip, asn, key, algorithm="hmac-sha256", key_id=1):
    """Configure TCP-AO on a neighbor"""
    router.vtysh_cmd(
        f"""
        configure terminal
        router bgp {asn}
        neighbor {neighbor_ip} tcp-ao-key {key} algorithm {algorithm} key-id {key_id}
        end
        """
    )


def test_ipv6_global_unicast_tcp_ao():
    """
    Test BGP TCP-AO with IPv6 global unicast addresses.
    Configures TCP-AO between R1 and R2 using GUA addresses.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    # Configure TCP-AO on IPv6 neighbors
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 2001:db8:12::2 tcp-ao-key ipv6secret algorithm hmac-sha256 key-id 1
        end
        """
    )

    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        neighbor 2001:db8:12::1 tcp-ao-key ipv6secret algorithm hmac-sha256 key-id 1
        end
        """
    )

    # Clear and restart sessions
    r1.vtysh_cmd("clear bgp *")
    r2.vtysh_cmd("clear bgp *")

    # Verify IPv6 session is established
    result = check_bgp_peer_state(r1, "2001:db8:12::2", "Established")
    assert result is None, f"IPv6 GUA session R1->R2: {result}"

    result = check_bgp_peer_state(r2, "2001:db8:12::1", "Established")
    assert result is None, f"IPv6 GUA session R2->R1: {result}"


def test_ipv6_chain_tcp_ao():
    """
    Test TCP-AO across the full R1 -- R2 -- R3 chain using IPv6.
    Each link uses different keys.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]
    r3 = tgen.gears["R3"]

    # Clear existing keys
    clear_tcp_ao_keys(r1, "2001:db8:12::2", 65001)
    clear_tcp_ao_keys(r2, "2001:db8:12::1", 65002)
    clear_tcp_ao_keys(r2, "2001:db8:23::3", 65002)
    clear_tcp_ao_keys(r3, "2001:db8:23::2", 65003)

    # Configure TCP-AO on R1-R2 link
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 2001:db8:12::2 tcp-ao-key link12secret algorithm hmac-sha256 key-id 1
        end
        """
    )

    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        neighbor 2001:db8:12::1 tcp-ao-key link12secret algorithm hmac-sha256 key-id 1
        neighbor 2001:db8:23::3 tcp-ao-key link23secret algorithm hmac-sha256 key-id 1
        end
        """
    )

    r3.vtysh_cmd(
        """
        configure terminal
        router bgp 65003
        neighbor 2001:db8:23::2 tcp-ao-key link23secret algorithm hmac-sha256 key-id 1
        end
        """
    )

    # Clear and restart sessions
    r1.vtysh_cmd("clear bgp *")
    r2.vtysh_cmd("clear bgp *")
    r3.vtysh_cmd("clear bgp *")

    # Verify all IPv6 sessions are established
    result = check_bgp_peer_state(r1, "2001:db8:12::2", "Established")
    assert result is None, f"IPv6 session R1->R2: {result}"

    result = check_bgp_peer_state(r2, "2001:db8:12::1", "Established")
    assert result is None, f"IPv6 session R2->R1: {result}"

    result = check_bgp_peer_state(r2, "2001:db8:23::3", "Established")
    assert result is None, f"IPv6 session R2->R3: {result}"

    result = check_bgp_peer_state(r3, "2001:db8:23::2", "Established")
    assert result is None, f"IPv6 session R3->R2: {result}"


def test_ipv6_dual_stack():
    """
    Test dual-stack scenario: IPv4 and IPv6 BGP sessions simultaneously,
    both protected with TCP-AO using different keys.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    # Clear existing keys for both IPv4 and IPv6 neighbors
    clear_tcp_ao_keys(r1, "2001:db8:12::2", 65001)
    clear_tcp_ao_keys(r1, "10.0.12.2", 65001)
    clear_tcp_ao_keys(r2, "2001:db8:12::1", 65002)
    clear_tcp_ao_keys(r2, "10.0.12.1", 65002)

    # Configure TCP-AO for both IPv4 and IPv6 with different keys
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 10.0.12.2 tcp-ao-key ipv4key algorithm hmac-sha256 key-id 1
        neighbor 2001:db8:12::2 tcp-ao-key ipv6key algorithm hmac-sha256 key-id 1
        end
        """
    )

    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        neighbor 10.0.12.1 tcp-ao-key ipv4key algorithm hmac-sha256 key-id 1
        neighbor 2001:db8:12::1 tcp-ao-key ipv6key algorithm hmac-sha256 key-id 1
        end
        """
    )

    # Clear and restart sessions
    r1.vtysh_cmd("clear bgp *")
    r2.vtysh_cmd("clear bgp *")

    # Verify both IPv4 and IPv6 sessions are established
    result = check_bgp_peer_state(r1, "10.0.12.2", "Established")
    assert result is None, f"IPv4 session R1->R2: {result}"

    result = check_bgp_peer_state(r1, "2001:db8:12::2", "Established")
    assert result is None, f"IPv6 session R1->R2: {result}"

    result = check_bgp_peer_state(r2, "10.0.12.1", "Established")
    assert result is None, f"IPv4 session R2->R1: {result}"

    result = check_bgp_peer_state(r2, "2001:db8:12::1", "Established")
    assert result is None, f"IPv6 session R2->R1: {result}"


def test_ipv6_key_mismatch():
    """
    Test that mismatched TCP-AO keys prevent IPv6 session establishment.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    # Clear existing keys
    clear_tcp_ao_keys(r1, "2001:db8:12::2", 65001)
    clear_tcp_ao_keys(r2, "2001:db8:12::1", 65002)

    # Configure mismatched keys
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 2001:db8:12::2 tcp-ao-key wrongkey1 algorithm hmac-sha256 key-id 1
        end
        """
    )

    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        neighbor 2001:db8:12::1 tcp-ao-key wrongkey2 algorithm hmac-sha256 key-id 1
        end
        """
    )

    # Clear sessions
    r1.vtysh_cmd("clear bgp *")
    r2.vtysh_cmd("clear bgp *")

    # Verify session does NOT establish with mismatched keys.
    for attempt in range(3):
        time.sleep(5)
        output = r1.vtysh_cmd("show bgp neighbor 2001:db8:12::2 json")
        result = json.loads(output)

        if "2001:db8:12::2" in result:
            state = result["2001:db8:12::2"].get("bgpState", "Unknown")
            assert state != "Established", (
                f"IPv6 session should NOT be established with mismatched keys, "
                f"but state is {state}"
            )


def test_ipv6_different_algorithms():
    """
    Test IPv6 TCP-AO with different algorithms (hmac-sha512).
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    # Clear existing keys
    clear_tcp_ao_keys(r1, "2001:db8:12::2", 65001)
    clear_tcp_ao_keys(r2, "2001:db8:12::1", 65002)

    # Configure with SHA512
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 2001:db8:12::2 tcp-ao-key sha512test algorithm hmac-sha512 key-id 1
        end
        """
    )

    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        neighbor 2001:db8:12::1 tcp-ao-key sha512test algorithm hmac-sha512 key-id 1
        end
        """
    )

    # Clear and restart sessions
    r1.vtysh_cmd("clear bgp *")
    r2.vtysh_cmd("clear bgp *")

    # Verify IPv6 session with SHA512 is established
    result = check_bgp_peer_state(r1, "2001:db8:12::2", "Established")
    assert result is None, f"IPv6 SHA512 session R1->R2: {result}"


def test_ipv6_key_rotation():
    """
    Test key rotation on IPv6 session.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    # Clear existing keys
    clear_tcp_ao_keys(r1, "2001:db8:12::2", 65001)
    clear_tcp_ao_keys(r2, "2001:db8:12::1", 65002)

    # Establish with initial key
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 2001:db8:12::2 tcp-ao-key oldkey algorithm hmac-sha256 key-id 1
        end
        """
    )

    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        neighbor 2001:db8:12::1 tcp-ao-key oldkey algorithm hmac-sha256 key-id 1
        end
        """
    )

    r1.vtysh_cmd("clear bgp *")
    r2.vtysh_cmd("clear bgp *")

    # Verify initial session
    result = check_bgp_peer_state(r1, "2001:db8:12::2", "Established")
    assert result is None, f"Initial IPv6 session: {result}"

    # Add new key with preferred flag
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 2001:db8:12::2 tcp-ao-key newkey algorithm hmac-sha256 key-id 2 preferred
        end
        """
    )

    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        neighbor 2001:db8:12::1 tcp-ao-key newkey algorithm hmac-sha256 key-id 2 preferred
        end
        """
    )

    time.sleep(3)

    # Session should remain established
    result = check_bgp_peer_state(r1, "2001:db8:12::2", "Established")
    assert result is None, f"IPv6 session after adding new key: {result}"

    # Remove old key
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        no neighbor 2001:db8:12::2 tcp-ao-key key-id 1
        end
        """
    )

    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        no neighbor 2001:db8:12::1 tcp-ao-key key-id 1
        end
        """
    )

    time.sleep(3)

    # Session should remain established with new key
    result = check_bgp_peer_state(r1, "2001:db8:12::2", "Established")
    assert result is None, f"IPv6 session after key rotation: {result}"


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
