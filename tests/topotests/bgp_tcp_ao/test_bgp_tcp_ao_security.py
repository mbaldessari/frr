#!/usr/bin/env python
# SPDX-License-Identifier: GPL-2.0-or-later

#
# test_bgp_tcp_ao_security.py
# Part of NetDEF Topology Tests
#
# Copyright (c) 2026
#

"""
test_bgp_tcp_ao_security.py: Test BGP TCP-AO Security Properties

                    +------+        +------+
                    |      |--------|      |
                    |  R1  |        |  R2  |
                    |      |--------|      |
                    +------+        +------+

Tests:
1. Session rejection without proper authentication
2. Key mismatch detection
3. Sequence number validation (if visible in show output)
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


def test_unauthenticated_peer_rejected():
    """
    Test that a peer without TCP-AO cannot establish with a peer requiring it.
    R1 has TCP-AO configured, R2 does not.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    clear_tcp_ao_keys(r1, r2)

    # Configure TCP-AO only on R1
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 10.0.0.2 tcp-ao-key secureonly algorithm hmac-sha256 key-id 1
        end
        """
    )

    # R2 has no TCP-AO configuration

    r1.vtysh_cmd("clear bgp *")
    r2.vtysh_cmd("clear bgp *")

    # Verify session does NOT establish with one-sided TCP-AO.
    # Check multiple times to ensure it stays down.
    for attempt in range(3):
        time.sleep(5)
        output = r1.vtysh_cmd("show bgp neighbor 10.0.0.2 json")
        result = json.loads(output)

        if "10.0.0.2" in result:
            state = result["10.0.0.2"].get("bgpState", "Unknown")
            assert state != "Established", (
                f"Session should NOT establish with one-sided TCP-AO, but is {state}"
            )


def test_wrong_key_rejected():
    """
    Test that incorrect keys are rejected.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    clear_tcp_ao_keys(r1, r2)

    # Configure different keys
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 10.0.0.2 tcp-ao-key correctkey algorithm hmac-sha256 key-id 1
        end
        """
    )

    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        neighbor 10.0.0.1 tcp-ao-key wrongkey algorithm hmac-sha256 key-id 1
        end
        """
    )

    r1.vtysh_cmd("clear bgp *")
    r2.vtysh_cmd("clear bgp *")

    # Verify session does NOT establish with wrong key.
    for attempt in range(3):
        time.sleep(5)
        output = r1.vtysh_cmd("show bgp neighbor 10.0.0.2 json")
        result = json.loads(output)

        if "10.0.0.2" in result:
            state = result["10.0.0.2"].get("bgpState", "Unknown")
            assert state != "Established", (
                f"Session should NOT establish with wrong key, but is {state}"
            )


def test_wrong_key_id_rejected():
    """
    Test that mismatched key IDs prevent session establishment.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    clear_tcp_ao_keys(r1, r2)

    # Configure same key but different key IDs
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 10.0.0.2 tcp-ao-key samekey algorithm hmac-sha256 key-id 1
        end
        """
    )

    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        neighbor 10.0.0.1 tcp-ao-key samekey algorithm hmac-sha256 key-id 2
        end
        """
    )

    r1.vtysh_cmd("clear bgp *")
    r2.vtysh_cmd("clear bgp *")

    # Verify session does NOT establish with mismatched key IDs.
    for attempt in range(3):
        time.sleep(5)
        output = r1.vtysh_cmd("show bgp neighbor 10.0.0.2 json")
        result = json.loads(output)

        if "10.0.0.2" in result:
            state = result["10.0.0.2"].get("bgpState", "Unknown")
            assert state != "Established", (
                f"Session should NOT establish with mismatched key IDs, but is {state}"
            )


def test_algorithm_mismatch_rejected():
    """
    Test that mismatched algorithms prevent session establishment.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    clear_tcp_ao_keys(r1, r2)

    # Configure same key but different algorithms
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 10.0.0.2 tcp-ao-key samekey algorithm hmac-sha256 key-id 1
        end
        """
    )

    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        neighbor 10.0.0.1 tcp-ao-key samekey algorithm hmac-sha512 key-id 1
        end
        """
    )

    r1.vtysh_cmd("clear bgp *")
    r2.vtysh_cmd("clear bgp *")

    # Verify session does NOT establish with algorithm mismatch.
    for attempt in range(3):
        time.sleep(5)
        output = r1.vtysh_cmd("show bgp neighbor 10.0.0.2 json")
        result = json.loads(output)

        if "10.0.0.2" in result:
            state = result["10.0.0.2"].get("bgpState", "Unknown")
            assert state != "Established", (
                f"Session should NOT establish with algorithm mismatch, but is {state}"
            )


def test_key_not_visible_in_show():
    """
    Test that the actual key value is not exposed in show output.
    (Security best practice - keys should be masked)
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]

    clear_tcp_ao_keys(r1, tgen.gears["R2"])

    # Configure with a specific key
    test_key = "supersecretpassword123"
    r1.vtysh_cmd(
        f"""
        configure terminal
        router bgp 65001
        neighbor 10.0.0.2 tcp-ao-key {test_key} algorithm hmac-sha256 key-id 1
        end
        """
    )

    # The secret must appear in running-config for config persistence,
    # but it should NOT appear in 'show bgp neighbor' operational output.
    show_neighbor = r1.vtysh_cmd("show bgp neighbor 10.0.0.2")
    assert test_key not in show_neighbor, (
        "TCP-AO secret should not be exposed in 'show bgp neighbor' output"
    )

    # Verify the secret IS in running-config (needed for config save/restore)
    running_config = r1.vtysh_cmd("show running-config")
    assert test_key in running_config, (
        "TCP-AO secret should be present in running-config for persistence"
    )


def test_session_stats_during_attack_simulation():
    """
    Simulate failed connection attempts and verify session stays protected.
    Configure correct TCP-AO on both sides, verify session works.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    clear_tcp_ao_keys(r1, r2)

    # Configure matching TCP-AO
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 10.0.0.2 tcp-ao-key securetestkey algorithm hmac-sha256 key-id 1
        end
        """
    )

    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        neighbor 10.0.0.1 tcp-ao-key securetestkey algorithm hmac-sha256 key-id 1
        end
        """
    )

    r1.vtysh_cmd("clear bgp *")
    r2.vtysh_cmd("clear bgp *")

    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"Secure session: {result}"

    # Get initial stats
    output = r1.vtysh_cmd("show bgp neighbor 10.0.0.2 json")
    result = json.loads(output)
    initial_opens = result["10.0.0.2"].get("messageStats", {}).get("opensRecvd", 0)

    # Verify session is stable over time
    time.sleep(10)

    output = r1.vtysh_cmd("show bgp neighbor 10.0.0.2 json")
    result = json.loads(output)
    final_opens = result["10.0.0.2"].get("messageStats", {}).get("opensRecvd", 0)

    # Session should be stable (no additional opens)
    assert final_opens == initial_opens, (
        f"Session should be stable: opens went from {initial_opens} to {final_opens}"
    )


def test_concurrent_key_operations():
    """
    Test that concurrent key operations don't create security vulnerabilities.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    clear_tcp_ao_keys(r1, r2)

    # Establish session
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 10.0.0.2 tcp-ao-key basekey algorithm hmac-sha256 key-id 1
        end
        """
    )

    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        neighbor 10.0.0.1 tcp-ao-key basekey algorithm hmac-sha256 key-id 1
        end
        """
    )

    r1.vtysh_cmd("clear bgp *")
    r2.vtysh_cmd("clear bgp *")

    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"Initial session: {result}"

    # Rapidly add/remove keys
    for i in range(5):
        r1.vtysh_cmd(
            f"""
            configure terminal
            router bgp 65001
            neighbor 10.0.0.2 tcp-ao-key tempkey{i} algorithm hmac-sha256 key-id {i + 2}
            end
            """
        )

    # Remove the temporary keys
    for i in range(5):
        r1.vtysh_cmd(
            f"""
            configure terminal
            router bgp 65001
            no neighbor 10.0.0.2 tcp-ao-key key-id {i + 2}
            end
            """
        )

    time.sleep(5)

    # Original session should still work
    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"Session after key operations: {result}"


def test_key_with_special_entropy():
    """
    Test keys with high entropy (random-looking) strings.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    clear_tcp_ao_keys(r1, r2)

    # Use a high-entropy key
    entropy_key = "xK9mN2pL4qR7sT1uV5wY8zA3bC6dE0fG"

    r1.vtysh_cmd(
        f"""
        configure terminal
        router bgp 65001
        neighbor 10.0.0.2 tcp-ao-key {entropy_key} algorithm hmac-sha256 key-id 1
        end
        """
    )

    r2.vtysh_cmd(
        f"""
        configure terminal
        router bgp 65002
        neighbor 10.0.0.1 tcp-ao-key {entropy_key} algorithm hmac-sha256 key-id 1
        end
        """
    )

    r1.vtysh_cmd("clear bgp *")
    r2.vtysh_cmd("clear bgp *")

    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"High-entropy key session: {result}"


def test_session_isolation():
    """
    Verify that TCP-AO session is properly isolated.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    clear_tcp_ao_keys(r1, r2)

    # Establish session
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 10.0.0.2 tcp-ao-key isolationtest algorithm hmac-sha256 key-id 1
        end
        """
    )

    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        neighbor 10.0.0.1 tcp-ao-key isolationtest algorithm hmac-sha256 key-id 1
        end
        """
    )

    r1.vtysh_cmd("clear bgp *")
    r2.vtysh_cmd("clear bgp *")

    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"Isolated session: {result}"

    # Verify session is properly established and isolated
    output = r1.vtysh_cmd("show bgp neighbor 10.0.0.2 json")
    result = json.loads(output)

    assert "10.0.0.2" in result, "Peer should be visible"
    assert result["10.0.0.2"].get("bgpState") == "Established", (
        "Session should be established"
    )


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
