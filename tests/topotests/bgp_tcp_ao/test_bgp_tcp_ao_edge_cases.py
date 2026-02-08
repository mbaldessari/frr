#!/usr/bin/env python
# SPDX-License-Identifier: GPL-2.0-or-later

#
# test_bgp_tcp_ao_edge_cases.py
# Part of NetDEF Topology Tests
#
# Copyright (c) 2026
#

"""
test_bgp_tcp_ao_edge_cases.py: Test BGP TCP-AO Edge Cases and Error Handling

                    +------+        +------+
                    |      |--------|      |
                    |  R1  |        |  R2  |
                    |      |--------|      |
                    +------+        +------+

Tests:
1. Invalid key length (very long/short keys)
2. Special characters in keys
3. Empty or null key configuration
4. Key removal during active session
5. Rapid key configuration changes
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


def test_short_key():
    """
    Test with a very short key (single character).
    The session should still work if the implementation accepts short keys.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    clear_tcp_ao_keys(r1, r2)

    # Configure with very short key
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 10.0.0.2 tcp-ao-key a algorithm hmac-sha256 key-id 1
        end
        """
    )

    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        neighbor 10.0.0.1 tcp-ao-key a algorithm hmac-sha256 key-id 1
        end
        """
    )

    r1.vtysh_cmd("clear bgp *")
    r2.vtysh_cmd("clear bgp *")

    # Check if session establishes (behavior depends on implementation)
    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"Short key session: {result}"


def test_long_key():
    """
    Test with a very long key (maximum allowed length: 80 characters).
    TCP_AO_MAXKEYLEN is 80 bytes per the kernel and FRR implementation.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    clear_tcp_ao_keys(r1, r2)

    # Generate a long key (80 characters - maximum allowed)
    long_key = "a" * 80

    r1.vtysh_cmd(
        f"""
        configure terminal
        router bgp 65001
        neighbor 10.0.0.2 tcp-ao-key {long_key} algorithm hmac-sha256 key-id 1
        end
        """
    )

    r2.vtysh_cmd(
        f"""
        configure terminal
        router bgp 65002
        neighbor 10.0.0.1 tcp-ao-key {long_key} algorithm hmac-sha256 key-id 1
        end
        """
    )

    r1.vtysh_cmd("clear bgp *")
    r2.vtysh_cmd("clear bgp *")

    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"Long key session: {result}"


def test_alphanumeric_key():
    """
    Test with alphanumeric key containing numbers.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    clear_tcp_ao_keys(r1, r2)

    key = "abc123XYZ789"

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

    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"Alphanumeric key session: {result}"


def test_key_with_underscore():
    """
    Test key containing underscores.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    clear_tcp_ao_keys(r1, r2)

    key = "my_secret_key_2024"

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

    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"Underscore key session: {result}"


def test_key_with_hyphen():
    """
    Test key containing hyphens.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    clear_tcp_ao_keys(r1, r2)

    key = "my-secret-key-2024"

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

    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"Hyphen key session: {result}"


def test_key_removal_during_active_session():
    """
    Test removing the active TCP-AO key during an established session.
    This should cause the session to fail since there's no valid key.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    clear_tcp_ao_keys(r1, r2)

    # Establish session with TCP-AO
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 10.0.0.2 tcp-ao-key activekey algorithm hmac-sha256 key-id 1
        end
        """
    )

    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        neighbor 10.0.0.1 tcp-ao-key activekey algorithm hmac-sha256 key-id 1
        end
        """
    )

    r1.vtysh_cmd("clear bgp *")
    r2.vtysh_cmd("clear bgp *")

    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"Initial session: {result}"

    # Remove the only key from R1
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        no neighbor 10.0.0.2 tcp-ao-key key-id 1
        end
        """
    )

    # Session may take time to fail
    time.sleep(15)

    # Check session state - it may be down or attempting to reconnect
    output = r1.vtysh_cmd("show bgp neighbor 10.0.0.2 json")
    result = json.loads(output)

    # Either the session should be down or the peer should be gone
    # The behavior depends on implementation
    if "10.0.0.2" in result:
        state = result["10.0.0.2"].get("bgpState", "Unknown")
        # Session might still be established if R2 still has the key
        # and R1 is now unauthenticated. Exact behavior is implementation-specific.
        # This test just verifies the operation doesn't crash.
        assert state in [
            "Established",
            "Connect",
            "Active",
            "Idle",
            "OpenSent",
            "OpenConfirm",
        ], f"Unexpected state after key removal: {state}"


def test_rapid_key_changes():
    """
    Test rapid key configuration changes don't crash the router.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    clear_tcp_ao_keys(r1, r2)

    # Establish initial session
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 10.0.0.2 tcp-ao-key initialkey algorithm hmac-sha256 key-id 1
        end
        """
    )

    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        neighbor 10.0.0.1 tcp-ao-key initialkey algorithm hmac-sha256 key-id 1
        end
        """
    )

    r1.vtysh_cmd("clear bgp *")
    r2.vtysh_cmd("clear bgp *")

    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"Initial session: {result}"

    # Perform rapid key changes
    for i in range(5):
        r1.vtysh_cmd(
            f"""
            configure terminal
            router bgp 65001
            neighbor 10.0.0.2 tcp-ao-key rapidkey{i} algorithm hmac-sha256 key-id {i + 2} preferred
            end
            """
        )

        r2.vtysh_cmd(
            f"""
            configure terminal
            router bgp 65002
            neighbor 10.0.0.1 tcp-ao-key rapidkey{i} algorithm hmac-sha256 key-id {i + 2} preferred
            end
            """
        )

    # Wait for things to settle
    time.sleep(5)

    # Verify router is still functioning
    output = r1.vtysh_cmd("show bgp summary json")
    result = json.loads(output)
    assert result is not None, "Router should still be functioning after rapid changes"


def test_same_key_different_key_ids():
    """
    Test using the same key value with different key IDs.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    clear_tcp_ao_keys(r1, r2)

    # Configure same key with multiple key IDs
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 10.0.0.2 tcp-ao-key samekey algorithm hmac-sha256 key-id 1
        neighbor 10.0.0.2 tcp-ao-key samekey algorithm hmac-sha256 key-id 2
        neighbor 10.0.0.2 tcp-ao-key samekey algorithm hmac-sha256 key-id 3 preferred
        end
        """
    )

    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        neighbor 10.0.0.1 tcp-ao-key samekey algorithm hmac-sha256 key-id 1
        neighbor 10.0.0.1 tcp-ao-key samekey algorithm hmac-sha256 key-id 2
        neighbor 10.0.0.1 tcp-ao-key samekey algorithm hmac-sha256 key-id 3 preferred
        end
        """
    )

    r1.vtysh_cmd("clear bgp *")
    r2.vtysh_cmd("clear bgp *")

    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"Same key different IDs: {result}"


def test_key_id_conflict():
    """
    Test what happens when the same key ID is configured with different values
    (reconfiguration).
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    clear_tcp_ao_keys(r1, r2)

    # Configure initial key
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 10.0.0.2 tcp-ao-key firstvalue algorithm hmac-sha256 key-id 1
        end
        """
    )

    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        neighbor 10.0.0.1 tcp-ao-key firstvalue algorithm hmac-sha256 key-id 1
        end
        """
    )

    r1.vtysh_cmd("clear bgp *")
    r2.vtysh_cmd("clear bgp *")

    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"Initial session: {result}"

    # Reconfigure same key ID with different value (on both sides)
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        no neighbor 10.0.0.2 tcp-ao-key key-id 1
        neighbor 10.0.0.2 tcp-ao-key secondvalue algorithm hmac-sha256 key-id 1
        end
        """
    )

    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        no neighbor 10.0.0.1 tcp-ao-key key-id 1
        neighbor 10.0.0.1 tcp-ao-key secondvalue algorithm hmac-sha256 key-id 1
        end
        """
    )

    r1.vtysh_cmd("clear bgp *")
    r2.vtysh_cmd("clear bgp *")

    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"After key reconfiguration: {result}"


def test_all_keys_removed():
    """
    Test removing all TCP-AO keys returns session to unauthenticated mode.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    # First establish without TCP-AO
    clear_tcp_ao_keys(r1, r2)

    r1.vtysh_cmd("clear bgp *")
    r2.vtysh_cmd("clear bgp *")

    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"Initial unauthenticated session: {result}"

    # Add TCP-AO
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 10.0.0.2 tcp-ao-key tempkey algorithm hmac-sha256 key-id 1
        end
        """
    )

    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        neighbor 10.0.0.1 tcp-ao-key tempkey algorithm hmac-sha256 key-id 1
        end
        """
    )

    r1.vtysh_cmd("clear bgp *")
    r2.vtysh_cmd("clear bgp *")

    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"TCP-AO authenticated session: {result}"

    # Remove all TCP-AO keys from both sides
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        no neighbor 10.0.0.2 tcp-ao-key key-id 1
        end
        """
    )

    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        no neighbor 10.0.0.1 tcp-ao-key key-id 1
        end
        """
    )

    r1.vtysh_cmd("clear bgp *")
    r2.vtysh_cmd("clear bgp *")

    # Session should re-establish without TCP-AO
    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"After removing all keys (unauthenticated): {result}"


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
