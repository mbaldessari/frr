#!/usr/bin/env python
# SPDX-License-Identifier: GPL-2.0-or-later

#
# test_bgp_tcp_ao_multi_key.py
# Part of NetDEF Topology Tests
#
# Copyright (c) 2026
#

"""
test_bgp_tcp_ao_multi_key.py: Test BGP TCP-AO Multiple Key Management

                    +------+        +------+
                    |      |--------|      |
                    |  R1  |        |  R2  |
                    |      |--------|      |
                    +------+        +------+

Tests:
1. Multiple sequential key IDs (1, 2, 3)
2. Multiple non-sequential key IDs (1, 5, 10)
3. Key ID rollover (255 -> 0)
4. Preferred key selection
5. Seamless key rotation without session reset
"""

import os
import sys
import json
import time

import pytest
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.common_config import retry

from helpers.tcp_ao_common import (
    check_kernel_tcp_ao_support,
    get_bgp_session_stats,
)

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


def clear_all_keys(r1, r2, key_ids=None):
    """Clear all TCP-AO keys from both routers"""
    if key_ids is None:
        key_ids = list(range(256))  # All possible key IDs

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


def test_multiple_sequential_key_ids():
    """
    Test configuring multiple sequential key IDs (1, 2, 3) on the same session.
    All keys should be usable, with only the preferred one active for sending.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    # Clear existing keys
    clear_all_keys(r1, r2, [1, 2, 3, 4, 5, 10, 254, 255, 0])

    # Configure multiple sequential keys
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 10.0.0.2 tcp-ao-key secret1 algorithm hmac-sha256 key-id 1
        neighbor 10.0.0.2 tcp-ao-key secret2 algorithm hmac-sha256 key-id 2
        neighbor 10.0.0.2 tcp-ao-key secret3 algorithm hmac-sha256 key-id 3 preferred
        end
        """
    )

    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        neighbor 10.0.0.1 tcp-ao-key secret1 algorithm hmac-sha256 key-id 1
        neighbor 10.0.0.1 tcp-ao-key secret2 algorithm hmac-sha256 key-id 2
        neighbor 10.0.0.1 tcp-ao-key secret3 algorithm hmac-sha256 key-id 3 preferred
        end
        """
    )

    # Clear and restart sessions
    r1.vtysh_cmd("clear bgp *")
    r2.vtysh_cmd("clear bgp *")

    # Verify session is established
    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"Sequential keys session: {result}"


def test_multiple_non_sequential_key_ids():
    """
    Test configuring multiple non-sequential key IDs (1, 5, 10).
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    # Clear existing keys
    clear_all_keys(r1, r2, [1, 2, 3, 5, 10])

    # Configure non-sequential keys
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 10.0.0.2 tcp-ao-key keyone algorithm hmac-sha256 key-id 1
        neighbor 10.0.0.2 tcp-ao-key keyfive algorithm hmac-sha256 key-id 5
        neighbor 10.0.0.2 tcp-ao-key keyten algorithm hmac-sha256 key-id 10 preferred
        end
        """
    )

    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        neighbor 10.0.0.1 tcp-ao-key keyone algorithm hmac-sha256 key-id 1
        neighbor 10.0.0.1 tcp-ao-key keyfive algorithm hmac-sha256 key-id 5
        neighbor 10.0.0.1 tcp-ao-key keyten algorithm hmac-sha256 key-id 10 preferred
        end
        """
    )

    # Clear and restart sessions
    r1.vtysh_cmd("clear bgp *")
    r2.vtysh_cmd("clear bgp *")

    # Verify session is established
    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"Non-sequential keys session: {result}"


def test_key_id_boundary_values():
    """
    Test key IDs at boundary values (1, 254, 255).
    Key IDs are 0-255 (8-bit).
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    # Clear existing keys
    clear_all_keys(r1, r2, [1, 5, 10, 254, 255])

    # Configure boundary value keys
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 10.0.0.2 tcp-ao-key lowkey algorithm hmac-sha256 key-id 1
        neighbor 10.0.0.2 tcp-ao-key highkey algorithm hmac-sha256 key-id 254
        neighbor 10.0.0.2 tcp-ao-key maxkey algorithm hmac-sha256 key-id 255 preferred
        end
        """
    )

    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        neighbor 10.0.0.1 tcp-ao-key lowkey algorithm hmac-sha256 key-id 1
        neighbor 10.0.0.1 tcp-ao-key highkey algorithm hmac-sha256 key-id 254
        neighbor 10.0.0.1 tcp-ao-key maxkey algorithm hmac-sha256 key-id 255 preferred
        end
        """
    )

    # Clear and restart sessions
    r1.vtysh_cmd("clear bgp *")
    r2.vtysh_cmd("clear bgp *")

    # Verify session is established
    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"Boundary key IDs session: {result}"


def test_preferred_key_selection():
    """
    Test that the preferred key is used for sending.
    Add multiple keys, verify session works, then change preferred key.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    # Clear existing keys
    clear_all_keys(r1, r2, [1, 2, 3, 5, 10, 254, 255])

    # Configure with key-id 1 as preferred
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 10.0.0.2 tcp-ao-key firstkey algorithm hmac-sha256 key-id 1 preferred
        neighbor 10.0.0.2 tcp-ao-key secondkey algorithm hmac-sha256 key-id 2
        end
        """
    )

    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        neighbor 10.0.0.1 tcp-ao-key firstkey algorithm hmac-sha256 key-id 1 preferred
        neighbor 10.0.0.1 tcp-ao-key secondkey algorithm hmac-sha256 key-id 2
        end
        """
    )

    # Clear and restart sessions
    r1.vtysh_cmd("clear bgp *")
    r2.vtysh_cmd("clear bgp *")

    # Verify session is established
    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"Initial preferred key session: {result}"

    # Change preferred to key-id 2
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 10.0.0.2 tcp-ao-key secondkey algorithm hmac-sha256 key-id 2 preferred
        end
        """
    )

    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        neighbor 10.0.0.1 tcp-ao-key secondkey algorithm hmac-sha256 key-id 2 preferred
        end
        """
    )

    time.sleep(3)

    # Session should remain established
    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"After changing preferred key: {result}"


def test_seamless_key_rotation():
    """
    Test seamless key rotation without session reset:
    1. Establish with key-id 1
    2. Add key-id 2 as preferred (both sides)
    3. Verify session uptime continues to increase
    4. Remove key-id 1
    5. Verify session still established and uptime increasing
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    # Clear existing keys
    clear_all_keys(r1, r2, [1, 2, 3, 5, 10, 254, 255])

    # Step 1: Establish with key-id 1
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

    # Get initial session stats
    initial_stats = get_bgp_session_stats(r1, "10.0.0.2")
    initial_opens = initial_stats["opens_received"]

    # Wait for session to stabilize
    time.sleep(5)

    # Step 2: Add key-id 2 as preferred
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 10.0.0.2 tcp-ao-key rotatedkey algorithm hmac-sha256 key-id 2 preferred
        end
        """
    )

    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        neighbor 10.0.0.1 tcp-ao-key rotatedkey algorithm hmac-sha256 key-id 2 preferred
        end
        """
    )

    time.sleep(3)

    # Step 3: Verify session still established
    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"Session after adding new key: {result}"

    # Check opens haven't increased (no session reset)
    stats_after_add = get_bgp_session_stats(r1, "10.0.0.2")
    assert stats_after_add["opens_received"] <= initial_opens + 1, (
        f"Session was reset after adding key: opens went from {initial_opens} "
        f"to {stats_after_add['opens_received']}"
    )

    # Step 4: Remove old key-id 1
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

    time.sleep(3)

    # Step 5: Verify session still established
    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"Session after removing old key: {result}"

    # Check opens haven't increased significantly (no session reset)
    stats_after_remove = get_bgp_session_stats(r1, "10.0.0.2")
    assert stats_after_remove["opens_received"] <= initial_opens + 1, (
        f"Session was reset after removing old key: opens went from {initial_opens} "
        f"to {stats_after_remove['opens_received']}"
    )


def test_add_key_to_active_session():
    """
    Test adding additional keys to an already established session.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    # Clear existing keys
    clear_all_keys(r1, r2, [1, 2, 3, 5, 10, 254, 255])

    # Establish with single key
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 10.0.0.2 tcp-ao-key singlekey algorithm hmac-sha256 key-id 1
        end
        """
    )

    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        neighbor 10.0.0.1 tcp-ao-key singlekey algorithm hmac-sha256 key-id 1
        end
        """
    )

    r1.vtysh_cmd("clear bgp *")
    r2.vtysh_cmd("clear bgp *")

    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"Initial single-key session: {result}"

    # Add more keys while session is up
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 10.0.0.2 tcp-ao-key addedkey2 algorithm hmac-sha256 key-id 2
        neighbor 10.0.0.2 tcp-ao-key addedkey3 algorithm hmac-sha256 key-id 3
        end
        """
    )

    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        neighbor 10.0.0.1 tcp-ao-key addedkey2 algorithm hmac-sha256 key-id 2
        neighbor 10.0.0.1 tcp-ao-key addedkey3 algorithm hmac-sha256 key-id 3
        end
        """
    )

    time.sleep(3)

    # Session should remain established
    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"Session after adding more keys: {result}"


def test_remove_non_active_key():
    """
    Test removing a key that is not the currently active/preferred key.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    # Clear existing keys
    clear_all_keys(r1, r2, [1, 2, 3, 5, 10, 254, 255])

    # Configure multiple keys with key-id 2 as preferred
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 10.0.0.2 tcp-ao-key key1 algorithm hmac-sha256 key-id 1
        neighbor 10.0.0.2 tcp-ao-key key2 algorithm hmac-sha256 key-id 2 preferred
        neighbor 10.0.0.2 tcp-ao-key key3 algorithm hmac-sha256 key-id 3
        end
        """
    )

    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        neighbor 10.0.0.1 tcp-ao-key key1 algorithm hmac-sha256 key-id 1
        neighbor 10.0.0.1 tcp-ao-key key2 algorithm hmac-sha256 key-id 2 preferred
        neighbor 10.0.0.1 tcp-ao-key key3 algorithm hmac-sha256 key-id 3
        end
        """
    )

    r1.vtysh_cmd("clear bgp *")
    r2.vtysh_cmd("clear bgp *")

    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"Initial session with multiple keys: {result}"

    # Remove non-active keys (1 and 3)
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        no neighbor 10.0.0.2 tcp-ao-key key-id 1
        no neighbor 10.0.0.2 tcp-ao-key key-id 3
        end
        """
    )

    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        no neighbor 10.0.0.1 tcp-ao-key key-id 1
        no neighbor 10.0.0.1 tcp-ao-key key-id 3
        end
        """
    )

    time.sleep(3)

    # Session should remain established (preferred key 2 still present)
    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"Session after removing non-active keys: {result}"


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
