#!/usr/bin/env python
# SPDX-License-Identifier: GPL-2.0-or-later

#
# test_bgp_tcp_ao_basic.py
# Part of NetDEF Topology Tests
#
# Copyright (c) 2026
#

"""
test_bgp_tcp_ao_basic.py: Test BGP TCP-AO (RFC 5925) Basic Authentication

                    +------+        +------+
                    |      |--------|      |
                    |  R1  |        |  R2  |
                    |      |--------|      |
                    +------+        +------+

Tests:
1. Two routers can establish a BGP session with matching TCP-AO keys
2. Mismatched keys prevent session establishment
3. Key change/rotation works correctly
"""

import os
import sys
import json
import platform

import pytest
from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.common_config import (
    save_initial_config_on_routers,
    reset_with_new_configs,
    retry,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.tcp_ao]

CWD = os.path.dirname(os.path.realpath(__file__))
CONFIG_DIR = os.path.join(CWD, "configs", "basic")


def check_kernel_tcp_ao_support():
    """Check if the kernel supports TCP-AO (requires Linux 6.7+)"""
    uname = platform.uname()
    if uname.system != "Linux":
        return False, "TCP-AO only supported on Linux"

    # Parse kernel version
    try:
        version_parts = uname.release.split(".")
        major = int(version_parts[0])
        minor = int(version_parts[1].split("-")[0])

        # TCP-AO was added in Linux 6.7
        if major < 6 or (major == 6 and minor < 7):
            return False, f"Kernel {uname.release} too old, need 6.7+"
        return True, None
    except (ValueError, IndexError):
        return False, f"Could not parse kernel version: {uname.release}"


def build_topo(tgen):
    """Build the test topology"""
    tgen.add_router("R1")
    tgen.add_router("R2")

    # Connect R1 and R2
    tgen.add_link(tgen.gears["R1"], tgen.gears["R2"])


def setup_module(mod):
    """Sets up the pytest environment"""
    # Check for TCP-AO kernel support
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


def test_bgp_tcp_ao_matching_keys():
    """
    Test that two routers can establish BGP session with matching TCP-AO keys.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    # Configure matching TCP-AO keys on both routers
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 10.0.0.2 tcp-ao-key sharedsecret algorithm hmac-sha256 key-id 1
        end
        """
    )

    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        neighbor 10.0.0.1 tcp-ao-key sharedsecret algorithm hmac-sha256 key-id 1
        end
        """
    )

    # Clear and restart BGP sessions
    r1.vtysh_cmd("clear bgp *")
    r2.vtysh_cmd("clear bgp *")

    # Check that sessions are established
    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, result

    result = check_bgp_peer_state(r2, "10.0.0.1", "Established")
    assert result is None, result


def test_bgp_tcp_ao_mismatched_keys():
    """
    Test that mismatched TCP-AO keys prevent BGP session establishment.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    # Configure mismatched TCP-AO keys
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        no neighbor 10.0.0.2 tcp-ao-key key-id 1
        neighbor 10.0.0.2 tcp-ao-key secret_one algorithm hmac-sha256 key-id 1
        end
        """
    )

    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        no neighbor 10.0.0.1 tcp-ao-key key-id 1
        neighbor 10.0.0.1 tcp-ao-key secret_two algorithm hmac-sha256 key-id 1
        end
        """
    )

    # Clear BGP sessions
    r1.vtysh_cmd("clear bgp *")
    r2.vtysh_cmd("clear bgp *")

    # Verify the session does NOT establish with mismatched keys.
    # Check twice with a gap to ensure it stays down rather than
    # transiently appearing as non-Established.
    import time

    for attempt in range(3):
        time.sleep(5)
        output = r1.vtysh_cmd("show bgp neighbor 10.0.0.2 json")
        result = json.loads(output)

        if "10.0.0.2" in result:
            state = result["10.0.0.2"].get("bgpState", "Unknown")
            assert state != "Established", (
                f"Session should not be Established with mismatched keys, but is {state}"
            )


def test_bgp_tcp_ao_key_rotation():
    """
    Test that key rotation works correctly.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    # First, establish session with matching keys
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        no neighbor 10.0.0.2 tcp-ao-key key-id 1
        neighbor 10.0.0.2 tcp-ao-key rotationsecret algorithm hmac-sha256 key-id 1
        end
        """
    )

    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        no neighbor 10.0.0.1 tcp-ao-key key-id 1
        neighbor 10.0.0.1 tcp-ao-key rotationsecret algorithm hmac-sha256 key-id 1
        end
        """
    )

    # Clear and restart BGP sessions
    r1.vtysh_cmd("clear bgp *")
    r2.vtysh_cmd("clear bgp *")

    # Verify session is established
    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, result

    # Add a second key and set it as preferred
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 10.0.0.2 tcp-ao-key newsecret algorithm hmac-sha256 key-id 2 preferred
        end
        """
    )

    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        neighbor 10.0.0.1 tcp-ao-key newsecret algorithm hmac-sha256 key-id 2 preferred
        end
        """
    )

    # Session should remain established (existing key still valid)
    import time

    time.sleep(5)
    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, (
        f"Session should remain established during key rotation: {result}"
    )


def test_bgp_tcp_ao_full_key_rotation():
    """
    Test complete key rotation workflow:
    1. Establish session with key-id 1
    2. Add key-id 2 with preferred flag (session stays up)
    3. Remove old key-id 1 (session stays up using key-id 2)
    4. Verify session remains established throughout
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    import time

    # Step 1: Establish session with key-id 1
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        no neighbor 10.0.0.2 tcp-ao-key key-id 1
        no neighbor 10.0.0.2 tcp-ao-key key-id 2
        neighbor 10.0.0.2 tcp-ao-key oldsecret algorithm hmac-sha256 key-id 1
        end
        """
    )

    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        no neighbor 10.0.0.1 tcp-ao-key key-id 1
        no neighbor 10.0.0.1 tcp-ao-key key-id 2
        neighbor 10.0.0.1 tcp-ao-key oldsecret algorithm hmac-sha256 key-id 1
        end
        """
    )

    # Clear and restart BGP sessions
    r1.vtysh_cmd("clear bgp *")
    r2.vtysh_cmd("clear bgp *")

    # Verify session is established with key-id 1
    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"Initial session should be established: {result}"

    # Step 2: Add key-id 2 with preferred flag on both sides
    # Session should remain established
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 10.0.0.2 tcp-ao-key newsecret algorithm hmac-sha256 key-id 2 preferred
        end
        """
    )

    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        neighbor 10.0.0.1 tcp-ao-key newsecret algorithm hmac-sha256 key-id 2 preferred
        end
        """
    )

    # Wait briefly and verify session is still established
    time.sleep(3)
    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, (
        f"Session should remain established after adding new key: {result}"
    )

    # Step 3: Remove the old key-id 1 from both sides
    # Session should remain established using key-id 2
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

    # Wait and verify session is still established
    time.sleep(3)
    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, (
        f"Session should remain established after removing old key: {result}"
    )

    # Verify on R2 as well
    result = check_bgp_peer_state(r2, "10.0.0.1", "Established")
    assert result is None, (
        f"Session on R2 should remain established after full rotation: {result}"
    )


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
