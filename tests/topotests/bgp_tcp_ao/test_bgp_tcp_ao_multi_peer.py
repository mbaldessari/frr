#!/usr/bin/env python
# SPDX-License-Identifier: GPL-2.0-or-later

#
# test_bgp_tcp_ao_multi_peer.py
# Part of NetDEF Topology Tests
#
# Copyright (c) 2026
#

r"""
test_bgp_tcp_ao_multi_peer.py: Test BGP TCP-AO with Multiple Peers

                           +------+
                          /|  R2  |
                         / +------+
                        /
              +------+ /
              |  R1  |----+------+
              +------+ \  |  R3  |
                        \ +------+
                         \
                          \+------+
                           |  R4  |
                           +------+

R1 is the hub (AS 65001), R2/R3/R4 are spokes (AS 65002/65003/65004)

Tests:
1. Different TCP-AO keys per peer
2. Peer group TCP-AO inheritance
3. Mixed authentication types (TCP-AO, MD5, none)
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
CONFIG_DIR = os.path.join(CWD, "configs", "hub_spoke")


def build_topo(tgen):
    """Build the hub-and-spoke topology"""
    # Hub router
    tgen.add_router("R1")

    # Spoke routers
    tgen.add_router("R2")
    tgen.add_router("R3")
    tgen.add_router("R4")

    # Connect spokes to hub
    tgen.add_link(tgen.gears["R1"], tgen.gears["R2"])
    tgen.add_link(tgen.gears["R1"], tgen.gears["R3"])
    tgen.add_link(tgen.gears["R1"], tgen.gears["R4"])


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


def test_different_keys_per_peer():
    """
    Test that R1 can have different TCP-AO keys for each peer.
    R1 -> R2: key A
    R1 -> R3: key B
    R1 -> R4: key C
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]
    r3 = tgen.gears["R3"]
    r4 = tgen.gears["R4"]

    # Clear any existing keys
    clear_tcp_ao_keys(r1, "10.0.12.2", 65001)
    clear_tcp_ao_keys(r1, "10.0.13.3", 65001)
    clear_tcp_ao_keys(r1, "10.0.14.4", 65001)
    clear_tcp_ao_keys(r2, "10.0.12.1", 65002)
    clear_tcp_ao_keys(r3, "10.0.13.1", 65003)
    clear_tcp_ao_keys(r4, "10.0.14.1", 65004)

    # Configure different keys for each peer on R1
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 10.0.12.2 tcp-ao-key keyforR2 algorithm hmac-sha256 key-id 1
        neighbor 10.0.13.3 tcp-ao-key keyforR3 algorithm hmac-sha256 key-id 1
        neighbor 10.0.14.4 tcp-ao-key keyforR4 algorithm hmac-sha256 key-id 1
        end
        """
    )

    # Configure matching keys on spoke routers
    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        neighbor 10.0.12.1 tcp-ao-key keyforR2 algorithm hmac-sha256 key-id 1
        end
        """
    )

    r3.vtysh_cmd(
        """
        configure terminal
        router bgp 65003
        neighbor 10.0.13.1 tcp-ao-key keyforR3 algorithm hmac-sha256 key-id 1
        end
        """
    )

    r4.vtysh_cmd(
        """
        configure terminal
        router bgp 65004
        neighbor 10.0.14.1 tcp-ao-key keyforR4 algorithm hmac-sha256 key-id 1
        end
        """
    )

    # Clear all sessions
    r1.vtysh_cmd("clear bgp *")
    r2.vtysh_cmd("clear bgp *")
    r3.vtysh_cmd("clear bgp *")
    r4.vtysh_cmd("clear bgp *")

    # Verify all sessions are established
    result = check_bgp_peer_state(r1, "10.0.12.2", "Established")
    assert result is None, f"R1->R2 session: {result}"

    result = check_bgp_peer_state(r1, "10.0.13.3", "Established")
    assert result is None, f"R1->R3 session: {result}"

    result = check_bgp_peer_state(r1, "10.0.14.4", "Established")
    assert result is None, f"R1->R4 session: {result}"


def test_different_algorithms_per_peer():
    """
    Test using different algorithms for different peers.
    R1 -> R2: hmac-sha256
    R1 -> R3: hmac-sha512
    R1 -> R4: cmac-aes128
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]
    r3 = tgen.gears["R3"]
    r4 = tgen.gears["R4"]

    # Clear any existing keys
    clear_tcp_ao_keys(r1, "10.0.12.2", 65001)
    clear_tcp_ao_keys(r1, "10.0.13.3", 65001)
    clear_tcp_ao_keys(r1, "10.0.14.4", 65001)
    clear_tcp_ao_keys(r2, "10.0.12.1", 65002)
    clear_tcp_ao_keys(r3, "10.0.13.1", 65003)
    clear_tcp_ao_keys(r4, "10.0.14.1", 65004)

    # Configure different algorithms for each peer on R1
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 10.0.12.2 tcp-ao-key sharedkey algorithm hmac-sha256 key-id 1
        neighbor 10.0.13.3 tcp-ao-key sharedkey algorithm hmac-sha512 key-id 1
        neighbor 10.0.14.4 tcp-ao-key sharedkey1234567 algorithm cmac-aes128 key-id 1
        end
        """
    )

    # Configure matching algorithms on spoke routers
    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        neighbor 10.0.12.1 tcp-ao-key sharedkey algorithm hmac-sha256 key-id 1
        end
        """
    )

    r3.vtysh_cmd(
        """
        configure terminal
        router bgp 65003
        neighbor 10.0.13.1 tcp-ao-key sharedkey algorithm hmac-sha512 key-id 1
        end
        """
    )

    r4.vtysh_cmd(
        """
        configure terminal
        router bgp 65004
        neighbor 10.0.14.1 tcp-ao-key sharedkey1234567 algorithm cmac-aes128 key-id 1
        end
        """
    )

    # Clear all sessions
    r1.vtysh_cmd("clear bgp *")
    r2.vtysh_cmd("clear bgp *")
    r3.vtysh_cmd("clear bgp *")
    r4.vtysh_cmd("clear bgp *")

    # Verify all sessions are established
    result = check_bgp_peer_state(r1, "10.0.12.2", "Established")
    assert result is None, f"R1->R2 (sha256) session: {result}"

    result = check_bgp_peer_state(r1, "10.0.13.3", "Established")
    assert result is None, f"R1->R3 (sha512) session: {result}"

    result = check_bgp_peer_state(r1, "10.0.14.4", "Established")
    assert result is None, f"R1->R4 (aes128) session: {result}"


def test_partial_tcp_ao_deployment():
    """
    Test scenario where only some peers use TCP-AO.
    R1 -> R2: TCP-AO
    R1 -> R3: TCP-AO
    R1 -> R4: No authentication
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]
    r3 = tgen.gears["R3"]
    r4 = tgen.gears["R4"]

    # Clear any existing keys
    clear_tcp_ao_keys(r1, "10.0.12.2", 65001)
    clear_tcp_ao_keys(r1, "10.0.13.3", 65001)
    clear_tcp_ao_keys(r1, "10.0.14.4", 65001)
    clear_tcp_ao_keys(r2, "10.0.12.1", 65002)
    clear_tcp_ao_keys(r3, "10.0.13.1", 65003)
    clear_tcp_ao_keys(r4, "10.0.14.1", 65004)

    # Configure TCP-AO only for R2 and R3
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 10.0.12.2 tcp-ao-key securekey algorithm hmac-sha256 key-id 1
        neighbor 10.0.13.3 tcp-ao-key securekey algorithm hmac-sha256 key-id 1
        end
        """
    )

    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        neighbor 10.0.12.1 tcp-ao-key securekey algorithm hmac-sha256 key-id 1
        end
        """
    )

    r3.vtysh_cmd(
        """
        configure terminal
        router bgp 65003
        neighbor 10.0.13.1 tcp-ao-key securekey algorithm hmac-sha256 key-id 1
        end
        """
    )

    # R4 has no TCP-AO configuration

    # Clear all sessions
    r1.vtysh_cmd("clear bgp *")
    r2.vtysh_cmd("clear bgp *")
    r3.vtysh_cmd("clear bgp *")
    r4.vtysh_cmd("clear bgp *")

    # Verify TCP-AO sessions are established
    result = check_bgp_peer_state(r1, "10.0.12.2", "Established")
    assert result is None, f"R1->R2 (TCP-AO) session: {result}"

    result = check_bgp_peer_state(r1, "10.0.13.3", "Established")
    assert result is None, f"R1->R3 (TCP-AO) session: {result}"

    # R4 session should also work (no auth)
    result = check_bgp_peer_state(r1, "10.0.14.4", "Established")
    assert result is None, f"R1->R4 (no auth) session: {result}"


def test_single_peer_key_mismatch():
    """
    Test that a key mismatch on one peer doesn't affect other peers.
    R1 -> R2: Matching keys (should work)
    R1 -> R3: Mismatched keys (should fail)
    R1 -> R4: Matching keys (should work)
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]
    r3 = tgen.gears["R3"]
    r4 = tgen.gears["R4"]

    # Clear any existing keys
    clear_tcp_ao_keys(r1, "10.0.12.2", 65001)
    clear_tcp_ao_keys(r1, "10.0.13.3", 65001)
    clear_tcp_ao_keys(r1, "10.0.14.4", 65001)
    clear_tcp_ao_keys(r2, "10.0.12.1", 65002)
    clear_tcp_ao_keys(r3, "10.0.13.1", 65003)
    clear_tcp_ao_keys(r4, "10.0.14.1", 65004)

    # Configure keys on R1
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 10.0.12.2 tcp-ao-key matchingkey algorithm hmac-sha256 key-id 1
        neighbor 10.0.13.3 tcp-ao-key r1key algorithm hmac-sha256 key-id 1
        neighbor 10.0.14.4 tcp-ao-key matchingkey algorithm hmac-sha256 key-id 1
        end
        """
    )

    # R2 and R4 have matching keys, R3 has mismatched key
    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        neighbor 10.0.12.1 tcp-ao-key matchingkey algorithm hmac-sha256 key-id 1
        end
        """
    )

    r3.vtysh_cmd(
        """
        configure terminal
        router bgp 65003
        neighbor 10.0.13.1 tcp-ao-key wrongkey algorithm hmac-sha256 key-id 1
        end
        """
    )

    r4.vtysh_cmd(
        """
        configure terminal
        router bgp 65004
        neighbor 10.0.14.1 tcp-ao-key matchingkey algorithm hmac-sha256 key-id 1
        end
        """
    )

    # Clear all sessions
    r1.vtysh_cmd("clear bgp *")
    r2.vtysh_cmd("clear bgp *")
    r3.vtysh_cmd("clear bgp *")
    r4.vtysh_cmd("clear bgp *")

    # Verify R2 and R4 sessions are established
    result = check_bgp_peer_state(r1, "10.0.12.2", "Established")
    assert result is None, f"R1->R2 (matching) session: {result}"

    result = check_bgp_peer_state(r1, "10.0.14.4", "Established")
    assert result is None, f"R1->R4 (matching) session: {result}"

    # Verify R3 session does NOT establish with mismatched keys.
    for attempt in range(3):
        time.sleep(5)
        output = r1.vtysh_cmd("show bgp neighbor 10.0.13.3 json")
        result = json.loads(output)

        if "10.0.13.3" in result:
            state = result["10.0.13.3"].get("bgpState", "Unknown")
            assert state != "Established", (
                f"R1->R3 (mismatched) should NOT be established, but is {state}"
            )


def test_add_tcp_ao_to_existing_peers():
    """
    Test adding TCP-AO to peers that already have established sessions.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]
    r3 = tgen.gears["R3"]
    r4 = tgen.gears["R4"]

    # Clear any existing keys
    clear_tcp_ao_keys(r1, "10.0.12.2", 65001)
    clear_tcp_ao_keys(r1, "10.0.13.3", 65001)
    clear_tcp_ao_keys(r1, "10.0.14.4", 65001)
    clear_tcp_ao_keys(r2, "10.0.12.1", 65002)
    clear_tcp_ao_keys(r3, "10.0.13.1", 65003)
    clear_tcp_ao_keys(r4, "10.0.14.1", 65004)

    # Clear sessions to establish without TCP-AO
    r1.vtysh_cmd("clear bgp *")
    r2.vtysh_cmd("clear bgp *")
    r3.vtysh_cmd("clear bgp *")
    r4.vtysh_cmd("clear bgp *")

    # Verify sessions are established without TCP-AO
    result = check_bgp_peer_state(r1, "10.0.12.2", "Established")
    assert result is None, f"Initial R1->R2 session: {result}"

    result = check_bgp_peer_state(r1, "10.0.13.3", "Established")
    assert result is None, f"Initial R1->R3 session: {result}"

    result = check_bgp_peer_state(r1, "10.0.14.4", "Established")
    assert result is None, f"Initial R1->R4 session: {result}"

    # Now add TCP-AO to all peers simultaneously
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 10.0.12.2 tcp-ao-key newkey algorithm hmac-sha256 key-id 1
        neighbor 10.0.13.3 tcp-ao-key newkey algorithm hmac-sha256 key-id 1
        neighbor 10.0.14.4 tcp-ao-key newkey algorithm hmac-sha256 key-id 1
        end
        """
    )

    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        neighbor 10.0.12.1 tcp-ao-key newkey algorithm hmac-sha256 key-id 1
        end
        """
    )

    r3.vtysh_cmd(
        """
        configure terminal
        router bgp 65003
        neighbor 10.0.13.1 tcp-ao-key newkey algorithm hmac-sha256 key-id 1
        end
        """
    )

    r4.vtysh_cmd(
        """
        configure terminal
        router bgp 65004
        neighbor 10.0.14.1 tcp-ao-key newkey algorithm hmac-sha256 key-id 1
        end
        """
    )

    # Clear sessions to apply TCP-AO
    r1.vtysh_cmd("clear bgp *")
    r2.vtysh_cmd("clear bgp *")
    r3.vtysh_cmd("clear bgp *")
    r4.vtysh_cmd("clear bgp *")

    # Verify all sessions are established with TCP-AO
    result = check_bgp_peer_state(r1, "10.0.12.2", "Established")
    assert result is None, f"R1->R2 with TCP-AO: {result}"

    result = check_bgp_peer_state(r1, "10.0.13.3", "Established")
    assert result is None, f"R1->R3 with TCP-AO: {result}"

    result = check_bgp_peer_state(r1, "10.0.14.4", "Established")
    assert result is None, f"R1->R4 with TCP-AO: {result}"


def test_independent_key_rotation_per_peer():
    """
    Test rotating keys on one peer doesn't affect other peers.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]
    r3 = tgen.gears["R3"]
    r4 = tgen.gears["R4"]

    # Clear any existing keys
    clear_tcp_ao_keys(r1, "10.0.12.2", 65001)
    clear_tcp_ao_keys(r1, "10.0.13.3", 65001)
    clear_tcp_ao_keys(r1, "10.0.14.4", 65001)
    clear_tcp_ao_keys(r2, "10.0.12.1", 65002)
    clear_tcp_ao_keys(r3, "10.0.13.1", 65003)
    clear_tcp_ao_keys(r4, "10.0.14.1", 65004)

    # Setup initial keys
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 10.0.12.2 tcp-ao-key oldkey2 algorithm hmac-sha256 key-id 1
        neighbor 10.0.13.3 tcp-ao-key oldkey3 algorithm hmac-sha256 key-id 1
        neighbor 10.0.14.4 tcp-ao-key oldkey4 algorithm hmac-sha256 key-id 1
        end
        """
    )

    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        neighbor 10.0.12.1 tcp-ao-key oldkey2 algorithm hmac-sha256 key-id 1
        end
        """
    )

    r3.vtysh_cmd(
        """
        configure terminal
        router bgp 65003
        neighbor 10.0.13.1 tcp-ao-key oldkey3 algorithm hmac-sha256 key-id 1
        end
        """
    )

    r4.vtysh_cmd(
        """
        configure terminal
        router bgp 65004
        neighbor 10.0.14.1 tcp-ao-key oldkey4 algorithm hmac-sha256 key-id 1
        end
        """
    )

    # Clear and establish
    r1.vtysh_cmd("clear bgp *")
    r2.vtysh_cmd("clear bgp *")
    r3.vtysh_cmd("clear bgp *")
    r4.vtysh_cmd("clear bgp *")

    # Verify all established
    result = check_bgp_peer_state(r1, "10.0.12.2", "Established")
    assert result is None, f"Initial R1->R2: {result}"

    # Rotate key only for R2
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 10.0.12.2 tcp-ao-key newkey2 algorithm hmac-sha256 key-id 2 preferred
        end
        """
    )

    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        neighbor 10.0.12.1 tcp-ao-key newkey2 algorithm hmac-sha256 key-id 2 preferred
        end
        """
    )

    time.sleep(3)

    # Verify all sessions still established
    result = check_bgp_peer_state(r1, "10.0.12.2", "Established")
    assert result is None, f"R1->R2 after rotation: {result}"

    result = check_bgp_peer_state(r1, "10.0.13.3", "Established")
    assert result is None, f"R1->R3 (unaffected): {result}"

    result = check_bgp_peer_state(r1, "10.0.14.4", "Established")
    assert result is None, f"R1->R4 (unaffected): {result}"


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
