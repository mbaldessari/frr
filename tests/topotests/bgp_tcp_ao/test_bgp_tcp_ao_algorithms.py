#!/usr/bin/env python
# SPDX-License-Identifier: GPL-2.0-or-later

#
# test_bgp_tcp_ao_algorithms.py
# Part of NetDEF Topology Tests
#
# Copyright (c) 2026
#

"""
test_bgp_tcp_ao_algorithms.py: Test BGP TCP-AO Algorithm Support

                    +------+        +------+
                    |      |--------|      |
                    |  R1  |        |  R2  |
                    |      |--------|      |
                    +------+        +------+

Tests:
1. Different TCP-AO algorithms (hmac-sha256, hmac-sha512, cmac-aes128)
2. Algorithm mismatches prevent session establishment
3. All supported algorithms work correctly

Supported algorithms:
- hmac-md5, hmac-sha1, hmac-sha224, hmac-sha256, hmac-sha384, hmac-sha512, cmac-aes128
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
CONFIG_DIR = os.path.join(CWD, "configs", "algorithms")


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


def configure_tcp_ao_algorithm(r1, r2, algorithm, key="testsecret123456", key_id=1):
    """Configure TCP-AO with specified algorithm on both routers"""
    # Clear any existing keys first
    for kid in [1, 2, 3]:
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

    # Configure new algorithm
    r1.vtysh_cmd(
        f"""
        configure terminal
        router bgp 65001
        neighbor 10.0.0.2 tcp-ao-key {key} algorithm {algorithm} key-id {key_id}
        end
        """
    )

    r2.vtysh_cmd(
        f"""
        configure terminal
        router bgp 65002
        neighbor 10.0.0.1 tcp-ao-key {key} algorithm {algorithm} key-id {key_id}
        end
        """
    )

    # Clear sessions to apply new config
    r1.vtysh_cmd("clear bgp *")
    r2.vtysh_cmd("clear bgp *")


def test_algorithm_hmac_sha256():
    """
    Test BGP session establishment with HMAC-SHA256 algorithm.
    This is the default and most commonly used algorithm.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    configure_tcp_ao_algorithm(r1, r2, "hmac-sha256")

    # Verify session is established
    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"HMAC-SHA256: {result}"

    result = check_bgp_peer_state(r2, "10.0.0.1", "Established")
    assert result is None, f"HMAC-SHA256 (R2): {result}"


def test_algorithm_hmac_sha512():
    """
    Test BGP session establishment with HMAC-SHA512 algorithm.
    This is a stronger algorithm with larger hash output.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    configure_tcp_ao_algorithm(r1, r2, "hmac-sha512")

    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"HMAC-SHA512: {result}"


def test_algorithm_hmac_sha384():
    """
    Test BGP session establishment with HMAC-SHA384 algorithm.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    configure_tcp_ao_algorithm(r1, r2, "hmac-sha384")

    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"HMAC-SHA384: {result}"


def test_algorithm_hmac_sha224():
    """
    Test BGP session establishment with HMAC-SHA224 algorithm.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    configure_tcp_ao_algorithm(r1, r2, "hmac-sha224")

    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"HMAC-SHA224: {result}"


def test_algorithm_hmac_sha1():
    """
    Test BGP session establishment with HMAC-SHA1 algorithm.
    Note: SHA1 is considered weak but still supported.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    configure_tcp_ao_algorithm(r1, r2, "hmac-sha1")

    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"HMAC-SHA1: {result}"


def test_algorithm_hmac_md5():
    """
    Test BGP session establishment with HMAC-MD5 algorithm.
    Note: MD5 is considered weak but still supported for compatibility.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    configure_tcp_ao_algorithm(r1, r2, "hmac-md5")

    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"HMAC-MD5: {result}"


def test_algorithm_cmac_aes128():
    """
    Test BGP session establishment with CMAC-AES128 algorithm.
    This is an AES-based algorithm.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    configure_tcp_ao_algorithm(r1, r2, "cmac-aes128")

    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"CMAC-AES128: {result}"


def test_algorithm_mismatch_sha256_vs_sha512():
    """
    Test that mismatched algorithms prevent session establishment.
    R1 uses hmac-sha256, R2 uses hmac-sha512.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    # Clear existing keys
    for kid in [1, 2, 3]:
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

    # Configure mismatched algorithms
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 10.0.0.2 tcp-ao-key mismatchtest algorithm hmac-sha256 key-id 1
        end
        """
    )

    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        neighbor 10.0.0.1 tcp-ao-key mismatchtest algorithm hmac-sha512 key-id 1
        end
        """
    )

    # Clear sessions
    r1.vtysh_cmd("clear bgp *")
    r2.vtysh_cmd("clear bgp *")

    # Verify session does NOT establish with mismatched algorithms.
    for attempt in range(3):
        time.sleep(5)
        output = r1.vtysh_cmd("show bgp neighbor 10.0.0.2 json")
        result = json.loads(output)

        if "10.0.0.2" in result:
            state = result["10.0.0.2"].get("bgpState", "Unknown")
            assert state != "Established", (
                f"Session should NOT be established with mismatched algorithms "
                f"(sha256 vs sha512), but state is {state}"
            )


def test_algorithm_mismatch_hmac_vs_cmac():
    """
    Test that mismatched algorithm families prevent session establishment.
    R1 uses hmac-sha256, R2 uses cmac-aes128.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    # Clear existing keys
    for kid in [1, 2, 3]:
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

    # Configure mismatched algorithm families
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 10.0.0.2 tcp-ao-key familytest123456 algorithm hmac-sha256 key-id 1
        end
        """
    )

    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        neighbor 10.0.0.1 tcp-ao-key familytest123456 algorithm cmac-aes128 key-id 1
        end
        """
    )

    # Clear sessions
    r1.vtysh_cmd("clear bgp *")
    r2.vtysh_cmd("clear bgp *")

    # Verify session does NOT establish with mismatched algorithm families.
    for attempt in range(3):
        time.sleep(5)
        output = r1.vtysh_cmd("show bgp neighbor 10.0.0.2 json")
        result = json.loads(output)

        if "10.0.0.2" in result:
            state = result["10.0.0.2"].get("bgpState", "Unknown")
            assert state != "Established", (
                f"Session should NOT be established with mismatched algorithm families "
                f"(HMAC vs CMAC), but state is {state}"
            )


def test_algorithm_switch_during_session():
    """
    Test switching algorithms on an established session.
    Establishes with sha256, then switches to sha512.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    # First establish with sha256
    configure_tcp_ao_algorithm(r1, r2, "hmac-sha256", key="switchtest")

    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"Initial sha256 session: {result}"

    # Now switch to sha512 using key-id 2 as preferred
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 10.0.0.2 tcp-ao-key switchtest algorithm hmac-sha512 key-id 2 preferred
        end
        """
    )

    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        neighbor 10.0.0.1 tcp-ao-key switchtest algorithm hmac-sha512 key-id 2 preferred
        end
        """
    )

    # Allow some time for transition
    time.sleep(5)

    # Session should still be established (old key still valid)
    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"Session after adding new algorithm: {result}"

    # Remove the old key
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

    # Session should remain established with new algorithm
    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"Session after algorithm switch: {result}"


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
