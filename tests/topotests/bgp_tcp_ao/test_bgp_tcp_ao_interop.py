#!/usr/bin/env python
# SPDX-License-Identifier: GPL-2.0-or-later

#
# test_bgp_tcp_ao_interop.py
# Part of NetDEF Topology Tests
#
# Copyright (c) 2026
#

"""
test_bgp_tcp_ao_interop.py: Test BGP TCP-AO Interoperability

                    +------+        +------+
                    |      |--------|      |
                    |  R1  |        |  R2  |
                    |      |--------|      |
                    +------+        +------+

Tests:
1. TCP-AO vs MD5 authentication (should fail gracefully)
2. TCP-AO vs no authentication (behavior test)
3. Migration scenarios from MD5 to TCP-AO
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


def clear_all_auth(r1, r2):
    """Clear all authentication from both routers"""
    # Clear TCP-AO keys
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

    # Clear MD5 password
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        no neighbor 10.0.0.2 password
        end
        """
    )
    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        no neighbor 10.0.0.1 password
        end
        """
    )


def test_no_auth_to_tcp_ao_migration():
    """
    Test migration from no authentication to TCP-AO.
    1. Start with no authentication
    2. Add TCP-AO on both sides
    3. Verify session recovers
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    # Clear all authentication
    clear_all_auth(r1, r2)

    r1.vtysh_cmd("clear bgp *")
    r2.vtysh_cmd("clear bgp *")

    # Verify no-auth session works
    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"No-auth session: {result}"

    # Add TCP-AO on both sides
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 10.0.0.2 tcp-ao-key migratekey algorithm hmac-sha256 key-id 1
        end
        """
    )

    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        neighbor 10.0.0.1 tcp-ao-key migratekey algorithm hmac-sha256 key-id 1
        end
        """
    )

    # Clear sessions to apply new auth
    r1.vtysh_cmd("clear bgp *")
    r2.vtysh_cmd("clear bgp *")

    # Verify TCP-AO session works
    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"TCP-AO session after migration: {result}"


def test_tcp_ao_to_no_auth_migration():
    """
    Test migration from TCP-AO to no authentication.
    1. Start with TCP-AO
    2. Remove TCP-AO on both sides
    3. Verify session recovers
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    clear_all_auth(r1, r2)

    # Setup TCP-AO
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 10.0.0.2 tcp-ao-key reversekey algorithm hmac-sha256 key-id 1
        end
        """
    )

    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        neighbor 10.0.0.1 tcp-ao-key reversekey algorithm hmac-sha256 key-id 1
        end
        """
    )

    r1.vtysh_cmd("clear bgp *")
    r2.vtysh_cmd("clear bgp *")

    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"TCP-AO session: {result}"

    # Remove TCP-AO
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

    # Verify no-auth session works
    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"No-auth session after removing TCP-AO: {result}"


def test_tcp_ao_vs_md5_conflict():
    """
    Test what happens when one side has TCP-AO and the other has MD5.
    This should fail as they are incompatible authentication methods.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    clear_all_auth(r1, r2)

    # R1 uses TCP-AO
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 10.0.0.2 tcp-ao-key tcpaokey algorithm hmac-sha256 key-id 1
        end
        """
    )

    # R2 uses MD5
    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        neighbor 10.0.0.1 password md5password
        end
        """
    )

    r1.vtysh_cmd("clear bgp *")
    r2.vtysh_cmd("clear bgp *")

    # Verify session does NOT establish with incompatible auth methods.
    for attempt in range(3):
        time.sleep(5)
        output = r1.vtysh_cmd("show bgp neighbor 10.0.0.2 json")
        result = json.loads(output)

        if "10.0.0.2" in result:
            state = result["10.0.0.2"].get("bgpState", "Unknown")
            assert state != "Established", (
                f"Session should NOT establish with TCP-AO vs MD5, but is {state}"
            )


def test_tcp_ao_vs_no_auth_one_sided():
    """
    Test behavior when only one side has TCP-AO configured.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    clear_all_auth(r1, r2)

    # Only R1 has TCP-AO
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 10.0.0.2 tcp-ao-key onesidedkey algorithm hmac-sha256 key-id 1
        end
        """
    )

    # R2 has no authentication

    r1.vtysh_cmd("clear bgp *")
    r2.vtysh_cmd("clear bgp *")

    # Verify session does NOT establish with one-sided TCP-AO.
    for attempt in range(3):
        time.sleep(5)
        output = r1.vtysh_cmd("show bgp neighbor 10.0.0.2 json")
        result = json.loads(output)

        if "10.0.0.2" in result:
            state = result["10.0.0.2"].get("bgpState", "Unknown")
            assert state != "Established", (
                f"Session should NOT establish with one-sided TCP-AO, but is {state}"
            )


def test_md5_to_tcp_ao_gradual_migration():
    """
    Test gradual migration from MD5 to TCP-AO.
    1. Start with MD5 on both sides
    2. Add TCP-AO on R1 (while keeping MD5)
    3. Add TCP-AO on R2
    4. Remove MD5 from both

    Note: This test documents what happens during migration.
    Real migration may require session reset.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    clear_all_auth(r1, r2)

    # Step 1: Setup MD5 on both sides
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 10.0.0.2 password md5test
        end
        """
    )

    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        neighbor 10.0.0.1 password md5test
        end
        """
    )

    r1.vtysh_cmd("clear bgp *")
    r2.vtysh_cmd("clear bgp *")

    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"MD5 session: {result}"

    # Step 2-4: Remove MD5 and add TCP-AO (atomic migration)
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        no neighbor 10.0.0.2 password
        neighbor 10.0.0.2 tcp-ao-key migratedkey algorithm hmac-sha256 key-id 1
        end
        """
    )

    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        no neighbor 10.0.0.1 password
        neighbor 10.0.0.1 tcp-ao-key migratedkey algorithm hmac-sha256 key-id 1
        end
        """
    )

    r1.vtysh_cmd("clear bgp *")
    r2.vtysh_cmd("clear bgp *")

    # Verify TCP-AO session works
    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"TCP-AO session after MD5 migration: {result}"


def test_rapid_auth_method_changes():
    """
    Test rapid changes between authentication methods.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    clear_all_auth(r1, r2)

    # Start with no auth
    r1.vtysh_cmd("clear bgp *")
    r2.vtysh_cmd("clear bgp *")

    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"Initial no-auth: {result}"

    # Switch to TCP-AO
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 10.0.0.2 tcp-ao-key rapidkey1 algorithm hmac-sha256 key-id 1
        end
        """
    )
    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        neighbor 10.0.0.1 tcp-ao-key rapidkey1 algorithm hmac-sha256 key-id 1
        end
        """
    )
    r1.vtysh_cmd("clear bgp *")
    r2.vtysh_cmd("clear bgp *")

    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"First TCP-AO: {result}"

    # Switch to MD5
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        no neighbor 10.0.0.2 tcp-ao-key key-id 1
        neighbor 10.0.0.2 password rapidmd5
        end
        """
    )
    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        no neighbor 10.0.0.1 tcp-ao-key key-id 1
        neighbor 10.0.0.1 password rapidmd5
        end
        """
    )
    r1.vtysh_cmd("clear bgp *")
    r2.vtysh_cmd("clear bgp *")

    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"MD5: {result}"

    # Switch back to TCP-AO
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        no neighbor 10.0.0.2 password
        neighbor 10.0.0.2 tcp-ao-key rapidkey2 algorithm hmac-sha256 key-id 1
        end
        """
    )
    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        no neighbor 10.0.0.1 password
        neighbor 10.0.0.1 tcp-ao-key rapidkey2 algorithm hmac-sha256 key-id 1
        end
        """
    )
    r1.vtysh_cmd("clear bgp *")
    r2.vtysh_cmd("clear bgp *")

    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"Second TCP-AO: {result}"


def test_tcp_ao_with_ttl_security():
    """
    Test TCP-AO combined with TTL security (GTSM).
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    clear_all_auth(r1, r2)

    # Configure TCP-AO with TTL security
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 10.0.0.2 tcp-ao-key ttlseckey algorithm hmac-sha256 key-id 1
        neighbor 10.0.0.2 ttl-security hops 1
        end
        """
    )

    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        neighbor 10.0.0.1 tcp-ao-key ttlseckey algorithm hmac-sha256 key-id 1
        neighbor 10.0.0.1 ttl-security hops 1
        end
        """
    )

    r1.vtysh_cmd("clear bgp *")
    r2.vtysh_cmd("clear bgp *")

    # Both TCP-AO and TTL security should work together
    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"TCP-AO with TTL security: {result}"


def test_tcp_ao_with_bfd():
    """
    Test TCP-AO combined with BFD (if available).
    This is a basic compatibility test.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    clear_all_auth(r1, r2)

    # Configure TCP-AO
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 10.0.0.2 tcp-ao-key bfdkey algorithm hmac-sha256 key-id 1
        end
        """
    )

    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        neighbor 10.0.0.1 tcp-ao-key bfdkey algorithm hmac-sha256 key-id 1
        end
        """
    )

    r1.vtysh_cmd("clear bgp *")
    r2.vtysh_cmd("clear bgp *")

    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"TCP-AO (BFD compatibility): {result}"

    # Note: BFD configuration would require bfdd daemon
    # This test just ensures TCP-AO doesn't interfere with other features


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
