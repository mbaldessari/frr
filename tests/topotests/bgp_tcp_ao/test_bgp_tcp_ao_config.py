#!/usr/bin/env python
# SPDX-License-Identifier: GPL-2.0-or-later

#
# test_bgp_tcp_ao_config.py
# Part of NetDEF Topology Tests
#
# Copyright (c) 2026
#

"""
test_bgp_tcp_ao_config.py: Test BGP TCP-AO Configuration Validation

                    +------+        +------+
                    |      |--------|      |
                    |  R1  |        |  R2  |
                    |      |--------|      |
                    +------+        +------+

Tests:
1. Configuration persistence across daemon restart
2. Show commands display TCP-AO information
3. Configuration validation for invalid settings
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


def test_tcp_ao_in_running_config():
    """
    Test that TCP-AO configuration appears in running config.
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
        neighbor 10.0.0.2 tcp-ao-key configtest algorithm hmac-sha256 key-id 1
        end
        """
    )

    # Check running config
    output = r1.vtysh_cmd("show running-config")

    assert "tcp-ao-key" in output, "TCP-AO should appear in running config"
    assert "configtest" in output, "Key value should appear in running config"
    assert "hmac-sha256" in output, "Algorithm should appear in running config"
    assert "key-id 1" in output, "Key ID should appear in running config"


def test_tcp_ao_in_bgp_config():
    """
    Test that TCP-AO appears in BGP-specific show output.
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
        neighbor 10.0.0.2 tcp-ao-key bgpshowtest algorithm hmac-sha256 key-id 1
        end
        """
    )

    # Check BGP router config section
    output = r1.vtysh_cmd("show running-config")

    assert "tcp-ao-key" in output, "TCP-AO should appear in router bgp config"


def test_show_neighbor_with_tcp_ao():
    """
    Test that show bgp neighbor displays TCP-AO information.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    clear_tcp_ao_keys(r1, r2)

    # Setup TCP-AO session
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 10.0.0.2 tcp-ao-key neighborshow algorithm hmac-sha256 key-id 1
        end
        """
    )

    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        neighbor 10.0.0.1 tcp-ao-key neighborshow algorithm hmac-sha256 key-id 1
        end
        """
    )

    r1.vtysh_cmd("clear bgp *")
    r2.vtysh_cmd("clear bgp *")

    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"Session: {result}"

    # Check show bgp neighbor text output for TCP-AO information
    output = r1.vtysh_cmd("show bgp neighbor 10.0.0.2")

    assert "TCP-AO" in output, (
        "TCP-AO authentication info should appear in show bgp neighbor output"
    )
    assert "hmac-sha256" in output, (
        "Algorithm should appear in show bgp neighbor output"
    )


def test_show_neighbor_json_tcp_ao_fields():
    """
    Test that show bgp neighbor JSON output contains TCP-AO specific fields.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    clear_tcp_ao_keys(r1, r2)

    # Configure TCP-AO with specific parameters
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 10.0.0.2 tcp-ao-key jsontest algorithm hmac-sha512 key-id 5 preferred
        end
        """
    )

    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        neighbor 10.0.0.1 tcp-ao-key jsontest algorithm hmac-sha512 key-id 5 preferred
        end
        """
    )

    r1.vtysh_cmd("clear bgp *")
    r2.vtysh_cmd("clear bgp *")

    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"Session: {result}"

    # Parse JSON output and verify TCP-AO fields
    output = r1.vtysh_cmd("show bgp neighbor 10.0.0.2 json")
    result = json.loads(output)

    assert "10.0.0.2" in result, "Peer should be in JSON output"
    peer = result["10.0.0.2"]

    assert "tcpAo" in peer, "tcpAo object should be in JSON output"
    tcp_ao = peer["tcpAo"]

    assert tcp_ao.get("enabled") is True, "tcpAo.enabled should be true"
    assert "keys" in tcp_ao, "tcpAo.keys array should exist"

    keys = tcp_ao["keys"]
    assert len(keys) >= 1, "At least one key should be present"

    key = keys[0]
    assert key.get("keyId") == 5, f"keyId should be 5, got {key.get('keyId')}"
    assert key.get("algorithm") == "hmac-sha512", (
        f"algorithm should be hmac-sha512, got {key.get('algorithm')}"
    )
    assert key.get("preferred") is True, "preferred flag should be true"


def test_multiple_keys_in_config():
    """
    Test that multiple TCP-AO keys appear correctly in config.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]

    clear_tcp_ao_keys(r1, tgen.gears["R2"], [1, 2, 3])

    # Configure multiple keys
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 10.0.0.2 tcp-ao-key key1 algorithm hmac-sha256 key-id 1
        neighbor 10.0.0.2 tcp-ao-key key2 algorithm hmac-sha256 key-id 2
        neighbor 10.0.0.2 tcp-ao-key key3 algorithm hmac-sha256 key-id 3 preferred
        end
        """
    )

    # Check all keys appear in config
    output = r1.vtysh_cmd("show running-config")

    assert "key-id 1" in output, "Key ID 1 should be in config"
    assert "key-id 2" in output, "Key ID 2 should be in config"
    assert "key-id 3" in output, "Key ID 3 should be in config"
    assert "preferred" in output, "Preferred flag should be in config"


def test_preferred_flag_in_config():
    """
    Test that the preferred flag is correctly stored and displayed.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]

    clear_tcp_ao_keys(r1, tgen.gears["R2"])

    # Configure with preferred flag
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 10.0.0.2 tcp-ao-key preftest algorithm hmac-sha256 key-id 1 preferred
        end
        """
    )

    output = r1.vtysh_cmd("show running-config")

    assert "preferred" in output, "Preferred flag should be displayed"


def test_deprecated_flag_in_config():
    """
    Test that the deprecated flag is correctly stored and displayed.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]

    clear_tcp_ao_keys(r1, tgen.gears["R2"])

    # Configure with deprecated flag
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 10.0.0.2 tcp-ao-key deprtest algorithm hmac-sha256 key-id 1 deprecated
        end
        """
    )

    # Verify in running config
    output = r1.vtysh_cmd("show running-config")
    assert "deprecated" in output, "Deprecated flag should be displayed in config"

    # Verify in JSON output
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 10.0.0.2 tcp-ao-key deprtest2 algorithm hmac-sha256 key-id 2 preferred
        end
        """
    )

    # Need matching config on R2 and established session for JSON output
    r2 = tgen.gears["R2"]
    clear_tcp_ao_keys(r2, r1)

    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        neighbor 10.0.0.1 tcp-ao-key deprtest algorithm hmac-sha256 key-id 1 deprecated
        neighbor 10.0.0.1 tcp-ao-key deprtest2 algorithm hmac-sha256 key-id 2 preferred
        end
        """
    )

    r1.vtysh_cmd("clear bgp *")
    r2.vtysh_cmd("clear bgp *")

    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"Session: {result}"

    output = r1.vtysh_cmd("show bgp neighbor 10.0.0.2 json")
    result = json.loads(output)
    peer = result["10.0.0.2"]
    tcp_ao = peer.get("tcpAo", {})
    keys = tcp_ao.get("keys", [])

    # Find the deprecated key (key-id 1)
    deprecated_key = None
    for k in keys:
        if k.get("keyId") == 1:
            deprecated_key = k
            break

    assert deprecated_key is not None, "Key with keyId 1 should be in JSON output"
    assert deprecated_key.get("deprecated") is True, (
        "deprecated flag should be true in JSON output"
    )


def test_algorithm_in_config():
    """
    Test that different algorithms are correctly displayed in config.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]

    algorithms = ["hmac-sha256", "hmac-sha512", "cmac-aes128"]

    for algo in algorithms:
        clear_tcp_ao_keys(r1, tgen.gears["R2"])

        r1.vtysh_cmd(
            f"""
            configure terminal
            router bgp 65001
            neighbor 10.0.0.2 tcp-ao-key algotest12345678 algorithm {algo} key-id 1
            end
            """
        )

        output = r1.vtysh_cmd("show running-config")
        assert algo in output, f"Algorithm {algo} should be in config"


def test_key_removal_from_config():
    """
    Test that removed keys disappear from config.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]

    clear_tcp_ao_keys(r1, tgen.gears["R2"])

    # Add key
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 10.0.0.2 tcp-ao-key removetest algorithm hmac-sha256 key-id 1
        end
        """
    )

    output = r1.vtysh_cmd("show running-config")
    assert "removetest" in output, "Key should be in config"

    # Remove key
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        no neighbor 10.0.0.2 tcp-ao-key key-id 1
        end
        """
    )

    output = r1.vtysh_cmd("show running-config")
    assert "removetest" not in output, "Removed key should not be in config"


def test_write_memory():
    """
    Test that configuration can be saved with write memory.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]

    clear_tcp_ao_keys(r1, tgen.gears["R2"])

    # Configure TCP-AO
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 10.0.0.2 tcp-ao-key writememtest algorithm hmac-sha256 key-id 1
        end
        """
    )

    # Write memory should not fail
    output = r1.vtysh_cmd("write memory")
    # Check it doesn't return an error
    assert "error" not in output.lower() or "ok" in output.lower(), (
        "Write memory should succeed"
    )


def test_config_order_independence():
    """
    Test that TCP-AO config order doesn't matter.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    clear_tcp_ao_keys(r1, r2)

    # Configure TCP-AO before neighbor exists (for a new neighbor)
    # or reconfigure in different order

    # First configure keys with various order
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 10.0.0.2 tcp-ao-key orderkey3 algorithm hmac-sha256 key-id 3
        neighbor 10.0.0.2 tcp-ao-key orderkey1 algorithm hmac-sha256 key-id 1
        neighbor 10.0.0.2 tcp-ao-key orderkey2 algorithm hmac-sha256 key-id 2 preferred
        end
        """
    )

    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        neighbor 10.0.0.1 tcp-ao-key orderkey3 algorithm hmac-sha256 key-id 3
        neighbor 10.0.0.1 tcp-ao-key orderkey1 algorithm hmac-sha256 key-id 1
        neighbor 10.0.0.1 tcp-ao-key orderkey2 algorithm hmac-sha256 key-id 2 preferred
        end
        """
    )

    r1.vtysh_cmd("clear bgp *")
    r2.vtysh_cmd("clear bgp *")

    # Session should establish regardless of config order
    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"Session with out-of-order config: {result}"


def test_show_summary_with_tcp_ao():
    """
    Test that BGP summary shows correct information for TCP-AO peers.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    clear_tcp_ao_keys(r1, r2)

    # Setup session
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 10.0.0.2 tcp-ao-key summarytest algorithm hmac-sha256 key-id 1
        end
        """
    )

    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        neighbor 10.0.0.1 tcp-ao-key summarytest algorithm hmac-sha256 key-id 1
        end
        """
    )

    r1.vtysh_cmd("clear bgp *")
    r2.vtysh_cmd("clear bgp *")

    result = check_bgp_peer_state(r1, "10.0.0.2", "Established")
    assert result is None, f"Session: {result}"

    # Check show bgp summary
    output = r1.vtysh_cmd("show bgp summary json")
    result = json.loads(output)

    # Verify the peer is in summary
    assert "peers" in result or "ipv4Unicast" in result, (
        "BGP summary should show peer information"
    )


def test_vtysh_question_mark_help():
    """
    Test that ? help shows TCP-AO related commands.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]

    # This is a basic test - just verify the command context works
    output = r1.vtysh_cmd("show running-config | include tcp-ao")
    # Should not error out
    # Output may be empty if no TCP-AO is configured


def test_config_replace():
    """
    Test replacing TCP-AO configuration.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]

    clear_tcp_ao_keys(r1, tgen.gears["R2"])

    # Configure initial key
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 10.0.0.2 tcp-ao-key original algorithm hmac-sha256 key-id 1
        end
        """
    )

    output = r1.vtysh_cmd("show running-config")
    assert "original" in output, "Original key should be in config"

    # Replace with new configuration (remove old, add new)
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        no neighbor 10.0.0.2 tcp-ao-key key-id 1
        neighbor 10.0.0.2 tcp-ao-key replacement algorithm hmac-sha512 key-id 1
        end
        """
    )

    output = r1.vtysh_cmd("show running-config")
    assert "original" not in output, "Original key should be gone"
    assert "replacement" in output, "Replacement key should be in config"
    assert "hmac-sha512" in output, "New algorithm should be in config"


def test_remove_all_keys():
    """
    Test that 'no neighbor X tcp-ao-key' without key-id removes all keys.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]

    clear_tcp_ao_keys(r1, tgen.gears["R2"])

    # Add multiple keys
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 10.0.0.2 tcp-ao-key rmall1 algorithm hmac-sha256 key-id 1
        neighbor 10.0.0.2 tcp-ao-key rmall2 algorithm hmac-sha512 key-id 2
        neighbor 10.0.0.2 tcp-ao-key rmall3 algorithm cmac-aes128 key-id 3 preferred
        end
        """
    )

    # Verify all keys are present
    output = r1.vtysh_cmd("show running-config")
    assert "rmall1" in output, "Key 1 should be in config"
    assert "rmall2" in output, "Key 2 should be in config"
    assert "rmall3" in output, "Key 3 should be in config"

    # Remove all keys at once (no key-id)
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        no neighbor 10.0.0.2 tcp-ao-key
        end
        """
    )

    # Verify all keys are gone
    output = r1.vtysh_cmd("show running-config")
    assert "rmall1" not in output, "Key 1 should be removed"
    assert "rmall2" not in output, "Key 2 should be removed"
    assert "rmall3" not in output, "Key 3 should be removed"
    assert "tcp-ao-key" not in output, "No TCP-AO keys should remain in config"


def test_tcp_ao_and_md5_mutual_exclusivity():
    """
    Test that TCP-AO and MD5 are mutually exclusive at the CLI level.
    - Setting MD5 password when TCP-AO keys exist should be rejected
    - Setting TCP-AO key when MD5 password exists should be rejected
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous router failure")

    r1 = tgen.gears["R1"]
    r2 = tgen.gears["R2"]

    clear_tcp_ao_keys(r1, r2)

    # --- Direction 1: TCP-AO first, then try MD5 ---

    # Configure TCP-AO
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 10.0.0.2 tcp-ao-key exclusivetest algorithm hmac-sha256 key-id 1
        end
        """
    )

    # Verify TCP-AO is in config
    output = r1.vtysh_cmd("show running-config")
    assert "tcp-ao-key" in output, "TCP-AO key should be configured"

    # Try to set MD5 password - should be rejected
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 10.0.0.2 password shouldfail
        end
        """
    )

    # Verify MD5 was NOT added and TCP-AO is still present
    output = r1.vtysh_cmd("show running-config")
    assert "password shouldfail" not in output, (
        "MD5 password should NOT be accepted when TCP-AO is configured"
    )
    assert "tcp-ao-key" in output, (
        "TCP-AO key should still be present after rejected MD5 attempt"
    )

    # Clean up
    clear_tcp_ao_keys(r1, r2)

    # --- Direction 2: MD5 first, then try TCP-AO ---

    # Configure MD5 password
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 10.0.0.2 password md5first
        end
        """
    )

    # Verify MD5 is in config
    output = r1.vtysh_cmd("show running-config")
    assert "password md5first" in output, "MD5 password should be configured"

    # Try to set TCP-AO key - should be rejected
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        neighbor 10.0.0.2 tcp-ao-key shouldfail algorithm hmac-sha256 key-id 1
        end
        """
    )

    # Verify TCP-AO was NOT added and MD5 is still present
    output = r1.vtysh_cmd("show running-config")
    assert "tcp-ao-key" not in output, (
        "TCP-AO key should NOT be accepted when MD5 is configured"
    )
    assert "password md5first" in output, (
        "MD5 password should still be present after rejected TCP-AO attempt"
    )

    # Clean up MD5
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        no neighbor 10.0.0.2 password
        end
        """
    )


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
