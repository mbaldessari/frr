# SPDX-License-Identifier: GPL-2.0-or-later
#
# TCP-AO Common Utilities
#
# Copyright (c) 2026
#

"""
Common utility functions for TCP-AO test suite.

This module provides helper functions for configuring TCP-AO on BGP neighbors,
building various test topologies, and verifying session states.
"""

import json
import platform
import time

from lib.common_config import retry


# Supported TCP-AO algorithms
TCP_AO_ALGORITHMS = [
    "hmac-md5",
    "hmac-sha1",
    "hmac-sha224",
    "hmac-sha256",
    "hmac-sha384",
    "hmac-sha512",
    "cmac-aes128",
]


def check_kernel_tcp_ao_support():
    """
    Check if the kernel supports TCP-AO (requires Linux 6.7+).

    Returns:
        tuple: (supported: bool, reason: str or None)
    """
    uname = platform.uname()
    if uname.system != "Linux":
        return False, "TCP-AO only supported on Linux"

    try:
        version_parts = uname.release.split(".")
        major = int(version_parts[0])
        minor = int(version_parts[1].split("-")[0])

        if major < 6 or (major == 6 and minor < 7):
            return False, f"Kernel {uname.release} too old, need 6.7+"
        return True, None
    except (ValueError, IndexError):
        return False, f"Could not parse kernel version: {uname.release}"


def configure_tcp_ao(router, neighbor_ip, key, algorithm="hmac-sha256", key_id=1, preferred=False):
    """
    Apply TCP-AO configuration to a BGP neighbor.

    Args:
        router: The router object (from topogen)
        neighbor_ip: IP address of the neighbor (str)
        key: The shared secret key (str)
        algorithm: TCP-AO algorithm (default: hmac-sha256)
        key_id: Key ID (1-255, default: 1)
        preferred: Whether this key should be preferred (default: False)
    """
    preferred_str = " preferred" if preferred else ""
    router.vtysh_cmd(
        f"""
        configure terminal
        router bgp
        neighbor {neighbor_ip} tcp-ao-key {key} algorithm {algorithm} key-id {key_id}{preferred_str}
        end
        """
    )


def remove_tcp_ao_key(router, neighbor_ip, key_id):
    """
    Remove a TCP-AO key from a BGP neighbor.

    Args:
        router: The router object
        neighbor_ip: IP address of the neighbor
        key_id: Key ID to remove
    """
    router.vtysh_cmd(
        f"""
        configure terminal
        router bgp
        no neighbor {neighbor_ip} tcp-ao-key key-id {key_id}
        end
        """
    )


def clear_all_tcp_ao_keys(router, neighbor_ip, key_ids=None):
    """
    Clear all TCP-AO keys from a neighbor.

    Uses 'no neighbor X tcp-ao-key' without a key-id to remove all
    keys at once. If key_ids is provided, removes only those specific
    keys individually.

    Args:
        router: The router object
        neighbor_ip: IP address of the neighbor
        key_ids: Optional list of specific key IDs to remove
    """
    if key_ids is not None:
        for key_id in key_ids:
            router.vtysh_cmd(
                f"""
                configure terminal
                router bgp
                no neighbor {neighbor_ip} tcp-ao-key key-id {key_id}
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


@retry(retry_timeout=60)
def verify_tcp_ao_session_established(router, peer_ip, timeout=60):
    """
    Verify BGP session with TCP-AO is established.

    Args:
        router: The router object
        peer_ip: IP address of the peer
        timeout: Timeout in seconds (handled by @retry decorator)

    Returns:
        None if established, error message string otherwise
    """
    return check_bgp_peer_state(router, peer_ip, "Established")


def check_bgp_peer_state(router, peer, expected_state):
    """
    Check if BGP peer is in expected state.

    Args:
        router: The router object
        peer: IP address of the peer
        expected_state: Expected BGP state (e.g., "Established", "Connect")

    Returns:
        None if state matches, error message string otherwise
    """
    output = router.vtysh_cmd(f"show bgp neighbor {peer} json")
    result = json.loads(output)

    if peer not in result:
        return f"Peer {peer} not found in BGP neighbor output"

    actual_state = result[peer].get("bgpState", "Unknown")
    if actual_state == expected_state:
        return None
    return f"Peer {peer} state is {actual_state}, expected {expected_state}"


def get_bgp_session_stats(router, peer_ip):
    """
    Get BGP session statistics for a peer.

    Args:
        router: The router object
        peer_ip: IP address of the peer

    Returns:
        dict: Session statistics including message counters
    """
    output = router.vtysh_cmd(f"show bgp neighbor {peer_ip} json")
    result = json.loads(output)

    if peer_ip not in result:
        return None

    peer_info = result[peer_ip]
    return {
        "state": peer_info.get("bgpState", "Unknown"),
        "messages_received": peer_info.get("messageStats", {}).get("totalRecvd", 0),
        "messages_sent": peer_info.get("messageStats", {}).get("totalSent", 0),
        "updates_received": peer_info.get("messageStats", {}).get("updatesRecvd", 0),
        "updates_sent": peer_info.get("messageStats", {}).get("updatesSent", 0),
        "opens_received": peer_info.get("messageStats", {}).get("opensRecvd", 0),
        "opens_sent": peer_info.get("messageStats", {}).get("opensSent", 0),
        "keepalives_received": peer_info.get("messageStats", {}).get("keepalivesRecvd", 0),
        "keepalives_sent": peer_info.get("messageStats", {}).get("keepalivesSent", 0),
        "uptime": peer_info.get("bgpTimerUpMsec", 0),
    }


def wait_for_bgp_state(router, peer_ip, expected_state, timeout=60, interval=2):
    """
    Wait for a BGP peer to reach a specific state.

    Args:
        router: The router object
        peer_ip: IP address of the peer
        expected_state: Expected BGP state
        timeout: Maximum wait time in seconds
        interval: Check interval in seconds

    Returns:
        bool: True if state reached, False if timeout
    """
    start_time = time.time()
    while time.time() - start_time < timeout:
        result = check_bgp_peer_state(router, peer_ip, expected_state)
        if result is None:
            return True
        time.sleep(interval)
    return False


def verify_session_not_established(router, peer_ip, wait_time=10):
    """
    Verify that a BGP session is NOT established (for negative tests).

    Args:
        router: The router object
        peer_ip: IP address of the peer
        wait_time: Time to wait before checking

    Returns:
        None if not established, error message if established
    """
    time.sleep(wait_time)
    output = router.vtysh_cmd(f"show bgp neighbor {peer_ip} json")
    result = json.loads(output)

    if peer_ip not in result:
        return None  # Peer not found is fine for negative test

    state = result[peer_ip].get("bgpState", "Unknown")
    if state == "Established":
        return f"Session should not be Established, but is {state}"
    return None


def get_routes_count(router, afi="ipv4", safi="unicast"):
    """
    Get the number of routes in the BGP table.

    Args:
        router: The router object
        afi: Address family (ipv4 or ipv6)
        safi: Sub-address family (unicast, multicast, etc.)

    Returns:
        int: Number of routes
    """
    output = router.vtysh_cmd(f"show bgp {afi} {safi} summary json")
    result = json.loads(output)
    return result.get("totalPrefixCounter", 0)


# Topology Builder Functions


def build_linear_topology(tgen, num_routers=2, ipv6=False):
    """
    Build a linear topology with specified number of routers.

    R1 -- R2 -- R3 -- ... -- Rn

    Args:
        tgen: Topogen instance
        num_routers: Number of routers (default: 2)
        ipv6: Whether to use IPv6 addressing

    Returns:
        dict: Router names to router objects mapping
    """
    routers = {}
    for i in range(1, num_routers + 1):
        name = f"R{i}"
        tgen.add_router(name)
        routers[name] = tgen.gears[name]

    # Connect adjacent routers
    for i in range(1, num_routers):
        tgen.add_link(tgen.gears[f"R{i}"], tgen.gears[f"R{i+1}"])

    return routers


def build_hub_spoke_topology(tgen, num_spokes=3):
    r"""
    Build a hub-and-spoke topology.

            R2
           /
    R1 -- R3
           \
            R4

    Args:
        tgen: Topogen instance
        num_spokes: Number of spoke routers

    Returns:
        dict: Router names to router objects mapping
    """
    tgen.add_router("R1")  # Hub

    for i in range(2, num_spokes + 2):
        name = f"R{i}"
        tgen.add_router(name)
        tgen.add_link(tgen.gears["R1"], tgen.gears[name])

    return {name: tgen.gears[name] for name in tgen.gears}


def build_route_reflector_topology(tgen):
    r"""
    Build a route reflector topology.

           R2 (RR)
          /   \
        R1     R3
          \   /
           R4 (RR)

    Args:
        tgen: Topogen instance

    Returns:
        dict: Router names to router objects mapping
    """
    for name in ["R1", "R2", "R3", "R4"]:
        tgen.add_router(name)

    # R2 and R4 are route reflectors
    # Connect all routers in a mesh-like pattern
    tgen.add_link(tgen.gears["R1"], tgen.gears["R2"])
    tgen.add_link(tgen.gears["R2"], tgen.gears["R3"])
    tgen.add_link(tgen.gears["R3"], tgen.gears["R4"])
    tgen.add_link(tgen.gears["R4"], tgen.gears["R1"])

    return {name: tgen.gears[name] for name in ["R1", "R2", "R3", "R4"]}


def build_confederation_topology(tgen):
    """
    Build a BGP confederation topology.

    R1 (sub-AS 65001) -- R2 (sub-AS 65002) -- R3 (sub-AS 65002)
                              |
                          R4 (sub-AS 65003)

    Args:
        tgen: Topogen instance

    Returns:
        dict: Router names to router objects mapping
    """
    for name in ["R1", "R2", "R3", "R4"]:
        tgen.add_router(name)

    tgen.add_link(tgen.gears["R1"], tgen.gears["R2"])
    tgen.add_link(tgen.gears["R2"], tgen.gears["R3"])
    tgen.add_link(tgen.gears["R2"], tgen.gears["R4"])

    return {name: tgen.gears[name] for name in ["R1", "R2", "R3", "R4"]}


# Configuration Generation Helpers


def generate_zebra_config(hostname, interfaces):
    """
    Generate zebra configuration.

    Args:
        hostname: Router hostname
        interfaces: List of dicts with interface configs
            [{"name": "R1-eth0", "ipv4": "10.0.0.1/24", "ipv6": "2001:db8::1/64"}, ...]

    Returns:
        str: Zebra configuration
    """
    config = f"!\nhostname {hostname}\n!\n"

    for iface in interfaces:
        config += f"interface {iface['name']}\n"
        if "ipv4" in iface:
            config += f" ip address {iface['ipv4']}\n"
        if "ipv6" in iface:
            config += f" ipv6 address {iface['ipv6']}\n"
        config += "!\n"

    return config


def generate_bgp_config(
    hostname,
    asn,
    router_id,
    neighbors,
    tcp_ao_config=None,
    ipv4_unicast=True,
    ipv6_unicast=False,
):
    """
    Generate BGP configuration.

    Args:
        hostname: Router hostname
        asn: AS number
        router_id: Router ID
        neighbors: List of neighbor dicts
            [{"ip": "10.0.0.2", "remote_as": 65002}, ...]
        tcp_ao_config: Optional TCP-AO config dict
            {"key": "secret", "algorithm": "hmac-sha256", "key_id": 1}
        ipv4_unicast: Enable IPv4 unicast (default: True)
        ipv6_unicast: Enable IPv6 unicast (default: False)

    Returns:
        str: BGP configuration
    """
    config = f"!\nhostname {hostname}\n!\n"
    config += f"router bgp {asn}\n"
    config += f" bgp router-id {router_id}\n"
    config += " no bgp ebgp-requires-policy\n"

    if not ipv4_unicast:
        config += " no bgp default ipv4-unicast\n"

    for neighbor in neighbors:
        config += f" neighbor {neighbor['ip']} remote-as {neighbor['remote_as']}\n"
        config += f" neighbor {neighbor['ip']} timers 3 10\n"

        if tcp_ao_config and neighbor.get("tcp_ao", True):
            key = tcp_ao_config.get("key", "secret")
            algo = tcp_ao_config.get("algorithm", "hmac-sha256")
            key_id = tcp_ao_config.get("key_id", 1)
            preferred = " preferred" if tcp_ao_config.get("preferred", False) else ""
            config += f" neighbor {neighbor['ip']} tcp-ao-key {key} algorithm {algo} key-id {key_id}{preferred}\n"

    if ipv6_unicast:
        config += " !\n address-family ipv6 unicast\n"
        for neighbor in neighbors:
            if ":" in neighbor["ip"]:  # IPv6 address
                config += f"  neighbor {neighbor['ip']} activate\n"
        config += " exit-address-family\n"

    config += "!\n"
    return config
