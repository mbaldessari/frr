# SPDX-License-Identifier: GPL-2.0-or-later
#
# TCP-AO Verification Helpers
#
# Copyright (c) 2026
#

"""
Verification helper functions for TCP-AO test suite.

This module provides specialized verification functions for testing
TCP-AO functionality including session state, route exchange, and timing.
"""

import json
import time

from lib.common_config import retry


@retry(retry_timeout=60)
def verify_bgp_session(router, peer_ip, expected_state="Established"):
    """
    Verify BGP session state with retry.

    Args:
        router: The router object
        peer_ip: IP address of the peer
        expected_state: Expected BGP state

    Returns:
        None if state matches, error message otherwise
    """
    output = router.vtysh_cmd(f"show bgp neighbor {peer_ip} json")
    result = json.loads(output)

    if peer_ip not in result:
        return f"Peer {peer_ip} not found in BGP neighbor output"

    actual_state = result[peer_ip].get("bgpState", "Unknown")
    if actual_state == expected_state:
        return None
    return f"Peer {peer_ip} state is {actual_state}, expected {expected_state}"


@retry(retry_timeout=120)
def verify_route_exchange(router, expected_routes, afi="ipv4", safi="unicast"):
    """
    Verify that expected routes have been exchanged.

    Args:
        router: The router object
        expected_routes: List of expected route prefixes
        afi: Address family
        safi: Sub-address family

    Returns:
        None if all routes present, error message otherwise
    """
    output = router.vtysh_cmd(f"show bgp {afi} {safi} json")
    result = json.loads(output)

    routes = result.get("routes", {})
    missing = []

    for route in expected_routes:
        if route not in routes:
            missing.append(route)

    if missing:
        return f"Missing routes: {missing}"
    return None


def verify_no_session_reset(router, peer_ip, initial_stats, tolerance=1):
    """
    Verify that a BGP session has not been reset by comparing open message counts.

    Args:
        router: The router object
        peer_ip: IP address of the peer
        initial_stats: Initial session statistics dict
        tolerance: Allowed number of opens (default: 1 for initial establishment)

    Returns:
        None if no reset detected, error message otherwise
    """
    output = router.vtysh_cmd(f"show bgp neighbor {peer_ip} json")
    result = json.loads(output)

    if peer_ip not in result:
        return f"Peer {peer_ip} not found"

    current_opens = result[peer_ip].get("messageStats", {}).get("opensRecvd", 0)
    initial_opens = initial_stats.get("opens_received", 0)

    if current_opens > initial_opens + tolerance:
        return f"Session was reset: opens went from {initial_opens} to {current_opens}"
    return None


def verify_tcp_ao_in_show_output(router, peer_ip):
    """
    Verify that TCP-AO information appears in show output.

    Args:
        router: The router object
        peer_ip: IP address of the peer

    Returns:
        dict: TCP-AO related information from output, or None if not found
    """
    output = router.vtysh_cmd(f"show bgp neighbor {peer_ip}")

    tcp_ao_info = {
        "tcp_ao_present": "tcp-ao" in output.lower() or "TCP-AO" in output,
        "raw_output": output,
    }

    return tcp_ao_info


def measure_convergence_time(router, peer_ip, trigger_func, timeout=60):
    """
    Measure time for BGP session to converge after a trigger.

    Args:
        router: The router object
        peer_ip: IP address of the peer
        trigger_func: Function to trigger the convergence event
        timeout: Maximum wait time

    Returns:
        float: Convergence time in seconds, or None if timeout
    """
    # Record start time
    start_time = time.time()

    # Execute trigger
    trigger_func()

    # Wait for session to be established
    while time.time() - start_time < timeout:
        output = router.vtysh_cmd(f"show bgp neighbor {peer_ip} json")
        result = json.loads(output)

        if peer_ip in result:
            if result[peer_ip].get("bgpState") == "Established":
                return time.time() - start_time

        time.sleep(0.5)

    return None


def verify_multiple_sessions(router, peer_ips, expected_state="Established"):
    """
    Verify multiple BGP sessions are in expected state.

    Args:
        router: The router object
        peer_ips: List of peer IP addresses
        expected_state: Expected state for all sessions

    Returns:
        dict: Results for each peer
    """
    results = {}
    for peer_ip in peer_ips:
        output = router.vtysh_cmd(f"show bgp neighbor {peer_ip} json")
        result = json.loads(output)

        if peer_ip not in result:
            results[peer_ip] = {"success": False, "error": "Peer not found"}
        else:
            actual_state = result[peer_ip].get("bgpState", "Unknown")
            results[peer_ip] = {
                "success": actual_state == expected_state,
                "state": actual_state,
                "expected": expected_state,
            }

    return results


@retry(retry_timeout=60)
def verify_all_sessions_established(router, peer_ips):
    """
    Verify all specified BGP sessions are established.

    Args:
        router: The router object
        peer_ips: List of peer IP addresses

    Returns:
        None if all established, error message otherwise
    """
    results = verify_multiple_sessions(router, peer_ips, "Established")

    failures = [ip for ip, r in results.items() if not r["success"]]
    if failures:
        details = [f"{ip}: {results[ip].get('state', 'unknown')}" for ip in failures]
        return f"Sessions not established: {', '.join(details)}"
    return None


def get_session_uptime(router, peer_ip):
    """
    Get the uptime of a BGP session.

    Args:
        router: The router object
        peer_ip: IP address of the peer

    Returns:
        int: Uptime in milliseconds, or 0 if not available
    """
    output = router.vtysh_cmd(f"show bgp neighbor {peer_ip} json")
    result = json.loads(output)

    if peer_ip not in result:
        return 0

    return result[peer_ip].get("bgpTimerUpMsec", 0)


def verify_session_uptime_increasing(router, peer_ip, initial_uptime, wait_time=5):
    """
    Verify that session uptime is increasing (session not reset).

    Args:
        router: The router object
        peer_ip: IP address of the peer
        initial_uptime: Initial uptime value
        wait_time: Time to wait before checking

    Returns:
        None if uptime increased, error message otherwise
    """
    time.sleep(wait_time)
    current_uptime = get_session_uptime(router, peer_ip)

    if current_uptime > initial_uptime:
        return None
    return f"Session uptime did not increase: was {initial_uptime}, now {current_uptime}"


def verify_config_persistence(router, expected_config_fragment):
    """
    Verify that a configuration fragment is present in running config.

    Args:
        router: The router object
        expected_config_fragment: String to search for in config

    Returns:
        None if found, error message otherwise
    """
    output = router.vtysh_cmd("show running-config")

    if expected_config_fragment in output:
        return None
    return f"Config fragment not found: {expected_config_fragment}"
