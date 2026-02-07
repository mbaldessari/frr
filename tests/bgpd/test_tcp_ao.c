// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * BGP TCP-AO Key Management Unit Tests
 * Copyright (C) 2025
 */
#include <zebra.h>

#include "debug.h"
#include "memory.h"
#include "plist.h"
#include "sockopt.h"
#include "privs.h"
#include "frr_pthread.h"
#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_regex.h"
#include "bgpd/bgp_clist.h"
#include "bgpd/bgp_filter.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_vty.h"
#include "bgpd/bgp_zebra.h"
#include "bgpd/bgp_network.h"

#include "lib/tcp_ao.h"
#include "lib/northbound.h"

#ifdef ENABLE_BGP_VNC
#include "bgpd/rfapi/rfapi_backend.h"
#endif

/* Required variables to link in libbgp */
struct zebra_privs_t bgpd_privs = {0};
struct event_loop *master;

/* Test result tracking */
static int tests_run = 0;
static int tests_passed = 0;
static int tests_failed = 0;

#define TEST_ASSERT(cond, msg)      \
	do {                              \
		tests_run++;                    \
		if (!(cond)) {                  \
			printf("%s\nfailed\n", msg);  \
			tests_failed++;               \
		} else {                        \
			printf("%s\nOK\n", msg);      \
			tests_passed++;               \
		}                               \
		fflush(stdout);                 \
	} while (0)

/* Global BGP instance for testing */
static struct bgp *bgp;
static struct peer *peer;

/* Initialize test environment */
static void test_init(void)
{
	union sockunion su;
	as_t as = 65001;

	/* Initialize command and log system */
	cmd_init(1);
	debug_init();
	zlog_aux_init("NONE: ", LOG_DEBUG);
	zprivs_preinit(&bgpd_privs);
	zprivs_init(&bgpd_privs);

	/* Initialize BGP master */
	master = event_master_create(NULL);
	nb_init(master, NULL, 0, false, false);
	bgp_master_init(master, BGP_SOCKET_SNDBUF_SIZE, list_new());
	bgp_option_set(BGP_OPT_NO_LISTEN);
	vrf_init(NULL, NULL, NULL, NULL);
	frr_pthread_init();
	bgp_init(0);
	bgp_pthreads_run();

	/* Create BGP instance */
	if (bgp_get(&bgp, &as, NULL, BGP_INSTANCE_TYPE_DEFAULT, NULL,
		    ASNOTATION_PLAIN) < 0) {
		printf("ERROR: Could not create BGP instance\n");
		exit(1);
	}

	/* Create a test peer */
	str2sockunion("192.168.1.1", &su);
	peer = peer_create(&su, NULL, bgp, bgp->as, 65002, AS_SPECIFIED, NULL,
			   true, NULL, CONNECTION_OUTGOING);
	if (!peer) {
		printf("ERROR: Could not create peer\n");
		exit(1);
	}
}

/* Cleanup test environment */
static void test_cleanup(void)
{
	if (peer) {
		peer_tcp_ao_key_free_all(peer);
		peer_delete(peer);
	}
	if (bgp)
		bgp_delete(bgp);
}

/* Test: Add a single TCP-AO key */
static void test_add_single_key(void)
{
	int ret;
	struct peer_tcp_ao_key *key;

	printf("\n=== Test: Add single TCP-AO key ===\n");

	ret = peer_tcp_ao_key_set(peer, 1, 1, "testsecret123",
				  TCP_AO_ALG_HMAC_SHA256, false, false);
	TEST_ASSERT(ret == BGP_SUCCESS, "peer_tcp_ao_key_set returns success");

	key = peer_tcp_ao_key_find(peer, 1, 1);
	TEST_ASSERT(key != NULL, "Key can be found after adding");
	TEST_ASSERT(key->send_id == 1, "Key send_id is correct");
	TEST_ASSERT(key->recv_id == 1, "Key recv_id is correct");
	TEST_ASSERT(key->algorithm == TCP_AO_ALG_HMAC_SHA256,
		    "Key algorithm is correct");
	TEST_ASSERT(strcmp(key->secret, "testsecret123") == 0,
		    "Key secret is correct");
	TEST_ASSERT(key->deprecated == false, "Key is not deprecated");
	TEST_ASSERT(key->preferred == false, "Key is not preferred");
	TEST_ASSERT(CHECK_FLAG(peer->flags, PEER_FLAG_TCP_AO),
		    "PEER_FLAG_TCP_AO is set");

	/* Cleanup */
	peer_tcp_ao_key_free_all(peer);
}

/* Test: Add multiple TCP-AO keys */
static void test_add_multiple_keys(void)
{
	int ret;
	struct peer_tcp_ao_key *key;

	printf("\n=== Test: Add multiple TCP-AO keys ===\n");

	ret = peer_tcp_ao_key_set(peer, 1, 1, "secret1", TCP_AO_ALG_HMAC_SHA256,
				  false, false);
	TEST_ASSERT(ret == BGP_SUCCESS, "First key added successfully");

	ret = peer_tcp_ao_key_set(peer, 2, 2, "secret2", TCP_AO_ALG_HMAC_SHA1,
				  false, true);
	TEST_ASSERT(ret == BGP_SUCCESS, "Second key added successfully");

	ret = peer_tcp_ao_key_set(peer, 3, 3, "secret3", TCP_AO_ALG_CMAC_AES128,
				  true, false);
	TEST_ASSERT(ret == BGP_SUCCESS, "Third key added successfully");

	key = peer_tcp_ao_key_find(peer, 1, 1);
	TEST_ASSERT(key != NULL, "First key can be found");

	key = peer_tcp_ao_key_find(peer, 2, 2);
	TEST_ASSERT(key != NULL, "Second key can be found");
	TEST_ASSERT(key->preferred == true, "Second key is preferred");

	key = peer_tcp_ao_key_find(peer, 3, 3);
	TEST_ASSERT(key != NULL, "Third key can be found");
	TEST_ASSERT(key->deprecated == true, "Third key is deprecated");

	/* Cleanup */
	peer_tcp_ao_key_free_all(peer);
}

/* Test: Update existing key */
static void test_update_key(void)
{
	int ret;
	struct peer_tcp_ao_key *key;

	printf("\n=== Test: Update existing TCP-AO key ===\n");

	ret = peer_tcp_ao_key_set(peer, 1, 1, "oldsecret",
				  TCP_AO_ALG_HMAC_SHA256, false, false);
	TEST_ASSERT(ret == BGP_SUCCESS, "Initial key added");

	ret = peer_tcp_ao_key_set(peer, 1, 1, "newsecret", TCP_AO_ALG_HMAC_SHA1,
				  true, true);
	TEST_ASSERT(ret == BGP_SUCCESS, "Key updated successfully");

	key = peer_tcp_ao_key_find(peer, 1, 1);
	TEST_ASSERT(key != NULL, "Key still exists after update");
	TEST_ASSERT(strcmp(key->secret, "newsecret") == 0,
		    "Secret was updated");
	TEST_ASSERT(key->algorithm == TCP_AO_ALG_HMAC_SHA1,
		    "Algorithm was updated");
	TEST_ASSERT(key->deprecated == true, "Deprecated flag was updated");
	TEST_ASSERT(key->preferred == true, "Preferred flag was updated");

	/* Cleanup */
	peer_tcp_ao_key_free_all(peer);
}

/* Test: Remove a key */
static void test_remove_key(void)
{
	int ret;
	struct peer_tcp_ao_key *key;

	printf("\n=== Test: Remove TCP-AO key ===\n");

	ret = peer_tcp_ao_key_set(peer, 1, 1, "secret1", TCP_AO_ALG_HMAC_SHA256,
				  false, false);
	TEST_ASSERT(ret == BGP_SUCCESS, "First key added");

	ret = peer_tcp_ao_key_set(peer, 2, 2, "secret2", TCP_AO_ALG_HMAC_SHA256,
				  false, false);
	TEST_ASSERT(ret == BGP_SUCCESS, "Second key added");

	ret = peer_tcp_ao_key_unset(peer, 1, 1);
	TEST_ASSERT(ret == BGP_SUCCESS, "Key removed successfully");

	key = peer_tcp_ao_key_find(peer, 1, 1);
	TEST_ASSERT(key == NULL, "Removed key cannot be found");

	key = peer_tcp_ao_key_find(peer, 2, 2);
	TEST_ASSERT(key != NULL, "Other key still exists");

	TEST_ASSERT(CHECK_FLAG(peer->flags, PEER_FLAG_TCP_AO),
		    "PEER_FLAG_TCP_AO still set (keys remain)");

	/* Remove last key */
	ret = peer_tcp_ao_key_unset(peer, 2, 2);
	TEST_ASSERT(ret == BGP_SUCCESS, "Last key removed");

	TEST_ASSERT(!CHECK_FLAG(peer->flags, PEER_FLAG_TCP_AO),
		    "PEER_FLAG_TCP_AO cleared when no keys remain");

	/* Cleanup */
	peer_tcp_ao_key_free_all(peer);
}

/* Test: Invalid key parameters */
static void test_invalid_params(void)
{
	int ret;

	printf("\n=== Test: Invalid TCP-AO key parameters ===\n");

	/* Empty secret */
	ret = peer_tcp_ao_key_set(peer, 1, 1, "", TCP_AO_ALG_HMAC_SHA256, false,
				  false);
	TEST_ASSERT(ret == BGP_ERR_INVALID_VALUE,
		    "Empty secret is rejected");

	/* Secret too long (> 80 chars) */
	ret = peer_tcp_ao_key_set(
		peer, 1, 1,
		"12345678901234567890123456789012345678901234567890"
		"12345678901234567890123456789012345",
		TCP_AO_ALG_HMAC_SHA256, false, false);
	TEST_ASSERT(ret == BGP_ERR_INVALID_VALUE,
		    "Too long secret is rejected");

	/* Remove non-existent key */
	ret = peer_tcp_ao_key_unset(peer, 99, 99);
	TEST_ASSERT(ret == BGP_ERR_INVALID_VALUE,
		    "Removing non-existent key returns error");

	/* Cleanup */
	peer_tcp_ao_key_free_all(peer);
}

/* Test: Different key ID combinations */
static void test_key_id_combinations(void)
{
	int ret;
	struct peer_tcp_ao_key *key;

	printf("\n=== Test: Different send_id/recv_id combinations ===\n");

	/* Same send_id, different recv_id */
	ret = peer_tcp_ao_key_set(peer, 1, 1, "secret1", TCP_AO_ALG_HMAC_SHA256,
				  false, false);
	TEST_ASSERT(ret == BGP_SUCCESS, "Key (1,1) added");

	ret = peer_tcp_ao_key_set(peer, 1, 2, "secret2", TCP_AO_ALG_HMAC_SHA256,
				  false, false);
	TEST_ASSERT(ret == BGP_SUCCESS, "Key (1,2) added");

	key = peer_tcp_ao_key_find(peer, 1, 1);
	TEST_ASSERT(key != NULL && strcmp(key->secret, "secret1") == 0,
		    "Key (1,1) has correct secret");

	key = peer_tcp_ao_key_find(peer, 1, 2);
	TEST_ASSERT(key != NULL && strcmp(key->secret, "secret2") == 0,
		    "Key (1,2) has correct secret");

	/* Cleanup */
	peer_tcp_ao_key_free_all(peer);
}

/* Test: Algorithm name conversion */
static void test_algorithm_names(void)
{
	printf("\n=== Test: Algorithm name conversion ===\n");

	/* tcp_ao_alg_name returns kernel algorithm names */
	TEST_ASSERT(strcmp(tcp_ao_alg_name(TCP_AO_ALG_HMAC_MD5), "hmac(md5)") ==
			    0,
		    "HMAC-MD5 name correct");
	TEST_ASSERT(strcmp(tcp_ao_alg_name(TCP_AO_ALG_HMAC_SHA1), "hmac(sha1)") ==
			    0,
		    "HMAC-SHA1 name correct");
	TEST_ASSERT(strcmp(tcp_ao_alg_name(TCP_AO_ALG_HMAC_SHA256),
			   "hmac(sha256)") == 0,
		    "HMAC-SHA256 name correct");
	TEST_ASSERT(strcmp(tcp_ao_alg_name(TCP_AO_ALG_CMAC_AES128),
			   "cmac(aes)") == 0,
		    "CMAC-AES128 name correct");

	/* tcp_ao_alg_from_str accepts CLI names */
	TEST_ASSERT(tcp_ao_alg_from_str("hmac-md5") == TCP_AO_ALG_HMAC_MD5,
		    "Parse hmac-md5");
	TEST_ASSERT(tcp_ao_alg_from_str("hmac-sha256") == TCP_AO_ALG_HMAC_SHA256,
		    "Parse hmac-sha256");
	TEST_ASSERT(tcp_ao_alg_from_str("invalid") == TCP_AO_ALG_NONE,
		    "Invalid algorithm returns NONE");
}

/* Test: All supported algorithms */
static void test_all_algorithms(void)
{
	int ret;
	struct peer_tcp_ao_key *key;

	printf("\n=== Test: All supported TCP-AO algorithms ===\n");

	/* HMAC-MD5 */
	ret = peer_tcp_ao_key_set(peer, 1, 1, "md5secret",
				  TCP_AO_ALG_HMAC_MD5, false, false);
	TEST_ASSERT(ret == BGP_SUCCESS, "HMAC-MD5 key added successfully");
	key = peer_tcp_ao_key_find(peer, 1, 1);
	TEST_ASSERT(key && key->algorithm == TCP_AO_ALG_HMAC_MD5,
		    "HMAC-MD5 algorithm stored correctly");

	/* HMAC-SHA1 */
	ret = peer_tcp_ao_key_set(peer, 2, 2, "sha1secret",
				  TCP_AO_ALG_HMAC_SHA1, false, false);
	TEST_ASSERT(ret == BGP_SUCCESS, "HMAC-SHA1 key added successfully");
	key = peer_tcp_ao_key_find(peer, 2, 2);
	TEST_ASSERT(key && key->algorithm == TCP_AO_ALG_HMAC_SHA1,
		    "HMAC-SHA1 algorithm stored correctly");

	/* HMAC-SHA224 */
	ret = peer_tcp_ao_key_set(peer, 3, 3, "sha224secret",
				  TCP_AO_ALG_HMAC_SHA224, false, false);
	TEST_ASSERT(ret == BGP_SUCCESS, "HMAC-SHA224 key added successfully");
	key = peer_tcp_ao_key_find(peer, 3, 3);
	TEST_ASSERT(key && key->algorithm == TCP_AO_ALG_HMAC_SHA224,
		    "HMAC-SHA224 algorithm stored correctly");

	/* HMAC-SHA256 */
	ret = peer_tcp_ao_key_set(peer, 4, 4, "sha256secret",
				  TCP_AO_ALG_HMAC_SHA256, false, false);
	TEST_ASSERT(ret == BGP_SUCCESS, "HMAC-SHA256 key added successfully");
	key = peer_tcp_ao_key_find(peer, 4, 4);
	TEST_ASSERT(key && key->algorithm == TCP_AO_ALG_HMAC_SHA256,
		    "HMAC-SHA256 algorithm stored correctly");

	/* HMAC-SHA384 */
	ret = peer_tcp_ao_key_set(peer, 5, 5, "sha384secret",
				  TCP_AO_ALG_HMAC_SHA384, false, false);
	TEST_ASSERT(ret == BGP_SUCCESS, "HMAC-SHA384 key added successfully");
	key = peer_tcp_ao_key_find(peer, 5, 5);
	TEST_ASSERT(key && key->algorithm == TCP_AO_ALG_HMAC_SHA384,
		    "HMAC-SHA384 algorithm stored correctly");

	/* HMAC-SHA512 */
	ret = peer_tcp_ao_key_set(peer, 6, 6, "sha512secret",
				  TCP_AO_ALG_HMAC_SHA512, false, false);
	TEST_ASSERT(ret == BGP_SUCCESS, "HMAC-SHA512 key added successfully");
	key = peer_tcp_ao_key_find(peer, 6, 6);
	TEST_ASSERT(key && key->algorithm == TCP_AO_ALG_HMAC_SHA512,
		    "HMAC-SHA512 algorithm stored correctly");

	/* CMAC-AES128 */
	ret = peer_tcp_ao_key_set(peer, 7, 7, "aes128secret",
				  TCP_AO_ALG_CMAC_AES128, false, false);
	TEST_ASSERT(ret == BGP_SUCCESS, "CMAC-AES128 key added successfully");
	key = peer_tcp_ao_key_find(peer, 7, 7);
	TEST_ASSERT(key && key->algorithm == TCP_AO_ALG_CMAC_AES128,
		    "CMAC-AES128 algorithm stored correctly");

	/* Cleanup */
	peer_tcp_ao_key_free_all(peer);
}

/* Test: All algorithm string parsing */
static void test_all_algorithm_parsing(void)
{
	printf("\n=== Test: All algorithm string parsing ===\n");

	TEST_ASSERT(tcp_ao_alg_from_str("hmac-md5") == TCP_AO_ALG_HMAC_MD5,
		    "Parse hmac-md5 string");
	TEST_ASSERT(tcp_ao_alg_from_str("hmac-sha1") == TCP_AO_ALG_HMAC_SHA1,
		    "Parse hmac-sha1 string");
	TEST_ASSERT(tcp_ao_alg_from_str("hmac-sha224") == TCP_AO_ALG_HMAC_SHA224,
		    "Parse hmac-sha224 string");
	TEST_ASSERT(tcp_ao_alg_from_str("hmac-sha256") == TCP_AO_ALG_HMAC_SHA256,
		    "Parse hmac-sha256 string");
	TEST_ASSERT(tcp_ao_alg_from_str("hmac-sha384") == TCP_AO_ALG_HMAC_SHA384,
		    "Parse hmac-sha384 string");
	TEST_ASSERT(tcp_ao_alg_from_str("hmac-sha512") == TCP_AO_ALG_HMAC_SHA512,
		    "Parse hmac-sha512 string");
	TEST_ASSERT(tcp_ao_alg_from_str("cmac-aes128") == TCP_AO_ALG_CMAC_AES128,
		    "Parse cmac-aes128 string");

	/* Case insensitivity tests - tcp_ao_alg_from_str uses strcasecmp */
	TEST_ASSERT(tcp_ao_alg_from_str("HMAC-SHA256") == TCP_AO_ALG_HMAC_SHA256,
		    "Uppercase algorithm accepted");
	TEST_ASSERT(tcp_ao_alg_from_str("Hmac-Sha256") == TCP_AO_ALG_HMAC_SHA256,
		    "Mixed case algorithm accepted");

	/* Invalid strings */
	TEST_ASSERT(tcp_ao_alg_from_str("") == TCP_AO_ALG_NONE,
		    "Empty string returns NONE");
	TEST_ASSERT(tcp_ao_alg_from_str("sha256") == TCP_AO_ALG_NONE,
		    "Incomplete algorithm name rejected");
	TEST_ASSERT(tcp_ao_alg_from_str("hmac-sha999") == TCP_AO_ALG_NONE,
		    "Non-existent algorithm rejected");
}

/* Test: All algorithm kernel names */
static void test_all_algorithm_kernel_names(void)
{
	printf("\n=== Test: All algorithm kernel names ===\n");

	TEST_ASSERT(strcmp(tcp_ao_alg_name(TCP_AO_ALG_HMAC_MD5), "hmac(md5)") == 0,
		    "HMAC-MD5 kernel name correct");
	TEST_ASSERT(strcmp(tcp_ao_alg_name(TCP_AO_ALG_HMAC_SHA1), "hmac(sha1)") == 0,
		    "HMAC-SHA1 kernel name correct");
	TEST_ASSERT(strcmp(tcp_ao_alg_name(TCP_AO_ALG_HMAC_SHA224), "hmac(sha224)") == 0,
		    "HMAC-SHA224 kernel name correct");
	TEST_ASSERT(strcmp(tcp_ao_alg_name(TCP_AO_ALG_HMAC_SHA256), "hmac(sha256)") == 0,
		    "HMAC-SHA256 kernel name correct");
	TEST_ASSERT(strcmp(tcp_ao_alg_name(TCP_AO_ALG_HMAC_SHA384), "hmac(sha384)") == 0,
		    "HMAC-SHA384 kernel name correct");
	TEST_ASSERT(strcmp(tcp_ao_alg_name(TCP_AO_ALG_HMAC_SHA512), "hmac(sha512)") == 0,
		    "HMAC-SHA512 kernel name correct");
	TEST_ASSERT(strcmp(tcp_ao_alg_name(TCP_AO_ALG_CMAC_AES128), "cmac(aes)") == 0,
		    "CMAC-AES128 kernel name correct");

	/* Boundary cases */
	TEST_ASSERT(tcp_ao_alg_name(TCP_AO_ALG_NONE) == NULL,
		    "NONE algorithm returns NULL");
	TEST_ASSERT(tcp_ao_alg_name(TCP_AO_ALG_MAX) == NULL,
		    "MAX algorithm returns NULL");
}

/* Test: Key ID boundary values */
static void test_key_id_boundaries(void)
{
	int ret;
	struct peer_tcp_ao_key *key;

	printf("\n=== Test: Key ID boundary values ===\n");

	/* Minimum key ID (0 if supported, or 1) */
	ret = peer_tcp_ao_key_set(peer, 0, 0, "minkey",
				  TCP_AO_ALG_HMAC_SHA256, false, false);
	TEST_ASSERT(ret == BGP_SUCCESS, "Minimum key ID (0,0) accepted");
	key = peer_tcp_ao_key_find(peer, 0, 0);
	TEST_ASSERT(key != NULL, "Key (0,0) can be found");

	/* Maximum key ID (255) */
	ret = peer_tcp_ao_key_set(peer, 255, 255, "maxkey",
				  TCP_AO_ALG_HMAC_SHA256, false, false);
	TEST_ASSERT(ret == BGP_SUCCESS, "Maximum key ID (255,255) accepted");
	key = peer_tcp_ao_key_find(peer, 255, 255);
	TEST_ASSERT(key != NULL, "Key (255,255) can be found");

	/* Mixed boundary values */
	ret = peer_tcp_ao_key_set(peer, 0, 255, "mixedkey1",
				  TCP_AO_ALG_HMAC_SHA256, false, false);
	TEST_ASSERT(ret == BGP_SUCCESS, "Mixed key ID (0,255) accepted");

	ret = peer_tcp_ao_key_set(peer, 255, 0, "mixedkey2",
				  TCP_AO_ALG_HMAC_SHA256, false, false);
	TEST_ASSERT(ret == BGP_SUCCESS, "Mixed key ID (255,0) accepted");

	/* Cleanup */
	peer_tcp_ao_key_free_all(peer);
}

/* Test: Key secret length boundaries */
static void test_secret_length_boundaries(void)
{
	int ret;
	char long_secret[TCP_AO_MAXKEYLEN + 10];

	printf("\n=== Test: Secret length boundary values ===\n");

	/* Minimum length (1 char) */
	ret = peer_tcp_ao_key_set(peer, 1, 1, "a",
				  TCP_AO_ALG_HMAC_SHA256, false, false);
	TEST_ASSERT(ret == BGP_SUCCESS, "Single char secret accepted");

	/* Maximum valid length (80 chars = TCP_AO_MAXKEYLEN) */
	memset(long_secret, 'x', TCP_AO_MAXKEYLEN);
	long_secret[TCP_AO_MAXKEYLEN] = '\0';
	ret = peer_tcp_ao_key_set(peer, 2, 2, long_secret,
				  TCP_AO_ALG_HMAC_SHA256, false, false);
	TEST_ASSERT(ret == BGP_SUCCESS, "Max length secret (80 chars) accepted");

	/* Over maximum length (81 chars) */
	memset(long_secret, 'y', TCP_AO_MAXKEYLEN + 1);
	long_secret[TCP_AO_MAXKEYLEN + 1] = '\0';
	ret = peer_tcp_ao_key_set(peer, 3, 3, long_secret,
				  TCP_AO_ALG_HMAC_SHA256, false, false);
	TEST_ASSERT(ret == BGP_ERR_INVALID_VALUE, "Over-max secret (81 chars) rejected");

	/* Cleanup */
	peer_tcp_ao_key_free_all(peer);
}

/* Test: Preferred key management */
static void test_preferred_key_management(void)
{
	int ret;
	struct peer_tcp_ao_key *key;

	printf("\n=== Test: Preferred key management ===\n");

	/* Add first key as preferred */
	ret = peer_tcp_ao_key_set(peer, 1, 1, "key1",
				  TCP_AO_ALG_HMAC_SHA256, false, true);
	TEST_ASSERT(ret == BGP_SUCCESS, "First preferred key added");
	key = peer_tcp_ao_key_find(peer, 1, 1);
	TEST_ASSERT(key && key->preferred == true, "First key is preferred");

	/* Add second key as preferred (should become the new preferred) */
	ret = peer_tcp_ao_key_set(peer, 2, 2, "key2",
				  TCP_AO_ALG_HMAC_SHA256, false, true);
	TEST_ASSERT(ret == BGP_SUCCESS, "Second preferred key added");
	key = peer_tcp_ao_key_find(peer, 2, 2);
	TEST_ASSERT(key && key->preferred == true, "Second key is preferred");

	/* Add non-preferred key */
	ret = peer_tcp_ao_key_set(peer, 3, 3, "key3",
				  TCP_AO_ALG_HMAC_SHA256, false, false);
	TEST_ASSERT(ret == BGP_SUCCESS, "Non-preferred key added");
	key = peer_tcp_ao_key_find(peer, 3, 3);
	TEST_ASSERT(key && key->preferred == false, "Third key is not preferred");

	/* Update non-preferred to preferred */
	ret = peer_tcp_ao_key_set(peer, 3, 3, "key3",
				  TCP_AO_ALG_HMAC_SHA256, false, true);
	TEST_ASSERT(ret == BGP_SUCCESS, "Key updated to preferred");
	key = peer_tcp_ao_key_find(peer, 3, 3);
	TEST_ASSERT(key && key->preferred == true, "Updated key is now preferred");

	/* Cleanup */
	peer_tcp_ao_key_free_all(peer);
}

/* Test: Deprecated key handling */
static void test_deprecated_key_handling(void)
{
	int ret;
	struct peer_tcp_ao_key *key;

	printf("\n=== Test: Deprecated key handling ===\n");

	/* Add deprecated key */
	ret = peer_tcp_ao_key_set(peer, 1, 1, "oldkey",
				  TCP_AO_ALG_HMAC_SHA256, true, false);
	TEST_ASSERT(ret == BGP_SUCCESS, "Deprecated key added");
	key = peer_tcp_ao_key_find(peer, 1, 1);
	TEST_ASSERT(key && key->deprecated == true, "Key is marked deprecated");

	/* Add non-deprecated key */
	ret = peer_tcp_ao_key_set(peer, 2, 2, "newkey",
				  TCP_AO_ALG_HMAC_SHA256, false, false);
	TEST_ASSERT(ret == BGP_SUCCESS, "Non-deprecated key added");
	key = peer_tcp_ao_key_find(peer, 2, 2);
	TEST_ASSERT(key && key->deprecated == false, "Key is not deprecated");

	/* Update non-deprecated to deprecated */
	ret = peer_tcp_ao_key_set(peer, 2, 2, "newkey",
				  TCP_AO_ALG_HMAC_SHA256, true, false);
	TEST_ASSERT(ret == BGP_SUCCESS, "Key updated to deprecated");
	key = peer_tcp_ao_key_find(peer, 2, 2);
	TEST_ASSERT(key && key->deprecated == true, "Updated key is deprecated");

	/* Deprecated and preferred combination */
	ret = peer_tcp_ao_key_set(peer, 3, 3, "bothkey",
				  TCP_AO_ALG_HMAC_SHA256, true, true);
	TEST_ASSERT(ret == BGP_SUCCESS, "Deprecated+preferred key added");
	key = peer_tcp_ao_key_find(peer, 3, 3);
	TEST_ASSERT(key && key->deprecated == true && key->preferred == true,
		    "Key has both deprecated and preferred flags");

	/* Cleanup */
	peer_tcp_ao_key_free_all(peer);
}

/* Test: Key list iteration and counting */
static void test_key_list_operations(void)
{
	int ret;
	int count = 0;
	struct peer_tcp_ao_key *key;

	printf("\n=== Test: Key list operations ===\n");

	/* Add multiple keys */
	ret = peer_tcp_ao_key_set(peer, 1, 1, "listkey1",
				  TCP_AO_ALG_HMAC_SHA256, false, false);
	TEST_ASSERT(ret == BGP_SUCCESS, "List key 1 added");

	ret = peer_tcp_ao_key_set(peer, 2, 2, "listkey2",
				  TCP_AO_ALG_HMAC_SHA256, false, false);
	TEST_ASSERT(ret == BGP_SUCCESS, "List key 2 added");

	ret = peer_tcp_ao_key_set(peer, 3, 3, "listkey3",
				  TCP_AO_ALG_HMAC_SHA256, false, false);
	TEST_ASSERT(ret == BGP_SUCCESS, "List key 3 added");

	ret = peer_tcp_ao_key_set(peer, 4, 4, "listkey4",
				  TCP_AO_ALG_HMAC_SHA256, false, false);
	TEST_ASSERT(ret == BGP_SUCCESS, "List key 4 added");

	ret = peer_tcp_ao_key_set(peer, 5, 5, "listkey5",
				  TCP_AO_ALG_HMAC_SHA256, false, false);
	TEST_ASSERT(ret == BGP_SUCCESS, "List key 5 added");

	/* Count keys by iterating */
	for (key = peer->tcp_ao_keys; key; key = key->next)
		count++;
	TEST_ASSERT(count == 5, "Key count is correct (5)");

	/* Remove one key and recount */
	ret = peer_tcp_ao_key_unset(peer, 3, 3);
	TEST_ASSERT(ret == BGP_SUCCESS, "Middle key removed");

	count = 0;
	for (key = peer->tcp_ao_keys; key; key = key->next)
		count++;
	TEST_ASSERT(count == 4, "Key count after removal is correct (4)");

	/* Verify remaining keys */
	TEST_ASSERT(peer_tcp_ao_key_find(peer, 1, 1) != NULL, "Key 1 still exists");
	TEST_ASSERT(peer_tcp_ao_key_find(peer, 2, 2) != NULL, "Key 2 still exists");
	TEST_ASSERT(peer_tcp_ao_key_find(peer, 3, 3) == NULL, "Key 3 is gone");
	TEST_ASSERT(peer_tcp_ao_key_find(peer, 4, 4) != NULL, "Key 4 still exists");
	TEST_ASSERT(peer_tcp_ao_key_find(peer, 5, 5) != NULL, "Key 5 still exists");

	/* Cleanup */
	peer_tcp_ao_key_free_all(peer);
}

/* Test: Free all keys operation */
static void test_free_all_keys(void)
{
	int ret;
	int count = 0;
	struct peer_tcp_ao_key *key;

	printf("\n=== Test: Free all keys operation ===\n");

	/* Add multiple keys */
	for (int i = 1; i <= 10; i++) {
		char secret[32];
		snprintf(secret, sizeof(secret), "secret%d", i);
		ret = peer_tcp_ao_key_set(peer, i, i, secret,
					  TCP_AO_ALG_HMAC_SHA256, false, false);
		TEST_ASSERT(ret == BGP_SUCCESS, "Batch key added");
	}

	/* Verify keys were added */
	count = 0;
	for (key = peer->tcp_ao_keys; key; key = key->next)
		count++;
	TEST_ASSERT(count == 10, "All 10 keys added");
	TEST_ASSERT(CHECK_FLAG(peer->flags, PEER_FLAG_TCP_AO),
		    "PEER_FLAG_TCP_AO is set");

	/* Free all */
	peer_tcp_ao_key_free_all(peer);

	/* Verify all gone - note: peer_tcp_ao_key_free_all only frees keys,
	 * it does NOT clear PEER_FLAG_TCP_AO (that's done elsewhere) */
	TEST_ASSERT(peer->tcp_ao_keys == NULL, "Key list is empty after free_all");

	/* Manually clear the flag for subsequent tests */
	UNSET_FLAG(peer->flags, PEER_FLAG_TCP_AO);
}

/* Test: Duplicate key handling */
static void test_duplicate_key_handling(void)
{
	int ret;
	struct peer_tcp_ao_key *key;
	int count;

	printf("\n=== Test: Duplicate key handling ===\n");

	/* Add a key */
	ret = peer_tcp_ao_key_set(peer, 1, 1, "original",
				  TCP_AO_ALG_HMAC_SHA256, false, false);
	TEST_ASSERT(ret == BGP_SUCCESS, "Original key added");

	/* Add same key ID with different secret (should update) */
	ret = peer_tcp_ao_key_set(peer, 1, 1, "updated",
				  TCP_AO_ALG_HMAC_SHA256, false, false);
	TEST_ASSERT(ret == BGP_SUCCESS, "Duplicate key ID updates existing");

	/* Verify only one key exists */
	count = 0;
	for (key = peer->tcp_ao_keys; key; key = key->next)
		count++;
	TEST_ASSERT(count == 1, "Only one key exists after update");

	/* Verify secret was updated */
	key = peer_tcp_ao_key_find(peer, 1, 1);
	TEST_ASSERT(key && strcmp(key->secret, "updated") == 0,
		    "Secret was updated to new value");

	/* Cleanup */
	peer_tcp_ao_key_free_all(peer);
}

/* Test: Algorithm change on existing key */
static void test_algorithm_change(void)
{
	int ret;
	struct peer_tcp_ao_key *key;

	printf("\n=== Test: Algorithm change on existing key ===\n");

	/* Add key with SHA256 */
	ret = peer_tcp_ao_key_set(peer, 1, 1, "algosecret",
				  TCP_AO_ALG_HMAC_SHA256, false, false);
	TEST_ASSERT(ret == BGP_SUCCESS, "Initial SHA256 key added");
	key = peer_tcp_ao_key_find(peer, 1, 1);
	TEST_ASSERT(key && key->algorithm == TCP_AO_ALG_HMAC_SHA256,
		    "Initial algorithm is SHA256");

	/* Change to SHA512 */
	ret = peer_tcp_ao_key_set(peer, 1, 1, "algosecret",
				  TCP_AO_ALG_HMAC_SHA512, false, false);
	TEST_ASSERT(ret == BGP_SUCCESS, "Algorithm changed to SHA512");
	key = peer_tcp_ao_key_find(peer, 1, 1);
	TEST_ASSERT(key && key->algorithm == TCP_AO_ALG_HMAC_SHA512,
		    "Algorithm updated to SHA512");

	/* Change to CMAC-AES128 */
	ret = peer_tcp_ao_key_set(peer, 1, 1, "algosecret",
				  TCP_AO_ALG_CMAC_AES128, false, false);
	TEST_ASSERT(ret == BGP_SUCCESS, "Algorithm changed to CMAC-AES128");
	key = peer_tcp_ao_key_find(peer, 1, 1);
	TEST_ASSERT(key && key->algorithm == TCP_AO_ALG_CMAC_AES128,
		    "Algorithm updated to CMAC-AES128");

	/* Cleanup */
	peer_tcp_ao_key_free_all(peer);
}

/* Test: Special characters in secret */
static void test_special_chars_in_secret(void)
{
	int ret;
	struct peer_tcp_ao_key *key;

	printf("\n=== Test: Special characters in secret ===\n");

	/* Alphanumeric */
	ret = peer_tcp_ao_key_set(peer, 1, 1, "abc123XYZ",
				  TCP_AO_ALG_HMAC_SHA256, false, false);
	TEST_ASSERT(ret == BGP_SUCCESS, "Alphanumeric secret accepted");
	key = peer_tcp_ao_key_find(peer, 1, 1);
	TEST_ASSERT(key && strcmp(key->secret, "abc123XYZ") == 0,
		    "Alphanumeric secret stored correctly");

	/* With underscores */
	ret = peer_tcp_ao_key_set(peer, 2, 2, "secret_with_underscores",
				  TCP_AO_ALG_HMAC_SHA256, false, false);
	TEST_ASSERT(ret == BGP_SUCCESS, "Underscore secret accepted");

	/* With hyphens */
	ret = peer_tcp_ao_key_set(peer, 3, 3, "secret-with-hyphens",
				  TCP_AO_ALG_HMAC_SHA256, false, false);
	TEST_ASSERT(ret == BGP_SUCCESS, "Hyphen secret accepted");

	/* With dots */
	ret = peer_tcp_ao_key_set(peer, 4, 4, "secret.with.dots",
				  TCP_AO_ALG_HMAC_SHA256, false, false);
	TEST_ASSERT(ret == BGP_SUCCESS, "Dot secret accepted");

	/* Mixed special characters */
	ret = peer_tcp_ao_key_set(peer, 5, 5, "Mix3d_Sp3c!@l-Ch@rs.123",
				  TCP_AO_ALG_HMAC_SHA256, false, false);
	TEST_ASSERT(ret == BGP_SUCCESS, "Mixed special chars accepted");

	/* Cleanup */
	peer_tcp_ao_key_free_all(peer);
}

/* Test: Asymmetric send/recv key IDs */
static void test_asymmetric_key_ids(void)
{
	int ret;
	struct peer_tcp_ao_key *key;

	printf("\n=== Test: Asymmetric send/recv key IDs ===\n");

	/* send_id != recv_id */
	ret = peer_tcp_ao_key_set(peer, 1, 10, "asymkey1",
				  TCP_AO_ALG_HMAC_SHA256, false, false);
	TEST_ASSERT(ret == BGP_SUCCESS, "Asymmetric (1,10) key added");
	key = peer_tcp_ao_key_find(peer, 1, 10);
	TEST_ASSERT(key != NULL, "Asymmetric key (1,10) found");
	TEST_ASSERT(key->send_id == 1 && key->recv_id == 10,
		    "Asymmetric key IDs stored correctly");

	/* Another asymmetric key */
	ret = peer_tcp_ao_key_set(peer, 100, 200, "asymkey2",
				  TCP_AO_ALG_HMAC_SHA256, false, false);
	TEST_ASSERT(ret == BGP_SUCCESS, "Asymmetric (100,200) key added");

	/* Verify they don't conflict */
	key = peer_tcp_ao_key_find(peer, 1, 10);
	TEST_ASSERT(key && strcmp(key->secret, "asymkey1") == 0,
		    "First asymmetric key unchanged");

	key = peer_tcp_ao_key_find(peer, 100, 200);
	TEST_ASSERT(key && strcmp(key->secret, "asymkey2") == 0,
		    "Second asymmetric key correct");

	/* Cleanup */
	peer_tcp_ao_key_free_all(peer);
}

int main(int argc, char **argv)
{
	printf("BGP TCP-AO Key Management Unit Tests\n");
	printf("====================================\n");

	test_init();

	/* Run all tests */
	test_add_single_key();
	test_add_multiple_keys();
	test_update_key();
	test_remove_key();
	test_invalid_params();
	test_key_id_combinations();
	test_algorithm_names();

	/* Extended tests */
	test_all_algorithms();
	test_all_algorithm_parsing();
	test_all_algorithm_kernel_names();
	test_key_id_boundaries();
	test_secret_length_boundaries();
	test_preferred_key_management();
	test_deprecated_key_handling();
	test_key_list_operations();
	test_free_all_keys();
	test_duplicate_key_handling();
	test_algorithm_change();
	test_special_chars_in_secret();
	test_asymmetric_key_ids();

	test_cleanup();

	printf("\n====================================\n");
	printf("Tests run: %d, Passed: %d, Failed: %d\n", tests_run,
	       tests_passed, tests_failed);

	return tests_failed > 0 ? 1 : 0;
}
