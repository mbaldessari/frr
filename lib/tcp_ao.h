// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * TCP Authentication Option (RFC 5925) definitions
 * Copyright (C) 2025-2026 FRRouting
 *
 * Based on Linux kernel header include/uapi/linux/tcp.h
 */

#ifndef _FRR_TCP_AO_H
#define _FRR_TCP_AO_H

#include <stdint.h>
#include <sys/socket.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * TCP-AO socket options (from Linux kernel)
 * These may not be defined in older kernel headers
 */
#ifndef TCP_AO_ADD_KEY
#define TCP_AO_ADD_KEY		38	/* Add/Set MKT */
#define TCP_AO_DEL_KEY		39	/* Delete MKT */
#define TCP_AO_INFO		40	/* Set/list TCP-AO per-socket options */
#define TCP_AO_GET_KEYS		41	/* List MKT(s) */
#define TCP_AO_REPAIR		42	/* Get/Set SNEs and ISNs */
#endif

#define TCP_AO_MAXKEYLEN	80

/*
 * TCP-AO algorithm identifiers
 * Used for configuration and mapping to kernel algorithm names
 */
enum tcp_ao_algorithm {
	TCP_AO_ALG_NONE = 0,
	TCP_AO_ALG_HMAC_MD5,
	TCP_AO_ALG_HMAC_SHA1,
	TCP_AO_ALG_HMAC_SHA224,
	TCP_AO_ALG_HMAC_SHA256,
	TCP_AO_ALG_HMAC_SHA384,
	TCP_AO_ALG_HMAC_SHA512,
	TCP_AO_ALG_CMAC_AES128,
	TCP_AO_ALG_MAX
};

/*
 * Kernel structures for TCP-AO socket options
 * These match the Linux kernel definitions
 */

/* setsockopt(TCP_AO_ADD_KEY) */
struct tcp_ao_add {
	struct sockaddr_storage addr;	/* peer's address for the key */
	char alg_name[64];		/* crypto hash algorithm to use */
	int32_t ifindex;		/* L3 dev index for VRF */
	uint32_t set_current:1,		/* set key as Current_key at once */
		 set_rnext:1,		/* request it from peer with RNext_key */
		 reserved:30;		/* must be 0 */
	uint16_t reserved2;		/* padding, must be 0 */
	uint8_t prefix;			/* peer's address prefix */
	uint8_t sndid;			/* SendID for outgoing segments */
	uint8_t rcvid;			/* RecvID to match for incoming seg */
	uint8_t maclen;			/* length of authentication code (hash) */
	uint8_t keyflags;		/* key flags */
	uint8_t keylen;			/* length of key */
	uint8_t key[TCP_AO_MAXKEYLEN];
} __attribute__((aligned(8)));

/* setsockopt(TCP_AO_DEL_KEY) */
struct tcp_ao_del {
	struct sockaddr_storage addr;	/* peer's address for the key */
	int32_t ifindex;		/* L3 dev index for VRF */
	uint32_t set_current:1,		/* corresponding current_key */
		 set_rnext:1,		/* corresponding rnext */
		 del_async:1,		/* only valid for listen sockets */
		 reserved:29;		/* must be 0 */
	uint16_t reserved2;		/* padding, must be 0 */
	uint8_t prefix;			/* peer's address prefix */
	uint8_t sndid;			/* SendID for outgoing segments */
	uint8_t rcvid;			/* RecvID to match for incoming seg */
	uint8_t current_key;		/* KeyID to set as Current_key */
	uint8_t rnext;			/* KeyID to set as Rnext_key */
	uint8_t keyflags;		/* key flags */
} __attribute__((aligned(8)));

/* setsockopt(TCP_AO_INFO), getsockopt(TCP_AO_INFO) */
struct tcp_ao_info_opt {
	uint32_t set_current:1,		/* in/out: corresponding current_key */
		 set_rnext:1,		/* in/out: corresponding rnext */
		 ao_required:1,		/* in/out: don't accept non-AO connects */
		 set_counters:1,	/* in: set/clear pkt_* counters */
		 accept_icmps:1,	/* in/out: accept incoming ICMPs */
		 reserved:27;		/* must be 0 */
	uint16_t reserved2;		/* padding, must be 0 */
	uint8_t current_key;		/* in/out: KeyID of Current_key */
	uint8_t rnext;			/* in/out: keyid of RNext_key */
	uint64_t pkt_good;		/* in/out: verified segments */
	uint64_t pkt_bad;		/* in/out: failed verification */
	uint64_t pkt_key_not_found;	/* in/out: could not find a key */
	uint64_t pkt_ao_required;	/* in/out: segments missing TCP-AO */
	uint64_t pkt_dropped_icmp;	/* in/out: ICMPs that were ignored */
} __attribute__((aligned(8)));

/* getsockopt(TCP_AO_GET_KEYS) */
struct tcp_ao_getsockopt {
	struct sockaddr_storage addr;	/* in/out: peer address/prefix */
	char alg_name[64];		/* out: crypto hash algorithm */
	uint8_t key[TCP_AO_MAXKEYLEN];
	uint32_t nkeys;			/* in: size of buffer, out: num keys */
	uint16_t is_current:1,		/* in: match Current_key, out: is current */
		 is_rnext:1,		/* in: match RNext_key, out: is rnext */
		 get_all:1,		/* in: dump all keys */
		 reserved:13;		/* padding, must be 0 */
	uint8_t sndid;			/* in/out: SendID */
	uint8_t rcvid;			/* in/out: RecvID */
	uint8_t prefix;			/* in/out: address prefix */
	uint8_t maclen;			/* out: key's MAC length */
	uint8_t keyflags;		/* in/out: key flags */
	uint8_t keylen;			/* out: length of key */
	int32_t ifindex;		/* in/out: L3 dev index for VRF */
	uint64_t pkt_good;		/* out: verified segments */
	uint64_t pkt_bad;		/* out: failed verification */
} __attribute__((aligned(8)));

#ifdef __cplusplus
}
#endif

#endif /* _FRR_TCP_AO_H */
