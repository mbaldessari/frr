// SPDX-License-Identifier: GPL-2.0-or-later
/* Router advertisement
 * Copyright (C) 1999 Kunihiro Ishiguro
 */

#ifndef _ZEBRA_SOCKOPT_H
#define _ZEBRA_SOCKOPT_H

#include "sockunion.h"

#ifdef __cplusplus
extern "C" {
#endif

extern int setsockopt_so_recvbuf(int sock, int size);
extern int setsockopt_so_sendbuf(const int sock, int size);
extern int getsockopt_so_sendbuf(const int sock);
extern int getsockopt_so_recvbuf(const int sock);

extern int setsockopt_ipv6_pktinfo(int sock, int val);
extern int setsockopt_ipv6_multicast_hops(int sock, int val);
extern int setsockopt_ipv6_unicast_hops(int sock, int val);
extern int setsockopt_ipv6_hoplimit(int sock, int val);
extern int setsockopt_ipv6_multicast_loop(int sock, int val);
extern int setsockopt_ipv6_tclass(int sock, int tclass);

#define SOPT_SIZE_CMSG_PKTINFO_IPV6() (sizeof(struct in6_pktinfo));

/*
 * Size defines for control messages used to get ifindex.  We define
 * values for each method, and define a macro that can be used by code
 * that is unaware of which method is in use.
 * These values are without any alignment needed (see CMSG_SPACE in RFC3542).
 */
#if defined(IP_PKTINFO)
/* Linux in_pktinfo. */
#define SOPT_SIZE_CMSG_PKTINFO_IPV4()  (CMSG_SPACE(sizeof(struct in_pktinfo)))
/* XXX This should perhaps be defined even if IP_PKTINFO is not. */
#define SOPT_SIZE_CMSG_PKTINFO(af)                                             \
  ((af == AF_INET) ? SOPT_SIZE_CMSG_PKTINFO_IPV4() \
                   : SOPT_SIZE_CMSG_PKTINFO_IPV6()
#endif /* IP_PKTINFO */

#if defined(IP_RECVIF)
/* BSD/Solaris */

#define SOPT_SIZE_CMSG_RECVIF_IPV4()	(sizeof(struct sockaddr_dl))
#endif /* IP_RECVIF */

/* SOPT_SIZE_CMSG_IFINDEX_IPV4 - portable type */
#if defined(SOPT_SIZE_CMSG_PKTINFO)
#define SOPT_SIZE_CMSG_IFINDEX_IPV4() SOPT_SIZE_CMSG_PKTINFO_IPV4()
#elif defined(SOPT_SIZE_CMSG_RECVIF_IPV4)
#define SOPT_SIZE_CMSG_IFINDEX_IPV4() SOPT_SIZE_CMSG_RECVIF_IPV4()
#else  /* Nothing available */
#define SOPT_SIZE_CMSG_IFINDEX_IPV4() (sizeof(char *))
#endif /* SOPT_SIZE_CMSG_IFINDEX_IPV4 */

#define SOPT_SIZE_CMSG_IFINDEX(af)                                             \
  (((af) == AF_INET) : SOPT_SIZE_CMSG_IFINDEX_IPV4() \
                    ? SOPT_SIZE_CMSG_PKTINFO_IPV6())

/*
 * If not defined then define the value for `TCP_MD5SIG_MAXKEYLEN`. This seems
 * to be unavailable for NetBSD 8, FreeBSD 11 and FreeBSD 12.
 *
 * The value below was copied from `linux/tcp.h` from the Linux kernel headers.
 */
#ifndef TCP_MD5SIG_MAXKEYLEN
#define TCP_MD5SIG_MAXKEYLEN 80
#endif

extern int setsockopt_ipv4_multicast_if(int sock, struct in_addr if_addr,
					ifindex_t ifindex);
extern int setsockopt_ipv4_multicast(int sock, int optname,
				     struct in_addr if_addr,
				     unsigned int mcast_addr,
				     ifindex_t ifindex);
extern int setsockopt_ipv4_multicast_loop(int sock, uint8_t val);

extern int setsockopt_ipv4_tos(int sock, int tos);

/* Ask for, and get, ifindex, by whatever method is supported. */
extern int setsockopt_ifindex(int af, int sock, ifindex_t val);
extern ifindex_t getsockopt_ifindex(int af, struct msghdr *msgh);

/* swab the fields in iph between the host order and system order expected
 * for IP_HDRINCL.
 */
extern void sockopt_iphdrincl_swab_htosys(struct ip *iph);
extern void sockopt_iphdrincl_swab_systoh(struct ip *iph);

extern int sockopt_tcp_rtt(int sock);

/*
 * TCP MD5 signature option. This option allows TCP MD5 to be enabled on
 * addresses.
 *
 * sock
 *    Socket to enable option on.
 *
 * su
 *    Sockunion specifying address to enable option on.
 *
 * password
 *    MD5 auth password
 */
extern int sockopt_tcp_signature(int sock, union sockunion *su,
				 const char *password);

/*
 * Extended TCP MD5 signature option. This option allows TCP MD5 to be enabled
 * on prefixes.
 *
 * sock
 *    Socket to enable option on.
 *
 * su
 *    Sockunion specifying address (or prefix) to enable option on.
 *
 * prefixlen
 *    0    - su is an address; fall back to non-extended mode
 *    Else - su is a prefix; prefixlen is the mask length
 *
 * password
 *    MD5 auth password
 */
extern int sockopt_tcp_signature_ext(int sock, union sockunion *su,
				     uint16_t prefixlen, const char *password);

/*
 * TCP Authentication Option (RFC 5925) functions.
 * These provide TCP-AO key management for socket authentication.
 */
#include "tcp_ao.h"

/*
 * Get kernel algorithm name string for a TCP-AO algorithm.
 *
 * alg
 *    Algorithm enum value
 *
 * Returns: Kernel algorithm name string (e.g., "hmac(sha256)"),
 *          or NULL if algorithm is invalid/unsupported.
 */
extern const char *tcp_ao_alg_name(enum tcp_ao_algorithm alg);

/*
 * Get CLI-friendly algorithm name string for a TCP-AO algorithm.
 *
 * alg
 *    Algorithm enum value
 *
 * Returns: CLI algorithm name string (e.g., "hmac-sha256"),
 *          or NULL if algorithm is invalid/unsupported.
 */
extern const char *tcp_ao_alg_to_str(enum tcp_ao_algorithm alg);

/*
 * Parse algorithm name string to TCP-AO algorithm enum.
 *
 * str
 *    Algorithm name string (e.g., "hmac-sha256")
 *
 * Returns: Algorithm enum value, or TCP_AO_ALG_NONE if not recognized.
 */
extern enum tcp_ao_algorithm tcp_ao_alg_from_str(const char *str);

/*
 * Add a TCP-AO key to a socket.
 *
 * sock
 *    Socket to add key to.
 *
 * su
 *    Sockunion specifying peer address.
 *
 * prefixlen
 *    Prefix length for the peer address (use max for single address).
 *
 * send_id
 *    Key ID used when sending (0-255).
 *
 * recv_id
 *    Key ID used when receiving (0-255).
 *
 * key
 *    Shared secret key data.
 *
 * keylen
 *    Length of key in bytes (max TCP_AO_MAXKEYLEN).
 *
 * alg
 *    Cryptographic algorithm for this key.
 *
 * set_current
 *    Set this key as the current send key.
 *
 * set_rnext
 *    Set this key as the preferred receive key (rnext).
 *
 * Returns: 0 on success, -1 on error (errno set), -2 if not supported.
 */
extern int sockopt_tcp_ao_add_key(int sock, union sockunion *su,
				  uint16_t prefixlen, uint8_t send_id,
				  uint8_t recv_id, const uint8_t *key,
				  uint8_t keylen, enum tcp_ao_algorithm alg,
				  bool set_current, bool set_rnext);

/*
 * Delete a TCP-AO key from a socket.
 *
 * sock
 *    Socket to delete key from.
 *
 * su
 *    Sockunion specifying peer address.
 *
 * prefixlen
 *    Prefix length for the peer address.
 *
 * send_id
 *    Send key ID of the key to delete.
 *
 * recv_id
 *    Receive key ID of the key to delete.
 *
 * Returns: 0 on success, -1 on error (errno set), -2 if not supported.
 */
extern int sockopt_tcp_ao_del_key(int sock, union sockunion *su,
				  uint16_t prefixlen, uint8_t send_id,
				  uint8_t recv_id);
extern int sockopt_tcp_ao_set_required(int sock, bool required);

/*
 * set TCP max segment size. This option allows user to configure
 * max segment size for TCP session
 *
 * sock
 *    Socket to enable option on.
 *
 * tcp_maxseg
 *    value used for TCP segment size negotiation during SYN
 */
extern int sockopt_tcp_mss_set(int sock, int tcp_maxseg);

/*
 * get TCP max segment size. This option allows user to get
 * the segment size for TCP session
 *
 * sock
 *    Socket to get max segment size.
 */
extern int sockopt_tcp_mss_get(int sock);

/*
 * Configure TCP keepalive for a given socket
 *
 * sock
 *   Socket to enable keepalive option on.
 *
 * keepalive_idle
 *   number of seconds a connection needs to be idle
 *   before sending out keep-alive proves
 *
 * keepalive_intvl
 *   number of seconds between TCP keep-alive probes
 *
 * keepalive_probes
 *   max number of probers to send before giving up
 *   and killing tcp connection
 */
extern int setsockopt_tcp_keepalive(int sock, uint16_t keepalive_idle,
				    uint16_t keepalive_intvl,
				    uint16_t keepalive_probes);

/*
 * Set IP_TRANSPARENT option to socket
 *
 * sock
 *    Socket to enable option on.
 */
extern void sockopt_ip_transparent(int sock);

#ifdef __cplusplus
}
#endif

#endif /*_ZEBRA_SOCKOPT_H */
