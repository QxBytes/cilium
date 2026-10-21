// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Cilium */

/* tc ingress program attached to eth0 of ztunnel-enrolled pods (see
 * pkg/ztunnel/steering). A SYN from an enrolled peer is an HBONE connection
 * that already passed ingress policy on its real destination port; it is
 * assigned to ztunnel's inbound listener instead of the port it is addressed to.
 * Everything else is left to the next program (TCX_NEXT).
 *
 * Kernel: legacy tc needs 5.7 (bpf_sk_assign at tc ingress), tcx needs 6.6.
 * Assigning to a SO_REUSEPORT listener needs 6.6; on older kernels ztunnel
 * must run with INPOD_PORT_REUSE=false.
 */

#include <bpf/ctx/skb.h>
#include <bpf/api.h>

#include <node_config.h>
#include <lib/static_data.h>

#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>

#include "lib/common.h"
#include "lib/eps.h"
#include "lib/l4.h"

/* Must match pkg/ztunnel/iptables: ZtunnelInboundPort, InpodTProxyMark and
 * InpodMask. The mark exempts the SYN from the in-pod plaintext redirect.
 */
#define ZTUNNEL_INBOUND_PORT	15008
#define ZTUNNEL_STEER_MARK	0x111
#define ZTUNNEL_MARK_MASK	0xfff

#define IP4_FRAG_OFFSET		0x1fff

/* flag_meshed is set by pkg/ipcache for pods in ztunnel-enrolled namespaces. */
static __always_inline bool
enrolled(const struct remote_endpoint_info *info)
{
	return info && info->flag_meshed;
}

/* Loads the ports and reports whether the TCP segment at off is a SYN. */
static __always_inline bool
load_syn(struct __ctx_buff *ctx, int off, __be16 *sport, __be16 *dport)
{
	union tcp_flags flags = {};
	__be16 ports[2];

	if (l4_load_ports(ctx, off, ports) < 0 ||
	    l4_load_tcp_flags(ctx, off, &flags) < 0)
		return false;

	*sport = ports[0];
	*dport = ports[1];
	return (flags.value & (TCP_FLAG_SYN | TCP_FLAG_ACK)) == TCP_FLAG_SYN;
}

/* Mirrors assign_socket_tcp in lib/proxy.h: a retransmitted SYN goes to the
 * connection it opened, a new one to ztunnel's listener. Fails closed: without
 * a listener the SYN is dropped and the client retries.
 */
static __always_inline int
steer(struct __ctx_buff *ctx, struct bpf_sock_tuple *tuple, __u32 len,
      __be16 *dport)
{
	struct bpf_sock *sk;
	int ret;

	sk = skc_lookup_tcp(ctx, tuple, len, BPF_F_CURRENT_NETNS, 0);
	if (sk && (sk->state == BPF_TCP_LISTEN || sk->state == BPF_TCP_TIME_WAIT)) {
		sk_release(sk);
		sk = NULL;
	}
	if (!sk) {
		*dport = bpf_htons(ZTUNNEL_INBOUND_PORT);
		sk = skc_lookup_tcp(ctx, tuple, len, BPF_F_CURRENT_NETNS, 0);
		if (!sk)
			return CTX_ACT_DROP;
		if (sk->state != BPF_TCP_LISTEN) {
			sk_release(sk);
			return CTX_ACT_DROP;
		}
	}

	ret = sk_assign(ctx, sk, 0);
	sk_release(sk);
	if (ret)
		return CTX_ACT_DROP;

	ctx->mark = (ctx->mark & ~ZTUNNEL_MARK_MASK) | ZTUNNEL_STEER_MARK;
	return CTX_ACT_OK;
}

__section_entry
int cil_ztunnel_inpod_steer(struct __ctx_buff *ctx)
{
	struct bpf_sock_tuple tuple = {};

	switch (ctx->protocol) {
	case bpf_htons(ETH_P_IP): {
		struct iphdr ip4;

		if (ctx_load_bytes(ctx, __ETH_HLEN, &ip4, sizeof(ip4)) < 0 ||
		    ip4.protocol != IPPROTO_TCP ||
		    ip4.frag_off & bpf_htons(IP4_FRAG_OFFSET))
			return TCX_NEXT;
		if (!load_syn(ctx, __ETH_HLEN + ip4.ihl * 4,
			      &tuple.ipv4.sport, &tuple.ipv4.dport))
			return TCX_NEXT;
		if (!enrolled(lookup_ip4_remote_endpoint(ip4.saddr, 0)))
			return TCX_NEXT;

		tuple.ipv4.saddr = ip4.saddr;
		tuple.ipv4.daddr = ip4.daddr;
		return steer(ctx, &tuple, sizeof(tuple.ipv4), &tuple.ipv4.dport);
	}
	case bpf_htons(ETH_P_IPV6): {
		struct ipv6hdr ip6;

		/* Extension headers are not parsed; such SYNs are not steered. */
		if (ctx_load_bytes(ctx, __ETH_HLEN, &ip6, sizeof(ip6)) < 0 ||
		    ip6.nexthdr != IPPROTO_TCP)
			return TCX_NEXT;
		if (!load_syn(ctx, __ETH_HLEN + sizeof(ip6),
			      &tuple.ipv6.sport, &tuple.ipv6.dport))
			return TCX_NEXT;
		if (!enrolled(lookup_ip6_remote_endpoint((union v6addr *)&ip6.saddr, 0)))
			return TCX_NEXT;

		memcpy(tuple.ipv6.saddr, &ip6.saddr, sizeof(tuple.ipv6.saddr));
		memcpy(tuple.ipv6.daddr, &ip6.daddr, sizeof(tuple.ipv6.daddr));
		return steer(ctx, &tuple, sizeof(tuple.ipv6), &tuple.ipv6.dport);
	}
	}

	return TCX_NEXT;
}

BPF_LICENSE("Dual BSD/GPL");
