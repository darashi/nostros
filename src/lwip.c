/*
 * lwIP raw API for the single-threaded relay. The accept callback gives Rust
 * ownership of a peer. Only net_step invokes the TCP callbacks. No callback
 * keeps a reference to the Rust event loop between turns.
 */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "nostros_hooks.h"
#include "lwip/dhcp.h"
#include "lwip/etharp.h"
#include "lwip/ethip6.h"
#include "lwip/init.h"
#include "lwip/mem.h"
#include "lwip/sys.h"
#include "lwip/tcp.h"
#include "lwip/timeouts.h"
#include "netif/ethernet.h"

extern int relay_accepted(void *context, void *peer);
extern void relay_address(uint8_t family, const uint8_t *addr, uint8_t prefix, int added);
extern const uint8_t *nic_receive(size_t *len);
extern void nic_release(void);
extern bool nic_transmit(const uint8_t *frame, size_t len);

static struct netif iface;
static netif_ext_callback_t address_callback;
static void *current_relay;
static ip6_addr_t configured_addr;
static ip6_addr_t configured_gateway;
/* Zero selects SLAAC. */
static uint8_t configured_prefix;

struct peer {
	struct tcp_pcb *pcb;
	struct pbuf *input;
	int eof;
	/* While data is outstanding, time the peer's last response, including
	 * ACKs for zero-window probes from a slow but reachable reader. */
	u32_t activity_tick;
	u32_t active_at;
};

/* Feed at most one Ethernet frame to lwIP. Once accepted, lwIP owns the pbuf. */
static int device_input(struct netif *iface)
{
	size_t len;
	const uint8_t *frame = nic_receive(&len);
	struct pbuf *p;

	if (!frame)
		return 0;
	p = pbuf_alloc(PBUF_RAW, (u16_t)len, PBUF_RAM);
	if (p && (pbuf_take(p, frame, (u16_t)len) != ERR_OK || iface->input(p, iface) != ERR_OK))
		pbuf_free(p);
	nic_release();
	return 1;
}

static err_t device_output(struct netif *iface, struct pbuf *p)
{
	uint8_t frame[ETH_HWADDR_LEN * 2 + 2 + 1500];
	LWIP_UNUSED_ARG(iface);
	if (p->tot_len > sizeof(frame))
		return ERR_BUF;
	pbuf_copy_partial(p, frame, p->tot_len, 0);
	return nic_transmit(frame, p->tot_len) ? ERR_OK : ERR_IF;
}

static int on_static_prefix(const ip6_addr_t *dest)
{
	const uint8_t *a = (const uint8_t *)configured_addr.addr;
	const uint8_t *b = (const uint8_t *)dest->addr;
	unsigned bytes = configured_prefix / 8, bits = configured_prefix % 8;

	return memcmp(a, b, bytes) == 0 &&
	       (!bits || (a[bytes] >> (8 - bits)) == (b[bytes] >> (8 - bits)));
}

static err_t static_output(struct netif *iface, struct pbuf *p, const ip6_addr_t *dest)
{
	/* ethip6_output resolves only the Ethernet next hop. The IPv6 header
	 * already contains the final destination and stays untouched. */
	if (!ip6_addr_islinklocal(dest) && !ip6_addr_ismulticast(dest) && !on_static_prefix(dest))
		dest = &configured_gateway;
	return ethip6_output(iface, p, dest);
}

const ip6_addr_t *nostros_onlink_hop(struct netif *netif, const ip6_addr_t *dest)
{
	/* static_output has selected an on-link neighbor, possibly outside the
	 * /64 that lwIP normally infers from a static IPv6 address. */
	return netif == &iface && configured_prefix ? dest : NULL;
}

static err_t interface_init(struct netif *netif)
{
	netif->name[0] = 'e';
	netif->name[1] = 'n';
	netif->mtu = 1500;
	netif->hwaddr_len = ETH_HWADDR_LEN;
	memcpy(netif->hwaddr, netif->state, ETH_HWADDR_LEN);
	netif->state = NULL;
	netif->flags = NETIF_FLAG_BROADCAST | NETIF_FLAG_ETHARP | NETIF_FLAG_ETHERNET | NETIF_FLAG_MLD6;
	netif->output = etharp_output;
	netif->output_ip6 = configured_prefix ? static_output : ethip6_output;
	netif->linkoutput = device_output;
	netif_set_ip6_autoconfig_enabled(netif, !configured_prefix);
	return ERR_OK;
}

static void address_changed(struct netif *netif, netif_nsc_reason_t reason,
			    const netif_ext_callback_args_t *args)
{
	if (reason & (LWIP_NSC_IPV4_ADDRESS_CHANGED | LWIP_NSC_IPV4_NETMASK_CHANGED)) {
		const ip4_addr_t *ip = netif_ip4_addr(netif);
		u32_t mask = lwip_ntohl(netif_ip4_netmask(netif)->addr);
		uint8_t prefix = 0;
		while (mask) {
			prefix++;
			mask <<= 1;
		}
		relay_address(4, (const uint8_t *)&ip->addr, prefix, !ip4_addr_isany(ip));
	}
	if (reason & LWIP_NSC_IPV6_ADDR_STATE_CHANGED) {
		int idx = args->ipv6_addr_state_changed.addr_index;
		int old = ip6_addr_isvalid(args->ipv6_addr_state_changed.old_state);
		int valid = ip6_addr_isvalid(netif_ip6_addr_state(netif, idx));
		if (old != valid) {
			const ip6_addr_t *ip = netif_ip6_addr(netif, idx);
			relay_address(6, (const uint8_t *)ip->addr,
				      idx && configured_prefix ? configured_prefix : 64, !!valid);
		}
	}
}

static void peer_error(void *arg, err_t err)
{
	struct peer *p = arg;
	LWIP_UNUSED_ARG(err);
	/* lwIP has already freed the PCB. Rust will release the peer. */
	p->pcb = NULL;
}

static err_t peer_recv(void *arg, struct tcp_pcb *pcb, struct pbuf *data, err_t err)
{
	struct peer *p = arg;
	LWIP_UNUSED_ARG(pcb);
	if (err != ERR_OK)
		return err;
	if (!data)
		p->eof = 1;
	else if (p->input)
		pbuf_cat(p->input, data);
	else
		p->input = data;
	/* tcp_recved is deferred until Rust actually consumes the bytes. The
	 * advertised TCP receive window therefore bounds this entire chain. */
	return ERR_OK;
}

static err_t peer_poll(void *arg, struct tcp_pcb *pcb)
{
	struct peer *p = arg;
	if (p->activity_tick != pcb->tmr) {
		p->activity_tick = pcb->tmr;
		p->active_at = sys_now();
	}
	if (tcp_sndbuf(pcb) < TCP_SND_BUF && sys_now() - p->active_at >= 60000) {
		tcp_abort(pcb);
		return ERR_ABRT;
	}
	return ERR_OK;
}

static err_t accepted(void *arg, struct tcp_pcb *pcb, err_t err)
{
	struct peer *p;
	LWIP_UNUSED_ARG(arg);
	if (err != ERR_OK)
		return err;
	p = mem_calloc(1, sizeof(*p));
	if (!p)
		return ERR_MEM;
	p->pcb = pcb;
	tcp_arg(pcb, p);
	tcp_err(pcb, peer_error);
	tcp_recv(pcb, peer_recv);
	tcp_poll(pcb, peer_poll, 2);
	tcp_nagle_disable(pcb);
	/* Rust takes ownership and aborts the PCB if it cannot admit the peer. */
	return relay_accepted(current_relay, p) ? ERR_OK : ERR_ABRT;
}

int net_start(const uint8_t *mac, const uint8_t *address, uint8_t prefix, const uint8_t *gateway)
{
	struct tcp_pcb *pcb, *listener;

	lwip_init();
	configured_prefix = prefix;
	if (!netif_add_noaddr(&iface, (void *)mac, interface_init, ethernet_input))
		return -8;
	netif_set_default(&iface);
	netif_add_ext_callback(&address_callback, address_changed);
	netif_create_ip6_linklocal_address(&iface, 1);
	if (prefix) {
		memcpy(configured_addr.addr, address, 16);
		memcpy(configured_gateway.addr, gateway, 16);
		ip6_addr_assign_zone(&configured_gateway, IP6_UNICAST, &iface);
		if (netif_add_ip6_address(&iface, &configured_addr, NULL) != ERR_OK)
			return -9;
	}
	netif_set_up(&iface);
	netif_set_link_up(&iface);
	if (prefix)
		iface.rs_count = 0;

	pcb = tcp_new_ip_type(IPADDR_TYPE_ANY);
	if (!pcb)
		return -10;
	if (tcp_bind(pcb, IP_ANY_TYPE, 80) != ERR_OK ||
	    !(listener = tcp_listen(pcb))) {
		tcp_abort(pcb);
		return -11;
	}
	tcp_accept(listener, accepted);
	return dhcp_start(&iface) == ERR_OK ? 0 : -12;
}

uint32_t net_step(void *context)
{
	enum { FRAME_BUDGET = 64 };
	unsigned frames = 0;

	current_relay = context;
	sys_check_timeouts();
	while (frames < FRAME_BUDGET && device_input(&iface))
		frames++;
	current_relay = NULL;
	return frames == FRAME_BUDGET ? 0 : sys_timeouts_sleeptime();
}

ptrdiff_t net_peek(struct peer *p, const uint8_t **data)
{
	if (!p->pcb)
		return -2;
	/* Reassembled packets can start with an empty header-only pbuf. */
	while (p->input && !p->input->len) {
		struct pbuf *head = p->input;
		p->input = head->next;
		head->next = NULL;
		pbuf_free(head);
	}
	if (!p->input)
		return p->eof ? -1 : 0;
	*data = p->input->payload;
	return p->input->len;
}

void net_consume(struct peer *p, size_t len)
{
	p->input = pbuf_free_header(p->input, (u16_t)len);
	tcp_recved(p->pcb, (u16_t)len);
}

size_t net_write(struct peer *p, const uint8_t *data, size_t len)
{
	if (!p->pcb)
		return 0;
	u16_t room = tcp_sndbuf(p->pcb);
	u16_t take = (u16_t)LWIP_MIN(len, room);
	if (!take || tcp_write(p->pcb, data, take, TCP_WRITE_FLAG_COPY) != ERR_OK)
		return 0;
	if (room == TCP_SND_BUF) {
		p->activity_tick = p->pcb->tmr;
		p->active_at = sys_now();
	}
	tcp_output(p->pcb);
	return take;
}

static void discard_input(struct peer *p)
{
	if (p->input) {
		if (p->pcb)
			tcp_recved(p->pcb, p->input->tot_len);
		pbuf_free(p->input);
		p->input = NULL;
	}
}

static void detach(struct tcp_pcb *pcb)
{
	tcp_arg(pcb, NULL);
	tcp_recv(pcb, NULL);
	tcp_err(pcb, NULL);
	tcp_poll(pcb, NULL, 0);
}

/* lwIP calls this only while the closing PCB is still active. Each ACK
 * advancing the stream resets its poll timer. A stalled close is bounded
 * without retaining the peer or its HTTP/WebSocket session. */
static err_t close_timeout(void *arg, struct tcp_pcb *pcb)
{
	LWIP_UNUSED_ARG(arg);
	tcp_abort(pcb);
	return ERR_ABRT;
}

int net_close(struct peer *p)
{
	discard_input(p);
	if (p->pcb) {
		/* Queue FIN as soon as all data is on the wire, including when
		 * the peer is waiting for EOF before it sends a delayed ACK. */
		if (p->pcb->unsent)
			return 0;
		detach(p->pcb);
		p->pcb->polltmr = 0;
		tcp_poll(p->pcb, close_timeout, 20); /* 20 TCP slow timer ticks = 10 seconds */
		if (tcp_close(p->pcb) != ERR_OK) {
			tcp_arg(p->pcb, p);
			tcp_recv(p->pcb, peer_recv);
			tcp_err(p->pcb, peer_error);
			tcp_poll(p->pcb, peer_poll, 2);
			return 0;
		}
	}
	mem_free(p);
	return 1;
}

void net_abort(struct peer *p)
{
	discard_input(p);
	if (p->pcb) {
		detach(p->pcb);
		tcp_abort(p->pcb);
	}
	mem_free(p);
}
