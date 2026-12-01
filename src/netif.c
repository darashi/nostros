/* Virtio-net frame I/O and the interrupt-driven wait used by the lwIP thread. */
#include "device.h"

#include <uk/alloc.h>
#include <uk/isr/semaphore.h>
#include <uk/netbuf.h>
#include <uk/netdev.h>
#include <uk/semaphore.h>

#define NETIF_BUFLEN 2048

static struct uk_netdev *dev;
static struct uk_netdev_info info;
static struct uk_alloc *allocator;
static struct uk_semaphore wakeup;
/*
 * Set when the receive queue may hold frames and its interrupt is masked. The driver masks the
 * interrupt before calling the callback, and rx_one unmasks it once the queue runs empty.
 */
static volatile int rx_pending;

static uint16_t netif_alloc_rx(void *arg __unused, struct uk_netbuf *nb[], uint16_t count)
{
	uint16_t i;

	for (i = 0; i < count; i++) {
		nb[i] = uk_netbuf_alloc_buf(allocator, NETIF_BUFLEN, info.ioalign,
					    info.nb_encap_rx, 0, NULL);
		if (!nb[i])
			break;
		nb[i]->len = nb[i]->buflen - info.nb_encap_rx;
	}
	return i;
}

/* Interrupt context: touch only the flag and the semaphore, never Rust state. */
static void netif_rx_interrupt(struct uk_netdev *d __unused, uint16_t queue __unused,
			       void *arg __unused)
{
	rx_pending = 1;
	uk_semaphore_up_isr(&wakeup);
}

/* Returns 0 and the MAC address once the first device is up, or a negative step number. */
int device_init(uint8_t mac[6])
{
	struct uk_netdev_conf conf = { .nb_rx_queues = 1, .nb_tx_queues = 1 };
	struct uk_netdev_rxqueue_conf rxq = { 0 };
	struct uk_netdev_txqueue_conf txq = { 0 };
	const struct uk_hwaddr *hwaddr;
	int i, rc;

	uk_semaphore_init(&wakeup, 0);
	if (uk_netdev_count() == 0 || !(dev = uk_netdev_get(0)))
		return -1;
	if (uk_netdev_state_get(dev) == UK_NETDEV_UNPROBED && uk_netdev_probe(dev) < 0)
		return -2;
	uk_netdev_info_get(dev, &info);
	if (!uk_netdev_rxintr_supported(info.features))
		return -3;
	allocator = uk_alloc_get_default();
	if (uk_netdev_configure(dev, &conf) < 0)
		return -4;
	rxq.a = allocator;
	rxq.alloc_rxpkts = netif_alloc_rx;
	rxq.callback = netif_rx_interrupt;
	if (uk_netdev_rxq_configure(dev, 0, 0, &rxq) < 0)
		return -5;
	txq.a = allocator;
	if (uk_netdev_txq_configure(dev, 0, 0, &txq) < 0 || uk_netdev_start(dev) < 0)
		return -6;
	hwaddr = uk_netdev_hwaddr_get(dev);
	for (i = 0; i < 6; i++)
		mac[i] = hwaddr->addr_bytes[i];
	/* A return of 1 means frames arrived before the interrupt was armed. */
	rc = uk_netdev_rxq_intr_enable(dev, 0);
	if (rc < 0)
		return -7;
	rx_pending = rc == 1;
	return 0;
}

/*
 * Transfer the next received frame to the caller, or rearm the interrupt and return NULL.
 */
static struct uk_netbuf *receive(void)
{
	struct uk_netbuf *nb;
	int status;

	while (rx_pending) {
		/*
		 * Clear the flag before rx_one. If rx_one empties the queue it unmasks the
		 * interrupt, and a frame arriving right after must leave the flag set.
		 */
		rx_pending = 0;
		status = uk_netdev_rx_one(dev, 0, &nb);
		if (status < 0) {
			/* A failed dequeue leaves the interrupt masked, so arm it again. */
			rx_pending = uk_netdev_rxq_intr_enable(dev, 0) == 1;
			return NULL;
		}
		if (uk_netdev_status_more(status))
			rx_pending = 1;
		if (!uk_netdev_status_successful(status))
			continue;
		/* Without LRO a frame always fits one buffer. */
		if (nb->next) {
			uk_netbuf_free(nb);
			continue;
		}
		return nb;
	}
	return NULL;
}

/* Feed at most one Ethernet frame to lwIP. Once accepted, lwIP owns the pbuf. */
int device_input(struct netif *iface)
{
	struct uk_netbuf *nb = receive();
	struct pbuf *p;

	if (!nb)
		return 0;
	p = pbuf_alloc(PBUF_RAW, nb->len, PBUF_RAM);
	if (p && (pbuf_take(p, nb->data, nb->len) != ERR_OK ||
	          iface->input(p, iface) != ERR_OK))
		pbuf_free(p);
	uk_netbuf_free(nb);
	return 1;
}

err_t device_output(struct netif *iface __unused, struct pbuf *p)
{
	struct uk_netbuf *nb;
	int status;

	nb = uk_netbuf_alloc_buf(allocator, NETIF_BUFLEN, info.ioalign, info.nb_encap_tx, 0, NULL);
	if (!nb)
		return ERR_MEM;
	if (p->tot_len > uk_netbuf_tailroom(nb)) {
		uk_netbuf_free_single(nb);
		return ERR_BUF;
	}
	nb->len = pbuf_copy_partial(p, nb->data, p->tot_len, 0);
	do
		status = uk_netdev_tx_one(dev, 0, nb);
	while (uk_netdev_status_notready(status));
	if (status < 0 || !uk_netdev_status_successful(status)) {
		uk_netbuf_free_single(nb);
		return ERR_IF;
	}
	return ERR_OK;
}

/* Sleeps until a frame arrives or timeout_ns passes. UINT64_MAX waits without a timer. */
void netif_wait(uint64_t timeout_ns)
{
	if (!rx_pending) {
		if (timeout_ns == UINT64_MAX)
			uk_semaphore_down(&wakeup);
		else
			uk_semaphore_down_to(&wakeup, timeout_ns ? timeout_ns : 1);
	}
	/* rx_pending is the source of truth, so collapse any extra wakeups. */
	while (uk_semaphore_down_try(&wakeup))
		;
}
