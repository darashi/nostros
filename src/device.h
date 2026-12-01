#ifndef NOSTROS_DEVICE_H
#define NOSTROS_DEVICE_H

#include "lwip/netif.h"

int device_init(uint8_t mac[6]);
int device_input(struct netif *iface);
err_t device_output(struct netif *iface, struct pbuf *p);

#endif
