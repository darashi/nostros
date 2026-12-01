#ifndef NOSTROS_HOOKS_H
#define NOSTROS_HOOKS_H

struct netif;
struct ip6_addr;

const struct ip6_addr *nostros_onlink_hop(struct netif *iface, const struct ip6_addr *dest);
#define LWIP_HOOK_ND6_GET_GW(iface, dest) nostros_onlink_hop(iface, dest)

#endif
