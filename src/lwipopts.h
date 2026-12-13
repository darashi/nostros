#ifndef NOSTROS_LWIPOPTS_H
#define NOSTROS_LWIPOPTS_H

/* The relay thread drives packet input, TCP callbacks and protocol timers. */
#define NO_SYS                     1
#define SYS_LIGHTWEIGHT_PROT       0
#define LWIP_NETCONN               0
#define LWIP_SOCKET                0
#define LWIP_STATS                 0
#define LWIP_HOOK_FILENAME         "nostros_hooks.h"
#define LWIP_HOOK_TCP_ISN(local, lport, remote, rport) nostros_random()

#define LWIP_DHCP                  1
/* Bind a DHCP lease on its ACK. Conflict detection would hold it back about eight
 * seconds with ARP probes and announcements, like DAD skipped below for IPv6. */
#define LWIP_DHCP_DOES_ACD_CHECK   0
#define LWIP_NETIF_EXT_STATUS_CALLBACK 1
#define LWIP_IPV6                  1
/* A 64-bit reassembly helper doesn't fit in the 8-byte fragment header. */
#define IPV6_FRAG_COPYHEADER       1
#define LWIP_IPV6_NUM_ADDRESSES    2
#define LWIP_IPV6_DUP_DETECT_ATTEMPTS 0
#define LWIP_ND6_NUM_ROUTERS       1
#define LWIP_ND6_NUM_PREFIXES      1

/* Packet data uses the kernel's network heap through malloc. The lwIP patch
 * also uses it for TCP control blocks and segment descriptors when their pool
 * sizes are zero. Other protocols and timers keep their reserved pools. */
#define MEM_LIBC_MALLOC            1
#define MEM_ALIGNMENT              8
#define MEMP_NUM_TCP_PCB_LISTEN    1
#define MEMP_NUM_TCP_PCB           0
#define MEMP_NUM_TCP_SEG           0
#define TCP_MSS                    1460
#define TCP_WND                    (16 * 1024)
#define TCP_SND_BUF                65535

#endif
