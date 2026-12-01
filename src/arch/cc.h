#ifndef NOSTROS_LWIP_ARCH_CC_H
#define NOSTROS_LWIP_ARCH_CC_H

#include <stdint.h>
#include <uk/assert.h>

uint32_t nostros_random(void);

#define LWIP_RAND()                nostros_random()
#define LWIP_PLATFORM_DIAG(args)   do { uk_pr_debug args; } while (0)
#define LWIP_PLATFORM_ASSERT(msg)  UK_CRASH("lwIP: %s\n", (msg))

#endif
