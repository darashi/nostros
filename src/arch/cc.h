#ifndef NOSTROS_LWIP_ARCH_CC_H
#define NOSTROS_LWIP_ARCH_CC_H

#include <stdint.h>

/* The kernel has no C library beyond src/libc. */
#define LWIP_NO_INTTYPES_H         1
#define LWIP_NO_UNISTD_H           1
#define LWIP_NO_CTYPE_H            1
#define LWIP_NO_LIMITS_H           1
#define INT_MAX                    __INT_MAX__
#define X8_F  "02x"
#define U16_F "u"
#define S16_F "d"
#define X16_F "x"
#define U32_F "u"
#define S32_F "d"
#define X32_F "x"
#define SZT_F "zu"

uint32_t nostros_random(void);
void nostros_lwip_assert(const char *message, const char *file, uint32_t line) __attribute__((noreturn));

#define LWIP_RAND()                nostros_random()
#define LWIP_PLATFORM_DIAG(args)   do { } while (0)
#define LWIP_PLATFORM_ASSERT(msg)  nostros_lwip_assert((msg), __FILE__, __LINE__)

#endif
