#include <lwip/sockets.h>
#include <lwip/def.h>
#include <netinet/in.h>
#include <sys/time.h>

/* Keep socket constants and C structure layouts on the lwIP side of the FFI. */
int http_listen(uint16_t port)
{
	const struct sockaddr_in address = {
		.sin_family = AF_INET,
		.sin_port = lwip_htons(port),
		.sin_addr.s_addr = INADDR_ANY,
	};
	int fd = lwip_socket(AF_INET, SOCK_STREAM, 0);

	if (fd < 0)
		return -1;
	if (lwip_bind(fd, (const struct sockaddr *)&address, sizeof(address)) < 0 ||
	    lwip_listen(fd, 8) < 0) {
		lwip_close(fd);
		return -1;
	}
	return fd;
}

int http_set_read_timeout(int fd)
{
	const struct timeval timeout = { .tv_sec = 3 };

	return lwip_setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
}
