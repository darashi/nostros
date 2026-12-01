#include <lwip/sockets.h>
#include <lwip/def.h>
#include <errno.h>
#include <netinet/in.h>
#include <sys/time.h>
#include <uk/sched.h>
#include <uk/semaphore.h>

static struct uk_semaphore workers;

/* Keep socket constants and C structure layouts on the lwIP side of the FFI. */
int http_listen(uint16_t port, unsigned int max_clients)
{
	const struct sockaddr_in address = {
		.sin_family = AF_INET,
		.sin_port = lwip_htons(port),
		.sin_addr.s_addr = INADDR_ANY,
	};
	int fd = lwip_socket(AF_INET, SOCK_STREAM, 0);

	if (fd < 0)
		return -1;
	uk_semaphore_init(&workers, max_clients);
	if (lwip_bind(fd, (const struct sockaddr *)&address, sizeof(address)) < 0 ||
	    lwip_listen(fd, 8) < 0) {
		lwip_close(fd);
		return -1;
	}
	return fd;
}

static int set_timeout(int fd, int option, unsigned int ms)
{
	const struct timeval timeout = {
		.tv_sec = ms / 1000, .tv_usec = (ms % 1000) * 1000,
	};

	return lwip_setsockopt(fd, SOL_SOCKET, option, &timeout, sizeof(timeout));
}

int http_set_read_timeout(int fd, unsigned int ms)
{
	return set_timeout(fd, SO_RCVTIMEO, ms);
}

int http_set_write_timeout(int fd, unsigned int ms)
{
	return set_timeout(fd, SO_SNDTIMEO, ms);
}

ssize_t http_recv(int fd, void *buf, size_t len, int nonblocking)
{
	ssize_t n = lwip_recv(fd, buf, len, nonblocking ? MSG_DONTWAIT : 0);

	if (n < 0 && (errno == EWOULDBLOCK || errno == ETIMEDOUT))
		return -2;
	return n;
}

extern void http_serve(int fd);

void http_yield(void)
{
	uk_sched_yield();
}

static void serve_client(void *arg)
{
	int fd = (int)(intptr_t)arg;

	http_serve(fd);
	lwip_close(fd);
	uk_semaphore_up(&workers);
	uk_sched_thread_exit();
}

void http_start_client(int fd)
{
	if (!uk_semaphore_down_try(&workers)) {
		lwip_close(fd);
		return;
	}
	if (!uk_sched_thread_create(uk_sched_current(), serve_client,
				    (void *)(intptr_t)fd, "http-client")) {
		lwip_close(fd);
		uk_semaphore_up(&workers);
	}
}
