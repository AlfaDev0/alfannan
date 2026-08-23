#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <netdb.h>
#include <arpa/inet.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/poll.h>
#include <signal.h>
#include <fcntl.h>
#include "synscan.h"

static volatile int stop_scan = 0;

void handle_sigint(int sig) {
	stop_scan = 1;
}

static unsigned short checksum(unsigned short* buf, int len) {
	unsigned long sum = 0;
	while (len > 1) {
		sum += *buf++;
		len -= 2;
	}
	if (len == 1) sum += *(unsigned char*)buf;
	sum = (sum >> 16) + (sum & 0xFFFF);
	sum += (sum >> 16);
	return (unsigned short)~sum;
}

struct pseudo_header {
	unsigned int source_addr;
	unsigned int dest_addr;
	unsigned char placeholder;
	unsigned char protocol;
	unsigned short tcp_length;
	struct tcphdr tcp;
};

static int create_raw_socket() {
	int sock = socket(AF_INET, SOCK_RAW, IPPROTO_TCP);
	if (sock < 0) return -1;
	int one = 1;
	if (setsockopt(sock, IPPROTO_IP, IP_HDRINCL, &one, sizeof(one)) < 0) {
		close(sock);
		return -1;
	}
	return sock;
}

static int check_port_tcp(const char* host, int port, int timeout_ms) {
	int sock = socket(AF_INET, SOCK_STREAM, 0);
	if (sock < 0) return 0;

	struct timeval tv;
	tv.tv_sec = timeout_ms / 1000;
	tv.tv_usec = (timeout_ms % 1000) * 1000;
	setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

	struct sockaddr_in addr;
	memset(&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_port = htons(port);
	inet_pton(AF_INET, host, &addr.sin_addr);

	int flags = fcntl(sock, F_GETFL, 0);
	fcntl(sock, F_SETFL, flags | O_NONBLOCK);

	connect(sock, (struct sockaddr*)&addr, sizeof(addr));

	struct pollfd pfd = {sock, POLLOUT, 0};
	int ret = poll(&pfd, 1, timeout_ms);

	int open = 0;
	if (ret > 0) {
		int err = 0;
		socklen_t err_len = sizeof(err);
		getsockopt(sock, SOL_SOCKET, SO_ERROR, &err, &err_len);
		open = (err == 0);
	}

	close(sock);
	return open;
}

ScanResult* syn_scan(const char* host, const int* ports, int port_count, int timeout_ms, int* result_count) {
	if (!host || !ports || port_count <= 0) {
		*result_count = 0;
		return NULL;
	}

	stop_scan = 0;
	signal(SIGINT, handle_sigint);

	struct in_addr ip_addr;
	if (inet_pton(AF_INET, host, &ip_addr) != 1) {
		*result_count = 0;
		return NULL;
	}

	ScanResult* results = (ScanResult*)malloc(sizeof(ScanResult) * port_count);
	if (!results) {
		*result_count = 0;
		return NULL;
	}

	int count = 0;
	int batch_size = 100;
	for (int i = 0; i < port_count; i++) {
		if (stop_scan) break;

		int p = ports[i];
		if (p <= 0 || p > 65535) continue;

		int open = check_port_tcp(host, p, timeout_ms);

		results[count].port = p;
		results[count].open = open;
		count++;
	}

	*result_count = count;
	return results;
}

void free_results(ScanResult* results) {
	if (results) free(results);
}
