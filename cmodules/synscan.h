#ifndef SYNSCAN_H
#define SYNSCAN_H

typedef struct {
	int port;
	int open;
} ScanResult;

ScanResult* syn_scan(const char* host, const int* ports, int port_count, int timeout_ms, int* result_count);
void free_results(ScanResult* results);

#endif
