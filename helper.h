#ifndef HELPER_H_
#define HELPER_H_

#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <unistd.h>
#include <stdbool.h>
#include <arpa/inet.h>
#include <netinet/in.h>

#define CLEANUP(f) __attribute__((cleanup(f)))
#define IV_LEN 16
#define ICV_LEN 16
#define SPI 2
#define MIN_MARKER_LEN 4
#define MAX_MARKER_LEN 10
#define MIN_FRAG_SIZE 20
#define MAX_FRAG_SIZE 1400
#define DFLT_FRAG_SIZE 1012
#define RESULT_STR "<!doctype html><html lang=en><head><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'><title>received ESP fragments</title><style>html,body{height:100%%;margin:0;}body{background:#c91f1f;display:flex;align-items:center;justify-content:center;font-family:system-ui,-apple-system,'Segoe UI',Roboto,'Helvetica Neue',Arial;padding:20px;box-sizing:border-box}.frame{background:#fff;color:#000;padding:18px;border-radius:10px;box-shadow:0 8px 24px rgba(0,0,0,0.18);box-sizing:border-box;width:90%%;max-width:1050px;height:90vh;display:flex;flex-direction:column}.title{margin: 0 0 12px 0;font-weight:600}pre{margin:0;flex:1;overflow:auto;font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,'Roboto Mono',monospace;font-size:13px;line-height:1.45;background:transparent;color:#000;padding:12px;border-radius:6px;border:1px solid rgba(0,0,0,0.1);white-space:pre}</style></head><body><div class=frame><h1 class=title>received ESP fragments</h1><pre>"

#define MAX(a, b) ({ \
	__typeof__(a) _a = (a); \
	__typeof__(b) _b = (b); \
	(void)(&_a == &_b); \
	_a > _b ? _a : _b; \
})

#define MIN(a, b) ({ \
	__typeof__(a) _a = (a); \
	__typeof__(b) _b = (b); \
	(void)(&_a == &_b); \
	_a < _b ? _a : _b; \
})

typedef struct uint_opt_t uint_opt_t;
typedef struct str_opt_t str_opt_t;
typedef struct inaddr_opt_t inaddr_opt_t;
typedef struct metadata_t metadata_t;

struct uint_opt_t {
	uint32_t val;
	uint32_t min;
	uint32_t max;
	bool found;
};

struct str_opt_t {
	char *val;
	uint32_t min;
	uint32_t max;
	bool found;
};

struct inaddr_opt_t {
	struct in_addr val;
	bool found;
};

struct metadata_t {
	uint8_t xor_byte;
	uint8_t length;
	char marker[MAX_MARKER_LEN];
	uint32_t seq_no_start;
	uint32_t seq_no_end;
} __attribute__((packed));

bool ip_func(char *optarg, const char *what, inaddr_opt_t *opt);
bool uint32_t_func(char *optarg, const char *what, uint_opt_t *opt);
bool uint16_t_func(char *optarg, const char *what, uint_opt_t *opt);
bool str_func(char *optarg, const char *what, str_opt_t *opt);
void cleanup_close(int *fd);
void cleanup_free(char **ptr);
void cleanup_fclose(FILE **ptr);


#endif	/* #ifndef HELPER_H_ */
