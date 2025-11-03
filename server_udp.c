#define _GNU_SOURCE

#include "helper.h"

#include <time.h>
#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <signal.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <stdbool.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <linux/ip.h>
#include <arpa/inet.h>
#include <linux/udp.h>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>

#define PORT 4500

typedef struct options_t options_t;

static struct options_t {
	inaddr_opt_t saddr;
	uint_opt_t port;
	char *outfile;
} default_options = {
	.saddr = { },
	.port = {
		.min = 1,
		.max = UINT16_MAX,
		.val = PORT,
	},
};

static int *fd_ptr = NULL;

static void handler(int signal)
{
	if (fd_ptr && 0 <= *fd_ptr)
	{
		close(*fd_ptr);
	}
	_exit(0);
}

static void usage(bool error)
{

	fprintf(stdout, "%s [-o <file][-a <address> (0.0.0.0)] [-p <port> (%hu)][-h]\n\n"
			"open server on <port> of <address>\n"
			"-h print this help\n",
			program_invocation_short_name, (uint16_t)PORT);

	_exit(error ? -1 : 0);
}

static bool parse_opts(int argc, char *argv[], options_t *options)
{
    int opt;
	bool ret = true;

    while (ret && (opt = getopt(argc, argv, "a:ho:p:")) != -1)
	{
        switch (opt)
		{
            case 'a':
				ret = ip_func(optarg, "listening IP", &options->saddr);
                break;
            case 'o':
				options->outfile = optarg;
				break;
            case 'p':
				ret = uint16_t_func(optarg, "listening port", &options->port);
                break;
            default:
                ret = true;
            case 'h':
				usage(ret);
				break;
        }
    }

	if (ret)
	{
		for (int i = optind; i < argc; i++)
		{
			fprintf(stdout, "non-option argument: %s\n", argv[i]);
			ret = false;
		}
	}

    return ret;
}

static void print_option_summary(options_t *options, FILE *out)
{
	char buf[INET_ADDRSTRLEN] = { 0 };

	if (stdout != out)
	{
		fprintf(out, RESULT_STR);
	}
	fprintf(out, "listening IP:      %s\n", inet_ntop(AF_INET, &options->saddr,
				buf, sizeof(buf)));
	fprintf(out, "listening port:    %hu\n", (uint16_t)options->port.val);
	/* output file is not disclosed to hide dir structure */
	/*fprintf(out, "outfile:           %s\n", options->outfile ?: "<stdout>");*/
}

static int bind_socket(options_t *options)
{
	int fd;
	struct sockaddr_in src;

	src = (struct sockaddr_in) {
		.sin_family = AF_INET,
		.sin_port = htons(options->port.val),
		src.sin_addr = options->saddr.val,
	};

	fd = socket(src.sin_family, SOCK_DGRAM, 0);
	if (0 > fd)
	{
		fprintf(stdout, "socket(2) failed: %s\n", strerror(errno));
		return -1;
	}

	if (0 > bind(fd, (struct sockaddr *)&src, sizeof(src)))
	{
		fprintf(stdout, "bind(2) failed: %s\n", strerror(errno));
		close(fd);
		return -1;
	}

	return fd;
}

static void get_time(char *buf, size_t len)
{
    struct tm *t;
    struct timeval tv;

    gettimeofday(&tv, NULL);
	t = localtime(&tv.tv_sec);

    snprintf(buf, len, "%04d-%02d-%02d %02d:%02d:%02d.%03ld", t->tm_year + 1900,
			t->tm_mon + 1, t->tm_mday, t->tm_hour, t->tm_min, t->tm_sec,
			tv.tv_usec);
}

static void log_packet_data(char *buf, size_t bytes_received,
		struct sockaddr_in *src, FILE *out)
{
	char ip_buf[INET6_ADDRSTRLEN], date_buf[128];
	metadata_t *meta;
	size_t min_length;
	struct ip_esp_hdr *esp;
	uint8_t *ptr, count, length;

	min_length = sizeof(*esp) + sizeof(*meta);
	get_time(date_buf, sizeof(date_buf));

	if (bytes_received >= min_length)
	{
		esp = (struct ip_esp_hdr *)buf;
		meta = (metadata_t *)esp->enc_data;
		length = meta->length;

		ptr = (uint8_t *)&meta->marker;
		count = sizeof(*meta) - offsetof(metadata_t, marker);

		if ((size_t)meta->length > sizeof(meta->marker))
		{
			length = 0;
		}
		else
		{
			for (uint8_t j = 0; j < count; ++j)
			{
				ptr[j] ^= meta->xor_byte;

				if (j < meta->length && !isprint(ptr[j]))
				{
					length = 0;
					break;
				}
			}
		}

		fprintf(out, "%1$s: %2$zd bytes from %3$s:%4$hu%5$s%7$.*6$s%8$s"
				", %12$s%10$.x, seqno %9$u%11$s", date_buf, bytes_received,
				inet_ntop(src->sin_family, &src->sin_addr, ip_buf, sizeof(ip_buf)),
				ntohs(src->sin_port), length ? " (from " : "", length,
				meta->marker, length ? ")" : "", ntohl(esp->seq_no),
				ntohl(esp->spi), length ? "" : "\n",
				esp->spi ? "SPI 0x" : "<non-ESP>");

		if (length)
		{
			fprintf(out, " of [%u:%u]\n", ntohl(meta->seq_no_start),
					ntohl(meta->seq_no_end));
		}
	}
	else
	{
		fprintf(out, "%s: truncated packet from %s:%hu (%zd bytes)\n",
				date_buf, inet_ntop(src->sin_family, &src->sin_addr, ip_buf,
					sizeof(ip_buf)), ntohs(src->sin_port), bytes_received);
	}
	fflush(out);
}

static void receive_data(int fd, FILE *out)
{
	char buf[20000];
	struct iovec iov;
	struct msghdr msg;
	struct sockaddr_in src;
	ssize_t bytes_received;

	msg = (struct msghdr) {
		.msg_name = &src,
		.msg_namelen = sizeof(src),
		.msg_iov = &iov,
		.msg_iovlen = 1,
	};

	iov = (struct iovec) {
		.iov_base = buf,
		.iov_len = sizeof(buf),
	};

	do
	{
		bytes_received = recvmsg(fd, &msg, 0);

		if (0 < bytes_received)
		{
			log_packet_data(buf, bytes_received, &src, out);
		}
	}
	while (0 < bytes_received);
}

int main(int argc, char *argv[])
{
	fd_set rdfs;
	int fd CLEANUP(cleanup_close) = -1;
	options_t options = default_options;
	FILE *ptr CLEANUP(cleanup_fclose) = NULL, *out = stdout;

	if (!parse_opts(argc, argv, &options))
	{
		return -1;
	}

	if (options.outfile)
	{
		ptr = fopen(options.outfile, "w+");

		if (ptr)
		{	/* return values are deliberately ignored */
			struct stat st;
			fstat(fileno(ptr), &st);
			fchmod(fileno(ptr), st.st_mode | S_IROTH);
			out = ptr;
		}
	}

	setvbuf(out, NULL, _IOLBF, 0);

	print_option_summary(&options, out);
	fd = bind_socket(&options);

	fd_ptr = &fd;
	signal(SIGTERM, handler);
	signal(SIGINT, handler);

	do
	{
		int x;

		FD_ZERO(&rdfs);
		FD_SET(fd, &rdfs);

		x = select(fd + 1, &rdfs, NULL, NULL, NULL);
		if (-1 == x)
		{
			fprintf(stdout, "select(2) failed: %s\n", strerror(errno));
			return 0;
		}

		if (FD_ISSET(fd, &rdfs))
		{
			receive_data(fd, out);
		}
	}
	while (1);

	return 0;
}
