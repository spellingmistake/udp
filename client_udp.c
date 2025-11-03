#define _GNU_SOURCE

#include "helper.h"

#include <time.h>
#include <errno.h>
#include <stdio.h>
#include <limits.h>
#include <signal.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <stdbool.h>
#include <linux/ip.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/random.h>
#include <sys/socket.h>

#define PORT 4500
#define START_SEQNO 1
#define NUM_FRAGS 23

typedef struct options_t options_t;

static struct options_t {
	uint_opt_t fragment_size;	/* bytes */
	uint_opt_t start_seq_no;
	uint_opt_t spi;
	str_opt_t marker;
	uint_opt_t num_frags;
	uint8_t block_size;			/* bytes */
	uint8_t iv_len;				/* bytes */
	uint8_t icv_len;			/* bytes */
	inaddr_opt_t saddr;
	uint_opt_t sport;
	inaddr_opt_t daddr;
	uint_opt_t dport;
} default_options = {
	.fragment_size = {
		.val = DFLT_FRAG_SIZE,
		.min = MIN_FRAG_SIZE,
		.max = MAX_FRAG_SIZE,
	},
	.start_seq_no = {
		.min = 1,
		.max = 0xFFFFFF00,
		.val = 1,
	},
	.spi = {
		.min = 1,
		.max = 0xFF,
		.val = SPI,
	},
	.marker = {
		.min = MIN_MARKER_LEN,
		.max = MAX_MARKER_LEN,
	},
	.num_frags = {
		.min = 10,
		.max = 254,
		.val = NUM_FRAGS,
	},
	.block_size = 16,
	.iv_len = IV_LEN,
	.icv_len = ICV_LEN,
	.sport = {
		.min = START_SEQNO,
		.max = UINT16_MAX,
		.val = PORT,
	},
	.dport = {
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
	fprintf(stdout, "%1$s\n"
			" -a <source address>\n"
			" -b <destination address>\n"
			" -m <marker>\n"
			" [-n <number fragments> (%6$u)]\n"
			" [-i <SPI> (%5$u]\n"
			" [-f <fragment size> (%4$u]\n"
			" [-p source port (%2$hu)]\n"
			" [-q destination port (%2$hu)]\n"
			" [-s start SPI (%3$hu)]\n"
			" [-h]\n",
			program_invocation_short_name, (uint16_t)PORT,
			(uint16_t)START_SEQNO, DFLT_FRAG_SIZE, SPI, NUM_FRAGS);

	_exit(error ? -1 : 0);
}

static bool parse_opts(int argc, char *argv[], options_t *options)
{
    int opt;
	bool ret = true;

    while (ret && (opt = getopt(argc, argv, "a:b:f:hi:m:n:p:q:s:")) != -1)
	{
        switch (opt)
		{
            case 'a':
				ret = ip_func(optarg, "source IP", &options->saddr);
                break;
            case 'b':
				ret = ip_func(optarg, "destination IP", &options->daddr);
                break;
            case 'f':
				ret = uint32_t_func(optarg, "fragment size",
						&options->fragment_size);
                break;
            case 'i':
				ret = uint32_t_func(optarg, "SPI", &options->spi);
                break;
            case 'm':
				ret = str_func(optarg, "marker", &options->marker);
                break;
            case 'n':
				ret = uint32_t_func(optarg, "fragment number", &options->num_frags);
                break;
            case 'p':
				ret = uint16_t_func(optarg, "source port", &options->sport);
				break;
            case 'q':
				ret = uint16_t_func(optarg, "destination port",
						&options->dport);
				break;
            case 's':
				ret = uint32_t_func(optarg, "start seqno",
						&options->start_seq_no);
                break;
			case 'h':
				ret = false;
            default:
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

		if (ret && (!options->marker.val || !options->saddr.found ||
					!options->daddr.found))
		{
			fprintf(stdout, "mandatory arguments missing\n");
			usage(true);
		}
	}

    return ret;
}

static void fill_addr(uint16_t port, void *addr, struct sockaddr *dst)
{
	*(struct sockaddr_in *)dst = (struct sockaddr_in) {
		.sin_family = AF_INET,
		.sin_port = htons(port),
		.sin_addr = *(struct in_addr *)addr,
	};
}

static void fill_msghdr(struct msghdr *msg, struct sockaddr *src,
		struct sockaddr *dst, struct iovec *iov, size_t iovlen, char *ctrl_buf,
		size_t ctrl_buf_len)
{
	*msg = (struct msghdr) {
		.msg_name = (struct sockaddr *)dst,
		.msg_namelen = sizeof(struct sockaddr_in),
		.msg_iov = iov,
		.msg_iovlen = iovlen,
		.msg_flags = 0,
		.msg_control = ctrl_buf,
		.msg_controllen = ctrl_buf_len,
	};

	{
		struct cmsghdr *cmsg;
		struct in_pktinfo *pktinfo;

		memset(ctrl_buf, 0, ctrl_buf_len);
		cmsg = CMSG_FIRSTHDR(msg);
		*cmsg = (struct cmsghdr) {
			.cmsg_level = SOL_IP,
			.cmsg_type = IP_PKTINFO,
			.cmsg_len = CMSG_LEN(sizeof(*pktinfo)),
		};

		pktinfo = (struct in_pktinfo *)CMSG_DATA(cmsg);
		*pktinfo = (struct in_pktinfo) { };
		memcpy(&pktinfo->ipi_spec_dst, &(((struct sockaddr_in *)src)->sin_addr),
				sizeof(struct in_addr));
	}
}

static void print_option_summary(options_t *options)
{
	char buf[INET_ADDRSTRLEN] = { 0 };

	fprintf(stdout, "fragment size:     %u bytes\n",
			options->fragment_size.val);
	fprintf(stdout, "start seqno:       %u\n", options->start_seq_no.val);
	fprintf(stdout, "SPI:               %u\n", options->spi.val);
	fprintf(stdout, "marker:            '%s'\n", options->marker.val);
	fprintf(stdout, "cipher block size: %u bytes\n", options->block_size);
	fprintf(stdout, "IV length:         %u bytes\n", options->iv_len);
	fprintf(stdout, "ICV length:        %u bytes\n", options->icv_len);
	fprintf(stdout, "source IP:         %s\n", inet_ntop(AF_INET, &options->saddr,
				buf, sizeof(buf)));
	fprintf(stdout, "source port:       %hu\n", (uint16_t)options->sport.val);
	fprintf(stdout, "destination IP:    %s\n", inet_ntop(AF_INET, &options->daddr,
				buf, sizeof(buf)));
	fprintf(stdout, "destination port:  %hu\n", (uint16_t)options->dport.val);
}

static ssize_t send_packets(options_t *options, int fd, struct msghdr msg,
		char *buf, size_t buflen)
{
	metadata_t *meta;
	uint8_t *ptr, count;
	struct ip_esp_hdr *esp;
	ssize_t bytes_sent = -1;

	esp = (struct ip_esp_hdr *)buf;
	meta = (metadata_t *)esp->enc_data;

	for (size_t i = 0; i < options->num_frags.val; ++i)
	{
		size_t bytes, n;

		bytes = 0;

		do
		{
			n = getrandom(&buf[bytes], buflen - bytes, GRND_NONBLOCK);

			if (0 < n)
			{
				bytes += (size_t)n;
			}
			else
			{	/* ignore not enough random */
				break;
			}
		}
		while (bytes < buflen);

		*esp = (struct ip_esp_hdr) {
			.spi = htonl(options->spi.val),
			.seq_no = htonl(options->start_seq_no.val + i),
		};

		meta->length = (uint8_t)strlen(options->marker.val);
		meta->seq_no_start = htonl(options->start_seq_no.val);
		meta->seq_no_end = htonl(options->start_seq_no.val +
				options->num_frags.val - 1);

		memcpy(meta->marker, options->marker.val,
				MIN(sizeof(meta->marker), strlen(options->marker.val)));

		ptr = (uint8_t *)&meta->marker;
		count = sizeof(*meta) - offsetof(metadata_t, marker);

		for (uint8_t j = 0; j < count; ++j)
		{
			ptr[j] ^= meta->xor_byte;
		}

		bytes_sent = sendmsg(fd, &msg, 0);
		if (-1 == bytes_sent)
		{
			perror("sendmsg()");
			break;
		}
	}

	return bytes_sent;
}

static int bind_socket(options_t *options, struct sockaddr_in *src)
{
	int fd;

	fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (0 > fd)
	{
		fprintf(stdout, "socket(2) failed: %s\n", strerror(errno));
		return -1;
	}

	*src = (struct sockaddr_in) {
		.sin_family = AF_INET,
		.sin_port = htons(options->sport.val),
	};

	if (bind(fd, (struct sockaddr *)src, sizeof(*src)))
	{
		fprintf(stdout, "bind(2) failed: %s\n", strerror(errno));
		close(fd);
		fd = -1;
	}

	return fd;
}

int main(int argc, char *argv[])
{
	char buf[1400] = { 0 };
	struct iovec iov;
	struct msghdr msg;
	size_t ctrl_buf_len;
	struct sockaddr_in src, dst;
	options_t options = default_options;
	int fd CLEANUP(cleanup_close) = -1;
	char *ctrl_buf CLEANUP(cleanup_free) = NULL;

	setvbuf(stdout, NULL, _IOLBF, 0);

	if (!parse_opts(argc, argv, &options))
	{
		return -1;
	}

	print_option_summary(&options);
	fd = bind_socket(&options, &src);

	fd_ptr = &fd;
	signal(SIGTERM, handler);
	signal(SIGINT, handler);

	ctrl_buf_len = CMSG_SPACE(sizeof(struct in_pktinfo));
	ctrl_buf = calloc(1, ctrl_buf_len);
	iov.iov_base = buf;
	iov.iov_len = options.fragment_size.val;

	src.sin_addr = options.saddr.val;
	fill_addr(options.dport.val, &options.daddr.val, (struct sockaddr *)&dst);

	fill_msghdr(&msg, (struct sockaddr *)&src, (struct sockaddr *)&dst, &iov, 1,
			ctrl_buf, ctrl_buf_len);

	send_packets(&options, fd, msg, buf, sizeof(buf));

	return 0;
}
