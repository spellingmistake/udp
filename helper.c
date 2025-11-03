#include "helper.h"

#include <errno.h>
#include <stdbool.h>
#include <string.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

bool ip_func(char *optarg, const char *what, inaddr_opt_t *opt)
{
	bool ret = true;

	if (optarg)
	{
		if (inet_pton(AF_INET, optarg, &opt->val))
		{
			opt->found = true;
		}
		else
		{
			fprintf(stdout, "'%s' conversion failure: %s\n", optarg,
					strerror(errno));
		}
	}
	else
	{
		ret = false;
	}

	return ret;
}

bool uint32_t_func(char *optarg, const char *what, uint_opt_t *opt)
{
	uint32_t val;
	bool ret = true;

	if (optarg)
	{
		val = (uint32_t)strtoul(optarg, NULL, 0);

		if (opt->min > val || opt->max < val)
		{
			fprintf(stdout, "'%s' value %u out of range [%u:%u]\n", what, val,
					opt->min, opt->max);
			ret = false;
		}
		else
		{
			opt->val = val;
			opt->found = true;
		}
	}
	else
	{
		ret = false;
	}


	return ret;
}

bool uint16_t_func(char *optarg, const char *what, uint_opt_t *opt)
{
	uint16_t val;
	bool ret = true;

	if (optarg)
	{
		val = (uint16_t)strtoul(optarg, NULL, 0);

		if (opt->min > val || opt->max < val)
		{
			fprintf(stdout, "'%s' value %hu out of range [%u:%u]\n", what, val,
					opt->min, opt->max);
			ret = false;
		}
		else
		{
			opt->val = val;
			opt->found = true;
		}
	}
	else
	{
		ret = false;
	}


	return ret;
}

bool str_func(char *optarg, const char *what, str_opt_t *opt)
{
	bool ret = true;

	if (optarg)
	{
		size_t len;

		len = strlen(optarg);

		if (opt->min > len || opt->max < len)
		{
			fprintf(stdout, "'%s' value '%s' length out of range [%u:%u]\n",
					what, optarg, opt->min, opt->max);
			ret = false;
		}
		else
		{
			opt->val = optarg;
			opt->found = true;
		}
	}
	else
	{
		ret = false;
	}


	return ret;
}

void cleanup_close(int *fd)
{
	if (*fd > -1)
	{
		close(*fd);
		*fd = -1;
	}
}

void cleanup_free(char **ptr)
{
	if (*ptr)
	{
		free(*ptr);
	}
}

void cleanup_fclose(FILE **ptr)
{
	if (*ptr)
	{
		fclose(*ptr);
	}
}
