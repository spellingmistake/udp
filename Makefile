TARGETS := client_udp server_udp
all: $(TARGETS)

CFLAGS := -O0 -ggdb3
#CFLAGS := -O2
CC := gcc

client_udp: client_udp.c helper.o
	$(CC) $(CFLAGS) -Wall -Werror $^ -o $@

server_udp: server_udp.c helper.o
	$(CC) $(CFLAGS) -Wall -Werror $^ -o $@

helper.o: helper.c
	$(CC) $(CFLAGS) -c $< -o $@

clean:
	@rm -rf $(TARGETS) helper.o
