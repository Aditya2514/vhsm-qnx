# vHSM for QNX codelab: a minimal devcrypto plugin + client.
# Run from bash with the SDP environment sourced:
#   bash -c 'source ~/qnx800/qnxsdp-env.sh && make'
CC     = qcc -Vgcc_ntox86_64
CFLAGS = -Wall -Wextra -O2 -g -I../..

all: mini-plugin.so cbc-client

# The plugin: our code + the virtio-crypto driver library, as a shared object devcrypto loads
mini-plugin.so: mini-plugin.c ../../vcrypto.c ../../vcrypto.h
	$(CC) $(CFLAGS) -shared -fPIC -o $@ mini-plugin.c ../../vcrypto.c -lpci

# The client: only the standard cryptodev API (libdevcr-ioctl forwards the ioctls to devcrypto)
cbc-client: cbc-client.c
	$(CC) $(CFLAGS) -o $@ $< -ldevcr-ioctl

clean:
	rm -f mini-plugin.so cbc-client

.PHONY: all clean
