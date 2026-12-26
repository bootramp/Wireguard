all: vmlinux
	clang -target bpf -D __TARGET_ARCH_x86 -g -O2 -Wall -c wg-client-send.bpf.c -o wg-client-send.bpf.o
	clang -target bpf -g -O2 -D __TARGET_ARCH_x86 -Wall -c wg-client-receive.bpf.c -o wg-client-receive.bpf.o
	clang -target bpf -g -O2 -D __TARGET_ARCH_x86 -Wall -c wg-server-send.bpf.c -o wg-server-send.bpf.o
	clang -target bpf -g -O2 -D __TARGET_ARCH_x86 -Wall -c wg-server-receive.bpf.c -o wg-server-receive.bpf.o
	gcc map.c -o map -lbpf -lssl -lcrypto

server: vmlinux
	clang -target bpf -g -O2 -D __TARGET_ARCH_x86 -Wall -c wg-server-send.bpf.c -o wg-server-send.bpf.o
	clang -target bpf -g -O2 -D __TARGET_ARCH_x86 -Wall -c wg-server-receive.bpf.c -o wg-server-receive.bpf.o
	gcc map.c -o map -lbpf -lssl -lcrypto

client: vmlinux
	clang -target bpf -D __TARGET_ARCH_x86 -g -O2 -Wall -c wg-client-send.bpf.c -o wg-client-send.bpf.o
	clang -target bpf -g -O2 -D __TARGET_ARCH_x86 -Wall -c wg-client-receive.bpf.c -o wg-client-receive.bpf.o
	gcc map.c -o map -lbpf -lssl -lcrypto

deps:
	sudo apt -y install libbpf-dev bpftool clang gcc libssl-dev

vmlinux:
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h

clear:
	rm -rf wg-client-send.bpf.o wg-client-receive.bpf.o \
	wg-server-send.bpf.o wg-server-receive.bpf.o
