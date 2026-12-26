sysctl net.ipv4.ip_forward=1

nft add table ip nat 
nft add chain ip nat POSTROUTING '{type nat hook postrouting priority srcnat; policy accept;}' 
nft add rule ip nat POSTROUTING oifname $1 counter masquerade

tc qdisc add dev $1 clsact 
tc filter add dev $1 ingress bpf da obj /root/wg-bpf/v5/wg-server-receive.bpf.o sec classifier
tc filter add dev $1 egress bpf da obj /root/wg-bpf/v5/wg-server-send.bpf.o sec classifier

/root/wg-bpf/v5/map &
MAP_PID=$!
echo $MAP_PID > /root/wg-bpf/v5/map.pid