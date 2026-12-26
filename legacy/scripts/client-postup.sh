sysctl net.ipv4.ip_forward=1

gateway=$(ip r | grep "^default" | head -n 1 | awk '{print $3}')
ip route add 192.168.0.0/16 via $gateway dev $1 table 51820
ip route add 172.16.0.0/12 via $gateway dev $1 table 51820

nft add table ip nat 
nft add chain ip nat POSTROUTING '{type nat hook postrouting priority srcnat; policy accept;}' 
nft add rule ip nat POSTROUTING oifname wg0 masquerade

tc qdisc add dev $1 clsact
tc filter add dev $1 ingress bpf da obj /root/wg-bpf/v5/wg-client-receive.bpf.o sec classifier
tc filter add dev $1 egress bpf da obj /root/wg-bpf/v5/wg-client-send.bpf.o sec classifier

/root/wg-bpf/v5/map &
MAP_PID=$!
echo $MAP_PID > /root/wg-bpf/v5/map.pid