# wg cloudflare
mkdir /root/wgcf
cd /root/wgcf
wget https://github.com/ViRb3/wgcf/releases/download/v2.2.26/wgcf_2.2.26_linux_amd64 -O wgcf
chmod 0744 ./wgcf
./wgcf register
./wgcf generate
mv wgcf-profile.conf wgcf.conf
sed -i '/MTU = 1280/a Table = 51821' wgcf.conf
sed '/^DNS/d' -i wgcf.conf
cp wgcf.conf /etc/wireguard
wg-quick up wgcf

# xray
bash -c "$(curl -L https://github.com/XTLS/Xray-install/raw/main/install-release.sh)" @ install
mv config.json /usr/local/etc/xray/config.json
systemctl restart xray
systemctl enable xray

# accept forward chain for tun2socks traffic
nft add table ip filter
nft add chain ip filter forward { type filter hook forward priority 0 \; policy accept \; }

# tun2socks
cd /root
wget https://github.com/xjasonlyu/tun2socks/releases/download/v2.5.2/tun2socks-linux-amd64-v3.zip
unzip tun2socks-linux-amd64-v3.zip
mv tun2socks-linux-amd64-v3 tun2socks
ip tuntap add mode tun dev tun0
ip addr add 198.18.0.1/32 dev tun0
ip link set dev tun0 up
ip rule add from $FIREWALL_IP table 666
ip r add default via 198.18.0.1 dev tun0 table 666
./tun2socks -device tun0 -proxy socks5://127.0.0.1:10808 -interface ens224 # this could be input args