# run this script on the client that you changed its peer's ip

if [ $# -lt 4 ]; then
    echo "usage: <wireguard interface name> <peer's old ip> <peer's new ip> <peer's new listen port>"
    exit
fi

sed -i "s/^Endpoint\s*=\s*$2.*/Endpoint = $3:$4/" /etc/wireguard/$1.conf
wg-quick down $1
wg-quick up $1