#!/bin/bash

# this script is use for client configuration

if [ $# -lt 6 ]; then
    echo "usage: <interface name to attach program> <server's public key> <server's ip> <ip/subnet for wireguard interface> <listen port of wireguard interface> <listen port of server's wireguard interface>"
    exit
fi

if ip link show wg0 &> /dev/null; then
    wg-quick down wg0
fi

apt update
apt -y install wireguard jq

# generate private and public keys
privateKey=$(wg genkey)
echo $privateKey > /etc/wireguard/private.key
chmod go= /etc/wireguard/private.key
echo "########## add a peer with this public key on server ##########" 
echo $privateKey | wg pubkey | tee /etc/wireguard/public.key
echo "###############################################################"

# create interface config file
echo "[Interface]
PrivateKey = $privateKey
Address = $4
ListenPort = $5" > /etc/wireguard/wg0.conf

echo "PostUp = bash /root/wg-bpf/v5/client-postup.sh $1" >> /etc/wireguard/wg0.conf
echo "PostDown = bash /root/wg-bpf/v5/client-postdown.sh $1" >> /etc/wireguard/wg0.conf

echo "
[Peer]
Publickey = $2
AllowedIPs = 0.0.0.0/0
Endpoint = $3:$6" >> /etc/wireguard/wg0.conf

wg-quick up wg0