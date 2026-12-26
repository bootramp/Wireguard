#!/bin/bash

# This script is use for server configuration

if [ $# -lt 3 ]; then
    echo "usage: <interface name to attach programs> <ip/subnet for this wireguard interface> <listen port of wireguard interface>"
    exit
fi

if ip link show wg0 &> /dev/null; then
    wg-quick down wg0
fi

apt update
apt -y install wireguard jq # we need jq to in postdown script to delete nft rules

privateKey=$(wg genkey)
echo privateKey > /etc/wireguard/private.key    # generate private key
chmod go= /etc/wireguard    # security purpose
echo "########## use this public key in your client script ##########"
echo $privateKey | wg pubkey | tee /etc/wireguard/public.key    # generate public key
echo "###############################################################"

# create interface config file
echo "[Interface]
PrivateKey = $privateKey
Address = $2
ListenPort = $3" > /etc/wireguard/wg0.conf

echo "PostUp = bash /root/wg-bpf/v5/server-postup.sh $1" >> /etc/wireguard/wg0.conf
echo "PostDown = bash /root/wg-bpf/v5/server-postdown.sh $1" >> /etc/wireguard/wg0.conf

wg-quick up wg0