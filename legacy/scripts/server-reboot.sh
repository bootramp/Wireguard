#!/bin/bash

# use this script to make server's configurations persistent
# add this script in crontab to run on reboot

/usr/sbin/nft -f /etc/nftables.conf  # reset portknock rules

cp /usr/bin/wg-quick /usr/sbin/
/usr/sbin/wg-quick up wg0