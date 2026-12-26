#!/bin/bash

# use this script to make client's configurations persistent 
# add this script in crontab to run on reboot

cp /usr/bin/wg-quick /usr/sbin/
/usr/sbin/wg-quick up wg0