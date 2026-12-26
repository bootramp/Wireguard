#!/usr/bin/python3
from wg_bpf import load,CONFIG,remote,remote_pair
cfg=load(CONFIG)
print(remote_pair(remote(cfg,'status')))
