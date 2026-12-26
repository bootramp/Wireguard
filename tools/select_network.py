#!/usr/bin/python3
"""Choose collision-free pair addresses; retain a verified existing pair."""
import hashlib,ipaddress,json,sys
def interface(value):
    return ipaddress.IPv4Interface(value)
def safe_pair(server,client,occupied):
    try: s,c=interface(server),interface(client)
    except ValueError: return False
    if s.ip==c.ip: return False
    for a in (s,c):
        if a.ip.is_multicast or a.ip.is_unspecified or a.ip.is_loopback: return False
        if a.network.prefixlen<31 and a.ip in (a.network.network_address,a.network.broadcast_address): return False
        if any(a.network.overlaps(n) for n in occupied): return False
    return True
def select(data):
    occupied=[ipaddress.IPv4Network(n,strict=False) for n in data['occupied'] if ipaddress.IPv4Network(n,strict=False).prefixlen]
    sr=data.get('server','auto'); cr=data.get('client','auto')
    if sr!='auto' and cr!='auto':
        if not safe_pair(sr,cr,occupied): raise ValueError('Explicit WG addresses collide with existing physical routing or are invalid')
        return {'server':str(interface(sr)),'client':str(interface(cr)),'mode':'explicit'}
    if sr!='auto' or cr!='auto':
        fixed=interface(sr if sr!='auto' else cr)
        other=next((ip for ip in fixed.network.hosts() if ip!=fixed.ip),None)
        if other is None: raise ValueError('Specify both addresses for /32 interfaces')
        candidate=str(other)+'/'+str(fixed.network.prefixlen)
        s,c=(sr,candidate) if sr!='auto' else (candidate,cr)
        if not safe_pair(s,c,occupied): raise ValueError('Requested WG network collides with physical routing')
        return {'server':str(interface(s)),'client':str(interface(c)),'mode':'explicit'}
    old_s=data.get('existing_server'); old_c=data.get('existing_client')
    if old_s and old_c and safe_pair(old_s,old_c,occupied):
        return {'server':str(interface(old_s)),'client':str(interface(old_c)),'mode':'preserved'}
    seed=int.from_bytes(hashlib.sha256(data.get('seed','wg-bpf').encode()).digest()[:8],'big')
    for text in ('10.240.0.0/12','172.16.0.0/12','192.168.0.0/16','100.64.0.0/10','198.18.0.0/15'):
        pool=ipaddress.IPv4Network(text)
        if any(pool.subnet_of(n) for n in occupied): continue
        count=pool.num_addresses//4
        for offset in range(min(count,2048)):
            network=ipaddress.IPv4Network((int(pool.network_address)+((seed+offset)%count)*4,30))
            if any(network.overlaps(n) for n in occupied): continue
            s=str(network.network_address+1)+'/30'; c=str(network.network_address+2)+'/30'
            return {'server':s,'client':c,'mode':'automatic'}
    raise ValueError('No free tunnel subnet found; specify wg_server_cidr and wg_client_cidr')
if __name__=='__main__': print(json.dumps(select(json.load(sys.stdin))))
