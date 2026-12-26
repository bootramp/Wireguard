#!/usr/bin/python3
"""Read-only physical route discovery, independent of site addressing."""
import ipaddress,json,subprocess,sys,re
from pathlib import Path
def network(route):
    dst=route.get('dst','default')
    return ipaddress.IPv4Network('0.0.0.0/0' if dst=='default' else dst,strict=False)
def load_owned(path):
    try: return json.loads(Path(path).read_text())
    except (FileNotFoundError,json.JSONDecodeError): return {}
def unmanaged(routes,owned,excluded=()):
    result=[]
    for route in routes:
        if route.get('type','unicast')!='unicast' or route.get('dev') in excluded or not route.get('dev'): continue
        net=network(route); previous=owned.get(str(net.network_address))
        if net.prefixlen==32 and previous and previous.get('dev')==route.get('dev') and previous.get('gateway')==route.get('gateway'):
            continue
        result.append(route)
    return result
def default_route(routes,required=True):
    candidates=[r for r in routes if network(r).prefixlen==0]
    if not candidates:
        if required: raise RuntimeError('No physical IPv4 default route in main')
        return None
    return min(candidates,key=lambda r:r.get('metric',0))
def best_route(address,routes):
    ip=ipaddress.IPv4Address(address)
    candidates=[r for r in routes if ip in network(r)]
    if not candidates: raise RuntimeError('No physical main-table route to '+str(ip))
    return min(candidates,key=lambda r:(-network(r).prefixlen,r.get('metric',0)))
def main():
    role,address=sys.argv[1:3]
    routes=json.loads(subprocess.check_output(['ip','-j','-4','route','show','table','main'],text=True))
    try: excluded=subprocess.check_output(['wg','show','interfaces'],text=True).split()
    except (FileNotFoundError,subprocess.CalledProcessError): excluded=['wg0']
    original_routes=routes
    physical=unmanaged(routes,{},excluded)
    routes=unmanaged(routes,load_owned('/var/lib/wg-bpf/management-routes.json'),excluded)
    selected=best_route(address,routes) if role=='client' else (default_route(routes,required=False) or best_route(address,routes))
    selected=dict(selected)
    occupied=[str(network(r)) for r in original_routes if r.get('dev')!='wg0' and network(r).prefixlen]
    addresses=json.loads(subprocess.check_output(['ip','-j','-4','address','show'],text=True))
    for item in addresses:
        if item.get('ifname')=='wg0': continue
        for address_info in item.get('addr_info',[]):
            if address_info.get('family')=='inet':
                occupied.append(str(ipaddress.IPv4Network(address_info['local']+'/'+str(address_info['prefixlen']),strict=False)))
    selected['wg_physical_networks']=sorted(set(occupied))
    conf=Path('/etc/wireguard/wg0.conf')
    values=re.findall(r'(?m)^Address\s*=\s*(.+)$',conf.read_text()) if conf.exists() else []
    selected['wg_existing_address']=values[0].strip() if len(values)==1 else None
    print(json.dumps(selected))
if __name__=='__main__': main()
