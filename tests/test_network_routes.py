import unittest,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'runtime'))
import network_routes as n
class NetworkDiscoveryTests(unittest.TestCase):
 def test_on_link_management_does_not_hairpin_through_gateway(self):
  routes=[{'dst':'default','gateway':'192.0.2.1','dev':'eth0'},{'dst':'192.0.2.0/24','dev':'eth0','scope':'link'}]
  self.assertNotIn('gateway',n.best_route('192.0.2.20',routes))
 def test_specific_peer_route_selects_correct_uplink(self):
  routes=[{'dst':'default','gateway':'192.0.2.1','dev':'eth0'},{'dst':'203.0.113.0/24','gateway':'198.51.100.1','dev':'eth1'}]
  self.assertEqual(n.best_route('203.0.113.9',routes)['dev'],'eth1')
 def test_owned_host_routes_do_not_hide_changed_physical_route(self):
  routes=[{'dst':'default','gateway':'192.0.2.254','dev':'eth0'},{'dst':'203.0.113.9','gateway':'192.0.2.1','dev':'eth0'}]
  owned={'203.0.113.9':{'dev':'eth0','gateway':'192.0.2.1'}}
  self.assertEqual(n.best_route('203.0.113.9',n.unmanaged(routes,owned))['gateway'],'192.0.2.254')
 def test_external_static_routes_are_preserved_and_wg_defaults_excluded(self):
  routes=[{'dst':'default','dev':'wg0'},{'dst':'default','dev':'eth0','gateway':'192.0.2.1'},{'dst':'203.0.113.9','dev':'eth1','gateway':'198.51.100.1'}]
  selected=n.unmanaged(routes,{},['wg0'])
  self.assertEqual(n.default_route(selected)['dev'],'eth0')
  self.assertEqual(n.best_route('203.0.113.9',selected)['dev'],'eth1')
class LinkOnlyTests(unittest.TestCase):
 def test_link_only_peer_does_not_require_an_invented_gateway(self):
  routes=[{'dst':'192.0.2.0/24','dev':'eth0','scope':'link'}]
  self.assertIsNone(n.default_route(routes,required=False))
  self.assertEqual(n.best_route('192.0.2.20',routes)['dev'],'eth0')
 def test_unreachable_peer_fails_without_guessing_a_route(self):
  with self.assertRaises(RuntimeError): n.best_route('203.0.113.9',[{'dst':'192.0.2.0/24','dev':'eth0'}])
if __name__=='__main__': unittest.main(verbosity=2)
