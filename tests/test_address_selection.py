import importlib.util,unittest
from pathlib import Path
p=Path(__file__).resolve().parents[1]/'tools/select_network.py'
spec=importlib.util.spec_from_file_location('subnet_allocator',p)
m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
class AddressAllocationTests(unittest.TestCase):
 def test_preserves_existing_nonconflicting_pair(self):
  d={'occupied':['192.0.2.0/24'],'existing_server':'10.0.0.1/24','existing_client':'10.0.0.2/24'}
  self.assertEqual(m.select(d)['mode'],'preserved')
 def test_avoids_overlapping_private_networks_without_site_assumptions(self):
  d={'occupied':['10.0.0.0/8','172.16.0.0/12','192.168.0.0/16'],'seed':'pair'}
  a=m.select(d); self.assertTrue(a['server'].startswith('100.'))
 def test_selection_is_deterministic_for_an_unchanged_pair(self):
  d={'occupied':['192.0.2.0/24'],'seed':'pair'}
  self.assertEqual(m.select(d),m.select(d))
 def test_explicit_collision_is_rejected(self):
  with self.assertRaises(ValueError): m.select({'occupied':['10.0.0.0/24'],'server':'10.0.0.1/24','client':'10.0.0.2/24'})
 def test_existing_conflicting_addresses_are_not_reused(self):
  a=m.select({'occupied':['10.0.0.0/24'],'existing_server':'10.0.0.1/24','existing_client':'10.0.0.2/24'})
  self.assertEqual(a['mode'],'automatic')
 def test_explicit_pair_is_respected(self):
  a=m.select({'occupied':['192.0.2.0/24'],'server':'10.10.10.1/30','client':'10.10.10.2/30'})
  self.assertEqual(a['server'],'10.10.10.1/30'); self.assertEqual(a['mode'],'explicit')
if __name__=='__main__': unittest.main(verbosity=2)
