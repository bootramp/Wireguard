import importlib.util,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def module(name,file):
 spec=importlib.util.spec_from_file_location(name,ROOT/'tools'/file)
 result=importlib.util.module_from_spec(spec); spec.loader.exec_module(result); return result
launcher=module('controller_launcher','run_ansible.py')
builder=module('release_builder','build_release.py')
class ControllerTests(unittest.TestCase):
 def test_selects_supported_ansible_for_controller_python(self):
  for py,core in [((3,11),(2,19)),((3,12),(2,20)),((3,13),(2,20)),((3,14),(2,20))]:
   self.assertEqual(launcher.branch(py),core)
 def test_rejects_unsupported_controller_python(self):
  for py in ((3,10),(3,15),(2,7)):
   with self.assertRaises(RuntimeError): launcher.branch(py)
 def test_release_excludes_controller_environment_and_old_inventory(self):
  for p in ('.venv/bin/python','.venv.stale-123/secret','runtime/__pycache__/cached.pyc','.git/config','ansible/inventory.before-live-123','install.log'):
   self.assertFalse(builder.included(p),p)
  for p in ('runtime/wg_bpf.py','ansible/inventory','requirements-controller.txt','Readme.md'):
   self.assertTrue(builder.included(p),p)
if __name__=='__main__': unittest.main(verbosity=2)
