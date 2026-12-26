import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import ssh_bootstrap as b

class BootstrapTests(unittest.TestCase):
    def test_pair_validation_and_nested_groups(self):
        inventory={'server':{'children':['servers']},'servers':{'hosts':['s']},'client':{'hosts':['c']}}
        self.assertEqual([x[1] for x in b.peers(inventory)], ['s','c'])
        inventory['client']['hosts']=['s']
        with self.assertRaises(RuntimeError): b.peers(inventory)

    def test_readonly_does_not_bootstrap(self):
        with patch.object(b, 'choose_key') as key, patch.object(b.subprocess,'call',return_value=0) as call:
            self.assertEqual(b.run('/python',Path('/package'),['--syntax-check']),0)
            key.assert_not_called()
            self.assertIn('--syntax-check',call.call_args.args[0])

    def test_noninteractive_preserves_password_flags(self):
        with patch.object(b.subprocess,'call',return_value=0) as call:
            b.run('/python',Path('/package'),['--non-interactive','-k','-K'])
            self.assertNotIn('--non-interactive',call.call_args.args[0])
            self.assertEqual(call.call_args.args[0][-2:],['-k','-K'])

    def test_key_append_is_idempotent_and_preserves_other_keys(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory=Path(tmp)/'.ssh';directory.mkdir()
            auth=directory/'authorized_keys';auth.write_text('ssh-rsa EXISTING comment\n')
            script=b.install_command('ssh-ed25519 NEWBLOB')
            for _ in range(2): subprocess.run(['sh','-s'],input=script,text=True,env={**os.environ,'HOME':tmp},check=True)
            self.assertEqual(auth.read_text().count('ssh-ed25519 NEWBLOB'),1)
            self.assertIn('ssh-rsa EXISTING comment',auth.read_text())
            self.assertEqual(auth.stat().st_mode & 0o777,0o600)

    def test_create_once_then_reuse_existing_key(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(b.Path,'home',return_value=Path(tmp)), patch('builtins.input',return_value=''):
            key,public=b.choose_key();before=key.read_bytes()
            key2,public2=b.choose_key()
            self.assertEqual(key,key2);self.assertEqual(public,public2);self.assertEqual(before,key.read_bytes())

    def test_password_is_passed_by_fd_not_argv(self):
        secret='test-secret-not-a-real-password'
        account={'user':'root','address':'192.0.2.1','port':22}
        def fake_run(command,**kwargs):
            self.assertNotIn(secret,' '.join(command))
            fd=kwargs['pass_fds'][0]
            self.assertEqual(os.read(fd,2048).decode(),secret+'\n')
            return subprocess.CompletedProcess(command,0,'','')
        with patch.object(b.shutil,'which',return_value='/usr/bin/sshpass'),patch.object(b.subprocess,'run',side_effect=fake_run):
            b.install_key(account,Path('/key'),'ssh-ed25519 BLOB',secret)

    def test_host_key_change_stops_before_copying(self):
        failed=subprocess.CompletedProcess([],255,b'',b'REMOTE HOST IDENTIFICATION HAS CHANGED')
        with patch.object(b.subprocess,'run',return_value=failed),patch.object(b,'install_key') as install:
            with self.assertRaises(RuntimeError):
                b.prepare_account({'user':'root','address':'192.0.2.1','port':22},Path('/key'),'ssh-ed25519 BLOB','pw','')
            install.assert_not_called()

    def test_memory_inventory_keeps_per_host_secrets_literal(self):
        from ansible.parsing.dataloader import DataLoader
        from ansible.inventory.manager import InventoryManager
        from ansible.vars.manager import VariableManager
        accounts={'s':{'user':'alice','sudo_password':'a{{literal}}!','address':'198.51.100.50','port':2222},'c':{'user':'bob','sudo_password':'different'}}
        fd=b.memory_inventory(accounts,Path('/key'))
        try:
            self.assertEqual(os.fstat(fd).st_mode & 0o777,0o600)
            loader=DataLoader();inventory=InventoryManager(loader=loader,sources=[f'/proc/self/fd/{fd}'])
            manager=VariableManager(loader=loader,inventory=inventory)
            for host,expected in accounts.items():
                data=manager.get_vars(host=inventory.get_host(host))
                self.assertEqual(data['ansible_user'],expected['user'])
                self.assertEqual(data['ansible_become_password'],expected['sudo_password'])
                if 'address' in expected:
                    self.assertEqual(data['ansible_host'],expected['address'])
                    self.assertEqual(data['ansible_ssh_host'],expected['address'])
                    self.assertEqual(data['ansible_port'],2222)
        finally: os.close(fd)

    def test_complete_wizard_hands_two_users_to_ansible(self):
        inventory={'server':{'hosts':['s']},'client':{'hosts':['c']},'_meta':{'hostvars':{'s':{'ansible_host':'192.0.2.1'},'c':{'ansible_host':'192.0.2.2'}}}}
        def execute(command,**kwargs):
            self.assertIn('wg_health_enabled=true',command)
            self.assertNotIn('--ask-pass',command)
            self.assertNotIn('--ask-become-pass',command)
            fd=kwargs['pass_fds'][0]
            data=os.pread(fd,10000,0).decode()
            self.assertIn('alice',data);self.assertIn('bob',data)
            self.assertIn('198.51.100.10',data);self.assertIn('198.51.100.20',data)
            self.assertNotIn('192.0.2.1',data)
            self.assertIn('server-sudo',data);self.assertIn('client-sudo',data)
            return 0
        with patch.object(b.sys.stdin,'isatty',return_value=True),patch.object(b,'choose_key',return_value=(Path('/key'),'ssh-ed25519 BLOB')),patch('builtins.input',side_effect=['198.51.100.10','198.51.100.20','yes','alice','bob']),patch.object(b.getpass,'getpass',side_effect=['server-ssh','server-sudo','client-ssh','client-sudo']),patch.object(b,'prepare_account') as prepare,patch.object(b.subprocess,'run',return_value=subprocess.CompletedProcess([],0,json.dumps(inventory),'')),patch.object(b.subprocess,'call',side_effect=execute):
            self.assertEqual(b.run('/python',Path('/package'),['--ask-pass','--ask-become-pass']),0)
            self.assertEqual(prepare.call_count,2)
            self.assertEqual(prepare.call_args_list[0].args[0]['address'],'198.51.100.10')
            self.assertEqual(prepare.call_args_list[1].args[0]['address'],'198.51.100.20')
            self.assertEqual(prepare.call_args_list[0].args[3:5],('server-ssh','server-sudo'))
            self.assertEqual(prepare.call_args_list[1].args[3:5],('client-ssh','client-sudo'))

    def test_address_defaults_do_not_rewrite_inventory(self):
        targets=[('server','s',{'ansible_host':'192.0.2.1'}),('client','c',{'ansible_host':'192.0.2.2'})]
        with patch('builtins.input',side_effect=['198.51.100.8','']):
            selected=b.select_addresses(targets)
        self.assertEqual(selected[0][2]['ansible_host'],'198.51.100.8')
        self.assertEqual(selected[1][2]['ansible_host'],'192.0.2.2')
        self.assertEqual(targets[0][2]['ansible_host'],'192.0.2.1')

    def test_duplicate_targets_rejected_before_ssh(self):
        targets=[('server','s',{}),('client','c',{})]
        with patch('builtins.input',side_effect=['192.0.2.8','192.0.2.8']):
            with self.assertRaises(RuntimeError): b.select_addresses(targets)

    def test_address_validation(self):
        for value in ('192.0.2.1','example.com','wg-1.example.com.'):
            self.assertEqual(b.validate_address(value),value)
        for value in ('','192.0.2.999','-host','https://example.com','host:22','::1','host name','host;id','a..b'):
            with self.subTest(value=value),self.assertRaises(RuntimeError): b.validate_address(value)

    def test_http_monitor_prompt_accepts_yes_and_retries_invalid_answer(self):
        with patch('builtins.input',side_effect=['invalid','yes']):
            self.assertTrue(b.choose_health())

    def test_http_monitor_prompt_defaults_to_disabled(self):
        for answer in ('','no','نه'):
            with self.subTest(answer=answer),patch('builtins.input',return_value=answer):
                self.assertFalse(b.choose_health())
