#!/usr/bin/env python3
"""Offline tests; fake audit commands, no scanner installation or SSH connections."""
import os, pathlib, subprocess, tempfile, unittest, zipfile, csv, re, shutil, stat
ROOT=pathlib.Path(__file__).resolve().parents[1]
SCRIPT=ROOT/'audit.sh'
class AuditTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.dir=pathlib.Path(self.tmp.name); self.bin=self.dir/'bin'; self.bin.mkdir(); self.out=self.dir/'reports with spaces'; self.log=self.dir/'calls'
        self.env=dict(os.environ, PATH=str(self.bin), HOME=str(self.dir), MOCK_LOG=str(self.log), SUDO_UID='', SUDO_GID='')
        # Allow only known benign utilities; never fall through to installed scanners.
        for name in 'bash sh timeout date mkdir mktemp cat uname uptime df free ls head readlink grep awk zip python3 mv rmdir rm sleep chown'.split():
            exe=shutil.which(name)
            if exe: (self.bin/name).symlink_to(exe)
        # Stub external inspection tools and scanners; leave core archive/timeout utilities real.
        for name in 'ps ss ip find systemctl journalctl last lastb sshd nft iptables-save ip6tables-save ufw firewall-cmd findmnt docker pihole apt apt-cache dpkg-query dpkg clamscan rkhunter chkrootkit lynis apt-get freshclam nethogs tcpdump crontab getent ssh-keygen visudo'.split():
            self.mock(name,'printf "mock %s\\n" "$0"; exit 0')
        self.mock('ssh','cat >/dev/null; printf "ROUTER_AUDIT_END\\n"')
    def mock(self,name,body):
        p=self.bin/name;p.write_text('#!/bin/sh\nprintf "%s %s\\n" "${0##*/}" "$*" >> "$MOCK_LOG"\n'+body+'\n');p.chmod(0o755)
    def invoke(self,*args,menu=None):
        return subprocess.run(['bash',str(SCRIPT),'--output',str(self.out),*args],input=menu or '',text=True,capture_output=True,env=self.env,timeout=30)
    def report(self):
        dirs=sorted(p for p in self.out.iterdir() if p.is_dir());self.assertTrue(dirs);return dirs[-1]
    def rows(self,p=None):
        with (p or self.report()).joinpath('status.tsv').open() as f: return list(csv.DictReader(f,delimiter='\t'))
    def states(self,p=None): return {r['check']:r['status'] for r in self.rows(p)}
    def test_syntax(self): self.assertEqual(subprocess.run(['bash','-n',SCRIPT]).returncode,0)
    def test_help(self): self.assertEqual(self.invoke('--help').returncode,0); self.assertFalse(self.out.exists())
    def test_bad_args(self):
        for args in [('--bad',),('--router',),('--timeout','0'),('--timeout','abc'),('--output','')]:
            with self.subTest(args=args): self.assertEqual(self.invoke(*args).returncode,2)
    def test_empty_exit_zip(self):
        self.assertEqual(self.invoke(menu='0\n').returncode,0);p=self.report()
        with zipfile.ZipFile(str(p)+'.zip') as z: self.assertIsNone(z.testzip());self.assertEqual(set(z.namelist()),{'status.tsv','manifest.txt','review.txt'})
    def test_eof(self): self.assertEqual(self.invoke().returncode,0); self.assertTrue(pathlib.Path(str(self.report())+'.zip').exists())
    def test_quick(self):
        self.assertEqual(self.invoke('--quick').returncode,0);self.assertEqual(self.states()['processes'],'ok');self.assertIn('sockets',self.states())
    def test_full_no_mutations(self):
        self.assertEqual(self.invoke('--full').returncode,0);s=self.states()
        for x in ['running-services','accounts','nftables','apt-cached-upgrades','rkhunter','docker-privileges']: self.assertIn(x,s)
        calls=self.log.read_text();self.assertNotIn('apt-get ',calls);self.assertNotIn('freshclam ',calls);self.assertNotIn('clamscan -r',calls);self.assertNotIn('tcpdump ',calls)
    def test_repeat_no_overwrite(self):
        self.invoke(menu='1\n1\n0\n');rows=self.rows();self.assertEqual(sum(r['check']=='host' for r in rows),2);self.assertEqual(len({r['file'] for r in rows}),len(rows))
    def test_nonzero(self):
        self.mock('ps','echo denied >&2; exit 7');self.invoke('--quick');self.assertEqual(self.states()['processes'],'error');r=next(x for x in self.rows() if x['check']=='processes');self.assertIn('denied',(self.report()/r['file']).read_text())
    def test_timeout(self): self.mock('ps','sleep 10');self.invoke('--quick','--timeout','1');self.assertEqual(self.states()['processes'],'timeout_or_killed')
    def test_missing(self):
        (self.bin/'rkhunter').unlink();self.invoke(menu='6\n0\n');self.assertEqual(self.states()['rkhunter'],'missing')
    def test_clam_states(self):
        target=self.dir/'test file';target.write_text('sample')
        for code,state in [(0,'ok'),(1,'detection'),(2,'error')]:
            with self.subTest(code=code):
                self.mock('clamscan',f'echo "test FOUND"; exit {code}');self.invoke(menu=f'8\n{target}\n0\n');p=max((p for p in self.out.iterdir() if p.is_dir()),key=lambda p:p.stat().st_mtime_ns);self.assertEqual(self.states(p)['clam-scan'],state)
    def test_clam_bad_path(self): self.invoke(menu='8\n/nonexistent-audit-test\n0\n');self.assertNotIn('clam-scan',self.states())
    def test_decline_mutations(self): self.invoke(menu='11\nno\n12\nno\n13\nno\n14\nno\n0\n');self.assertFalse(self.log.exists())
    def test_install_confirmation_mocked(self): self.invoke(menu='11\nYES\n0\n');self.assertIn('apt-install',self.states());self.assertIn('apt-get install',self.log.read_text())
    def test_router_success(self): self.invoke('--router','192.168.1.1');self.assertEqual(self.states()['router'],'ok');self.assertIn('StrictHostKeyChecking=yes',self.log.read_text())
    def test_router_failure(self): self.mock('ssh','cat >/dev/null; exit 255');self.invoke('--router','root@router.local');self.assertEqual(self.states()['router'],'error')
    def test_router_truncated(self): self.mock('ssh','cat >/dev/null; echo partial');self.invoke('--router','router');self.assertEqual(self.states()['router'],'incomplete')
    def test_router_section_failure(self):
        self.mock('ssh','cat >/dev/null; printf "STATUS missing: nft\\nROUTER_AUDIT_END\\n"');self.invoke('--router','router');self.assertEqual(self.states()['router'],'review')
    def test_refresh_metadata_opt_in(self):
        self.invoke(menu='15\nYES\n0\n');self.assertIn('apt-refresh',self.states());self.assertNotIn('apt-get install',self.log.read_text())
    def test_router_reject(self):
        for target in ['-oProxyCommand=x','root@host;id','host\n','root@','host:22','host name']:
            with self.subTest(target=target): self.assertEqual(self.invoke('--router',target).returncode,2)
        self.assertFalse(self.log.exists())
    def test_zip_integrity_permissions(self):
        self.invoke('--quick');p=self.report();z=pathlib.Path(str(p)+'.zip');self.assertEqual(stat.S_IMODE(p.stat().st_mode),0o700);self.assertEqual(stat.S_IMODE(z.stat().st_mode)&0o077,0)
        with zipfile.ZipFile(z) as f: self.assertIsNone(f.testzip());self.assertEqual(set(f.namelist()),{x.name for x in p.iterdir()})
    def test_router_payload_parity_and_syntax(self):
        a=SCRIPT.read_text().split("cat <<'ROUTER_PAYLOAD'\n",1)[1].split('\nROUTER_PAYLOAD\n',1)[0];b=(ROOT/'audit.ps1').read_text().split("function Router-Payload { @'\n",1)[1].split("\n'@\n}",1)[0];self.assertEqual(a,b);self.assertEqual(subprocess.run(['sh','-n'],input=a,text=True).returncode,0)
    def test_output_is_file(self): self.out.write_text('not a directory');self.assertNotEqual(self.invoke('--quick').returncode,0)
    def test_invalid_menu_then_export(self): self.assertIn('Invalid choice',self.invoke(menu='invalid\n10\n0\n').stdout);self.assertTrue(pathlib.Path(str(self.report())+'.zip').exists())
    def test_refresh_running_daemon_no_change(self): self.invoke(menu='12\nYES\n0\n');self.assertNotIn('freshclam ',self.log.read_text())
if __name__=='__main__': unittest.main(verbosity=2)
