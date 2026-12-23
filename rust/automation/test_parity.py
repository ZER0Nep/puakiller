from pathlib import Path
import tempfile, json, time, unittest
from unittest.mock import patch
import signing as s
import watch as w
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

class Parity(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name).resolve()
        self.ledger=self.root/'signing.json'
        self.key=Ed25519PrivateKey.generate()
        self.cfg={'catalog_key':self.key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw).hex()}
        self.source={'schema':1,'entries':[{'id':'example-one','label':'Example One','hashes':['1'*64],'source':'https://example.org/1'},{'id':'example-two','label':'Example Two','hashes':['2'*64],'source':'https://example.org/2'}]}
        self.raw=(s.compact(self.source)+'\n').encode()
        self.out=self.root/'rust/target/bundle'
        self.out.mkdir(parents=True)
        (self.out/'catalog.json').write_bytes(self.raw)
        self.approved=self.root/'rust/approved.json'
        self.approved.write_bytes(b'old')
        self.issue(['example-one'])

    def issue(self,ids,age=0):
        record={'entries':'tree','head':'head'}
        for version,field in s.FORMATS.items():
            subset=s.project(self.source,version)
            record[field]=s.encode(self.key,subset,s.projected_approvals(subset,ids),42,int(time.time())-age,version)
        self.ledger.write_text(json.dumps(record))
        self.blob=record['envelope_v7'].encode()

    def check(self):
        return w.offline_input(self.ledger,self.cfg,'tree',self.raw,self.blob)

    def test_exact_subset(self):
        self.assertEqual(json.loads(self.check())['entries'],self.source['entries'][:1])
        self.issue(['example-two'])
        self.assertEqual(json.loads(self.check())['entries'],self.source['entries'][1:])

    def test_mismatch_and_expiry_fail_closed(self):
        for tree,raw,signed in [('wrong',self.raw,self.blob),('tree',self.raw+b' ',self.blob),('tree',self.raw,b'bad')]:
            with self.assertRaises(RuntimeError):
                w.offline_input(self.ledger,self.cfg,tree,raw,signed)
        self.issue(['example-one'],s.LIFETIME+1)
        with self.assertRaises(RuntimeError): self.check()

    def test_tampered_ledger(self):
        from cryptography.exceptions import InvalidSignature
        record=json.loads(self.ledger.read_text())
        env=json.loads(self.blob)
        env['signature']='0'*128
        record['envelope_v7']=json.dumps(env)
        self.ledger.write_text(json.dumps(record))
        self.blob=record['envelope_v7'].encode()
        with self.assertRaises(InvalidSignature): self.check()

    def test_rebuild_on_difference_and_verify_final_exe(self):
        def run():
            w.align_offline(self.out,self.cfg,'2.1.12','tree',self.ledger,self.raw,self.blob)
        exe=self.out/'puakiller-l.exe'
        def compile_bundle(*args):
            exe.write_bytes(b'MZ'+self.approved.read_bytes())
            return self.out
        with patch.object(w,'compile_bundle',side_effect=compile_bundle) as build:
            run()
            run()
            build.assert_called_once()
            self.issue(['example-two'])
            run()
            self.assertEqual(build.call_count,2)
            exe.write_bytes(b'MZ stale')
            with self.assertRaises(RuntimeError): run()
