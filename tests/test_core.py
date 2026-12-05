import unittest, sys, pathlib
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/'src'))
from core import review,Denied,Invalid
class Store:
    def __init__(self): self.g={'active':True,'role':'reviewer','tenant':'a'}; self.c={'tenant':'a','procedure':'demo','clinical_summary':'synthetic','policy_id':'POL-A','member_id':'SECRET'}; self.p={'id':'POL-A','tenant':'a','active':True,'version':'1','criteria':'demo'}; self.reads=0
    def grant(self,sub,case): return self.g
    def case(self,case): self.reads+=1; return self.c
    def policy(self,tenant,p): return self.p
class Tests(unittest.TestCase):
    def setUp(self): self.s=Store(); self.model=lambda _: {'recommendation':'REQUEST_INFORMATION','policy_id':'POL-A'}
    def run_review(self,model=None): return review('user','PA-001',self.s,model or self.model)
    def test_valid(self): self.assertEqual(self.run_review()['status'],'HUMAN_REVIEW_REQUIRED')
    def test_no_grant_no_read(self):
        self.s.g=None
        with self.assertRaises(Denied): self.run_review()
        self.assertEqual(self.s.reads,0)
    def test_revoked(self):
        self.s.g['active']=False
        with self.assertRaises(Denied): self.run_review()
    def test_wrong_role(self):
        self.s.g['role']='viewer'
        with self.assertRaises(Denied): self.run_review()
    def test_cross_tenant(self):
        self.s.c['tenant']='b'
        with self.assertRaises(Denied): self.run_review()
    def test_wrong_policy_tenant(self):
        self.s.p['tenant']='b'
        with self.assertRaises(Denied): self.run_review()
    def test_no_identifier(self):
        def model(payload): self.assertNotIn('SECRET',payload); return self.model(payload)
        self.run_review(model)
    def test_bad_output(self):
        with self.assertRaises(Invalid): self.run_review(lambda _: {'recommendation':'APPROVE','policy_id':'POL-A'})
    def test_fake_citation(self):
        with self.assertRaises(Invalid): self.run_review(lambda _: {'recommendation':'ESCALATE','policy_id':'POL-B'})
    def test_budget(self):
        self.s.c['clinical_summary']='x'*13000
        with self.assertRaises(Invalid): self.run_review()
    def test_no_principal(self):
        with self.assertRaises(Denied): review(None,'PA-001',self.s,self.model)
if __name__=='__main__': unittest.main()
