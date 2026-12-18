import sys, os, unittest, json
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from release_gate import decide
CASES=[(None,None,None),([{"claim_id":"C1"}],None,[]),
([{"claim_id":"C1","proposition":"x"}],[{"evidence_id":"E1","evidence_type":"OBSERVED","record":"s","integrity_digest":123,"origin":"x","claim_bindings":"C1"}],[]),
("str",[],[]),([{"claim_id":123}],[],[]),([],["notdict"],[]),([],[],[42]),(42,42,42)]
class F(unittest.TestCase):
    def test_malformed_blocked_never_crash_never_released(self):
        for c in CASES:
            out=decide(*c)
            self.assertEqual(out["global_status"],"BLOCKED",c)
            self.assertNotIn('"RELEASED"',json.dumps(out))
    def test_empty_still_unverified(self):
        self.assertEqual(decide([],[],[])["global_status"],"UNVERIFIED")
if __name__=="__main__": unittest.main()
