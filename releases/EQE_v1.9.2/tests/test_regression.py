import sys, os, unittest, json, hashlib, zipfile, tempfile, pathlib
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
# regression: EV-01 TEST_FIXTURE must never RELEASE (gate contract from T01)
from release_gate import decide
class R(unittest.TestCase):
    def test_ev01_not_released(self):
        rec = {"evidence_id":"EV-01","claim_id":"C1","text":"original evidence record","value":42}
        digest = hashlib.sha256(json.dumps(rec,sort_keys=True,separators=(",",":")).encode()).hexdigest()
        ev = [{"evidence_id":"EV-01","evidence_type":"TEST_FIXTURE","record":rec,
               "integrity_digest":digest,"origin":{"kind":"test_fixture"},
               "capture_context":{},"provenance":{},"claim_bindings":["C1"],
               "verification_attestations":[],"limitations":[]}]
        claims = [{"claim_id":"C1","proposition":None,"domain":"test"}]
        try:
            out = decide(claims, ev, [])
            s = json.dumps(out)
        except TypeError:
            out = decide(claims, ev, [], authorization=None); s = json.dumps(out)
        self.assertNotIn('"RELEASED"', s)
    def test_safe_extract_rejects_traversal(self):
        root = pathlib.Path(__file__).resolve().parents[3]
        sys.path.insert(0, str(root/"tools"))
        from eqe_repo import safe_extract
        with tempfile.TemporaryDirectory() as d:
            zp = os.path.join(d,"evil.zip")
            with zipfile.ZipFile(zp,"w") as z: z.writestr("../evil.txt","x")
            with self.assertRaises(ValueError): safe_extract(zp, os.path.join(d,"out"))
if __name__=="__main__": unittest.main()
