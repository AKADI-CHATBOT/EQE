import base64, json, unittest, sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from limits import *
from service_boundary import process_request
def b64(n): return base64.b64encode(bytes(n)).decode()
class B(unittest.TestCase):
    def test_b01_exact(self): self.assertEqual(validate_output_b64(b64(MAX_OUTPUT_BYTES)), MAX_OUTPUT_BYTES)
    def test_b02_plus1(self):
        s=b64(MAX_OUTPUT_BYTES+1); self.assertEqual(len(s), MAX_OUTPUT_B64_CHARS)
        with self.assertRaises(LimitError): validate_output_b64(s)
    def test_b03_plus2(self):
        s=b64(MAX_OUTPUT_BYTES+2); self.assertEqual(len(s), MAX_OUTPUT_B64_CHARS)
        with self.assertRaises(LimitError): validate_output_b64(s)
    def test_b04_plus3(self):
        with self.assertRaises(LimitError): validate_output_b64(b64(MAX_OUTPUT_BYTES+3))
    def test_b05_missing(self):
        with self.assertRaises(LimitError): validate_output_b64(None)
    def test_b06_budget_exact(self):
        oh=len(canonical_bytes({"x":""}))
        self.assertEqual(validate_payload_budget({"claim":{"x":"a"*(MAX_NON_OUTPUT_BYTES-oh)}}), MAX_NON_OUTPUT_BYTES)
    def test_b07_budget_plus1(self):
        oh=len(canonical_bytes({"x":""}))
        with self.assertRaises(LimitError) as cm: validate_payload_budget({"claim":{"x":"a"*(MAX_NON_OUTPUT_BYTES-oh+1)}})
        self.assertEqual(cm.exception.code, "RELEASE_PAYLOAD_BUDGET_EXCEEDED")
    def test_b08_malformed(self):
        for s in ["abc!","ab=c","abcd=","A===","AB=="]:
            with self.assertRaises(LimitError, msg=s): validate_output_b64(s)
    def test_b09_window(self):
        self.assertEqual(validate_validity_window(0,300),300)
        with self.assertRaises(LimitError): validate_validity_window(0,301)
    def test_b10_skew(self):
        self.assertEqual(validate_clock_skew(2.0),2.0)
        with self.assertRaises(LimitError): validate_clock_skew(2.01)
        with self.assertRaises(LimitError): validate_clock_skew(None)
    def test_b11_integrated_ok(self):
        raw=json.dumps({"claim":{"a":1},"output_b64":b64(10),"not_before":0,"not_after":300}).encode()
        self.assertEqual(process_request(raw)["output_bytes"],10)
    def test_b12_integrated_reject(self):
        raw=json.dumps({"output_b64":b64(MAX_OUTPUT_BYTES+1)}).encode()
        with self.assertRaises(LimitError): process_request(raw)
    def test_b13_request_large(self):
        with self.assertRaises(LimitError): validate_request_size(b"x"*(MAX_REQUEST_BYTES+1))
    def test_b14_constants(self):
        self.assertEqual((MAX_REQUEST_BYTES,MAX_OUTPUT_BYTES,MAX_NON_OUTPUT_BYTES,MAX_OUTPUT_B64_CHARS,BUDGET_MARGIN_BYTES),(6000000,4194304,400000,5592408,7592))
if __name__=="__main__": unittest.main()
