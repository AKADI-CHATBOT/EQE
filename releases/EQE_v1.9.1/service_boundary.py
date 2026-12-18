"""Request boundary: size/budget/b64/window checks BEFORE decode or processing."""
import base64, json
from limits import (validate_request_size, validate_output_b64, validate_payload_budget,
                    validate_validity_window, LimitError)
def process_request(raw: bytes):
    validate_request_size(raw)
    req = json.loads(raw.decode("utf-8"))
    validate_payload_budget(req)
    if "not_before" in req and "not_after" in req:
        validate_validity_window(req["not_before"], req["not_after"])
    out = req.get("output_b64")
    decoded_len = None
    if out is not None:
        decoded_len = validate_output_b64(out)   # strict, pre-decode
        data = base64.b64decode(out, validate=True)
        assert len(data) == decoded_len
    return {"status":"ACCEPTED","output_bytes":decoded_len}
