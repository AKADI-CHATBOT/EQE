"""Single source of boundary limits. EQE v1.9.0 (branch 2: v1.8.0 ZIP absent [KU])."""
import json, re
MAX_REQUEST_BYTES = 6_000_000
MAX_OUTPUT_BYTES = 4_194_304            # 4 MiB
MAX_OUTPUT_B64_CHARS = 5_592_408        # ceil(4194304/3)*4
MAX_NON_OUTPUT_BYTES = 400_000
BUDGET_MARGIN_BYTES = 7_592             # 6_000_000 - 5_592_408 - 400_000
MAX_VALIDITY_WINDOW_S = 300
MAX_CLOCK_SKEW_S = 2.0
VERIFY_TIMEOUT_S = 5
SINK_DELIVERY_TIMEOUT_S = 30
_B64 = re.compile(r'^[A-Za-z0-9+/]*={0,2}$')
class LimitError(ValueError):
    def __init__(self, code, detail=""):
        super().__init__(f"{code}: {detail}"); self.code = code
def decoded_b64_size(s):
    """Strict Base64 validation BEFORE decoding. Returns exact decoded size.
    Rejects +1/+2 bytes hidden by padding at equal encoded length."""
    if not isinstance(s, str): raise LimitError("INVALID_BASE64","not str")
    if len(s) % 4 != 0: raise LimitError("INVALID_BASE64","length not multiple of 4")
    if not _B64.match(s): raise LimitError("INVALID_BASE64","charset/padding")
    pad = len(s) - len(s.rstrip("="))
    if pad > 2: raise LimitError("INVALID_BASE64","padding >2")
    if pad and "=" in s[:-pad]: raise LimitError("INVALID_BASE64","interior padding")
    # canonical trailing bits check for pad cases
    if pad == 1 and s[-2] not in "AQgw": raise LimitError("INVALID_BASE64","non-canonical trailing bits")
    if pad == 2 and s[-3] not in "AEIMQUYcgkosw048": raise LimitError("INVALID_BASE64","non-canonical trailing bits")
    return (len(s)//4)*3 - pad
def validate_output_b64(s):
    if s is None: raise LimitError("MISSING_OUTPUT_B64")
    if len(s) > MAX_OUTPUT_B64_CHARS:
        raise LimitError("OUTPUT_TOO_LARGE", f"{len(s)} > {MAX_OUTPUT_B64_CHARS}")
    n = decoded_b64_size(s)
    if n > MAX_OUTPUT_BYTES:
        raise LimitError("OUTPUT_TOO_LARGE", f"decoded {n} > {MAX_OUTPUT_BYTES}")
    return n
def canonical_bytes(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",",":")).encode("utf-8")
def validate_payload_budget(parts):
    """parts: dict with claim/evidence/grant/policy/semantic_assessment."""
    total = sum(len(canonical_bytes(parts.get(k))) for k in
                ("claim","evidence","grant","policy","semantic_assessment") if parts.get(k) is not None)
    if total > MAX_NON_OUTPUT_BYTES:
        raise LimitError("RELEASE_PAYLOAD_BUDGET_EXCEEDED", f"{total} > {MAX_NON_OUTPUT_BYTES}")
    return total
def validate_request_size(raw: bytes):
    if len(raw) > MAX_REQUEST_BYTES:
        raise LimitError("REQUEST_TOO_LARGE", f"{len(raw)} > {MAX_REQUEST_BYTES}")
    return len(raw)
def validate_validity_window(not_before, not_after):
    w = not_after - not_before
    if w < 0 or w > MAX_VALIDITY_WINDOW_S:
        raise LimitError("VALIDITY_WINDOW_EXCEEDED", f"{w}s")
    return w
def validate_clock_skew(measured_skew_s):
    # fail-closed: no authenticated measurement -> reject
    if measured_skew_s is None:
        raise LimitError("CLOCK_SKEW_UNMEASURED","no authenticated measurement")
    if abs(measured_skew_s) > MAX_CLOCK_SKEW_S:
        raise LimitError("CLOCK_SKEW_EXCEEDED", f"{measured_skew_s}s")
    return measured_skew_s
