"""Integrated processor: boundary limits + EQE gate. No duplicated size literals."""
from service_boundary import process_request
from release_gate import decide
def process(raw: bytes, claims, evidence, attestations, **kw):
    boundary = process_request(raw)
    decision = decide(claims, evidence, attestations, **kw)
    return {"boundary":boundary, "decision":decision}
