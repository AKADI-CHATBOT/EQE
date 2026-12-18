"""Trust-enforced wrapper. NOTE: this is NOT the v1.7.4 trust_enforced_processor.py
(that file was not present in this sandbox [KU]); it preserves only the contract
that unauthenticated authorization blocks release, via release_gate.decide."""
from integrated_processor import process
def process_trust_enforced(raw, claims, evidence, attestations, authorization=None, **kw):
    return process(raw, claims, evidence, attestations, authorization=authorization, **kw)
