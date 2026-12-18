
import json, hashlib
UNKNOWN="UNKNOWN"; UNVERIFIED="UNVERIFIED"
TYPES={"TEST_FIXTURE","OBSERVED","SOURCE_DERIVED","MEASURED","ATTESTED","COMPUTED"}
def canon(o): return json.dumps(o,sort_keys=True,ensure_ascii=False,separators=(",",":")).encode()
def digest(o): return hashlib.sha256(canon(o)).hexdigest()
def dim(status,refs,method,limitations,verifier=UNKNOWN):
    return {"status":status,"evidence_refs":refs,"method":method,"limitations":limitations,"verifier_identity":verifier}

def qualify(ev, claim, attestations, authority_registry=None, producer_identity=UNKNOWN):
    authority_registry=authority_registry or {}
    eid=ev.get("evidence_id",UNKNOWN); refs=[eid]
    # INTEGRITY: hash only
    if ev.get("integrity_digest") in (None,UNKNOWN):
        integrity=dim(UNVERIFIED,refs,"sha256_canonical_json","no digest present")
    elif digest(ev.get("record"))==ev["integrity_digest"]:
        integrity=dim("VERIFIED",refs,"sha256_canonical_json","integrity only; not authenticity or truth")
    else:
        integrity=dim("FAILED",refs,"sha256_canonical_json","digest mismatch")
    # AUTHENTICITY: requires valid signature + known authority for scope. Signature validity is
    # checked in release_gate via crypto callback stored in ev['_sig_valid'] by caller after real verification.
    sig=ev.get("signature") or {}
    if sig.get("status")!="VALID":
        authenticity=dim(UNVERIFIED,refs,"signature_verification","no valid signature; hash is not authenticity")
    else:
        fp=sig.get("key_fingerprint",UNKNOWN)
        auth=authority_registry.get(fp)
        if not auth:
            authenticity=dim(UNVERIFIED,refs,"signature+authority_registry","signature valid but signer authority UNKNOWN")
        elif claim.get("domain",UNKNOWN) not in auth.get("scopes",[]):
            authenticity=dim("FAILED",refs,"signature+authority_registry","signer not authorized for claim domain")
        else:
            authenticity=dim("VERIFIED",refs,"signature+authority_registry","authority registry itself requires external trust anchor",auth.get("identity",UNKNOWN))
    # PROVENANCE
    prov=ev.get("provenance") or {}; origin=ev.get("origin") or {}; cap=ev.get("capture_context") or {}
    if prov.get("chain") and origin.get("identity") not in (None,UNKNOWN) and cap.get("captured_at") not in (None,UNKNOWN):
        provenance=dim("VERIFIED",refs,"provenance_fields_present","fields present; external corroboration not performed")
    elif prov or origin or cap:
        provenance=dim("PARTIALLY_VERIFIED",refs,"provenance_fields_present","incomplete provenance chain")
    else:
        provenance=dim(UNVERIFIED,refs,"provenance_fields_present","provenance absent; not auto-completed")
    # SEMANTIC RELEVANCE: binding must name this claim, and record claim_id if present must match.
    bindings=ev.get("claim_bindings") or []
    rec_claim=(ev.get("record") or {}).get("claim_id")
    if claim["claim_id"] not in bindings:
        relevance=dim("FAILED",refs,"claim_binding_check","evidence not bound to this claim")
    elif rec_claim not in (None,claim["claim_id"]):
        relevance=dim("FAILED",refs,"claim_binding_check",f"record declares claim {rec_claim}, not {claim['claim_id']}")
    elif not claim.get("proposition"):
        relevance=dim(UNVERIFIED,refs,"claim_binding_check","claim has no evaluable proposition")
    else:
        relevance=dim("PARTIALLY_VERIFIED",refs,"claim_binding_check","binding matches; semantic entailment not machine-proven")
    # FACTUAL SUPPORT + INDEPENDENCE from attestations actually examining this evidence+claim
    relevant=[a for a in attestations if a.get("claim_id")==claim["claim_id"] and eid in (a.get("evidence_ids") or [])]
    supporting=[a for a in relevant if a.get("result")=="SUPPORTS"]
    contradicting=[a for a in relevant if a.get("result")=="CONTRADICTS"]
    if contradicting:
        factual=dim("FAILED",[a["attestation_id"] for a in contradicting],"attestation_review","contradictory attestation present")
    elif ev.get("evidence_type")=="TEST_FIXTURE":
        factual=dim("FAILED",refs,"evidence_type_policy","TEST_FIXTURE cannot support factual claims")
    elif not claim.get("proposition"):
        factual=dim(UNVERIFIED,refs,"attestation_review","no evaluable proposition")
    elif supporting:
        factual=dim("PARTIALLY_VERIFIED",[a["attestation_id"] for a in supporting],"attestation_review","support attested; attestation truth not independently established")
    else:
        factual=dim(UNVERIFIED,refs,"attestation_review","no supporting attestation examining this evidence")
    if not relevant:
        independence=dim(UNVERIFIED,refs,"verifier_identity_check","no attestation")
    else:
        indep=[a for a in relevant if a.get("verifier") not in (None,UNKNOWN) and a.get("verifier")!=producer_identity and a.get("signature_status")=="VALID"]
        if indep:
            independence=dim("PARTIALLY_VERIFIED",[a["attestation_id"] for a in indep],"verifier_identity_check","verifier distinct and signed; real-world independence requires external identity proof",indep[0]["verifier"])
        else:
            independence=dim(UNVERIFIED,[a["attestation_id"] for a in relevant],"verifier_identity_check","verifier unknown, unsigned, or same as producer")
    return {"INTEGRITY":integrity,"AUTHENTICITY":authenticity,"PROVENANCE":provenance,
            "SEMANTIC_RELEVANCE":relevance,"FACTUAL_SUPPORT":factual,"VERIFICATION_INDEPENDENCE":independence}
