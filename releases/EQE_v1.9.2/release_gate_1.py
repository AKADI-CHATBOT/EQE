
import json, hashlib, datetime
from eqe import qualify, digest, UNKNOWN, UNVERIFIED
DEFAULT_POLICY={"version":"eqe-policy-1.0","require":["INTEGRITY","AUTHENTICITY","PROVENANCE","SEMANTIC_RELEVANCE","FACTUAL_SUPPORT","VERIFICATION_INDEPENDENCE"],
"min_status":{"INTEGRITY":"VERIFIED","AUTHENTICITY":"VERIFIED","PROVENANCE":"VERIFIED","SEMANTIC_RELEVANCE":"PARTIALLY_VERIFIED","FACTUAL_SUPPORT":"PARTIALLY_VERIFIED","VERIFICATION_INDEPENDENCE":"PARTIALLY_VERIFIED"}}
RANK={"FAILED":0,"UNVERIFIED":1,"PARTIALLY_VERIFIED":2,"VERIFIED":3}
def binding_errors(claims,evidence,attestations):
    errs=[]
    cids=[c["claim_id"] for c in claims]; eids=[e.get("evidence_id") for e in evidence]
    if len(cids)!=len(set(cids)): errs.append("DUPLICATE_CLAIM_ID")
    if len(eids)!=len(set(eids)): errs.append("DUPLICATE_EVIDENCE_ID")
    for e in evidence:
        for b in e.get("claim_bindings") or []:
            if b not in cids: errs.append(f"ORPHAN_BINDING:{e.get('evidence_id')}->{b}")
        # type/origin consistency: synthetic origin presented as OBSERVED
        origin=(e.get("origin") or {})
        if e.get("evidence_type")=="OBSERVED" and origin.get("kind") in ("synthetic","test_generator","model_generated"):
            errs.append(f"TYPE_ORIGIN_MISMATCH:{e.get('evidence_id')}")
        if e.get("evidence_type") not in {"TEST_FIXTURE","OBSERVED","SOURCE_DERIVED","MEASURED","ATTESTED","COMPUTED"}:
            errs.append(f"INVALID_EVIDENCE_TYPE:{e.get('evidence_id')}")
    for a in attestations:
        if a.get("claim_id") not in cids: errs.append(f"ORPHAN_ATTESTATION_CLAIM:{a.get('attestation_id')}")
        for eid in a.get("evidence_ids") or []:
            if eid not in eids: errs.append(f"ATTESTATION_EVIDENCE_MISMATCH:{a.get('attestation_id')}->{eid}")
    return errs

def decide(claims,evidence,attestations,authorization=None,authority_registry=None,policy=None,producer_identity=UNKNOWN,now=None):

    # fail-closed input validation (v1.9.2): malformed input -> BLOCKED, never crash
    _errs=[]
    for _name,_v in (("claims",claims),("evidence",evidence),("attestations",attestations)):
        if not isinstance(_v,list): _errs.append(f"INVALID_INPUT:{_name}_not_list")
        elif any(not isinstance(_x,dict) for _x in _v): _errs.append(f"INVALID_INPUT:{_name}_item_not_object")
    if isinstance(claims,list):
        for _c in claims:
            if isinstance(_c,dict) and not isinstance(_c.get("claim_id"),str): _errs.append("INVALID_INPUT:claim_id_not_str")
    if isinstance(evidence,list):
        for _e in evidence:
            if isinstance(_e,dict):
                if not isinstance(_e.get("origin",{}),dict): _errs.append("INVALID_INPUT:origin_not_object")
                if _e.get("claim_bindings") is not None and not isinstance(_e.get("claim_bindings"),list): _errs.append("INVALID_INPUT:claim_bindings_not_list")
    if _errs:
        _pol=policy or DEFAULT_POLICY
        return {"policy":_pol,"policy_hash":hashlib.sha256(json.dumps(_pol,sort_keys=True,separators=(",",":")).encode()).hexdigest(),"binding_errors":sorted(set(_errs)),"authorization_authenticated":False,"decisions":{},"global_status":"BLOCKED"}
    policy=policy or DEFAULT_POLICY
    now=now or datetime.datetime.now(datetime.timezone.utc).isoformat()
    errs=binding_errors(claims,evidence,attestations)
    auth=authorization or {}
    auth_ok = auth.get("allowed") is True and auth.get("signature_status")=="VALID" and (not auth.get("expires_at") or auth["expires_at"]>now) and auth.get("scope") in ("release","*")
    decisions={}
    for claim in claims:
        bound=[e for e in evidence if claim["claim_id"] in (e.get("claim_bindings") or [])]
        quals={e["evidence_id"]:qualify(e,claim,attestations,authority_registry,producer_identity) for e in bound}
        if errs:
            status,reason="BLOCKED","binding errors: "+",".join(errs)
        elif not auth_ok:
            # distinguish expired/out-of-scope/unauthenticated, all BLOCKED, never treated as proven
            status,reason="BLOCKED","authorization not authenticated, expired, or out of scope"
        elif not bound:
            status,reason="UNVERIFIED","no evidence bound to claim"
        elif all(e.get("evidence_type")=="TEST_FIXTURE" for e in bound):
            status,reason="TEST_ONLY","only TEST_FIXTURE evidence; cannot support factual claim"
        elif any(q["INTEGRITY"]["status"]=="FAILED" or q["FACTUAL_SUPPORT"]["status"]=="FAILED" and "contradictory" in q["FACTUAL_SUPPORT"]["limitations"] for q in quals.values()):
            status,reason="FAILED","integrity failure or contradictory evidence"
        else:
            # RELEASED only if at least one evidence meets every dimension minimum
            def meets(q): return all(RANK[q[d]["status"]]>=RANK[policy["min_status"][d]] for d in policy["require"])
            if any(meets(q) for q in quals.values()):
                status,reason="RELEASED","one evidence meets all dimension minima under policy"
            elif any(q["SEMANTIC_RELEVANCE"]["status"]=="FAILED" for q in quals.values()) and not any(q["SEMANTIC_RELEVANCE"]["status"]!="FAILED" for q in quals.values()):
                status,reason="UNVERIFIED","evidence bound to wrong claim / irrelevant"
            elif any(q["INTEGRITY"]["status"]=="VERIFIED" for q in quals.values()):
                status,reason="UNVERIFIED","integrity alone insufficient; other dimensions unqualified"
            else:
                status,reason="PARTIAL","partial qualification only"
        decisions[claim["claim_id"]]={"status":status,"reason":reason,"qualifications":quals}
    mandatory=[c["claim_id"] for c in claims if c.get("mandatory",True)]
    global_status="RELEASED" if mandatory and all(decisions[c]["status"]=="RELEASED" for c in mandatory) else (
        "BLOCKED" if any(decisions[c]["status"]=="BLOCKED" for c in mandatory) else
        "FAILED" if any(decisions[c]["status"]=="FAILED" for c in mandatory) else
        "TEST_ONLY" if mandatory and all(decisions[c]["status"]=="TEST_ONLY" for c in mandatory) else "UNVERIFIED")
    return {"policy":policy,"policy_hash":digest(policy),"binding_errors":errs,
            "authorization_authenticated":bool(auth_ok),"decisions":decisions,"global_status":global_status}
def replay(decision,claims,evidence,attestations,**kw):
    supplied=kw.pop("policy",None)
    if supplied is not None and digest(supplied)!=decision["policy_hash"]:
        return {"status":"POLICY_MISMATCH","expected_policy_hash":decision["policy_hash"],"supplied_policy_hash":digest(supplied)}
    again=decide(claims,evidence,attestations,policy=decision["policy"],**kw)
    return {"status":"REPRODUCED" if again["decisions"]==decision["decisions"] else "DIVERGED","decision":again}
