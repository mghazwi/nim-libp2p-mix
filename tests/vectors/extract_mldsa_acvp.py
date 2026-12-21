# Extracts a subset of the NIST ACVP ML-DSA vectors (usnistgov/ACVP-Server,
# gen-val/json-files/ML-DSA-*-FIPS204/internalProjection.json) into one compact file.
# usage: extract_acvp.py <json-files dir> <commit> <out.json>
import json, sys
src, commit, out = sys.argv[1:4]
def load(name):
    return json.load(open(f"{src}/ML-DSA-{name}-FIPS204/internalProjection.json"))
res = {"source": "https://github.com/usnistgov/ACVP-Server gen-val/json-files/ML-DSA-{keyGen,sigGen,sigVer}-FIPS204/internalProjection.json",
       "commit": commit,
       "note": "Subset: keyGen (first 2 per set); sigGen external/pure, deterministic (rnd = 32 zero bytes) and randomized (rnd given), 2 shortest messages each; sigVer external/pure, shortest message for each distinct reason plus further cases up to 7."}
for ps in ["ML-DSA-65", "ML-DSA-87"]:
    o = {"keyGen": [], "sigGen": [], "sigVer": []}
    for g in load("keyGen")["testGroups"]:
        if g["parameterSet"] == ps:
            for t in g["tests"][:2]:
                o["keyGen"].append({k: t[k] for k in ["tcId", "seed", "pk", "sk"]})
    for g in load("sigGen")["testGroups"]:
        if g["parameterSet"] == ps and g["signatureInterface"] == "external" and g["preHash"] == "pure":
            for t in sorted(g["tests"], key=lambda t: len(t["message"]))[:2]:
                o["sigGen"].append({"tcId": t["tcId"], "deterministic": g["deterministic"],
                    "rnd": t.get("rnd", "00" * 32), "sk": t["sk"],
                    "message": t["message"], "context": t["context"], "signature": t["signature"]})
    for g in load("sigVer")["testGroups"]:
        if g["parameterSet"] == ps and g["signatureInterface"] == "external" and g["preHash"] == "pure":
            ts = sorted(g["tests"], key=lambda t: len(t["message"]))
            seen, pick = set(), []
            for t in ts:
                if t["reason"] not in seen:
                    seen.add(t["reason"]); pick.append(t)
            for t in ts:
                if len(pick) < 7 and t not in pick: pick.append(t)
            for t in sorted(pick, key=lambda t: t["tcId"]):
                o["sigVer"].append({k: t[k] for k in ["tcId", "testPassed", "reason", "pk", "message", "context", "signature"]})
    res[ps] = o
    print(ps, len(o["keyGen"]), len(o["sigGen"]), len(o["sigVer"]), [(t["testPassed"], t["reason"]) for t in o["sigVer"]])
json.dump(res, open(out, "w"), separators=(",", ":"))
