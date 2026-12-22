"""Firmware build-manifest validation utility (Assignment 1 workload)."""
import re
SEMVER=re.compile(r"^\d+\.\d+\.\d+$"); SHA=re.compile(r"^[0-9a-f]{64}$")
def validate_manifest(m):
    errors=[]
    if not isinstance(m,dict): return ["manifest must be an object"]
    for f in ("name","version","target","build_id","artifacts"):
        if f not in m: errors.append(f"missing field: {f}")
    if "version" in m and not SEMVER.match(str(m["version"])): errors.append("version must be semver X.Y.Z")
    arts=m.get("artifacts")
    if isinstance(arts,list):
        if not arts: errors.append("artifacts must be non-empty")
        seen=set()
        for i,a in enumerate(arts):
            if not isinstance(a,dict): errors.append(f"artifact[{i}] must be object"); continue
            for f in ("name","sha256","size"):
                if f not in a: errors.append(f"artifact[{i}] missing {f}")
            if a.get("name") in seen: errors.append(f"duplicate artifact {a.get('name')}")
            seen.add(a.get("name"))
            if "sha256" in a and not SHA.match(str(a["sha256"])): errors.append(f"artifact[{i}] sha256 must be 64 hex")
            if "size" in a and (not isinstance(a["size"],int) or isinstance(a["size"],bool) or a["size"]<=0):
                errors.append(f"artifact[{i}] size must be positive int")
    elif "artifacts" in m: errors.append("artifacts must be a list")
    return errors
