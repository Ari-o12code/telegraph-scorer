"""Fact sheets from the GitHub Advisory Database (CC BY 4.0) and CISA KEV (CC0)."""

import glob
import json
import math
import os
import re

# Folders holding a clone of github/advisory-database and of cisagov/kev-data.
GH = os.path.join(os.environ["GHSA_DIR"], "advisories/github-reviewed/**/*.json")
KEV = os.path.join(os.environ["KEV_DIR"], "known_exploited_vulnerabilities.json")

CWE = {
    79: "cross-site scripting",
    22: "path traversal",
    863: "incorrect authorization",
    400: "uncontrolled resource consumption",
    918: "server-side request forgery",
    862: "missing authorization",
    770: "resource allocation without limits",
    200: "information exposure",
    20: "improper input validation",
    94: "code injection",
    639: "insecure direct object reference",
    78: "OS command injection",
    284: "improper access control",
    502: "deserialization of untrusted data",
    89: "SQL injection",
    287: "improper authentication",
    306: "missing authentication",
    1321: "prototype pollution",
    352: "cross-site request forgery",
    1333: "regular expression denial of service",
    59: "symlink following",
    601: "open redirect",
    345: "insufficient verification of data authenticity",
    347: "improper signature verification",
    269: "improper privilege management",
    674: "uncontrolled recursion",
    346: "origin validation error",
    367: "a time-of-check to time-of-use race",
    77: "command injection",
    522: "insufficiently protected credentials",
    290: "authentication bypass by spoofing",
    295: "improper certificate validation",
    532: "secrets written to log files",
    835: "an infinite loop",
    125: "an out-of-bounds read",
    434: "unrestricted file upload",
    787: "an out-of-bounds write",
    190: "an integer overflow",
    362: "a race condition",
    88: "argument injection",
    613: "insufficient session expiration",
    1336: "server-side template injection",
    476: "a NULL pointer dereference",
    444: "HTTP request smuggling",
    416: "a use-after-free",
    93: "CRLF injection",
    611: "XML external entity injection",
    122: "a heap buffer overflow",
    307: "missing brute-force protection",
    732: "incorrect file permissions",
    208: "an observable timing discrepancy",
}
AVW = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
ACW = {"L": 0.77, "H": 0.44}
UIW = {"N": 0.85, "R": 0.62}
PRW = {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}}
CIA = {"H": 0.56, "L": 0.22, "N": 0}


def roundup(x):
    i = int(round(x * 100000))
    return i / 100000 if i % 10000 == 0 else (i // 10000 + 1) / 10


def base(v):
    iss = 1 - (1 - CIA[v["C"]]) * (1 - CIA[v["I"]]) * (1 - CIA[v["A"]])
    imp = 6.42 * iss if v["S"] == "U" else 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    if imp <= 0:
        return 0.0
    ex = 8.22 * AVW[v["AV"]] * ACW[v["AC"]] * PRW[v["S"]][v["PR"]] * UIW[v["UI"]]
    return roundup(min(imp + ex, 10)) if v["S"] == "U" else roundup(min(1.08 * (imp + ex), 10))


def band(s):
    return "none" if s == 0 else "low" if s < 4 else "medium" if s < 7 else "high" if s < 9 else "critical"


def vec(v):
    return "CVSS:3.1/" + "/".join(f"{k}:{v[k]}" for k in ("AV", "AC", "PR", "UI", "S", "C", "I", "A"))


def vt(s):
    m = re.fullmatch(r"v?(\d+)\.(\d+)\.(\d+)", s)
    return tuple(map(int, m.groups())) if m else None


def clean(s):
    s = re.sub(r"[`*_#]", "", s).strip().rstrip(".")
    return re.sub(r"\s+", " ", s)


def load():
    kev = json.load(open(KEV))
    kv = {x["cveID"]: x for x in kev["vulnerabilities"]}
    out = []
    for f in sorted(glob.glob(GH, recursive=True)):
        d = json.load(open(f))
        if d.get("withdrawn"):
            continue
        cve = [a for a in d.get("aliases", []) if a.startswith("CVE")]
        v3 = [s["score"] for s in d.get("severity", []) if s["type"] == "CVSS_V3"]
        if len(cve) != 1 or not v3 or not d["affected"]:
            continue
        m = dict(p.split(":") for p in v3[0].split("/")[1:])
        if not all(k in m for k in ("AV", "AC", "PR", "UI", "S", "C", "I", "A")):
            continue
        m = {k: m[k] for k in ("AV", "AC", "PR", "UI", "S", "C", "I", "A")}
        s = base(m)
        if s == 0:
            continue
        cw = [int(w[4:]) for w in d["database_specific"].get("cwe_ids") or []]
        cw = [w for w in cw if w in CWE]
        pk = {(a["package"]["ecosystem"], a["package"]["name"]) for a in d["affected"]}
        if len(pk) != 1 or not cw:
            continue
        a = d["affected"][0]
        ev = (a.get("ranges") or [{"events": []}])[0]["events"]
        intro = next((e["introduced"] for e in ev if "introduced" in e), None)
        fix = next((e["fixed"] for e in ev if "fixed" in e), None)
        multi = len(d["affected"]) > 1
        if multi or fix is None or not vt(fix) or not (intro == "0" or (intro and vt(intro))):
            continue
        if len(d["summary"]) > 130:
            continue
        eco, name = next(iter(pk))
        out.append(
            dict(
                cve=cve[0],
                ghsa=d["id"],
                pub=d["published"][:10],
                eco=eco,
                pkg=name,
                v=m,
                score=s,
                sev=band(s),
                cwe=cw[0],
                fix=fix,
                intro=None if intro == "0" else intro,
                kev=cve[0] in kv,
                summary=clean(d["summary"]),
            )
        )
    return out, kev["catalogVersion"]


if __name__ == "__main__":
    r, kv = load()
    import collections as C

    print(len(r), kv, C.Counter(x["sev"] for x in r), sum(x["kev"] for x in r))
    print(C.Counter(x["pub"][:7] for x in r))
    print(r[0])
    assert base(dict(AV="N", AC="L", PR="N", UI="N", S="U", C="H", I="H", A="H")) == 9.8
    assert base(dict(AV="N", AC="L", PR="L", UI="R", S="C", C="L", I="L", A="N")) == 5.4
    assert base(dict(AV="N", AC="L", PR="N", UI="N", S="C", C="H", I="H", A="H")) == 10.0
