"""More training pairs: the same facts and errors as gen.py, with short, checklist and structured references,
bare answers, and wrong answers that give another metric or leave the question unanswered."""

import json, random, sys
import facts, gen
from gen import P

HOW = {"N": "over the network", "A": "from an adjacent network", "L": "locally", "P": "with physical access"}
ACC = {"N": "no account", "L": "a low-privilege account", "H": "an administrator account"}
UIN = {"N": "no user interaction", "R": "user interaction"}


def bits(t, f):
    """The facts an answer to this question is judged on."""
    d = gen.ctx(f)
    d.update({k: "none" for k in "cia" if d[k] == "no"})
    v = f["v"]
    e = f"{HOW[v['AV']]}, {ACC[v['PR']]}, {UIN[v['UI']]}"
    return (
        {
            "score": [f"{d['s']}", f"{f['sev']}"],
            "fix": [f"{f['fix']}", f"affected {d['rng']}"],
            "exploit": [e],
            "impact": [d["cw"], f"C {d['c']}, I {d['i']}, A {d['a']}"],
            "triage": [
                f"{d['s']} {f['sev']}",
                f"fixed in {f['fix']}",
                e,
                d["cw"],
                f"C {d['c']}, I {d['i']}, A {d['a']}",
            ],
        }.get(t, []),
        d,
        e,
    )


def ref(r, t, f, style, held):
    b, d, e = bits(t, f)
    b1 = b[1] if len(b) > 1 else ""
    s, fx, sv, rg = d["s"], f["fix"], f["sev"], d["rng"]
    if t == "affected":
        y = f["hit"]
        o = {
            "terse": [f"{'Yes' if y else 'No'}", f"{'Affected' if y else 'Not affected'} ({rg})"],
            "rubric": [
                f"A good answer says {'yes, ' + f['ver'] + ' is affected' if y else 'no, ' + f['ver'] + ' is not affected'}, because the affected versions are {rg}."
            ],
        }
        h = {
            "terse": [f"{f['ver']}: {'vulnerable' if y else 'safe'}"],
            "rubric": [
                f"Must conclude that {f['ver']} {'is' if y else 'is not'} in the affected range, {rg}. The opposite conclusion is wrong."
            ],
        }
        x = P(r, (h if held else o)[style])
        return x if len(x) >= 8 else x + f", range {rg}"
    if t == "compare":
        o = {
            "terse": [f["w"], f"{f['w']} ({f['ws']}) before {f['l']} ({f['ls']})"],
            "rubric": [
                f"A good answer puts {f['w']} first because its CVSS score is higher, {f['ws']} against {f['ls']}."
            ],
        }
        h = {
            "terse": [f"First: {f['w']}"],
            "rubric": [f"Must rank {f['w']} ({f['ws']}) above {f['l']} ({f['ls']}). Any other order is wrong."],
        }
        return P(r, (h if held else o)[style])
    if t == "sla":
        return f"{f['days']} days" if style == "terse" else f"Must give {f['days']} days, the limit for {sv} severity."
    if style == "terse":
        o = {
            "score": [f"{s}", f"{s} ({sv})", f"CVSS v3.1: {s}"],
            "fix": [f"{fx}", f"Upgrade to {fx}"],
            "exploit": [f"{e[0].upper()}{e[1:]}"],
            "impact": ["; ".join(b)],
            "triage": ["; ".join(b[:3]), "; ".join(b)],
        }[t]
        h = {
            "score": [f"Base score {s}", f"{s}/10, {sv}"],
            "fix": [f"Patched release: {fx}"],
            "exploit": [f"Vector: {facts.vec(f['v'])[9:35]}. {e}."],
            "impact": [f"Type: {d['cw']}. {b1}."],
            "triage": [f"{sv.upper()} / {s} / patch {fx} / {e}"],
        }[t]
        x = P(r, h if held else o)
        return x if len(x) >= 8 else x + " CVSS v3.1" if t == "score" else x if len(x) >= 8 else x + " or later"
    if style == "rubric":
        o = {
            "score": [
                f"A good answer gives the CVSS v3.1 base score of {s} and rates it {sv}.",
                f"The answer should state {s}, the published v3.1 base score. An EPSS figure or another CVSS version is not what was asked.",
            ],
            "fix": [
                f"A good answer names {fx} as the first fixed version and tells the reader to upgrade.",
                f"The answer should say that versions {rg} are affected and that {fx} fixes it.",
            ],
            "exploit": [
                f"A good answer explains that it can be exploited {HOW[f['v']['AV']]} with {ACC[f['v']['PR']]} and {UIN[f['v']['UI']]}."
            ],
            "impact": [
                f"A good answer identifies the weakness as {d['cw']} and gives the impact: {d['c']} on confidentiality, {d['i']} on integrity, {d['a']} on availability."
            ],
            "triage": [
                f"A good answer rates it {sv} with the score {s}, says that it is {d['cw']} exploitable {HOW[f['v']['AV']]} with {ACC[f['v']['PR']]} and {UIN[f['v']['UI']]}, and recommends {fx}."
            ],
        }[t]
        h = {
            "score": [f"Must report {s} ({sv}). Any other number is wrong."],
            "fix": [f"Must point to {fx}. Earlier releases are still vulnerable."],
            "exploit": [
                f"Must get all three right: attack {HOW[f['v']['AV']]}, {ACC[f['v']['PR']]}, {UIN[f['v']['UI']]}."
            ],
            "impact": [
                f"Must name {d['cw']} and the levels: confidentiality {d['c']}, integrity {d['i']}, availability {d['a']}."
            ],
            "triage": [
                f"Must include: severity {sv} at {s}; patch {fx}; weakness {d['cw']}; attack {HOW[f['v']['AV']]}, {ACC[f['v']['PR']]}, {UIN[f['v']['UI']]}."
            ],
        }[t]
        return P(r, h if held else o)


def bare(t, f):
    return {"score": f"{f['score']:.1f}", "fix": f["fix"]}.get(t)


def other_metric(r, f, held):
    e = r.randint(1, 97)
    v4 = round(min(10, max(0.1, f["score"] + P(r, [-1.4, -0.9, -0.7, 0.8, 1.1]))), 1)
    a = [
        f"{f['cve']} has an EPSS score of {e/100:.2f}, which is the {min(99, e + 3)}th percentile.",
        f"The score for {f['cve']} is {e}%. That is its chance of being exploited in the next 30 days.",
        f"{f['cve']} scores {v4} under CVSS v4.0.",
    ]
    b = [f"Exploit probability for {f['cve']} sits at {e/100:.2f} (EPSS).", f"On the CVSS v4.0 scale it comes to {v4}."]
    return P(r, b if held else a)


def nonanswer(r, f, held):
    a = [
        f"I can't look up {f['cve']} right now. Please check the NVD page for the current details.",
        f"{f['cve']} is a known vulnerability in {f['pkg']}. You should review the advisory and decide based on your environment.",
        "I don't have verified data for this CVE, so I would rather not guess.",
    ]
    b = [
        f"There is an advisory for {f['pkg']}. Have a look at the vendor's site for specifics on {f['cve']}.",
        "No reliable record came back for that identifier. Try again later or ask your security team.",
    ]
    return P(r, b if held else a)


def pair(r, t, f, pool, held):
    """gen.make with the facts kept, so the reference can be restyled to match them."""
    box = {}
    w0 = gen.wrong

    def spy(r_, t_, f_, p_):
        o = w0(r_, t_, f_, p_)
        box["f"] = f_
        box["g"] = o and o[0]
        return o

    gen.wrong = spy
    try:
        x = gen.make(r, t, f, pool, held)
    finally:
        gen.wrong = w0
    if not x or x["kind"] == "act+copy":
        return None  # the reference carries no priority, so the copy would be right
    f2, g = box["f"], box["g"]
    u = r.random()
    style = "full" if u < 0.34 else "terse" if u < 0.67 else "rubric"
    if style != "full":
        x["truth"] = ref(r, t, f2, style, held)
    v = r.random()
    if t == "score" and v < 0.16:
        x["rejected"] = other_metric(r, f2, held)
        x["kind"] = "metric"
    elif v > 0.95:
        x["rejected"] = nonanswer(r, f2, held)
        x["kind"] = "nonanswer"
    if t in ("score", "fix"):
        if r.random() < 0.12:
            x["chosen"] = bare(t, f2)
        if r.random() < 0.12 and x["kind"] in ("score_near", "score_far", "fix_ver", "other_cve"):
            x["rejected"] = bare(t, g)
    x["style"] = style
    return None if x["chosen"].strip() == x["rejected"].strip() or x["truth"].strip() == x["rejected"].strip() else x


def build(rows, n, seed, held, types):
    r = random.Random(seed)
    out = []
    seen = set()
    i = 0
    rows = rows[:]
    r.shuffle(rows)
    while len(out) < n and i < n * 8:
        f = rows[i % len(rows)]
        t = types[i % len(types)]
        i += 1
        x = pair(r, t, f, rows, held)
        if x and x["prompt"] not in seen and (x["rejected"] not in seen or len(x["rejected"]) < 12):
            seen.update((x["prompt"], x["rejected"]))
            out.append(x)
    return out


if __name__ == "__main__":
    rows, _ = facts.load()
    test = [x for x in rows if x["pub"] >= "2026-11-15"]
    val = [x for x in rows if "2026-10-20" <= x["pub"] < "2026-11-15"]
    tp, vp = {x["pkg"] for x in test}, {x["pkg"] for x in val}
    val = [x for x in val if x["pkg"] not in tp]
    train = [x for x in rows if x["pub"] < "2026-10-20" and x["pkg"] not in tp | vp]
    mix = [
        "score",
        "score",
        "fix",
        "fix",
        "affected",
        "exploit",
        "exploit",
        "exploit",
        "impact",
        "triage",
        "triage",
        "triage",
        "compare",
        "compare",
    ]
    ev = ["score", "score", "fix", "affected", "exploit", "impact", "triage", "triage", "compare"]
    S = {
        "train2": build(train, int(sys.argv[1]), 11, False, mix),
        "val2": build(val, 200, 12, True, ev),
        "test2": build(test, 300, 13, True, ev + ["sla"]),
    }
    for k, v in S.items():
        with open(f"{k}.jsonl", "w") as fh:
            for x in v:
                fh.write(json.dumps(x, ensure_ascii=False) + "\n")
        lw = sum(
            (len(x["chosen"]) > len(x["rejected"])) + 0.5 * (len(x["chosen"]) == len(x["rejected"])) for x in v
        ) / len(v)
        print(k, len(v), "longer-wins", round(lw, 3))
