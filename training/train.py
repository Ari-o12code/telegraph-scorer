"""Train the LoRA adapter on Telegraph's pinned base weights, on a CPU.

usage: train.py --kit KIT --base BASE --data train.jsonl --val val.jsonl ... --out DIR [--start DIR/state.pt]
"""

import argparse
import json
import math
import random
import sys
from pathlib import Path

import torch
from torch.nn.functional import pad, softplus

ap = argparse.ArgumentParser()
ap.add_argument("--kit", required=True, help="checkout of telegraph-wasm-baseline")
ap.add_argument("--base", required=True, help="foundation/training-base")
ap.add_argument("--data", required=True)
ap.add_argument("--val", nargs="+", required=True)
ap.add_argument("--out", type=Path, required=True)
ap.add_argument("--start", help="state.pt of an earlier run to continue from")
ap.add_argument("--pairs", type=int, help="use only this many pairs")
ap.add_argument("--lr", type=float, default=2e-4)
ap.add_argument("--seed", type=int, default=42)
a = ap.parse_args()

sys.path.insert(0, a.kit)
from float_runtime import train_adapter as T  # noqa: E402

BATCH, ACCUMULATE = 2, 4
torch.manual_seed(a.seed)
rnd = random.Random(a.seed)

model, tok = T.build_model(a.base, T.Hyperparams(grad_checkpointing=False, lora_dropout=0.05))
params = [p for p in model.parameters() if p.requires_grad]
opt = torch.optim.AdamW(params, lr=a.lr, weight_decay=0.01)
collate = T.PairCollator(tok, 512)
if a.start:
    with torch.no_grad():
        for p, q in zip(params, torch.load(a.start)["P"], strict=True):
            p.copy_(q)

pairs = T.read_pairs_jsonl(a.data)
rnd.shuffle(pairs)
pairs = pairs[: a.pairs]
order = pairs[:]
rnd.shuffle(order)
batches = []
for c in range(0, len(order), 64):
    # Similar lengths go together so that little is padded.
    chunk = sorted(order[c : c + 64], key=lambda p: len(p["chosen"]) + len(p["rejected"]) + len(p["prompt"]))
    group = [chunk[i : i + BATCH] for i in range(0, len(chunk), BATCH)]
    rnd.shuffle(group)
    batches += group
steps = len(batches)


def scores(ids, mask):
    with torch.autocast("cpu", torch.bfloat16):
        logits = model(input_ids=ids, attention_mask=mask).logits.float()
    return logits[:, 1] - logits[:, 0]


@torch.no_grad()
def validate():
    model.eval()
    total = right = loss = 0
    for path in a.val:
        rows = [json.loads(line) for line in open(path)]
        texts = [T.render_with_ref(r["prompt"], r["truth"], r[k]) for r in rows for k in ("chosen", "rejected")]
        idx = sorted(range(len(texts)), key=lambda i: len(texts[i]))
        out = [0.0] * len(texts)
        for s in range(0, len(idx), 16):
            b = idx[s : s + 16]
            e = tok([texts[i] for i in b], truncation=True, max_length=512, padding=True, return_tensors="pt")
            for i, x in zip(b, scores(e["input_ids"], e["attention_mask"]).tolist()):
                out[i] = x
        d = torch.tensor(out[::2]) - torch.tensor(out[1::2])
        total, right, loss = total + len(rows), right + int((d > 0).sum()), loss + float(softplus(-d).sum())
    model.train()
    return right, total, loss / total


def fit(x, n, value):
    return pad(x, (0, n - x.shape[1]), value=value)


model.train()
best, running = math.inf, 0.0
for step, batch in enumerate(batches, 1):
    for g in opt.param_groups:
        g["lr"] = a.lr * min(1, step / (steps // 20)) * (0.1 + 0.45 * (1 + math.cos(math.pi * step / steps)))
    b = collate(batch)
    n = max(b["chosen_input_ids"].shape[1], b["rejected_input_ids"].shape[1])
    ids = torch.cat([fit(b[f"{k}_input_ids"], n, tok.pad_token_id) for k in ("chosen", "rejected")])
    mask = torch.cat([fit(b[f"{k}_attention_mask"], n, 0) for k in ("chosen", "rejected")])
    r = scores(ids, mask)
    good, bad = r.chunk(2)
    loss = softplus(bad - good).mean() + 0.001 * (r**2).mean()
    (loss / ACCUMULATE).backward()
    running += loss.item()
    if step % ACCUMULATE == 0:
        torch.nn.utils.clip_grad_norm_(params, 1.0)
        opt.step()
        opt.zero_grad()
    if step % 40 == 0:
        print(f"{step}/{steps} loss {running / 40:.3f}", flush=True)
        running = 0.0
    if step % (steps // 8) == 0 or step == steps:
        right, total, val_loss = validate()
        print(f"{step}/{steps} validation {right}/{total} loss {val_loss:.4f}", flush=True)
        if val_loss < best:
            best = val_loss
            model.save_pretrained(a.out / "best")
            T.save_reward_head(model, a.out / "best")
torch.save({"P": [p.detach().clone() for p in params]}, a.out / "state.pt")
