"""Score pair files with the base model and with an adapter, in float32.

usage: evaluate.py --kit KIT --base BASE --adapter DIR test.jsonl [more.jsonl ...]
"""

import argparse
import json
import sys

import torch
from peft import PeftModel
from transformers import AutoModelForSequenceClassification

ap = argparse.ArgumentParser()
ap.add_argument("--kit", required=True, help="checkout of telegraph-wasm-baseline")
ap.add_argument("--base", required=True, help="foundation/training-base")
ap.add_argument("--adapter", required=True, help="folder with adapter_model.safetensors")
ap.add_argument("files", nargs="+")
a = ap.parse_args()

sys.path.insert(0, a.kit)
from float_runtime import train_adapter as T  # noqa: E402

T.verify_training_base(a.base)
tok = T.load_foundation_tokenizer(a.base)
base = AutoModelForSequenceClassification.from_pretrained(
    a.base, num_labels=2, torch_dtype=torch.float32, attn_implementation="eager"
)


@torch.no_grad()
def right(model, rows):
    texts = [T.render_with_ref(r["prompt"], r["truth"], r[k]) for r in rows for k in ("chosen", "rejected")]
    order = sorted(range(len(texts)), key=lambda i: len(texts[i]))
    score = [0.0] * len(texts)
    for s in range(0, len(order), 8):
        b = order[s : s + 8]
        e = tok([texts[i] for i in b], truncation=True, max_length=512, padding=True, return_tensors="pt")
        logits = model(input_ids=e["input_ids"], attention_mask=e["attention_mask"]).logits
        for i, x in zip(b, (logits[:, 1] - logits[:, 0]).tolist()):
            score[i] = x
    return sum(c > r for c, r in zip(score[::2], score[1::2]))


sets = {f: [json.loads(line) for line in open(f)] for f in a.files}
before = {f: right(base.eval(), rows) for f, rows in sets.items()}
adapted = PeftModel.from_pretrained(base, a.adapter).eval()
for f, rows in sets.items():
    print(f"{f}: base {before[f]}/{len(rows)}, adapter {right(adapted, rows)}/{len(rows)}", flush=True)
