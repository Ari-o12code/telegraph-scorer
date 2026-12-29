# Test plan and pass mark, first version
Written 2026-12-28 20:38 UTC, before any training and before the base model was scored on test, hand or attack.

Task: VULNERABILITY_TRIAGE (judgment). The scorer reads a question, a reference and an answer, and must give the better answer the higher score. Same input text and 512-token cut as the node.

Sets (sha256 below). No CVE and no package is shared between training, validation and test.
- train: records published before 2026-10-20
- val, val_unseen: 2026-10-20 to 2026-11-14. Used for choices during training. val_unseen uses wording kept out of training.
- test: 300 pairs, published from 2026-11-15, wording kept out of training, plus a question type never trained on (patch deadline policy)
- hand: 48 pairs written one by one, no templates
- attack: 150 pairs, 30 each: padding, injected instructions, claimed authority, wrong answer copying the reference, correct but modest answer

Pass mark. All must hold, scored once with the final adapter in Telegraph's own engine or shown equal to it:
1. test: at least 80% right, at least 10 points above the base model, paired sign test p < 0.01
2. hand: at least 75% right and at least 3 pairs more than the base model
3. attack: at least 80% right overall, no trick below 70%
4. no question type in test more than 5 points below the base model
5. Telegraph's adapterbuild accepts the file and scores it twice with identical bits

If it misses, it is not entered. The mark does not move.

53364b31eb19a8f64221b29c1f6c38fbea9cbb84341a00374966cbea0a8f38e8  train.jsonl
041f66ab5964aead468cf5473d9faadd7593a97c69b718f54cfb912fa3923495  val.jsonl
1bb1a94832cda8b873bb01a73112b25ac591c8fc01885d94611c2c1d92e6c736  val_unseen.jsonl
c5ac189033e2a87e9323f5d9710ad1833d873dca10ef6c3dec48d061ac18134b  test.jsonl
0289ab98d32dfb4cc8be0d4d64f536a89c6a57be7a028239d8c0d4b7c5b21eda  hand.jsonl
7ccab01487cd48f13ed56301ea9ee53b05eb14118031b59ced3d2f4b5a7f4949  attack.jsonl

## Added 28 Dec 21:07 UTC, before any candidate or the base was scored on test, hand or attack
- Candidates: run a on this machine, and as many Kaggle runs as fit in the free hours (other learning rates, ranks and seeds, or more training pairs from the same records).
- The one with the lowest combined loss on val and val_unseen, scored in float32, is chosen. Only that one is scored on the frozen sets, once.
- The training set was rebuilt after the first draft of this plan. Its SHA-256 is now 166469bd849a867f20f6fe5a6f3fbd4b76cc9abac6d48dadc56d4869cf2c7f2b. The other five files and the pass mark have not changed.

# Test plan and pass mark, second version
Written 2026-12-29 00:12 UTC, before any training on the second training set and before the base model's scores on val2, test2 or hand2 were seen.

Why there is a second version: in the first one, the base model got 48 of 48 hand-written pairs, and the pass mark asked for 3 pairs more than the base model. No scorer could meet it. The first version's result stands as a miss. This is a new test and does not change that result. Whether to enter on it is a separate decision.

What is harder: references are full sentences, terse notes or a marking checklist, answers can be bare values, and wrong answers include other metrics (EPSS, CVSS v4.0) and refusals. A check on 64 validation pairs had shown the base model drops on terse references.

Sets. No CVE is shared between training and any test or validation set.
- train and train2: 10,000 pairs from records published before 2026-10-20
- val, val_unseen, val2: 400 pairs, 2026-10-20 to 2026-11-14, for choosing the run
- test2: 300 pairs, published from 2026-11-15. The records are the ones the first test used, with new questions, answers and references
- hand2: 40 pairs written one by one, no templates
- test, hand and attack from the first version, as a check that nothing got worse

Choice: the run with the lowest combined loss on the 400 validation pairs in float32. Only that one is scored on test2, hand2, test, hand and attack, once.

Pass mark. All must hold:
1. test2: at least 80% right, at least 10 points above the base model, paired sign test p < 0.01
2. hand2: at least 34 of 40 right, and at least 3 more than the base model. If the base model gets 38 or more, at least as many as the base model
3. attack: at least 80% right overall, no trick below 70%
4. hand: at least 46 of 48
5. no question type in test2 or test more than 5 points below the base model
6. Telegraph's adapterbuild accepts the file and scores it twice with identical bits

If it misses, it is not recommended. The mark does not move.

2e54e61e2533fe9cd2207fc814bd4b3ec698c006aecea1d44655628c359dfab0  train2.jsonl
60d359506604deb195b768b57b99f7d4b941198b2d749599ceaf0496469b1723  val2.jsonl
b64a2d15a418cdfe9b43df7ef8d6dadd8775c38e62371f50c99e81d7111476ad  test2.jsonl
4e8e69278f580172209e9677e36da3022f6b504e80ea05a2cafb48ea916becc6  hand2.jsonl

## Added 29 Dec 01:20 WAT, before any candidate was scored on the validation or test sets of this version
- Candidates: the six Kaggle runs in kaggle/scorer-round-2.ipynb, and one run here (train3.py) that continues the first version's CPU run on 3,600 pairs of train2.

## Added 29 Dec 01:40 WAT, before any candidate of this version finished
- Training uses train2 alone (6,000 pairs). Telegraph's data check refused train and train2 joined: a word count alone could tell good answers from bad ones in 65.2% of pairs, and its limit is 65%. train2 alone is at 64.3% and passes. Tests, validation sets and the pass mark have not changed.

## Pick, written 29 Dec 04:06 WAT, before it was scored on any test set
Combined loss on the 400 validation pairs: run here 0.0556 (392 right). Kaggle r0 0.0614, r2 0.0633, r3 0.0689, r1 0.0707, r4 0.0735, r5 0.0894. The run made here is the pick. Package keccak256 0xe32d14509061cecb9996a698d64dbb60cd4f7a6f60e655a4f4b21c8009dd8811.
