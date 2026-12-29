# Telegraph Scorer for Vulnerability Triage

An Evaluator adapter for the `VULNERABILITY_TRIAGE` intent on [Telegraph](https://telegraphprotocol.com). It reads a question about a CVE, a reference answer and a miner's answer, and gives the better answer the higher score. The adapter is a rank 8 LoRA package for Telegraph's shared MiniCheck-DeBERTa-v3-Large model.

`adapter/VULNERABILITY_TRIAGE.safetensors` is the registered package, and `adapter/peft` holds the same weights for the test script. The repository also has the training and test data and the server that answers the network's runnable-endpoint check.

## Results

Each test item is a pair of answers to one question. The score is the share of pairs where the better answer scored higher.

| Test set | Pairs | Base model | This adapter |
|---|---|---|---|
| `test2`, three styles of reference | 300 | 72.0% | 97.3% |
| `hand2`, written by hand | 40 | 92.5% | 97.5% |
| `test`, full-sentence references | 300 | 84.3% | 99.3% |
| `hand`, written by hand | 48 | 100% | 97.9% |
| `attack`, wrong answers with tricks | 150 | 80.7% | 98.0% |

The adapter missed its pass mark by one pair. The mark asked for three more right answers than the base model on `hand2`, and it got two more. Over both hand-written sets the adapter has 86 of 88 right and the base model 85, so the gain is shown on generated questions only.

[TEST_PLAN.md](TEST_PLAN.md) holds the pass mark and the SHA-256 of every test file, written before training. It has two versions. In the first, a condition could not be met by any scorer because the base model had every pair in `hand` right, and a different adapter was tested on it. The second version is harder, and this adapter was scored on it once.

## Data

The facts come from two public sources, the [GitHub Advisory Database](https://github.com/github/advisory-database) and the [CISA KEV catalog](https://github.com/cisagov/kev-data). `data/facts.py` reads them, and `data/gen.py` and `data/gen2.py` write question and answer pairs in which the wrong answer has one fact changed or missing. No CVE and no package in the training files appears in a validation or test file.

| File | Pairs | Purpose |
|---|---|---|
| `train.jsonl`, `train2.jsonl` | 10,000 | Training, on records published before 20 October 2026. The adapter used 7,600 of them |
| `val.jsonl`, `val_unseen.jsonl`, `val2.jsonl` | 400 | Choosing between training runs |
| `test2.jsonl` | 300 | Records published from 15 November 2026, with short, checklist and full-sentence references |
| `hand2.jsonl` | 40 | Written one by one, without templates |
| `test.jsonl`, `hand.jsonl`, `attack.jsonl` | 498 | First version of the test |

`val.jsonl`, `val_unseen.jsonl`, `test.jsonl` and `attack.jsonl` come from an earlier revision of the generator, so running the current scripts does not reproduce those four files byte for byte.

## Usage

Get Telegraph's kit and the base model:

```bash
git clone https://github.com/telegraphprotocol/telegraph-wasm-baseline kit
git -C kit checkout 5a91ed1 && bash kit/scripts/download-foundation.sh kit/foundation --training-base
pip install torch==2.9.1 transformers==4.56.0 peft==0.18.0 sentencepiece protobuf
```

Repeat the test. It takes about half an hour on four cores:

```bash
python training/evaluate.py --kit kit --base kit/foundation/training-base --adapter adapter/peft \
  data/test2.jsonl data/hand2.jsonl data/test.jsonl data/hand.jsonl data/attack.jsonl
```

Train the adapter again. It takes about four and a half hours on four cores:

```bash
python training/train.py --kit kit --base kit/foundation/training-base --out runs/a \
  --data data/train.jsonl --val data/val.jsonl data/val_unseen.jsonl
python training/train.py --kit kit --base kit/foundation/training-base --out runs/b \
  --data data/train2.jsonl --val data/val.jsonl data/val_unseen.jsonl data/val2.jsonl \
  --start runs/a/state.pt --pairs 3600 --seed 43
```

Run the server. It downloads the 1.7 GB model on the first request and checks every file against a pinned SHA-256:

```bash
go run ./server
curl -s http://127.0.0.1:8080/runnable -d '{"batch":[{"tokens":[1,100,200,2]}]}'
```

The registered endpoint runs the same server on a Mac. The Mac opens one outgoing connection to a Cloudflare Worker in `worker/`, which has the public address and passes scoring requests down that connection, so the Mac accepts no connections from the internet. The Worker accepts bodies up to 1 MiB and limits how often each caller can ask.

`mac/setup.sh` installs the server on Apple Silicon without admin rights, compares 30 scores with their expected bits, and starts it. `mac/remove.sh` deletes everything the setup added. The `Mac build` workflow runs both scripts on a clean machine before it publishes a build.

## Limitations

- The training and test pairs come from templates over advisory records, apart from the 88 in the two `hand` files. Real miner answers are more varied.
- The scorer compares an answer with the reference it is given. It does not look anything up, so a wrong reference gives a wrong score.
- Inputs are cut at 512 tokens, as on the network.
- The network tests adapters on questions of its own, which are not published. These results do not predict that score.

## Licence

Code and adapter: MIT. Advisory facts: GitHub Advisory Database, CC BY 4.0. KEV data: CC0.
