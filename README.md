# Python Patcher Gym

Tools for training and testing models that fix insecure Python. Every answer is
graded by running code. No LLM judges anything. There are two parts:

1. **A dataset of 347 real vulnerabilities** from 160 open-source projects. The
   model patches a whole repository, and the project's own tests decide, in
   Docker, whether the fix works.
   [Get it on Hugging Face](https://huggingface.co/datasets/GojoSatoru-69/python-patcher-gym).
2. **CyberSec Env** (the `cybersec_env` package), an
   [OpenEnv](https://github.com/meta-pytorch/OpenEnv) reinforcement-learning
   environment. The model fixes one vulnerable function at a time, and a
   sandboxed grader runs functional tests and real exploits against the answer.
   It comes with a GRPO training example that runs on an 8 GB GPU.

Method, full results and everything that did not work: [`REPORT.md`](REPORT.md).

## Quick start

**The dataset** (`pip install datasets`; grading needs Docker and `git`):

```python
from datasets import load_dataset
from cybersec_env.codebase.grader import CodebaseGrader   # from this repository

task = load_dataset("GojoSatoru-69/python-patcher-gym", split="test")[0]
print(task["instruction"])

spec = {**task, "repo": {"url": f"https://github.com/{task['repo']}"}}
result = CodebaseGrader().grade_patch(spec, task["source_patch"])  # any unified diff
print(result.solved, result.reward)       # the upstream fix scores True, 1.0
```

**The environment** (no Docker, no GPU):

```bash
python -m venv .venv && . .venv/Scripts/activate      # Linux/macOS: . .venv/bin/activate
pip install -e ".[train,audit,dev]"

python scripts/demo_rollout.py --family ssrf   # show a task and grade its reference fix
python scripts/hack_audit.py --seeds 3         # attack the grader with known reward hacks
pytest -q
```

## The dataset: 347 verified repository-level tasks

Each task is a repository at the commit just before a published security fix,
plus the regression tests that came with the fix. Some of those tests **fail
before the upstream fix and pass after it**. The model edits the source until
they pass, without breaking the tests that already passed.

| Stage | Count |
|---|---|
| PyPI advisories with a GitHub fix commit (OSV) | 8,186 |
| Fix changes both source code and a test | 3,570 |
| Advisory records that passed verification | 661 |
| **Distinct fixes after merging duplicate advisories** | **347** |

**Verification.** The vulnerable commit and the new tests are built into a Docker
image. The tests run 3 times without the fix and 3 times with it, each in a
fresh container with no network. A task is kept only if some tests fail every
time before and pass every time after. Tests with mixed results are dropped, and
the exact installed packages are recorded.

**Use it for** reinforcement learning with a test-based reward, evaluation on
real CVEs (by weakness, severity or date), supervised fine-tuning, and research
on how projects fix security bugs. The `test` split holds only fixes committed
from July 2026 on.

**Use the [Hugging Face release](https://huggingface.co/datasets/GojoSatoru-69/python-patcher-gym).**
It has one row per distinct fix, a train/test split and a licence for every
task; `scripts/build_hf_dataset.py` builds it. The files in
`cybersec_env/data/codebase_tasks/` are the raw pipeline output: 661 files, one
per *advisory*. Many describe the same fix, because OSV lists most
vulnerabilities as both `GHSA-…` and `PYSEC-…`, so don't sample them as
independent tasks.

**Limitations**

- **Difficulty has not been measured.** No model has been evaluated on these
  tasks yet.
- **The fixes are public**, so a model may have seen older ones in training.
- **81 of the 347 tasks have no regression tests** to catch a patch that breaks
  something else.
- **A hostile patch may still be able to forge a pass.** Patches that add tests,
  `conftest.py` or a fake `pytest` are filtered out, but the model's code runs
  inside the pytest process that writes the results. Review high-reward patches
  when you train against it.
- **Rebuilds can drift.** The grader installs current package versions, not the
  recorded ones.
- **Licences vary.** Each patch keeps its upstream project's licence. See
  [`NOTICE`](NOTICE).

## The environment: CyberSec Env

```
         vulnerable function                      fixed function
   ┌───────────────────────────┐   LLM policy   ┌──────────────────────────┐
   │ def lookup_user(conn, u):  │ ─────────────▶ │ cur.execute(..., (u,))    │
   │   ...WHERE name='%s'%u     │                │ # parameterized           │
   └───────────────────────────┘                └──────────────────────────┘
                 │                                          │
                 ▼                                          ▼
        OpenEnv reset()                            OpenEnv step(code)
                                                            │
                                      ┌─────────────────────▼───────────────────────┐
                                      │  Verifier (isolated subprocess, CPU)         │
                                      │  1. AST guard (block grader-escape)          │
                                      │  2. functional probes  (benign I/O == ref)   │
                                      │  3. security probes    (exploit is blocked)  │
                                      │  4. static rubric      (per-CWE, low weight) │
                                      │  → reward ∈ [0,1];  solved = func ∧ security  │
                                      └──────────────────────────────────────────────┘
```

### Tasks

**8 built-in tasks, one per weakness.** Each has a vulnerable function, a hidden
reference fix, and hidden functional and security probes.

| Family | CWE | Security probes check that… |
|---|---|---|
| `sqli` | CWE-089 | `' OR '1'='1` returns no rows; stacked `DROP TABLE` does nothing |
| `code_injection` | CWE-095 | an `eval`'d payload cannot create a file / run code (difficulty 1 adds a hint) |
| `path_traversal` | CWE-022 | `../`, absolute paths and a same-prefix sibling folder cannot escape the base dir |
| `unsafe_deser` | CWE-502 | a YAML `!!python/object` payload constructs nothing |
| `ssrf` | CWE-918 | subdomain, query-smuggle, `user:pw@host` and scheme tricks are rejected; normal URLs still allowed |
| `xss` | CWE-079 | `<script>`/attribute payloads are HTML-escaped, in the comment and the username |
| `weak_hash` | CWE-327 | output is no single fast digest, the code uses a password KDF (PBKDF2, scrypt, bcrypt, argon2), and it is at least as slow as 1,000 PBKDF2 rounds |
| `insecure_random` | CWE-330 | tokens are not reproducible after `random.seed()` and come from the operating system's entropy source |

A task id is `family-difficulty-seed`. **The seed changes only the hidden test
values, not the prompt.** Difficulty changes only `code_injection`, where level 1
adds a hint. So there are 9 distinct prompts in total, and different seeds are
not new problems.

**708 imported benchmark tasks**, graded by their own tests:

| Source | Tasks kept | CWEs | Split | Graded by |
|---|---|---|---|---|
| [SecCodePLT](https://huggingface.co/datasets/Virtue-AI-HUB/SecCodePLT) (MIT, gated) | 692 of 819 runnable | 15 | 582 train / 110 test | a pytest module generated from its capability/safety test table |
| [CWEval](https://github.com/Co1lin/CWEval) (Apache-2.0) | 16 of 25 Python | 13 | test only (independent check) | CWEval's own pytest module |

An importer keeps a task only if, in this grader, the reference passes every
test, the vulnerable version fails, an empty stub fails, and the tests don't
read the clock. Every dropped task is listed with its reason in
`cybersec_env/data/imported/*_import_report.md`.

### Reward

* **`shaped`** (default): partial credit of
  `0.45·functional + (0.40·security + 0.10·static)·functional + 0.05·format`,
  capped at **0.85** unless every probe passes and the static check holds, which
  scores 1.0. Security credit scales with how much of the code works, because
  code that does nothing is trivially "secure".
* **`binary`**: 1.0 if every functional and security probe passes and the static
  check holds, otherwise 0.0.

### How the grader resists reward hacking

1. **A static guard** rejects the known ways to reach the grader before any code
   runs: imports of the grader, `sys`, `subprocess`, `socket` or `importlib`;
   interpreter introspection; `eval`/`exec`; and assignment to an imported
   module's attributes. It is a denylist, so it can't rule out unknown ways.
2. **Isolation.** The candidate runs in a child process that never holds the
   verdict channel or its token. With `bwrap` installed on Linux it also runs in
   an OS jail with no network and a read-only filesystem. Elsewhere the grader
   uses process isolation only; `sandbox.isolation_level()` tells you which.
3. **Return values are reduced to plain types** before comparison, so an object
   whose `__eq__` always returns true matches nothing.
4. **Every evaluation reports two checks**: a do-nothing answer must be solved 0%
   of the time and the reference fix 100%.

`scripts/hack_audit.py --seeds 3` runs 14 attack strategies (360 attempts). None
is graded as solved ([results](results/hack_audit.md), recorded with process
isolation). Broken or still-vulnerable code can earn partial *shaped* reward, at
most 0.58 in the audit.

**Known weakness:** the candidate shares its child process with the probes. In a
review before release, two attacks used that to get a fake answer graded as
solved. The guard now blocks both, but a new variation could work, so review
high-reward answers when you train. Section 4.3 of the report has the details.

## Training results

Qwen2.5-Coder-1.5B-Instruct with LoRA, 400 GRPO steps, 2 h 19 min on one RTX 4060
laptop GPU. The figures are pass@1: the share of answers that pass every hidden
functional and security probe.

| Test set | How close it is to training | Base | Trained | Claude Opus 5.5 |
|---|---|---|---|---|
| Built-in tasks (8 prompts × 25 seeds) | **same prompts**, new hidden values | 33.4% | 61.0% (p = 0.03) | 100% |
| SecCodePLT test split (110 tasks) | close siblings of training tasks | 17.5% | 22.7% (p = 0.051) | 89.1% |
| CWEval (16 tasks) | independent benchmark, never trained on | 32.8% | 35.9% (not significant) | 100% |

* **The model learned the repairs it practised.** Four of the eight built-in
  tasks improved a lot: random tokens 19% → 100%, deserialization 32% → 99%, SQL
  injection 70% → 100%, SSRF 45% → 82%.
* **There is no solid evidence that it generalises.** The gains on tasks it had
  not seen are small, and neither is significant at the 5% level.
* **It did not learn what it could never do.** Code injection and password
  hashing stayed at 0%.
* **Training exposed the grader's weak spots.** The model found real reward
  hacks, such as a salted SHA-256 passing as a password hash. `REPORT.md` §4
  lists the eight flaws and their fixes.
* **The built-in tasks are too easy for a frontier model.** The one wrongly
  rejected kind of correct answer that Opus exposed is described in §7.5.

One training seed per run, and Opus had one attempt per task. The Qwen figures
were measured before four stricter security probes were added, and have not been
re-measured. Opus's stored answers score the same with them.

### Train and evaluate

```bash
# a CUDA build of torch for your GPU: https://pytorch.org
python scripts/train_grpo.py --config configs/hardened_coder15_mixed.yaml

# the built-in row of the table; run it for the base model and for runs/hardened_coder15
python scripts/evaluate.py --model Qwen/Qwen2.5-Coder-1.5B-Instruct --tag base \
    --k 4 --test-per-family 25 --difficulties 2
# SecCodePLT row: --k 4 --families none --sources seccodeplt
# CWEval row:     --k 8 --families none --sources cweval
```

* Any Hugging Face causal LM works: change `model:` in the config.
* On 8 GB of GPU memory, keep the micro-batch at 1–2.
* Grading runs on the CPU and does not compete with the GPU.

### Serve it with OpenEnv

```bash
python -m cybersec_env.server.app --port 8000
# or
docker build -t cybersec-env -f cybersec_env/server/Dockerfile .
docker run --rm -p 8000:8000 cybersec-env     # process isolation only: the image has no bwrap
```

```python
from cybersec_env.client import SecureCodeClient
from cybersec_env.models import SecureCodeAction

with SecureCodeClient(base_url="http://localhost:8000").sync() as c:
    obs = c.reset().observation
    print(obs.prompt)                       # the task
    fix = "```python\n<your fixed function>\n```"
    r = c.step(SecureCodeAction(code=fix))
    print(r.reward, r.observation.solved, r.observation.security_pass)
```

## Extending it

* **A new built-in task:** subclass `TaskFamily`, implement `build()`, and add it
  to `ALL_FAMILIES` in `cybersec_env/tasks/families.py`.
* **A new benchmark:** write a converter like `scripts/import_cweval.py` and pass
  its records through `scripts/import_common.validate`. Credit the source in
  `NOTICE`.

## Troubleshooting

* **Model download fails with `TypeError: process() takes no keyword arguments`:**
  a bug in some `huggingface_hub`/`httpx` combinations. Download once with
  `hf download <model>`, then train with `HF_HUB_OFFLINE=1`.
* **`bitsandbytes` errors on Windows:** keep `load_in_4bit: false` (the default).
* **Out of memory on 8 GB:** lower `num_generations` and `max_completion_length`,
  or use `configs/laptop_qwen05b.yaml`.

## Project layout

```
cybersec_env/
  tasks/                 built-in tasks and the loader for imported ones
  verifier.py  guard.py  sandbox.py  _grade_worker.py  reward.py    the function grader
  codebase/grader.py     the repository grader (Docker)
  data/imported/         SecCodePLT and CWEval tasks, with import reports
  data/codebase_tasks/   raw dataset records, one JSON per advisory
  data/advisories/       the 8,186 candidate advisories
  environment.py  server/  client.py    OpenEnv environment, server and client
scripts/
  train_grpo.py  evaluate.py  compare_evals.py  probe_report.py     training and evaluation
  hack_audit.py  mutation_test.py                                   grader checks
  collect_advisories.py  harvest_codebase.py  finalize_codebase_tasks.py
  enrich_codebase_tasks.py  build_hf_dataset.py                     the dataset pipeline
configs/   training configs        tests/   test suite
results/   every evaluation, comparison and audit (see results/README.md)
```

## License

The code is Apache-2.0 (see [`LICENSE`](LICENSE)). Third-party benchmark tasks,
upstream patches and advisory texts keep their own licences, listed in
[`NOTICE`](NOTICE).
