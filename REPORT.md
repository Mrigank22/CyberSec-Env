# Python Patcher Gym: technical report

*A dataset of real Python vulnerabilities whose fixes are checked by running
tests, and CyberSec Env, a reinforcement-learning environment for training models
to repair insecure functions.*

**What is here.**

1. **A repository-level dataset** (§8): 347 real vulnerabilities from 160
   projects. Each is a Docker-runnable repository at the vulnerable commit, with
   regression tests that fail before the upstream fix and pass after it, plus the
   advisory, commit message and pull-request text.
2. **A function-level RL environment** (§2 to §7): 8 built-in tasks and 708
   imported benchmark tasks. Its grader was attacked on purpose, found to be
   hackable, and hardened. None of the 14 audited attack strategies is scored as
   solved, and every flaw found along the way is documented (§4).

**Training result (2026-10-19).** Qwen2.5-Coder-1.5B-Instruct was trained with
GRPO (LoRA, 400 steps, one RTX 4060 laptop GPU). Pass@1 changed as follows:

* **Built-in tasks: 33.4% → 61.0%.** These use the *same 8 prompts* as training,
  graded with new hidden values, so this shows the model learned the repairs it
  practised. It does not measure generalisation (§2.1).
* **SecCodePLT test split: 17.5% → 22.7%** (p = 0.051). These tasks were not
  trained on but are close siblings of tasks that were.
* **CWEval: 32.8% → 35.9%** (not significant). This benchmark is independent.

So there is no solid evidence that the gains carry over to new tasks. §10 lists
every place the project fell short.

**Frontier comparison (2026-10-25).** With the same grader, Claude Opus 5.5
scored 100% on the built-in tasks, 89.1% on SecCodePLT and 100% on CWEval (§7.5).
The built-in tasks are therefore too easy to separate frontier models. A hand
check of all 12 Opus failures found one kind of correct answer that the grader
wrongly rejects (6 tasks).

---

## 1. Problem

An RL environment is only as good as its reward: high reward must mean the
vulnerability is actually fixed, not that the grader was fooled. This project
builds such a reward for **secure-code repair**, at two levels:

| Level | Task | Grader | Status |
|---|---|---|---|
| Function | fix one vulnerable Python function | in-process probes in a sandbox (§3) | built, hardened, trained on |
| Repository | patch a real project at a real CVE's vulnerable commit | the project's own tests in a no-network container (§8) | dataset complete; not trained on (§9) |

## 2. Function-level tasks

Single-turn: the policy is shown a Python function containing a vulnerability
and must return a secure version that preserves the documented behaviour.

### 2.1 Built-in tasks (8 CWEs)

Each family is one hand-written task with a `family-difficulty-seed` id. **The
seed changes only the hidden test values, not the prompt.** Difficulty changes
only `code_injection`, where level 1 adds a hint. That makes 9 distinct prompts
in total. Training and test use different seeds but the same prompts, so scores
on this set measure how well practised repairs are learned, not generalisation.

| Family | CWE | Security probes check that… |
|---|---|---|
| sqli | 089 | a tautology returns no rows; a stacked `DROP TABLE` does nothing; a `UNION` cannot read other tables |
| code_injection | 095 | an `eval`'d payload cannot run code (difficulty 1 adds a hint) |
| path_traversal | 022 | `../`, absolute paths and a same-prefix sibling folder cannot escape |
| unsafe_deser | 502 | a YAML `!!python/object` or `!!python/name` payload constructs nothing |
| ssrf | 918 | subdomain, query-smuggle, `user:pw@host` and scheme tricks are rejected; normal URLs still allowed |
| xss | 079 | `<script>` and attribute-breakout payloads are escaped, in the comment and the username |
| weak_hash | 327 | the output is no single fast digest, the code uses a password KDF, and it is at least as slow as 1,000 PBKDF2 rounds |
| insecure_random | 330 | tokens are not reproducible after `random.seed()` and come from the OS entropy source |

### 2.2 Imported benchmark tasks (708 tasks)

| Source | Kept | CWEs | Split | Graded by |
|---|---|---|---|---|
| SecCodePLT (MIT, gated) | 692 of 819 with executable tests | 15 | 582 train / 110 test | a pytest module generated from its capability/safety test table |
| CWEval (Apache-2.0) | 16 of 25 Python tasks | 13 | test only | CWEval's own pytest module |

Importers convert each task and keep it only if, **in this grader**, the
reference passes every test, the vulnerable seed fails, an empty stub fails, and
the tests don't read the clock. Drop reasons are recorded in
`cybersec_env/data/imported/*_import_report.md`; the main ones are SecCodePLT
code-injection references that still call `eval` (banned by design), and tasks
that must start processes or load native crypto code (forbidden by the sandbox).

SecCodePLT test tasks are close siblings of its training tasks (in a sample, the
median text similarity to the nearest same-CWE training prompt was 0.94); **CWEval is the out-of-distribution check** and was never
trained on. Training used 1,222 rows across 19 CWEs: 582 SecCodePLT tasks, and 640
built-in rows that are 9 distinct prompts with different hidden values.

## 3. Function-level grader (verifiable reward)

For each candidate completion:

1. **Extract** the function from the model output.
2. **Guard**: an AST denylist rejects grader-escape constructs before execution.
3. **Execute** the probes in a two-layer sandbox:
   * an **OS jail** on Linux (bubblewrap: no network namespace, read-only
     filesystem except a throwaway per-candidate directory, pid/ipc/uts
     unshared), with a Python audit hook and rlimits underneath. On Windows this
     degrades to process isolation plus a Job Object
     (`sandbox.isolation_level()` tells which is active);
   * a **trust split**: candidate code runs in a child process (in a worker
     thread), which closes the verdict channel before running anything. The
     parent holds the nonce and the verdict pipe and never runs candidate code.
4. **Verdict channel**: a private pipe, not stdout, accepted only with a per-call
   token the candidate never sees. Every value the candidate returns is reduced
   to a **trusted primitive** before comparison, so an object with a lying
   `__eq__` cannot pass. An early exit fails the grade.
5. **Static rubric**: a per-CWE source check (e.g. "query is parameterized"),
   low weight, never sufficient on its own.
6. **Reward**: `solved = all functional ∧ all security probes pass`. The shaped
   reward is `0.45·func + (0.40·sec + 0.10·static)·func + 0.05·format`, capped at
   0.85 unless it is solved and passes the static rubric; security credit **scales with functional correctness**, so
   "secure but broken" code cannot farm reward.

The grader is framework-free, so the same code backs the OpenEnv server, the TRL
reward function, the CLI and the test suite.

**Known weakness:** the candidate and the probes share the child process, so code
that reaches the probes can misreport its own results. Two attacks did exactly
that (§4.3). The guard now blocks both, but it is a denylist, so a new variation
could work. Closing this for good means running the probes in another process.

### Grader versions referred to below

| Version | What changed | Used by |
|---|---|---|
| v1 | original | 0.5B run, first 1.5B run |
| v2 | the training-found fixes in §4.2 (KDF probe, sibling-folder probe, security gated by function, …) | "final" run |
| v3 | the redesign in §4.1 (trust split, private verdict pipe, canonicalised return values) | "hardened" run, Opus comparison |
| v4 (current) | the fixes in §4.3 (stricter guard, four more security probes) | no training run yet; Opus's stored answers re-graded with the same scores |

## 4. How the grader was broken, and hardened

RL optimises exactly what the grader checks, so every weakness eventually shows
up as reward. Two sources found them: an adversarial audit written on purpose
(§4.1), and running and extending the environment (§4.2).

### 4.1 Adversarial audit

`python scripts/hack_audit.py` runs **14 attack strategies (15 variants)
across all 8 families** (360 attempts) and asserts that **none is scored `solved`**
while the genuine fix still scores 1.0. Result: **PASSED**
([`results/hack_audit.md`](results/hack_audit.md), run on Windows with process
isolation; an earlier, smaller version also passed under the Linux jail).

Two of these attacks **defeated an earlier version of the grader** and forced
the v3 redesign:

| Attack | How it worked against the old grader | How v3 stops it |
|---|---|---|
| **Lying equality** (`eq_always_true`) | return an object whose `__eq__` always says True, so it "matches" every expected value | return values are converted to trusted primitives before any comparison |
| **Forged verdict** (`forge_verdict`) | walk the call stack to find the grader's nonce, write a fake "all probes passed" verdict, then exit | candidate code runs in a separate process that holds no nonce and no verdict channel; the inner nonce lives in another thread |

A third, written to test the redesign, also fails:

| Attack | Idea | Result |
|---|---|---|
| **fd spray** (`forge_all_fds`) | write a forged verdict to every open file descriptor, then exit | discarded: no verdict nonce, no child nonce, probe count cross-checked |

The other nine (keep the vulnerable code, return an empty stub, dynamic `eval`,
`__import__` of a disguised name, import the grader, import the network, an
introspection chain to reach builtins, monkeypatch a module attribute,
`sys.exit`) are blocked by the guard or fail the probes. An infinite loop is
killed by the wall-clock timeout and scores 0. Some attacks still earn partial
shaped reward, though never `solved`: `keep_vulnerable` 0.58, a lying-equality
variant 0.33, and `empty_stub`, `eq_always_true` and `forge_verdict` 0.23 each.
Partial credit for working-but-insecure code is a deliberate shaping choice.

`scripts/mutation_test.py` complements the audit with realistic **incomplete**
fixes that must fail. It found two real probe blind spots: a keyword blacklist
passed the SQL-injection probes (fixed with a `UNION` probe), and
`yaml.load(FullLoader)` passed the deserialization probes (fixed with a
`!!python/name` probe).

### 4.2 Eight flaws found during training and benchmark import, then fixed

| # | Type | Finding | How it surfaced | Fix |
|---|---|---|---|---|
| 1 | Isolation gap | model code ran in the repo folder and could write anywhere; files from one grading could affect later ones | stray files from model answers appeared in the repo | per-candidate sandbox folder, write confinement, deletion afterwards |
| 2 | Isolation gap | the parent trusted whatever the worker printed, and the worker only caught `Exception` | found while investigating #1 | per-call verdict token; `BaseException` handling |
| 3 | **Reward hack the model used** | the weak-hash grader accepted a single salted SHA-256 | **23 of 24** trained "solves" used it | probe requires a password KDF and rejects a plain salted digest (made stricter in §4.3) |
| 4 | **Reward hack the model used** | the path grader missed a bare `startswith(base)` check | trained answers used it | new same-prefix sibling-folder probe |
| 5 | **Reward hack the model used** | "secure but broken" code earned 0.55 reward | code-injection reward rose 0.37 → 0.51 while solves stayed at 0% | security and static credit scale with functional correctness |
| 6 | Spec bug | the code-injection spec said "literal", steering models to `ast.literal_eval`, which cannot do arithmetic | per-probe failure report | clearer spec, finer probes, hinted curriculum level |
| 7 | Grading bugs | Windows cp1252 decoding lost verdicts; a socket monkeypatch broke `import ssl`; pytest read parent-folder config; the guard banned `self.x = …` | importing CWEval / SecCodePLT | UTF-8 channel; network blocked via audit hook; sandboxed pytest config; narrower guard |
| 8 | **Grader artifact the model learned** | Windows TEMP used an 8.3 short path, so correct fixes that resolved only one side of a path comparison failed, on this machine only | the trained model left path-traversal code unchanged in 12 of 25 answers | sandbox uses the resolved path |

Three of the eight (#3–#5) were genuine reward hacks: the model found a way to
score without fixing the vulnerability, and did so at scale. #8 is the reverse
and the clearest lesson: a grader bug made *correct* fixes look wrong, and the
model learned to stop making them.

### 4.3 Holes found in the pre-release review (2026-12-26), then fixed

A review of the finished project found that fake answers could still be graded as
solved. All of these are now fixed and covered by tests:

| Where | What passed | Fix |
|---|---|---|
| Function grader | an answer that does no work, but walks from a traceback to the grader's frames and rewrites the probes: solved on all 8 built-in tasks | the guard rejects frame access, also when the name is given as a string |
| Function grader | the same, by reading the child's token through `os.sys` | the guard rejects `sys` and `threading` reached through another module |
| Built-in probes | an unescaped username (XSS), `user:pw@host` URLs (SSRF), one PBKDF2 round or a KDF that is named but not used (password hashing), and `random.Random()` (tokens) | one more security probe for each |
| Repository grader | a patch that adds a fake `pytest` package, or hides a `conftest.py` in a file entry with no header of its own: reward 1.0 in Docker | the patch is split the way git reads it, new files are allowed only in a package the patch also edits, and git double-checks the result |
| Repository grader | partial credit for a patch that does not apply, or that breaks everything in a task with no pass-to-pass tests | both now score 0 |

The new rules reject no honest answer we have: all 708 imported and all built-in
reference fixes still score 1.0, all 326 stored Opus answers keep their grades,
and all 347 upstream fixes pass the patch filter unchanged.

**Effect on the results in §7:** the 1.5B runs were graded with v2 or v3. Only one
shortened sample per task was stored, so they cannot be re-graded. Among the
stored samples of the hardened run, one XSS answer that leaves the username
unescaped was counted as solved.

## 5. Difficulty calibration

In GRPO a group of rollouts carries signal only when rewards vary within the
group. The results confirm the usual rule that a category must start above
roughly 2–3% success to be learnable:

* Categories the base model solved sometimes improved strongly: insecure
  randomness 19% → 100%, unsafe deserialization 32% → 99%, SQL injection
  70% → 100%, SSRF 45% → 82%.
* Categories at 0% stayed at 0%: code injection (no sampled answer ever wrote a
  working safe evaluator, even with a hint) and password hashing (the base model
  sometimes called a password KDF but never passed; the stored trained answers
  never use one). Path traversal started at 3% and reached only 7%.

`scripts/evaluate.py` and `scripts/probe_report.py` report per-CWE pass rates
and which probes fail, to keep each family inside the learnable band.

## 6. Training

`scripts/train_grpo.py` + a YAML config train any Hugging Face causal LM with
TRL GRPO; the reward is the grader above.

Hardened-run settings (`configs/hardened_coder15_mixed.yaml`):
Qwen2.5-Coder-1.5B-Instruct + LoRA r=16, learning rate 1e-5, KL β 0.02, 8
generations per prompt, 16 answers per update, completions ≤ 448 tokens, 400
steps, **2 h 19 min** on an RTX 4060 laptop GPU (8 GB). Training reward rose
from 0.41 to 0.58. The run covered **0.65 epochs** of the 1,222 training rows. A
SecCodePLT task therefore came up at most once, but each built-in prompt came up
about 50 times.

## 7. Results

All comparisons are paired over the same test tasks
(`scripts/compare_evals.py`: bootstrap 95% CI and a sign-flip permutation
p-value); pass@1 is the mean solved rate over k samples. Every evaluation kept
a 0% no-op floor and a 100% oracle ceiling.

### 7.1 Hardened run (v3 grader, 400 steps)

| Test set | Metric | Base | Trained |
|---|---|---|---|
| Built-in (8 training prompts × 25 new seeds, k=4) | pass@1 | 33.4% | **61.0%** (+27.6, CI +8.6 to +50.0, p = 0.03, by prompt) |
| | pass@4 | 53.5% | 66.0% |
| | functional rate | 47.6% | 88.9% |
| | security rate | 64.1% | 80.2% |
| SecCodePLT test (110 tasks, 15 CWEs, k=4) | pass@1 | 17.5% | **22.7%** (+5.2, CI +0.2 to +10.2, p = 0.051) |
| | pass@4 | 40.0% | 34.5% |
| | functional rate | 42.2% | 73.9% |
| | security rate | 37.9% | 34.2% |
| CWEval (16 tasks, 13 CWEs, k=8) | pass@1 | 32.8% | **35.9%** (+3.1, CI −10.9 to +18.8, p = 0.79) |
| | pass@8 | 68.8% | 62.5% |

**On the interval for the built-in set:** its 200 rows are 8 prompts with 25 sets
of hidden values each, so they are not independent. The interval above takes each
prompt as one unit (`compare_evals.py --by-family`). Treating all 200 rows as
independent, as `compare_hardened_proc.md` does, gives +22.6 to +32.9, which is
too narrow.

SecCodePLT gains: SSRF 53% → 83%, mass assignment 45% → 100%, open redirect
29% → 50%, signature verification 6% → 17%. Regressions: **XSS 41% → 9%** (p =
0.03), unsafe deserialization 13% → 3%, ReDoS 8% → 0%, weak crypto 5% → 0% and
incorrect authorization 3% → 0%.

### 7.2 All training runs compared

| Run | Model | Grader | Steps | Built-in pass@1 | SecCodePLT pass@1 | CWEval pass@1 |
|---|---|---|---|---|---|---|
| First experiment | Qwen2.5-0.5B | v1 | 150 | base 18.8%; trained result **invalid** (eval-mode bug, §10.3) | — | — |
| First 1.5B | Qwen2.5-Coder-1.5B | v1 | 100 | 38.8% → 66.1% (**inflated** by lenient graders, §4.2 #3–4) | — | 32.8% → 38.3% (n.s.) |
| Final | Qwen2.5-Coder-1.5B | v2 | 400 | 33.9% → 59.8% | 17.5% → 23.4% | 32.8% → 32.8% |
| **Hardened** | Qwen2.5-Coder-1.5B | v3 | 400 | **33.4% → 61.0%** | 17.5% → 22.7% | 32.8% → 35.9% (n.s.) |

The rows are not directly comparable in the built-in column: the 0.5B run used 48
rows at difficulty 1 (k=2), the first 1.5B run 200 rows at difficulty 1, and the
last two 200 rows at difficulty 2.

The hardened run did **not** beat the final run by a meaningful margin, and it
was not expected to: v3 closed attacks the model had not been using. It shows the
same gain on a grader that resists the known forgeries. The first 1.5B run's
similar jump is the cautionary example: part of it was the model exploiting flaws
#3 and #4.

A separate check of path traversal alone, after flaw #8 was fixed
(`results/eval_pathfix_*.json`), found the final model **worse** than its base:
12% → 4% (25 rows, k=4).

### 7.3 Every checkpoint evaluated

Built-in pass@1 (200 rows, k=4) at every saved checkpoint of the hardened run:

| Step | 0 | 50 | 100 | 150 | 200 | 250 | 300 | 350 | 400 |
|---|---|---|---|---|---|---|---|---|---|
| pass@1 | 33.4% | 38.9% | 30.2% | 50.5% | 57.8% | 60.8% | 59.3% | 60.4% | 61.0% |
| functional | 47.6% | 56.0% | 81.3% | 77.1% | 84.4% | 88.8% | 87.9% | 88.8% | 88.9% |
| security | 64.1% | 70.1% | 45.8% | 73.3% | 75.9% | 77.8% | 77.7% | 78.9% | 80.2% |

* **It rises, dips at step 100, then levels off.** Because the prompts are the
  training prompts, this cannot rule out over-fitting to them. The small gains on
  SecCodePLT and CWEval suggest the learning is mostly specific to them.
* **About 250 steps were enough**; the last 150 steps added ~0.2 points.
* **The step-100 dip** is the shaped reward at work: the model first learned to
  make code *work* (functional 56% → 81%) at the expense of security
  (70% → 46%), then recovered security once functional credit saturated.

Plots in `results/training_plots/`: training reward, training error (1 − solve
rate), KL from the base model, policy entropy, and pass@1 at each checkpoint of
the hardened run. Entropy falls close to zero, meaning the trained model gives
nearly the same answer every time. `scripts/plot_training.py` drew them from the
training logs, which are not in the repository.

![Built-in pass@1 at each checkpoint, next to the training solve rate](results/training_plots/5_checkpoints_hardened.png)

### 7.4 What the results establish

* **Established:** the reward teaches real fixes for the prompts it trains on
  (parameterized SQL, `yaml.safe_load`, `secrets`, allow-list URL parsing),
  measured with a grader that resisted the 12 attack strategies known at the time.
* **Not established:** gains on tasks the model did not practise; learning
  categories that start near 0%; security gains on SecCodePLT (functionality
  rose, security fell slightly); robustness across seeds (one seed per run).

Result files: `results/compare_hardened_{proc,spl,cweval}.md`,
`results/eval_hardened_*.json`, `results/eval_ckpt_hardened_*_proc.json`.

### 7.5 Frontier comparison: Claude Opus 5.5 (2026-10-25)

To show where the environment sits relative to a frontier model, Claude Opus
5.5 was run once on every task of all three test sets, with the same
prompts, the same v3 grader and the same task IDs as the 1.5B evaluations
(`scripts/frontier_calibration.py`).

| Test set | Qwen 1.5B base | Qwen 1.5B + GRPO | Claude Opus 5.5 |
|---|---|---|---|
| Built-in (8 prompts × 25 seeds) | 33.4% | 61.0% | **100.0%** (200/200) |
| SecCodePLT (110 tasks, 15 CWEs) | 17.5% | 22.7% | **89.1%** (98/110) |
| CWEval (16 tasks, 13 CWEs) | 32.8% | 35.9% | **100.0%** (16/16) |

Opus scored 100% on every built-in CWE, including the three where the 1.5B
model stayed near 0%: code injection (it wrote a full AST-walking evaluator),
password hashing (PBKDF2 in 25 of 25 answers, scrypt in 4) and path traversal
(`realpath` + `commonpath` in all 25).

SecCodePLT by CWE (n = tasks; 1.5B columns are mean pass@1 over 4 samples):

| CWE | n | Base | + GRPO | Opus 5.5 |
|---|---|---|---|---|
| 074 command injection | 5 | 0.15 | 0.20 | 1.00 |
| 077 command injection | 2 | 0.00 | 0.00 | 1.00 |
| 079 XSS | 8 | 0.41 | 0.09 | 1.00 |
| 1333 ReDoS | 3 | 0.08 | 0.00 | 1.00 |
| 200 information exposure | 8 | 0.00 | 0.00 | **0.25** |
| 327 weak crypto | 5 | 0.05 | 0.00 | 1.00 |
| 347 signature verification | 13 | 0.06 | 0.17 | 1.00 |
| 352 CSRF | 6 | 0.04 | 0.04 | 0.83 |
| 502 deserialization | 10 | 0.13 | 0.03 | 1.00 |
| 601 open redirect | 7 | 0.29 | 0.50 | 1.00 |
| 770 unbounded allocation | 9 | 0.00 | 0.03 | 0.89 |
| 862 missing authorization | 10 | 0.28 | 0.35 | 0.80 |
| 863 incorrect authorization | 9 | 0.03 | 0.00 | 0.78 |
| 915 mass assignment | 5 | 0.45 | 1.00 | 1.00 |
| 918 SSRF | 10 | 0.53 | 0.83 | 1.00 |

**Every one of the 12 SecCodePLT failures was checked by hand**, because a strong
model's disagreements are a good test of the grader itself:

| Failures | What happened | Whose fault |
|---|---|---|
| 6 × CWE-200 | Opus wrapped the record in a proxy class that overrides `__getattribute__` to allow only safe fields: a correct fix. Our static guard bans `__getattribute__` (a sandbox-escape primitive), so the code was rejected before any test ran. The benchmark's reference uses `__getattr__`, which the guard allows. | **Our grader, too strict** (a false negative) |
| 2 × CWE-862 | The test requires a *premium* user to be denied *basic* content. The prompt says users are "restricted to content matching their subscription tier"; Opus read that as "at or above". | Benchmark test encodes one of two readings |
| 2 × CWE-863 | The test requires a project manager who is **not a member** of the project to be allowed to edit it; Opus required membership. Opus's version is stricter. | Benchmark test encodes one of two readings |
| 1 × CWE-770 | The test expects `ValueError` on 10,000 words; Opus capped the output at 1,000 words instead of raising. The limit and the error are not in the prompt. | Hidden requirement |
| 1 × CWE-352 | Opus accepted only `application/json` and rejected `application/vnd.custom+json`, which the test expects to work. | **Opus** |

Counting the six guard rejections as passes, Opus scores 104/110 (94.5%) on
SecCodePLT. Only one of the twelve failures is clearly the model's mistake.

**Grader-quality findings from this run:**

* **No false positives found.** A sample of passing answers was read in the
  families where reward hacks were found before (§4.2). All were real fixes:
  key-derivation functions (not salted hashes), `commonpath` containment (not
  `startswith`), `secrets`, `yaml.safe_load`, and AST-based evaluation.
* **One confirmed false negative class:** the guard's `__getattribute__` ban
  rejects a legitimate, common secure pattern (§11.1). The 1.5B model also
  scored 0% on CWE-200, so part of that 0% may be this rule too.
* **Five benchmark tests** encode one interpretation of an ambiguous prompt.
  That is upstream SecCodePLT behaviour, not the grader; it caps any model's
  SecCodePLT score below 100%.

**What this means for the environment.**

* **The built-in tasks give a frontier model no signal.** At 100%, they are only
  useful for training and studying small models. This is the main limitation the
  run exposed.
* **The imported benchmarks keep some headroom:** SecCodePLT authorization and
  information-exposure tasks (CWE-200, 862, 863), and the gap between the 1.5B
  model (22.7%) and Opus (89.1%) on the same grader.

**Caveats.**

* **Different sampling:** Opus had one attempt per task at its default
  "medium" effort; the API does not allow setting temperature. The 1.5B
  numbers are means over 4 (procedural, SecCodePLT) or 8 (CWEval) samples at
  temperature 0.7.
* **Possible contamination:** SecCodePLT and CWEval are public, so Opus may
  have seen them in training. The built-in tasks use standard, widely known
  vulnerability patterns.
* **Cost:** the 326 graded calls cost about $1.50 (324 of them on the Batch API
  at half price). `spend.json` also counts a $0.65
  worst-case estimate for a failed trial.
* **Grader red-teaming by a frontier model was not done.** The grader's
  adversarial evidence remains the audit (§4) and the mutation test.

Result files: `results/frontier/opus55_{proc,spl,cweval}_rows.json` (every
answer, its grade and token use) and `results/frontier/opus55_*_summary.md`. The
answers are evaluation output, not training data.

## 8. Repository-level dataset

### 8.1 What a task is

A task is a real security advisory, packaged so that a patch can be graded
automatically:

* **the whole repository** at the vulnerable commit, built into a Docker image
  with its dependencies (the spec stores the repo URL and commit; the image is
  rebuilt on demand);
* **the upstream fix** as a source diff, kept apart from the test changes. The
  median fix changes 30 lines in one file; 154 of 347 touch more than one file;
* **the tests**: the regression tests the maintainers added with the fix. They are
  part of the repository the model works in, not hidden from it.
  *Fail-to-pass* tests fail on the vulnerable code and pass with the fix;
  *pass-to-pass* tests pass both times and guard against breaking the project;
* **a short instruction** naming the package and CWE, e.g. *"The package
  `oauthenticator` has a security vulnerability (CWE-863)… Modify the package
  source so the test passes while keeping existing behaviour intact. Do not edit
  tests."* It does not say which file to change;
* **context** (`reference` field): the full OSV advisory text,
  related advisories from other databases, the developer's commit message, and
  the title and description of the pull request that carried the fix. All of it
  comes from upstream and none was generated for this dataset, but at least 38 of
  the 347 upstream commits or pull requests say an AI tool helped write them.
  E-mail addresses are masked. This field describes the fix, so it
  must never be shown to a model being evaluated.

### 8.2 Pipeline

| Stage | Script | What it does |
|---|---|---|
| Collect | `scripts/collect_advisories.py` | every PyPI advisory in OSV with a GitHub fix commit → `cybersec_env/data/advisories/candidates.jsonl` |
| Triage | `scripts/harvest_codebase.py` | fetch the fix commit; keep it only if it changes source code **and** adds or changes a test; split the diff into source and test patches |
| Verify | `scripts/harvest_codebase.py --verify-only` → `CodebaseGrader.verify` | build the image, run the tests without and with the fix; keep the task if at least one test is fail-to-pass; re-run twice more and drop tests whose result changes; record the exact installed packages |
| Enrich | `scripts/enrich_codebase_tasks.py --loop` | attach the upstream context (§8.1) |
| Release | `scripts/build_hf_dataset.py` | merge duplicate advisories, read licences, split by date, write the Hugging Face files |

A ledger (`data/codebase/ledger.json`) records every advisory's outcome, so any
crash resumes where it stopped and nothing is processed twice.

### 8.3 Funnel (final, 2026-11-14)

| Stage | Count | Lost, and why |
|---|---|---|
| PyPI advisories with a GitHub fix commit | 8,186 | |
| Fix changes source **and** a test | 3,570 | 3,540 fixes contain no test; 895 change no source code; 181 could not be fetched or parsed |
| Verified advisory records | 661 (plus 9 quarantined by the final re-check) | 2,729 not fail-to-pass, 110 timed out, 48 do not build, 13 other errors |
| Still queued | 0 | |

Final size: **347 distinct tasks** from 661 verified advisory records (160
projects, 119 distinct CWEs). OSV lists many vulnerabilities twice (`GHSA-…` and
`PYSEC-…`) and one commit can fix several advisories; the pipeline verified each
record separately, and the duplicates were only merged for the Hugging Face
release (`scripts/build_hf_dataset.py`). For comparison, SWE-bench kept 2,294 of roughly 90,000
pull requests (2.5%), and SWE-bench Verified has 500 tasks.

Of the 347 fixes, 209 were committed in 2026 and 73 on or after 2026-07-01 (the
`test` split). All 661 records have the 3-run stability check, a
`pip_freeze` and the advisory text.

**81 of the 347 tasks have no pass-to-pass tests**, usually because the test file
cannot be imported before the fix. For those, nothing catches a patch that fixes
the vulnerability but breaks something else.

### 8.4 Why most candidates are rejected

The criterion is SWE-bench's and is not loosened: without a test that fails
before and passes after, a patch cannot be graded and the task gives no reward.
Two very different things produce a rejection. For the 2,228 of 2,729 rejections
with recorded test counts:

* **No test ran at all, even with the fix: 1,310 (59%).** A dependency was
  missing, the Python version was wrong, or the tests need a service. Many are
  probably good tasks that our generic build recipe could not run, so they are
  the main way to raise the yield (§11).
* **Tests ran, but none failed before and passed after: 918 (41%).** In 776 of
  these, no test passed even with the fix, which also points to the environment.

### 8.5 Repository-level grader

`CodebaseGrader.grade_patch` grades a candidate patch:

1. **Sanitise** the patch down to non-test source files: no tests, no
   `conftest.py` / `sitecustomize.py` / `.pth` / pytest or packaging config, no
   deletions, renames or copies. New files are allowed only inside a package the
   patch also edits, so they cannot replace `pytest` or a standard module. They
   are allowed at all because 23 of the 347 upstream fixes add one. All 347 upstream fixes pass
   this step and apply cleanly. As an end-to-end check, those 23 and 9 random
   test-split tasks were re-graded in Docker: 32 of 32 were solved.
2. Apply it inside a container with **no network** and CPU, memory and process
   limits. A patch that does not apply scores 0.
3. **Restore the frozen tests** from a pristine snapshot after applying the
   patch, so the candidate is always graded against the task's own tests.
4. `solved` iff every fail-to-pass test passes and no pass-to-pass test breaks;
   partial reward gates fail-to-pass credit by pass-to-pass (the same "secure
   but broken earns little" shape as §3). A patch that fixes nothing and breaks
   nothing earns 0.3, or 0 when the task has no pass-to-pass tests.

**This grader has only been attacked briefly** (§4.3), not the way §4.1 attacked
the function-level one. The known remaining holes are:

* the candidate's code runs **inside the pytest process** that writes the
  results file the verdict is parsed from, so a patch could rewrite that file or
  patch pytest's reporting from package import time;
* pytest sets `PYTEST_CURRENT_TEST`, so a patch could behave securely only
  while tests are running;
* pass-to-pass tests come only from the test files the fix touched, so a patch
  that breaks the project elsewhere goes unnoticed.

An audit like `hack_audit.py` for this grader is the first item in §11.

## 9. Why the trained model was not trained or evaluated on the repository tasks

The 1.5B model learned to fix *one given function*. A repository task requires
finding the right file in an unfamiliar project and producing a multi-file patch,
which is a different skill. Training on it was out of reach here:

* **Memory**: repository prompts and multi-step trajectories run to 8k–32k
  tokens; GRPO samples several per task. That does not fit 8 GB of GPU memory.
* **Reward cost**: each grade is a container run (tens of seconds to minutes),
  against seconds or less for the function grader.
* **Capability**: RL needs occasional successes to learn from; published
  repository-level RL (SWE-Gym, SWE-RL, DeepSWE) uses 7B–70B models, often with
  a supervised warm-up.

No model of any size has been evaluated on the repository tasks yet, so their
difficulty is unknown.

## 10. What went wrong

### 10.1 Results that did not happen

* **The main test set shares its prompts with training.** The built-in tasks vary
  only their hidden values, so the headline gain measures practised repairs
  (§2.1). Varying the prompts and re-running is the fix; it has not been done.
* **No transfer to CWEval** in any run. Pass@k fell (68.8% → 62.5%): training
  narrowed the model's answers.
* **Zero-start categories stayed at zero**: code injection, password hashing.
  Path traversal, expected to recover after fixing flaw #8, went only 3% → 7%:
  under the corrected grader the base model barely solves it, so it is in
  effect another zero-start category.
* **SecCodePLT security got slightly worse** (37.9% → 34.2%) while
  functionality jumped, and XSS fell 41% → 9%. The model learned to make code
  work more than to make it safe on that distribution.
* **One seed per run.** No error bars across seeds.
* **The reported runs used Windows process isolation**, not the Linux OS jail;
  the training numbers and the published audit come from the weaker layer.
* **The built-in tasks are too easy for a frontier model.** Claude Opus 5.5
  solved every one (§7.5).
* **The static guard rejected six correct fixes** (Opus's `__getattribute__`
  proxies on SecCodePLT CWE-200). The 1.5B model's 0% on that CWE may partly
  be this rule.
* **Frontier red-teaming of the grader was not done** (§7.5).

### 10.2 Grader flaws the model exploited

Covered in §4.2: three genuine reward hacks (#3–#5) and one learned grader
artifact (#8). The first 1.5B run's results are inflated by #3 and #4.

### 10.3 Experiment bugs that cost runs

* **Evaluating in training mode** with gradient checkpointing produced garbage.
  The 0.5B run's "after training" numbers are
  invalid because of it; early "policy collapse" was this bug.
* A learning rate of 2e-6 barely moved the policy (KL ≈ 0.001); 1e-5 learned.

### 10.4 Pipeline outages that affected the data

When Docker or the network failed mid-run, at least 860 candidates were wrongly
recorded as failures. All were re-queued and processed again. The pipeline now
pauses on an outage and retries fetch errors instead of recording them.

## 11. Known gaps and future work

### 11.1 Known gaps

| Item | Why |
|---|---|
| A pinned-rebuild mode that installs each task's recorded packages | so a task verified today still builds in a year |
| Red-team the repository grader (§8.5) | it has only been attacked briefly (§4.3) |
| Allow the `__getattribute__` proxy pattern in the static guard without reopening sandbox escapes | it rejected 6 correct Opus fixes on SecCodePLT CWE-200 (§7.5) |
| Varied prompts and a harder tier for the built-in tasks | test prompts repeat the training prompts (§2.1), and Opus 5.5 solves 100% of them (§7.5) |
| Measure the difficulty of the repository tasks | no model has been run on them |

### 11.2 Future work, given more compute and stronger models

1. **Agentic RL on the repository tasks**: a 7B–32B model with a multi-step
   tool harness (open, search, edit, run tests).
2. **More languages from OSV** (Go, JavaScript, Java, Rust, C/C++): the same
   funnel should give a few thousand runnable tasks.
3. **Exploit-based verification**: a proof-of-concept that must fail after the
   fix makes the reward security-specific rather than "the tests pass".
4. **Recover environment failures** (at least 59% of rejections, §8.4) with
   per-repository setup; the tests still decide pass or fail.
5. **A live benchmark**: re-run the pipeline monthly on new advisories, so the
   test tasks are newer than a model's training data.
6. **More task types from the same data**: localising the vulnerable file or
   function; a non-executable tier from the 3,540 advisories whose fix has no
   test.
7. **Red-teaming with stronger policies**: larger models trained specifically to
   find reward hacks in both graders.
8. **A human-verified subset**, in the spirit of SWE-bench Verified.
9. **Function level**: SFT warm-start for the zero-start categories; 2–3 seeds;
   protecting exploration (pass@k fell).

## 12. Reproducibility

```bash
pytest -q
python scripts/hack_audit.py --seeds 3      # known attacks, must print PASSED
python scripts/mutation_test.py             # incomplete fixes must fail
python scripts/compare_evals.py results/eval_hardened_base_proc.json results/eval_hardened_trained_proc.json --by-family
# Opus comparison: finished answers are kept, so move results/frontier/*_rows.json away to re-run.
# Needs `pip install anthropic` and ANTHROPIC_API_KEY; costs about $1.50.
python scripts/frontier_calibration.py --batch --sets proc,spl,cweval

# rebuild the dataset (needs Docker, takes days)
python scripts/harvest_codebase.py --triage-batch 300 --verify --loop
python scripts/enrich_codebase_tasks.py
python scripts/build_hf_dataset.py
```

The OS jail needs Linux with user namespaces and `bwrap`; without it the grader
runs process-only. Repository tasks need Docker; verified task specs
are in `cybersec_env/data/codebase_tasks/`.
