# Results

Every evaluation, comparison and audit behind [`REPORT.md`](../REPORT.md).
`eval_*.json` holds the score of every task and one sample answer each.
`compare_*.md` compares a base model with its trained version, task by task.

Test sets: `proc` is the 8 built-in prompts with new hidden test values (**the
same prompts as training**), `spl` is the SecCodePLT test split, and `cweval` is
CWEval.

| Files | What they are | Report |
|---|---|---|
| `*_hardened_*` | the main run, on the current grader | §7.1 |
| `compare_hardened_proc_by_family.md` | the same comparison with each prompt as one unit; use this interval | §7.1 |
| `eval_ckpt_hardened_*` | every checkpoint of the main run | §7.3 |
| `*_final_*` | an earlier 400-step run, on grader v2 | §7.2 |
| `*_coder15_*`, `*_step100*` | the first 1.5B run; **inflated** by grader flaws that were fixed later | §7.2 |
| `eval_pathfix_*` | path traversal only, after a grader fix; the trained model did worse (12% → 4%) | §7.2 |
| `probes_*` | which hidden checks failed, per task family | §5 |
| `frontier/` | Claude Opus 5.5 on the same test sets; evaluation output, not training data | §7.5 |
| `hack_audit.*`, `mutation_test.json` | attacks on the grader, and incomplete fixes that must fail | §4 |
| `training_plots/` | training curves | §7.3 |
| `advisory_feasibility.md` | early estimate of how many advisories could become tasks | §8 |
