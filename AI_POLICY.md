# AI policy

Most of NSE is written by AI coding agents, under the direction of one
maintainer. This page says how, so that you can weigh the project
accordingly.

**Who writes what.**

* **Code, tests, documentation, CI workflows, commit messages, issues and pull
  requests are written by AI coding agents.** That has mostly been Claude Code,
  with Anthropic's Claude Opus models; OpenAI Codex did part of the 2.2.0 work,
  and GitHub Copilot Autofix fixed one code-scanning alert.
* **The maintainer decides.** They choose and order the work (as issues), set
  the rules below, review the results and decide every release. Dependabot
  opens the dependency updates; it is automation, not AI.

**How it is marked.**

* AI-written commits carry a `Co-Authored-By:` trailer naming the model or tool.
  On `main`, on 2026-12-09:

  | Trailer | Commits |
  | :--- | ---: |
  | Claude | 50 of 68 |
  | Copilot Autofix | 1 |
  | Dependabot | 9 |
  | None | 8 |

  The 8 without a trailer predate the convention (2026-06-21 to 2026-09-11)
  and say nothing either way.
* Pull requests, issues and comments written by an agent end with "Generated
  with Claude Code".
* Commits are made under the maintainer's account with a DCO `Signed-off-by:`,
  so the maintainer answers for every one of them.

**The rules agents work under.**

* **The same gates as any code.** Nothing merges without green CI: lint, strict
  type checks, import boundaries, unit tests with a 90% coverage floor,
  privileged integration tests, a job that proves a blind oracle fails the
  suite, the installed wheel and sdist checked against the declared API,
  CodeQL and dependency review. A nightly canary also runs the zero-leak suite
  of the known consumer (TransparentTorProxy) against `main`.
* **Thresholds and verdicts stay where they are.** A threshold is never lowered
  to make CI pass; lowering one is the maintainer's decision, as the coverage
  floor's move from 98% to 90% in 2.9.0 was. A verdict changes only as an
  issue asks. A change to a verdict path is marked as needing review by a
  model from another family before it merges.
* **Claims come with evidence.** A claim of a result is posted with the
  measured number and the command that produced it. Invariants are taken from
  the documentation and past bugs before the code is read. "Inconclusive" is
  never reported as "clean".
* **Work stays small.** One small pull request per issue, squash-merged.
  Generated files go to a git-ignored folder or to tmpfs and are deleted.
* **Agents stop and ask before:**
  * a release or a tag (tags are signed, and made only at the maintainer's
    explicit request);
  * lowering a threshold;
  * adding a runtime dependency;
  * changing a verdict beyond what an issue asks;
  * making a non-blocking CI job blocking.
* **Agents do not touch other repositories.** A bug found through the consumer
  is reported and labelled `found-by:consumer`.

**What is checked independently of the model, and what is not.** A model
that writes the code, its tests and the oracle can share one blind spot across
all three. For each check below, the verdict comes from something the model
did not write. Results as of 3.0.0:

| Check | What makes it independent | Result | Runs |
| :--- | :--- | :--- | :--- |
| Differential decoding (#64) | tshark decodes the same 52 labelled frames | 0 disagreements | every push |
| Blind instrument (#58) | the kernel and a receiver outside the sandbox or VM confirm a real leak while the capture is broken | NSE passes 0 of 13 cases; a naive oracle passes 12 | every push (11 netns cases, not required); weekly (2 VM cases) |
| Mutation (#61) | mutmut changes the verdict path mechanically | 2,588 mutants, 0 that turn a FAIL into a PASS | weekly |
| Fuzzing (#63) | Hypothesis generates the input bytes | 100,000 random inputs per parser; 1 crash found and fixed (#93) | weekly; 300 fixed inputs on every push |
| Consumer canary (#65) | TTP's zero-leak suite, written for TTP and not for NSE | 54 of 54 pass | nightly |

What these checks do not cover:

* **The reviews are not independent.** The 400 mutants that survive were
  classified by the same model, and no human or model of another family has
  reviewed the verdict path.
* **TTP is written by the same model.** No user outside TTP is known (#60).
* **The mutation run uses the unit suite only,** so the capture's socket loop
  was judged by reading.
* **This round still found false passes:** #70, #91 and #101, plus 8 mutants
  that turned a FAIL into a PASS because a test was missing. All are fixed.

**Why NSE is still Beta.** The PyPI classifier is
`Development Status :: 4 - Beta`. It moves to Stable when all three of these
hold:

1. A new verification round finds no new false pass.
2. A human, or a model of another family, has reviewed the verdict path.
3. At least one user outside TTP relies on NSE.
