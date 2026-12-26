# Security Policy

## Reporting a Vulnerability

We take the security of NSE seriously. If you discover a security vulnerability in this
project, please **do not open a public issue**.

### How to report (preferred method)

Use GitHub's **private vulnerability reporting**:

1. Go to [https://github.com/onyks-os/NetworkSandboxEngine/security/advisories](https://github.com/onyks-os/NetworkSandboxEngine/security/advisories)
2. Click **"Report a vulnerability"**
3. Fill out the form with as much detail as possible:
   - Description of the issue
   - Steps to reproduce
   - Affected versions
   - Potential impact

### Alternative contact

If you cannot use GitHub's private reporting, email the maintainers at `129986281+onyks-os@users.noreply.github.com`.

Email may have a lower response priority than GitHub advisories.

## What to expect

- You will receive an acknowledgment within **48 hours**.
- We will investigate and keep you informed of progress at least every **7 days**.
- Once a fix is ready, we will credit you in the release notes (unless you prefer to remain anonymous).

## Public Disclosure

When a vulnerability is confirmed and fixed, NSE publishes a public advisory containing:

- Affected versions
- Description of the issue
- Mitigation or upgrade instructions

The advisory is published on:

- **GitHub Security Advisories** — `https://github.com/onyks-os/NetworkSandboxEngine/security/advisories`
- **Release notes** of the fixed version

We do not currently assign CVEs, but may do so in the future.

## Scope

This policy applies to the NSE core modules and its public interfaces.

The following are considered **critical scope targets**:

NSE is a measurement instrument that other projects trust to tell them whether
their firewall leaks. Its worst failures are therefore not crashes but **silent
false negatives**: a run that reports a clean result it did not measure.

1. **Making the oracle report a pass it did not observe.** Any input, ruleset,
   kernel version or timing condition under which `nse-runner` exits `0` while
   the trace stream was empty, truncated, or unparsed. This is the defect class
   that shipped in 1.x-2.0.0 and that the canary probes and
   `make test-blind` exist to prevent. Downstream, it means a firewall test
   suite going green against a firewall that leaks. The same holds for the
   library's verdicts: `PCAPAsserter.stop()` returning a list, `observe()`
   saying `False`, or `ordering()` and `exposure()` passing, for a window the
   capture could not vouch for.
2. **Escaping the sandbox onto the host.** Any path by which a ruleset, packet
   spec or suite file loads rules into, injects packets on, or leaves
   namespaces/veth interfaces in the **host** network namespace. NSE's core
   promise is zero host mutation; `RuleEngine.load()` refusing an empty
   namespace name is one guard, not a proof.

Out of scope:

- Vulnerabilities in third-party dependencies already tracked upstream (report them upstream, then
  open an issue here referencing the advisory).
- Findings that require an already-compromised host or physical access.

### Accepted risks

Known, and kept as they are on purpose:

- **A sandboxed process can outlive the teardown.** NSE stops the processes of
  the sandbox's network namespace and process group. Where unprivileged user
  namespaces are allowed (the default on most distributions), a process can
  move to a network namespace of its own (`unshare -Urn`) and leave its
  session, and so the teardown misses it. It keeps only the UID it already had
  and an empty network: it gains no privilege. It can still signal processes
  of a later run that uses the same UID, such as a stream: a stream that ended
  before NSE stopped it makes its log incomplete. Use a UID of its own for each
  untrusted program, and another for an agent you start yourself on another
  machine (`write_agents()`): only NSE's own launch keeps code with the same UID
  out of an agent from its first moment. An agent you start yourself also has its
  probe ID or token on its command line, which every user of that machine can
  read, and a packet that carries the ID counts as the probe's.
  Containing it would take a cgroup per sandbox, in root code, on hosts where
  cgroups are not always writable.
- **`verify_image()` checks a path, which QEMU opens again.** The bytes QEMU
  boots are not pinned to the bytes that were hashed. Instead, an image is
  refused when the file or its folder can be changed by another user, so only
  your own user or root could swap it, and either could change NSE itself.
  Pinning would mean copying images of several gigabytes on every start.

## Informal Bug Bounty

There is no financial budget for monetary rewards, but the project recognizes researchers who help
make NSE safer. For valid, in-scope reports that are confirmed and resolved:

- **Honorable mention** in the GitHub Release Notes of the fixed version, with a link to the
  researcher's GitHub profile or personal website.

## Release support policy

| Version   | Support status      | End of life                    |
| --------- | ------------------- | ------------------------------ |
| 3.0.x   | ✅ Security fixes   | When the next minor is released |
| < 3.0   | ❌ Unsupported      |                                |

- Security fixes are provided only for the latest minor version.
- If you need long-term support, contact the maintainers.

## Security Hardening of the Project Itself

- All dependencies are monitored by Dependabot ([`.github/dependabot.yml`](.github/dependabot.yml)),
  and new ones are reviewed on every pull request
  ([`dependency-review.yml`](.github/workflows/dependency-review.yml)). A new version waits a week
  before Dependabot proposes it; security updates do not wait. pip-audit checks every locked version
  weekly ([`security-scan.yml`](.github/workflows/security-scan.yml)).
- Static analysis runs on every pull request: CodeQL
  ([`codeql.yml`](.github/workflows/codeql.yml)) and OpenSSF Scorecard
  ([`scorecard.yml`](.github/workflows/scorecard.yml)). zizmor audits the workflows themselves
  ([`zizmor.yml`](.github/workflows/zizmor.yml)).
- The parsers of untrusted bytes are fuzzed with Hypothesis
  ([`fuzz.yml`](.github/workflows/fuzz.yml)) and, guided by coverage, with ClusterFuzzLite
  ([`clusterfuzzlite.yml`](.github/workflows/clusterfuzzlite.yml)).
- Release artifacts are signed, and from the first release after 3.2.0 reproducible; see
  [`docs/verification.md`](docs/verification.md). What is published is verified after each release
  and weekly ([`verify-release.yml`](.github/workflows/verify-release.yml)).

## Acknowledgments

We thank the community for responsibly disclosing security issues. Contributors who report valid
vulnerabilities are publicly acknowledged unless they request otherwise.
