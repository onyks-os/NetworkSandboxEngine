<!--
Copyright (c) 2026 onyks-os
SPDX-License-Identifier: MIT
-->

<p align="center">
  <img src="https://raw.githubusercontent.com/onyks-os/NetworkSandboxEngine/main/assets/logo.svg" alt="Network Sandbox Engine" width="720">
</p>

<p align="center"><b>Test nftables firewalls on a real Linux kernel, without touching your own.</b></p>

<p align="center">
  <a href="https://github.com/onyks-os/NetworkSandboxEngine/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/onyks-os/NetworkSandboxEngine/ci.yml?branch=main&style=for-the-badge&label=CI&logo=github" alt="CI status"></a>
  <a href="https://pypi.org/project/network-sandbox-engine/"><img src="https://img.shields.io/pypi/v/network-sandbox-engine?style=for-the-badge&logo=pypi&logoColor=white" alt="PyPI version"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/onyks-os/NetworkSandboxEngine"><img src="https://img.shields.io/ossf-scorecard/github.com/onyks-os/NetworkSandboxEngine?style=for-the-badge&label=Scorecard" alt="OpenSSF Scorecard"></a>
  <a href="https://github.com/onyks-os/NetworkSandboxEngine/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-MIT-green?style=for-the-badge" alt="MIT license"></a>
</p>

<p align="center">
  <a href="https://onyks-os.github.io/nse/">Documentation</a> •
  <a href="https://onyks-os.github.io/nse/tutorials/quickstart/">Quickstart</a> •
  <a href="https://github.com/onyks-os/NetworkSandboxEngine/tree/main/examples">Examples</a> •
  <a href="https://github.com/onyks-os/NetworkSandboxEngine/blob/main/CHANGELOG.md">Changelog</a>
</p>

A firewall that blocks everything and a monitor that never started give the same
output: nothing. Network Sandbox Engine (NSE) tells them apart.

It loads your ruleset in a throwaway network namespace, sends packets through it
and reads each verdict from the kernel. If it cannot show that it was watching,
the run fails instead of passing.

## Try it

```bash
pip install "network-sandbox-engine[cli]"
```

Write what you expect in `firewall_test.yaml`:

```yaml
tests:
  - name: "Web server: HTTP in, SSH blocked"
    rules: |
      table ip filter {
        chain input {
          type filter hook input priority 0; policy drop;
          tcp dport 80 accept
        }
      }
    packets:
      - {protocol: tcp, dst_port: 80, expected_verdict: ACCEPT}
      - {protocol: tcp, dst_port: 22, expected_verdict: DROP}
```

```console
$ sudo nse-runner --file firewall_test.yaml
Running test: Web server: HTTP in, SSH blocked...
  [OK] Packet 1: expected ACCEPT, got ACCEPT
  [OK] Packet 2: expected DROP, got DROP
  => SUCCESS: Web server: HTTP in, SSH blocked
```

The exit code is `0` only if every packet got the verdict you expected and NSE
observed it. If `sudo` does not find `nse-runner` in your virtualenv, use
`sudo "$(which nse-runner)"`. The same test in Python is in the
[quickstart](https://onyks-os.github.io/nse/tutorials/quickstart/#3-running-via-python-api).

## What you can test

| You want to | Use |
| :--- | :--- |
| Check rulesets in CI, IPv4 and IPv6 | [YAML suites](https://onyks-os.github.io/nse/tutorials/test-suites/) |
| Check a router with forwarding and NAT | [the gateway topology](https://onyks-os.github.io/nse/tutorials/gateway-topology/) |
| Prove that nothing left an interface | [wire captures](https://onyks-os.github.io/nse/how-to/in-process-integration/#asserting-that-nothing-left-the-interface) |
| Test rules on users with real sockets | [stimuli](https://onyks-os.github.io/nse/how-to/stimuli/) and [receivers](https://onyks-os.github.io/nse/how-to/receivers/) |
| Watch traffic during a reload or a restart | [streams](https://onyks-os.github.io/nse/how-to/streams/) |
| Judge a capture from a VM or another machine | [observing outside the sandbox](https://onyks-os.github.io/nse/how-to/observing-outside-the-sandbox/) |

## Why trust a pass

- **It checks itself.** NSE sends a canary packet before and after yours, and
  reports a verdict only if the kernel trace showed both.
- **Doubt is not a pass.** A trace line it cannot read, a missing verdict or a
  capture that lost packets is an error or `UNKNOWN`.
- **It is tested blind.** A [benchmark](https://onyks-os.github.io/nse/reference/benchmarks/#blind-instrument)
  breaks the measurement in 13 ways while a real leak crosses the link. NSE
  passes none of them. An oracle that sniffs and asserts nothing was seen
  passes 12.

Each [guarantee](https://onyks-os.github.io/nse/reference/guarantees/) names the test that verifies it.

## What it does to your machine

NSE runs as root, only for the duration of a run, and opens no port on the
host. Your ruleset is loaded only inside the sandbox; the host's own ruleset is
never changed. A run creates temporary namespaces, virtual links and routes, and
removes them when it ends, or at the next start if it was killed.
[The full list](https://onyks-os.github.io/nse/explanation/namespace-lifecycle/#what-a-run-changes-on-the-host).

## Requirements

Linux 5.4 or later, Python 3.10 or later, `nft`, `ip`, and `nsenter` and
`setpriv` from util-linux:

```bash
sudo apt install nftables iproute2 util-linux conntrack          # Debian, Ubuntu
sudo dnf install nftables iproute util-linux conntrack-tools     # Fedora
yay -S network-sandbox-engine                                    # Arch: NSE and its tools (AUR)
```

The [AUR package](https://aur.archlinux.org/packages/network-sandbox-engine) is
maintained by Rafael Dominiquini. Thank you!

## Status

NSE is **beta**. The only known user outside this repository is
[TransparentTorProxy](https://github.com/onyks-os/TransparentTorProxy), by the
same maintainer. Coming from 2.x? The [changelog](https://github.com/onyks-os/NetworkSandboxEngine/blob/main/CHANGELOG.md)
has a migration table.

Most of NSE is written by AI coding agents, directed by one maintainer. No human
and no model of another family has reviewed the code that decides the verdicts
yet. The [AI policy](https://github.com/onyks-os/NetworkSandboxEngine/blob/main/AI_POLICY.md) says how the work is done, what
checks it independently, and what does not.

[Contributing](https://github.com/onyks-os/NetworkSandboxEngine/blob/main/CONTRIBUTING.md) ·
[Security](https://github.com/onyks-os/NetworkSandboxEngine/blob/main/SECURITY.md) ·
[Architecture](https://github.com/onyks-os/NetworkSandboxEngine/blob/main/docs/ARCHITECTURE.md) ·
[Verifying a release](https://github.com/onyks-os/NetworkSandboxEngine/blob/main/docs/verification.md) ·
[MIT license](https://github.com/onyks-os/NetworkSandboxEngine/blob/main/LICENSE)
