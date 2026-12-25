# Quickstart Tutorial

Get started with Network Sandbox Engine (NSE) in 5 minutes.

---

## Prerequisites

NSE requires a Linux environment with kernel netns support and standard network utilities:

- **Linux OS** (Kernel 5.4+)
- **Python** 3.10+
- **nftables** (`nft`)
- **iproute2** (`ip`)
- **util-linux** (`nsenter`, and `setpriv` to run a process as another identity)
- **Root privileges** (required for `ip netns` and kernel trace operations)

---

## 1. Installation

Install the package with CLI support via `pip`:

```bash
pip install "network-sandbox-engine[cli]"
```

On Arch Linux, NSE is also in the AUR as
[network-sandbox-engine](https://aur.archlinux.org/packages/network-sandbox-engine),
packaged and maintained by Rafael Dominiquini. It installs the engine, the
`nse-runner` CLI and the system tools it needs. Use your AUR helper (for
example `yay -S network-sandbox-engine`) or build it by hand:

```bash
git clone https://aur.archlinux.org/network-sandbox-engine.git
cd network-sandbox-engine
makepkg -si
```

The package is maintained outside this repository, so a new release may reach
it a little after PyPI.

Or for development / editable setup:

```bash
git clone https://github.com/onyks-os/NetworkSandboxEngine.git
cd NetworkSandboxEngine
make setup
```

---

## 2. Running a Test via CLI

NSE includes a headless runner for YAML test suites.

Create a file named `my_test.yaml`:

```yaml
tests:
  - name: "Allow HTTP port 80"
    topology: simple
    rules: |
      table ip filter {
        chain input {
          type filter hook input priority 0; policy drop;
          tcp dport 80 accept
        }
      }
    packets:
      - protocol: tcp
        src_ip: 10.0.0.1
        dst_ip: 10.0.0.2
        dst_port: 80
        expected_verdict: ACCEPT
      - protocol: tcp
        src_ip: 10.0.0.1
        dst_ip: 10.0.0.2
        dst_port: 22
        expected_verdict: DROP
```

Run the test suite with root privileges:

```bash
sudo .venv/bin/python -m nse.cli.runner --file my_test.yaml
```

**Output:**

```text
[NSE] Loading test suite from: my_test.yaml
Found 1 test cases.
------------------------------------------------------------
Running test: Allow HTTP port 80...
  [OK] Packet 1: expected ACCEPT, got ACCEPT
  [OK] Packet 2: expected DROP, got DROP
  => SUCCESS: Allow HTTP port 80
------------------------------------------------------------
Test Suite Summary: 1 passed, 0 failed.
```

---

## 3. Running via Python API

You can also run pipelines directly from Python code:

```python
import asyncio
from nse import NetnsController, PacketSpec, TestRequest, run_test_pipeline

async def test_ruleset():
    request = TestRequest(
        rules="""
        table ip filter {
            chain input {
                type filter hook input priority 0; policy drop;
                tcp dport 80 accept
            }
        }
        """,
        packets=[
            PacketSpec(protocol="tcp", src_ip="10.0.0.1", dst_ip="10.0.0.2", dst_port=80)
        ],
    )
    controller = NetnsController()
    events = await run_test_pipeline(request=request, controller=controller)
    print(f"Captured {len(events)} trace events.")

asyncio.run(test_ruleset())
```

---

## 4. Running in a container

```bash
podman build -t nse .
podman run --rm --cap-add=NET_ADMIN --cap-add=NET_RAW \
    -v "$PWD/my_test.yaml:/suite.yaml:ro" nse --file /suite.yaml
```

Useful for pinning the nftables version your rules are tested against.

Run `podman build` in a checkout of the repository.

---

## Next Steps

- Explore **[Test Suite YAML Format](test-suites.md)** for advanced test definitions.
- Read **[Architecture Overview](../explanation/architecture.md)** to understand in-process netns execution.
