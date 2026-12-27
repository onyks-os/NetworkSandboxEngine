"""nse.vm on a guest with SELinux enforcing (#174): what works confined, and with the recipe.

Needs KVM and a Fedora Cloud image, which ships the guest agent: NSE_VM_SELINUX_IMAGE
names it and NSE_VM_SELINUX_DIGEST is its ``sha256:<hex>``. NSE_VM_REQUIRE=1 (CI)
turns a skip into a failure.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from nse import vm

IMAGE = os.environ.get("NSE_VM_SELINUX_IMAGE")
DIGEST = os.environ.get("NSE_VM_SELINUX_DIGEST")
REQUIRED = os.environ.get("NSE_VM_REQUIRE") == "1"

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not REQUIRED and not (IMAGE and DIGEST),
        reason="NSE_VM_SELINUX_IMAGE and NSE_VM_SELINUX_DIGEST not set",
    ),
    pytest.mark.skipif(
        not REQUIRED and not os.access("/dev/kvm", os.R_OK | os.W_OK), reason="needs KVM"
    ),
]


def _machine(name: str, work: Path, user_data: str) -> vm.Machine:
    assert IMAGE
    assert DIGEST
    return vm.Machine(name, IMAGE, work, user_data="#cloud-config\n" + user_data, digest=DIGEST)


def test_the_confined_agent_runs_commands_and_nothing_more(tmp_path: Path) -> None:
    """What the docs say of a guest without the recipe. If this fails, the policy changed."""
    (tmp_path / "in").write_text("x")
    with _machine("confined", tmp_path, "preserve_hostname: true\n") as m:
        m.start()
        m.wait_for_agent(300)
        assert m.succeed("echo one") == "one\n"
        context = m.agent_context()
        assert context is not None
        assert ":virt_qemu_ga_t:" in context
        with pytest.raises(vm.MachineError, match=r"(?s)not sent.*virt_qemu_ga_t"):
            m.start_capture()
        with pytest.raises(vm.MachineError, match=r"(?s)denied.*virt_qemu_ga_t"):
            m.copy_from_host(tmp_path / "in", "/usr/local/lib/nse/in")
        with pytest.raises(vm.MachineError):
            m.succeed("systemd-run --wait true")


def test_the_recipe_makes_everything_work_with_selinux_enforcing(tmp_path: Path) -> None:
    (tmp_path / "in").write_text("x")
    with _machine("recipe", tmp_path, vm.UNCONFINED_AGENT) as m:
        m.start()
        # `cloud-init status --wait` exits 2 for good after an error it recovered from.
        m.wait_until_succeeds("test -e /var/lib/cloud/instance/boot-finished", 300)
        status, output = m.execute("cloud-init status --long")
        print(output)
        assert status in (0, 2), output
        assert m.succeed("getenforce") == "Enforcing\n"
        context = m.agent_context()
        assert context is not None
        assert ":unconfined_t:" in context

        m.copy_from_host(tmp_path / "in", "/usr/local/lib/nse/in")
        nobody = "setpriv --reuid=65534 --regid=65534 --clear-groups"
        assert m.succeed(f"{nobody} cat /usr/local/lib/nse/in") == "x"
        m.fail(f"{nobody} sh -c 'echo y >> /usr/local/lib/nse/in'")

        # The agent restarts under a command: waiting goes on, execute() says so.
        restart = "systemd-run --on-active=1 systemctl restart qemu-guest-agent"
        m.succeed(restart)
        with pytest.raises((vm.MachineError, TimeoutError)):
            m.execute("sleep 20", timeout=15)
        m.succeed("rm -f /run/tried")
        m.wait_until_succeeds("true", 60)
        m.succeed(restart)
        once = "test -e /run/tried || { touch /run/tried; sleep 20; }"
        m.wait_until_succeeds(once, 120)

        boot = m.succeed("cat /proc/sys/kernel/random/boot_id")
        m.reboot()
        m.wait_for_agent(300)
        assert m.succeed("cat /proc/sys/kernel/random/boot_id") != boot
        m.start_capture()
        m.mark("middle")
        report, _packets = m.power_off(timeout=120)
        print(report.terminal)
        assert report.window_complete is True, (report.errors, report.terminal)
