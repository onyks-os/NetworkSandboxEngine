import re, subprocess, sys, tempfile, time
from pathlib import Path
from nse import vm

img = sys.argv[1]
def drop(a, *items):
    out = list(a)
    for i in items:
        j = out.index(i)
        del out[j - 1 : j + 1] if i.startswith("PIIX4") else out[j : j + 1]
    return out
variants = {
    "as-is": lambda a: a,
    "no-nodefaults": lambda a: [x for x in a if x != "-nodefaults"],
    "mem1536": lambda a: ["1536" if x == "1024" else x for x in a],
    "no-s3": lambda a: drop(a, "PIIX4_PM.disable_s3=0"),
    "cpu-max": lambda a: ["max" if x == "host" else x for x in a],
}
procs = {}
for name, change in variants.items():
    m = vm.Machine(name, img, tempfile.mkdtemp(), user_data="#cloud-config\n")
    m.work.mkdir(parents=True)
    m._control = Path(tempfile.mkdtemp())
    subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", img, str(m.work / "disk.qcow2")], check=True)
    argv = change(m.command())
    print(name, " ".join(argv), flush=True)
    procs[name] = (m, subprocess.Popen(argv, stdout=open(m.work / "qemu.log", "w"), stderr=subprocess.STDOUT))
time.sleep(150)
for name, (m, p) in procs.items():
    p.kill()
    log = (m.work / "console.log").read_text(errors="replace")
    clean = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", log)
    print(f"===== {name}: grub boots={clean.count('Booting `Debian')} kernel={'Linux version' in clean} login={'login:' in clean} cloud-init={'Cloud-init' in clean}")
    print((m.work / "qemu.log").read_text()[-800:])
    print(clean[-1500:])
