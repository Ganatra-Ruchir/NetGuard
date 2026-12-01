"""Boot the isolated VM kernel and verify genuine serial output and exit code."""
import pathlib
import struct
import subprocess

image = pathlib.Path("build/kernel.elf")
data = image.read_bytes()
assert data[:5] == b"\x7fELF\x01", "expected ELF32"
header = struct.pack("<III", 0x1BADB002, 3, (-0x1BADB002-3) & 0xffffffff)
offset = data[:8192].find(header)
assert offset >= 0 and offset % 4 == 0, "missing Multiboot header"
try:
    result = subprocess.run([
    "qemu-system-i386", "-machine", "pc,accel=tcg", "-m", "32M",
    "-kernel", str(image), "-display", "none", "-serial", "stdio",
    "-monitor", "none", "-nic", "none", "-no-reboot",
    "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04"
], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=20, check=False)
except subprocess.TimeoutExpired as exc:
    print((exc.stdout or b"").decode("utf-8", errors="replace"), flush=True)
    raise
output = result.stdout.decode("utf-8", errors="replace")
print(output)
expected = [
    "NETGUARD VM KERNEL v0.1",
    "PASS Multiboot entry",
    "PASS software interrupt dispatch",
    "PASS page arena exhaustion",
    "PASS invalid page free rejected",
    "PASS double free rejected",
    "PASS page reuse zeroed",
    "PASS page arena released",
    "PASS cooperative scheduler model",
    "NETGUARD_VM_SELFTEST_OK",
]
for line in expected:
    assert line in output, f"missing self-test output: {line}"
assert result.returncode == 33, f"unexpected QEMU exit {result.returncode}"
assert "FAIL " not in output
