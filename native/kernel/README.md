# NetGuard independent VM kernel

An initial 32-bit freestanding C/assembly kernel using the Multiboot 1 entry contract. It has no libc or underlying guest OS. Run only in an isolated VM; do not install on physical devices. It uses QEMU's emulated bootloader, serial port and debug-exit device; those are explicit external test dependencies.

Run from this directory on Linux with GNU gcc, binutils, make, Python 3 and QEMU i386:

    make test

The boot test checks the actual Multiboot ELF header, real guest serial output, and QEMU's exit status. The VM has no network interface, guest disk, monitor or shared folders. Tests cover kernel entry, GDT/IDT installation, one software interrupt, a static 16-page arena with exhaustion, invalid/double-free rejection and zero-on-reallocation, and a cooperative task model. The page arena is part of the kernel image, not a general physical RAM allocator. Version 0.2 additionally enables 32-bit hardware paging with a bounded supervisor identity map, verifies virtual alias read/write and unmapping, and tests three actual emulated PIT timer IRQs. The null page is unmapped in the page table; no fault-injection or user-mode isolation claim is made. No preemptive scheduling, user-mode isolation, filesystem, native Wi-Fi, or full networking stack is implemented.

The Rust telemetry core remains a separate portable library; it has not yet been linked into this 32-bit kernel. The bootloader and toolchain are external, not replaced. Future work should implement a validated boot memory map, per-process address spaces, privilege transitions, preemptive context switching, and isolated virtual network interfaces before considering physical hardware.

References:
- https://www.gnu.org/software/grub/manual/multiboot/multiboot.html
- https://www.qemu.org/docs/master/system/qemu-manpage.html
