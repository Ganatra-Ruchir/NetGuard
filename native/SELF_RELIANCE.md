# Self-reliance engineering policy

Own the implementation where doing so improves portability, transparency and control. Keep hardware-specific code behind replaceable adapters. Distinguish tested implementations, simulated behavior, and unimplemented capabilities. No hidden cloud dependencies or fabricated hardware readings. Do not replace established cryptographic algorithms or secure random sources with homegrown alternatives merely to remove dependencies.

| Layer | Current state | Replacement milestone |
| --- | --- | --- |
| Telemetry data model and counter math | Our no_std, allocation-free Rust library | Verified on host and bare-metal compilation |
| Driver boundary | Our read-only sample contract and virtual interface | Test independently of actual hardware |
| Host interface enumeration | Windows IP Helper and Linux sysfs backends, isolated | Native driver interface after hardware documentation and a compatible test device |
| Display transport | Rust standard-library loopback server | Separate presentation from hardware core |
| OS kernel | Multiboot VM kernel; page arena, supervisor paging, PIT timer, software interrupt and cooperative model | Per-process address spaces, user/kernel isolation and real scheduling |
| Network transport | Bounded in-memory datagram queue, no real network | Independent protocol foundations and isolated virtual-device interoperability |
| Physical wireless driver | Not implemented | Choose documented compatible hardware, validate in a dedicated VM or device lab |
| Network authentication and protected credential store | Separate educational service prototype | Native OS service for its own authorized connections; no importing existing OS credentials |
| Cryptography and entropy | OS and standard vetted primitives | Reviewed implementations, hardware entropy where supported, independent verification |
| Build tools and firmware | External toolchain and device firmware | Explicit inventory; these cannot be declared eliminated by an application refactor |

Bare-metal compilation alone does not prove bootability or hardware support. Real Wi-Fi involves device-specific firmware, radio regulations, interoperability, drivers and a complete operating system. Retain verified host functionality while independently developing and testing replacement layers. No claim of zero external dependencies applies to the Windows executable or the OS project as a whole.

See [kernel/README.md](kernel/README.md) for the exact implemented scope and test procedure. The loopback module is not TCP/IP and is not yet integrated into the VM kernel.
