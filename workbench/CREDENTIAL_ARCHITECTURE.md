# Native credential architecture lab

A runnable browser prototype, independent of the existing NetGuard monitor and Windows vault. It does not communicate with wireless adapters or real credential stores. The mock driver generates a unique synthetic secret on initial connection to either fixed lab network, without duplicate manual entry. The store encrypts that value with AES-256-GCM and a fresh 96-bit nonce, binding ciphertext to the network identifier with authenticated additional data. The key is non-exportable and stays in the service closure. Profiles are memory-only.

## Layers
1. Connection manager: simulated connect/disconnect and automatic profile creation/reuse.
2. Credential provider: private encrypted profiles and Web Crypto calls.
3. Permission gate: opaque session handles and single-use, session/network-bound 15-second reveal grants, invalidated by reconnection/logout.
4. Viewer: explicit approval, show/hide, timed masking and masking on visibility or role change.
5. Audit: bounded, secret-free event metadata; denied operations recorded.

Run the UI through the static site at /credential-lab.html. Run tests with `node --test workbench/credential-service.test.mjs`. Only the fixed fictional networks Lab-Alpha and Lab-Beta are supported.

## Threat model and limits
Owner/observer selection simulates an already-authenticated OS session; the browser is not a trusted OS security boundary. A user with developer tools or arbitrary code execution can inspect or modify the lab. The audit is not durable or tamper-resistant, there is no persistent vault, no actual Wi-Fi authentication, no Windows credential import, no kernel isolation. The prototype demonstrates service-level authorization rather than establishing the security of a real OS. Real OS integration would require an isolated privileged broker, authenticated OS identity and session tokens, native network drivers, per-user protected key storage, tamper-resistant auditing, and a separate threat model and verification effort.
