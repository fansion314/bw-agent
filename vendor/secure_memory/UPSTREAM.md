Source: https://github.com/bitwarden/clients
Commit: 2e473d713394daca52d7a54288983c5730c78c6f
Path: apps/desktop/desktop_native/secure_memory
License: GPL-3.0 (see LICENSE).

Adapted for bw-agent: standalone manifest, zeroizing stack key material, and
backend-specific tests that account for kernel and container availability.
The platform-backed in-memory storage algorithm remains the upstream design.

Linux keyctl initialization is fallible. Capability detection exercises an actual
add/read/invalidate cycle, since constructing a special keyring handle alone does
not test kernel availability. Failed initialization preserves the original key
and selects mlock without relaxing container permissions. The regression suite
includes an injected denied-creation case and real encrypted-store roundtrips.
