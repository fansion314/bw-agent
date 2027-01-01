Source: https://github.com/bitwarden/clients
Commit: 2e473d713394daca52d7a54288983c5730c78c6f
Path: apps/desktop/desktop_native/ssh_agent
License: GPL-3.0 (see LICENSE).

Adapted for bw-agent: standalone manifests, Unix-only explicit sockets, richer peer identity, generation-checked signing, fail-closed approval, bounded connections and zeroizing transient buffers.

Additional changes: OpenSSH SSHSIG signed-data parsing (the signed data has no
version field), strict message lengths and signing flags, ECDSA session binding,
single-destination binding, cancellation on disconnect, and metadata-only public
key enumeration. Live sockets are protected with a user-owned advisory lock.

Compatibility constraints retained from the source: ssh-key 0.6.7 and rsa 0.9.6
must remain paired until a tested upgrade of ssh-key's RSA integration. rkyv is
pinned to the upstream 0.8.17 encoding. These versions are deliberate exceptions
to the project's preference for the latest stable dependency versions.
