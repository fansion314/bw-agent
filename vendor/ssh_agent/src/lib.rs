//! Unix SSH agent core derived from Bitwarden; see UPSTREAM.md.
#![cfg(unix)]
mod crypto;
mod server;
mod storage;
pub use crypto::PublicKey;
pub use server::{Approval, ApprovalRequest, ClientIdentity, KeyPayload, SshAgent};
pub use server::{SIGNamespace, SignFlags};
