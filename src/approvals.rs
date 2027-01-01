use crate::{
    config::{ApprovalMode, Config},
    platform,
    ssh::{Approval, ApprovalRequest},
};
use anyhow::{Result, bail};
use serde::Serialize;
use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::{RwLock, oneshot};

#[derive(Clone, Serialize)]
pub struct PendingView {
    pub id: String,
    pub request: ApprovalRequest,
    pub expires_at: String,
}

struct Pending {
    view: PendingView,
    deadline: Instant,
    sender: oneshot::Sender<bool>,
}
type Queue = Mutex<HashMap<String, Pending>>;
struct Cleanup {
    id: String,
    queue: Weak<Queue>,
}
impl Drop for Cleanup {
    fn drop(&mut self) {
        if let Some(queue) = self.queue.upgrade() {
            queue
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(&self.id);
        }
    }
}

pub struct Broker {
    pub active: AtomicBool,
    pub epoch: AtomicU64,
    pub system_auth_available: AtomicBool,
    config: Arc<RwLock<Config>>,
    queue: Arc<Queue>,
    cache: Mutex<HashMap<String, Instant>>,
    system_prompt: tokio::sync::Mutex<()>,
}

impl Broker {
    pub fn new(config: Arc<RwLock<Config>>) -> Self {
        Self {
            active: AtomicBool::new(false),
            epoch: AtomicU64::new(0),
            system_auth_available: AtomicBool::new(false),
            config,
            queue: Arc::new(Mutex::new(HashMap::new())),
            cache: Mutex::new(HashMap::new()),
            system_prompt: tokio::sync::Mutex::new(()),
        }
    }
    pub fn revoke(&self) {
        self.active.store(false, Ordering::SeqCst);
        self.epoch.fetch_add(1, Ordering::SeqCst);
        self.cache.lock().unwrap_or_else(|p| p.into_inner()).clear();
        for (_, pending) in self.queue.lock().unwrap_or_else(|p| p.into_inner()).drain() {
            let _ = pending.sender.send(false);
        }
    }
    pub fn list(&self) -> Vec<PendingView> {
        let mut items: Vec<_> = self
            .queue
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .values()
            .map(|p| p.view.clone())
            .collect();
        items.sort_by(|a, b| a.expires_at.cmp(&b.expires_at));
        items
    }
    pub fn decide(&self, id: &str, allow: bool) -> Result<()> {
        let pending = self
            .queue
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(id);
        let Some(pending) = pending else {
            bail!("Approval request no longer exists");
        };
        if Instant::now() >= pending.deadline {
            bail!("Approval request has expired");
        }
        pending
            .sender
            .send(allow)
            .map_err(|_| anyhow::anyhow!("Approval request has expired"))
    }
    fn valid(&self, epoch: u64) -> bool {
        self.active.load(Ordering::SeqCst) && self.epoch.load(Ordering::SeqCst) == epoch
    }
}

#[async_trait::async_trait]
impl Approval for Broker {
    async fn approve(&self, request: ApprovalRequest) -> Result<bool> {
        let epoch = self.epoch.load(Ordering::SeqCst);
        if !self.valid(epoch) {
            return Ok(false);
        }
        let config = self.config.read().await.clone();
        if !config.enabled_keys.contains(&request.vault_id) {
            return Ok(false);
        }
        if config.approval_mode == ApprovalMode::Automatic {
            return Ok(self.valid(epoch));
        }
        // PID alone is insufficient: a recycled process must never inherit approval.
        let cache_key = if request.client.pid.is_some()
            && request.client.start_time.is_some()
            && request.client.executable.is_some()
        {
            Some(serde_json::to_string(&request)?)
        } else {
            None
        };
        if config.approval_mode == ApprovalMode::Cached
            && let Some(key) = &cache_key
        {
            let mut cache = self.cache.lock().unwrap_or_else(|p| p.into_inner());
            cache.retain(|_, expires| *expires > Instant::now());
            if cache.contains_key(key) {
                return Ok(self.valid(epoch));
            }
        }
        let id = uuid::Uuid::new_v4().to_string();
        let timeout = Duration::from_secs(config.approval_timeout_seconds);
        let deadline = Instant::now() + timeout;
        let view = PendingView {
            id: id.clone(),
            request: request.clone(),
            expires_at: (chrono::Utc::now() + chrono::Duration::seconds(timeout.as_secs() as i64))
                .to_rfc3339(),
        };
        let (sender, receiver) = oneshot::channel();
        self.queue.lock().unwrap_or_else(|p| p.into_inner()).insert(
            id.clone(),
            Pending {
                view,
                deadline,
                sender,
            },
        );
        let _cleanup = Cleanup {
            id,
            queue: Arc::downgrade(&self.queue),
        };
        if !self.valid(epoch) {
            return Ok(false);
        }
        let system = async {
            if !config.system_approval || !self.system_auth_available.load(Ordering::SeqCst) {
                return std::future::pending::<bool>().await;
            }
            let _serial = self.system_prompt.lock().await;
            if !self.valid(epoch) {
                return false;
            }
            let program = request
                .client
                .executable
                .as_deref()
                .unwrap_or("unknown client");
            let reason = format!(
                "Allow {} signing with {} for {}",
                request.purpose, request.key_fingerprint, program
            );
            match platform::authenticate(&reason).await {
                Ok(allowed) => allowed,
                Err(error) => {
                    tracing::warn!(
                        "System authorization unavailable; use `bw-agent approvals watch` for terminal approval: {error:#}"
                    );
                    std::future::pending::<bool>().await
                }
            }
        };
        let allowed = tokio::select! {
            decision = receiver => decision.unwrap_or(false),
            decision = system => decision,
            _ = tokio::time::sleep(timeout) => false,
        };
        if !allowed || Instant::now() >= deadline || !self.valid(epoch) {
            return Ok(false);
        }
        if config.approval_mode == ApprovalMode::Cached
            && let Some(key) = cache_key
        {
            let mut cache = self.cache.lock().unwrap_or_else(|p| p.into_inner());
            if self.valid(epoch) {
                cache.insert(
                    key,
                    Instant::now() + Duration::from_secs(config.approval_ttl_seconds),
                );
            }
        }
        Ok(self.valid(epoch))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn request() -> ApprovalRequest {
        ApprovalRequest {
            vault_id: "key-id".into(),
            key_fingerprint: "SHA256:test".into(),
            client: crate::ssh::ClientIdentity {
                uid: 1000,
                pid: Some(42),
                start_time: Some(9),
                executable: Some("/usr/bin/ssh".into()),
            },
            purpose: "ssh".into(),
            host_fingerprint: None,
        }
    }
    fn broker() -> Arc<Broker> {
        let mut config = Config::default();
        config.enabled_keys.insert("key-id".into());
        let broker = Arc::new(Broker::new(Arc::new(RwLock::new(config))));
        broker.active.store(true, Ordering::SeqCst);
        broker
    }
    async fn pending_id(broker: &Broker) -> String {
        for _ in 0..100 {
            if let Some(p) = broker.list().first() {
                return p.id.clone();
            }
            tokio::task::yield_now().await;
        }
        panic!("approval never appeared")
    }
    #[tokio::test]
    async fn manual_decision_is_cached_but_lock_revokes_it() {
        let broker = broker();
        let task_broker = broker.clone();
        let task = tokio::spawn(async move { task_broker.approve(request()).await.unwrap() });
        let id = pending_id(&broker).await;
        broker.decide(&id, true).unwrap();
        assert!(task.await.unwrap());
        assert!(broker.approve(request()).await.unwrap());
        broker.revoke();
        assert!(!broker.approve(request()).await.unwrap());
        assert!(broker.list().is_empty());
    }
    #[tokio::test]
    async fn locking_during_approval_cannot_release_signature() {
        let broker = broker();
        let task_broker = broker.clone();
        let task = tokio::spawn(async move { task_broker.approve(request()).await.unwrap() });
        let _ = pending_id(&broker).await;
        broker.revoke();
        assert!(!task.await.unwrap());
    }
}
