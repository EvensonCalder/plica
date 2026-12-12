use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::oneshot;

struct WaiterEntry {
    cursor: u64,
    tx: oneshot::Sender<u64>,
}

/// In-memory locator waiter registry for `WAIT` long-polling (lost-wakeup safe, O(1) unregister).
pub struct WaiterRegistry {
    max_waiters: usize,
    active: AtomicUsize,
    next_id: AtomicU64,
    map: Mutex<HashMap<[u8; 32], HashMap<u64, WaiterEntry>>>,
}

pub struct WaiterGuard {
    registry: Arc<WaiterRegistry>,
    locator: [u8; 32],
    id: u64,
    rx: Option<oneshot::Receiver<u64>>,
}

impl WaiterGuard {
    pub fn take_receiver(&mut self) -> Option<oneshot::Receiver<u64>> {
        self.rx.take()
    }
}

impl Drop for WaiterGuard {
    fn drop(&mut self) {
        self.registry.unregister(&self.locator, self.id);
    }
}

impl WaiterRegistry {
    pub fn new(max_waiters: usize) -> Arc<Self> {
        Arc::new(Self {
            max_waiters,
            active: AtomicUsize::new(0),
            next_id: AtomicU64::new(1),
            map: Mutex::new(HashMap::new()),
        })
    }

    pub fn active_count(&self) -> usize {
        self.active.load(Ordering::Relaxed)
    }

    pub fn max_waiters(&self) -> usize {
        self.max_waiters
    }

    /// Register a one-shot waiter for `(locator, cursor)`. Returns `None` if global cap reached.
    pub fn register(self: &Arc<Self>, locator: [u8; 32], cursor: u64) -> Option<WaiterGuard> {
        let mut map = self.map.lock().unwrap();
        let cur = self.active.load(Ordering::Relaxed);
        if cur >= self.max_waiters {
            return None;
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        map.entry(locator)
            .or_default()
            .insert(id, WaiterEntry { cursor, tx });
        self.active.fetch_add(1, Ordering::Relaxed);
        Some(WaiterGuard {
            registry: Arc::clone(self),
            locator,
            id,
            rx: Some(rx),
        })
    }

    fn unregister(&self, locator: &[u8; 32], id: u64) {
        let mut map = self.map.lock().unwrap();
        let mut remove_key = false;
        if let Some(bucket) = map.get_mut(locator) {
            if bucket.remove(&id).is_some() {
                self.active.fetch_sub(1, Ordering::Relaxed);
            }
            if bucket.is_empty() {
                remove_key = true;
            }
        }
        if remove_key {
            map.remove(locator);
        }
    }

    /// Wake and remove all waiters on `locator` with `cursor < sequence`.
    pub fn notify(&self, locator: &[u8; 32], sequence: u64) {
        let to_wake: Vec<oneshot::Sender<u64>> = {
            let mut map = self.map.lock().unwrap();
            let mut woken = Vec::new();
            let mut remove_key = false;
            if let Some(bucket) = map.get_mut(locator) {
                let ids: Vec<u64> = bucket
                    .iter()
                    .filter_map(|(&id, entry)| (entry.cursor < sequence).then_some(id))
                    .collect();
                for id in ids {
                    if let Some(entry) = bucket.remove(&id) {
                        woken.push(entry.tx);
                    }
                }
                if !woken.is_empty() {
                    self.active.fetch_sub(woken.len(), Ordering::Relaxed);
                }
                if bucket.is_empty() {
                    remove_key = true;
                }
            }
            if remove_key {
                map.remove(locator);
            }
            woken
        };

        for tx in to_wake {
            let _ = tx.send(sequence);
        }
    }
}
