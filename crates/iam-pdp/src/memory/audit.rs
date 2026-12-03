//! In-memory audit logger for testing.

use std::sync::Mutex;

use crate::audit::{AuditEvent, AuditLogger};

/// An in-memory audit logger that accumulates events in a `Vec`.
///
/// Use [`MemoryAuditLogger::drain`] in tests to retrieve and inspect recorded events.
#[derive(Debug, Default)]
pub struct MemoryAuditLogger {
    events: Mutex<Vec<AuditEvent>>,
}

impl MemoryAuditLogger {
    /// Create an empty logger.
    pub fn new() -> Self {
        Self::default()
    }

    /// Drain all recorded events, clearing the internal buffer.
    ///
    /// Useful in test assertions:
    /// ```rust,ignore
    /// let events = logger.drain();
    /// assert!(events.iter().any(|e| e.kind == AuditEventKind::LoginSuccess));
    /// ```
    pub fn drain(&self) -> Vec<AuditEvent> {
        let mut guard = self.events.lock().expect("audit lock poisoned");
        std::mem::take(&mut *guard)
    }

    /// Return a snapshot of all recorded events without clearing the buffer.
    pub fn snapshot(&self) -> Vec<AuditEvent> {
        let guard = self.events.lock().expect("audit lock poisoned");
        guard.clone()
    }

    /// Return the number of recorded events.
    pub fn len(&self) -> usize {
        let guard = self.events.lock().expect("audit lock poisoned");
        guard.len()
    }

    /// Return `true` if no events have been recorded.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl AuditLogger for MemoryAuditLogger {
    fn log(&self, event: AuditEvent) {
        // Best-effort: if the lock is poisoned during a panic, discard the event.
        if let Ok(mut guard) = self.events.lock() {
            guard.push(event);
        }
    }
}
