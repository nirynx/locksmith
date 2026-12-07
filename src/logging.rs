use chrono::{DateTime, Local};
use std::collections::VecDeque;
use std::sync::{Mutex, OnceLock};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogLevel {
    Info,
    Success,
    Warning,
    Error,
}

#[derive(Debug, Clone)]
pub struct ActivityEntry {
    pub timestamp: DateTime<Local>,
    pub level: LogLevel,
    pub message: String,
}

static ACTIVITY_LOG: OnceLock<Mutex<VecDeque<ActivityEntry>>> = OnceLock::new();
const MAX_ENTRIES: usize = 250;

fn log_store() -> &'static Mutex<VecDeque<ActivityEntry>> {
    ACTIVITY_LOG.get_or_init(|| Mutex::new(VecDeque::with_capacity(MAX_ENTRIES)))
}

/// Initializes tracing subscriber for diagnostic output.
pub fn init_logging() {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("locksmith=info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init();
}

/// Records an operation event into both `tracing` and the UI activity buffer.
pub fn record_event(level: LogLevel, message: impl Into<String>) {
    let msg = message.into();
    match level {
        LogLevel::Info => tracing::info!("{}", msg),
        LogLevel::Success => tracing::info!("[OK] {}", msg),
        LogLevel::Warning => tracing::warn!("{}", msg),
        LogLevel::Error => tracing::error!("{}", msg),
    }
    if let Ok(mut guard) = log_store().lock() {
        if guard.len() >= MAX_ENTRIES {
            guard.pop_front();
        }
        guard.push_back(ActivityEntry {
            timestamp: Local::now(),
            level,
            message: msg,
        });
    }
}

/// Returns a snapshot of recent activity log entries (newest last).
pub fn recent_events() -> Vec<ActivityEntry> {
    log_store()
        .lock()
        .map(|g| g.iter().cloned().collect())
        .unwrap_or_default()
}

/// Clears the in-memory activity log.
pub fn clear_events() {
    if let Ok(mut guard) = log_store().lock() {
        guard.clear();
    }
}
