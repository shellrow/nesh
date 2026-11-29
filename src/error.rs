use serde_json::{Value, json};
use std::io;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Default, Debug)]
pub struct Details {
    pub target: Option<String>,
    pub observed: Option<Value>,
    pub native: Option<Value>,
    pub hint: Option<String>,
}

#[derive(Debug)]
pub struct Error {
    pub details: Option<Box<Details>>,
    pub code: &'static str,
    pub exit: u8,
    pub message: String,
    pub provider: Option<&'static str>,
    pub native: Option<i32>,
    pub candidates: Vec<String>,
    pub rollback: Option<Box<Value>>,
}

impl Error {
    pub fn new(exit: u8, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            details: None,
            exit,
            code,
            message: message.into(),
            provider: None,
            native: None,
            candidates: vec![],
            rollback: None,
        }
    }

    pub fn usage(message: impl Into<String>) -> Self {
        Self::new(2, "invalid_argument", message)
    }
    pub fn missing(message: impl Into<String>) -> Self {
        Self::new(3, "not_found", message)
    }
    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new(6, "concurrent_change", message)
    }
    pub fn unsupported(message: impl Into<String>) -> Self {
        Self::new(5, "unsupported_field", message)
    }
    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new(7, "invalid_native_data", message)
    }

    pub fn io(provider: &'static str, e: io::Error) -> Self {
        let (exit, code) = match e.kind() {
            io::ErrorKind::PermissionDenied => (4, "permission_denied"),
            io::ErrorKind::NotFound => (3, "not_found"),
            io::ErrorKind::AlreadyExists => (6, "already_exists"),
            io::ErrorKind::Unsupported => (5, "unsupported_operation"),
            io::ErrorKind::TimedOut => (7, "timed_out"),
            io::ErrorKind::InvalidData => (7, "invalid_native_data"),
            _ => (7, "native_failure"),
        };
        let mut err = Self::new(exit, code, format!("{provider}: {e}"));
        err.native = e.raw_os_error();
        err.provider = Some(provider);
        err
    }

    pub fn details(&mut self) -> &mut Details {
        self.details.get_or_insert_with(Box::default)
    }

    pub fn human(&self) -> String {
        let mut lines = vec![format!("nesh: {}", crate::output::safe(&self.message))];
        if let Some(d) = self.details.as_deref() {
            if let Some(target) = &d.target {
                lines.push(format!("Target  {}", crate::output::safe(target)));
            }
            if let Some(hint) = &d.hint {
                lines.push(crate::output::safe(hint));
            }
            if let Some(observed) = &d.observed {
                lines.push(format!("Observed  {observed}"));
            }
        }
        if !self.candidates.is_empty() {
            lines.push(format!(
                "Candidates  {}",
                self.candidates
                    .iter()
                    .map(|s| crate::output::safe(s))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if let Some(rollback) = self.rollback.as_deref() {
            if let Some(status) = rollback["status"].as_str() {
                lines.push(format!("Rollback  {}", crate::output::safe(status)));
            }
            for (key, label) in [("restored", "Restored"), ("outstanding", "Outstanding")] {
                if let Some(values) = rollback[key].as_array().filter(|v| !v.is_empty()) {
                    lines.push(format!(
                        "{label}  {}",
                        values
                            .iter()
                            .map(|v| v
                                .as_str()
                                .map(crate::output::safe)
                                .unwrap_or_else(|| v.to_string()))
                            .collect::<Vec<_>>()
                            .join(", ")
                    ));
                }
            }
            if let Some(recovery) = rollback["recovery"].as_str() {
                lines.push(crate::output::safe(recovery));
            }
        }
        lines.join("\n")
    }

    pub fn diagnostic(&self, command: Option<&str>) -> Value {
        let details = self.details.as_deref();
        json!({"schema_version":1,"platform":std::env::consts::OS,"kind":"error","command":command,
            "error":{"exit":self.exit,"code":self.code,"message":self.message,"operation":command.and_then(|c| c.split_whitespace().last()),
            "target":details.and_then(|d| d.target.as_ref()),"provider":self.provider,"native":details.and_then(|d|d.native.clone()).or_else(||self.native.map(|n| json!({"domain":if cfg!(windows) {"win32"} else {"errno"},"code":n.to_string()}))),
            "retryable":matches!(self.code,"timed_out"|"concurrent_change"|"stale_target"),"hint":details.and_then(|d|d.hint.as_ref()),
            "candidates":self.candidates,"rollback":self.rollback,"observed":details.and_then(|d|d.observed.as_ref())}})
    }
}
