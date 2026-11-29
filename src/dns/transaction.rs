//! Compare each DNS field against its before-image, verify writes and undo
//! only the fields whose last observed value still belongs to this request.
use crate::error::{Error, Result};
use serde_json::json;

pub(super) fn apply<T: PartialEq>(
    fields: &[(&str, T, T)],
    read: impl Fn(&str) -> Result<T>,
    write: impl Fn(&str, &T, &T) -> Result<()>,
) -> Result<Vec<T>> {
    let mut completed = Vec::new();
    let mut uncertain = Vec::new();
    let result = (|| {
        for (key, old, new) in fields {
            if read(key)? != *old {
                return Err(Error::conflict("DNS settings changed before submission"));
            }
            if old == new {
                continue;
            }
            crate::stream::interrupt()?;
            if let Err(error) = write(key, old, new) {
                if error.code != "outcome_unknown" {
                    return Err(error);
                }
                // A transport timeout cannot establish whether the provider
                // accepted a call. Never issue the same write a second time.
                if !read(key).is_ok_and(|current| current == *new) {
                    uncertain.push(*key);
                    return Err(error);
                }
            }
            completed.push((*key, old, new));
            if read(key)? != *new {
                return Err(Error::conflict(
                    "DNS readback differs from the requested settings",
                ));
            }
        }
        let mut confirmed = Vec::with_capacity(fields.len());
        for (key, _, new) in fields {
            let value = read(key)?;
            if value != *new {
                return Err(Error::conflict(
                    "DNS settings changed during final verification",
                ));
            }
            confirmed.push(value);
        }
        Ok(confirmed)
    })();
    let Err(mut error) = result else {
        return result;
    };
    if completed.is_empty() && uncertain.is_empty() {
        return Err(error);
    }
    let mut restored = Vec::new();
    for (key, old, new) in completed.into_iter().rev() {
        if read(key).is_ok_and(|current| current == *new) {
            let _ = write(key, new, old);
        }
        if read(key).is_ok_and(|current| current == *old) {
            restored.push(key);
        } else {
            uncertain.push(key);
        }
    }
    if !uncertain.is_empty() {
        error.exit = 8;
        if error.code != "outcome_unknown" {
            error.code = "partial_change";
        }
    }
    error.rollback = Some(Box::new(json!({
        "status": if uncertain.is_empty() {"restored"} else if error.code == "outcome_unknown" {"unknown"} else {"partial"},
        "restored": restored, "outstanding": uncertain,
        "recovery": "Inspect the selected DNS provider and reconcile its reported fields before retrying."
    })));
    Err(error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};

    #[test]
    fn dns_compensation_obeys_ack_and_field_ownership() {
        for mode in [
            "second_denied",
            "lost_ack_applied",
            "lost_ack_unknown",
            "third_party",
            "rollback_failed",
        ] {
            let values = RefCell::new([1, 2]);
            let calls = RefCell::new(Vec::new());
            let issued = Cell::new(false);
            let fields = [("servers", 1, 11), ("search", 2, 22)];
            let result = apply(
                &fields,
                |field| Ok(values.borrow()[usize::from(field == "search")]),
                |field, _, new| {
                    calls.borrow_mut().push((field.to_owned(), *new));
                    let mut current = values.borrow_mut();
                    if field == "servers" && *new == 1 && mode == "rollback_failed" {
                        return Err(Error::new(4, "permission_denied", "Injected refusal"));
                    }
                    if field == "search" {
                        assert!(!issued.replace(true));
                        if mode == "third_party" {
                            current[0] = 99;
                        }
                        if mode.starts_with("lost_ack") {
                            if mode == "lost_ack_applied" {
                                current[1] = *new;
                            }
                            return Err(Error::new(8, "outcome_unknown", "Injected lost reply"));
                        }
                        return Err(Error::new(4, "permission_denied", "Injected refusal"));
                    }
                    current[0] = *new;
                    Ok(())
                },
            );
            if mode == "lost_ack_applied" {
                assert_eq!(result.unwrap(), vec![11, 22]);
                assert_eq!(calls.borrow().len(), 2);
                continue;
            }
            let error = result.unwrap_err();
            let rollback = error.rollback.unwrap();
            match mode {
                "second_denied" => {
                    assert_eq!(error.exit, 4);
                    assert_eq!(rollback["restored"], json!(["servers"]));
                    assert_eq!(*values.borrow(), [1, 2]);
                }
                "lost_ack_unknown" => {
                    assert_eq!(error.exit, 8);
                    assert_eq!(rollback["outstanding"], json!(["search"]));
                }
                _ => {
                    assert_eq!(error.code, "partial_change");
                    assert_eq!(rollback["outstanding"], json!(["servers"]));
                    if mode == "third_party" {
                        assert_eq!(values.borrow()[0], 99);
                    }
                }
            }
        }
    }
}
