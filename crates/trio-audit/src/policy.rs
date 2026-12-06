//! The audit trail's policy: the size caps an application chooses for its events.

use serde_json::{Value, json};

use crate::detail_bytes;

/// The audit trail's size caps. The audit trail cannot be switched off, so every value
/// is required; Trio holds no values of its own and has no defaults.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditPolicy {
    /// The most events one read of the audit trail returns, and what a read that asks
    /// for no number returns at most.
    pub events_per_read: u32,
    /// The longest target an event keeps, in characters. A change with a longer target
    /// is refused; a refusal's target is cut to it.
    pub max_target_chars: usize,
    /// The largest detail an event keeps, in bytes of JSON as PostgreSQL writes it. A
    /// change with a larger detail is refused; a refusal's message, then its key, then
    /// its code are cut to fit.
    pub max_detail_bytes: usize,
    /// The largest body of a 403 answer the audit trail reads for its code, key, and
    /// message, in bytes, when the answer does not carry its [`ApiError`] in its
    /// extensions, as one an application writes by hand. A larger body passes through
    /// unread, and the refusal is recorded without them. An answer carrying its
    /// `ApiError` is recorded from it, whatever its size.
    ///
    /// [`ApiError`]: trio_core::ApiError
    pub max_refusal_body_bytes: usize,
}

impl AuditPolicy {
    /// Checks that the values hold together: every cap is above zero, and the largest
    /// detail leaves room for a refusal's empty code, key, and message. Run when the audit
    /// trail is built, so a policy that does not hold together stops the start.
    pub fn validate(&self) -> Result<(), String> {
        let mut problems = Vec::new();
        if self.events_per_read == 0 {
            problems.push("events_per_read must be at least 1");
        }
        if i64::from(self.events_per_read) > i64::from(i32::MAX) {
            problems.push("events_per_read must fit a PostgreSQL integer");
        }
        if self.max_target_chars == 0 {
            problems.push("max_target_chars must be at least 1");
        }
        let smallest_refusal = detail_bytes(&json!({"code": "", "key": "", "message": ""}));
        if self.max_detail_bytes < smallest_refusal {
            problems.push(
                "max_detail_bytes must leave room for a refusal's code, key, and message, even \
                 empty",
            );
        }
        if self.max_refusal_body_bytes == 0 {
            problems.push("max_refusal_body_bytes must be at least 1");
        }
        if problems.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "the audit policy does not hold together: {}",
                problems.join("; ")
            ))
        }
    }

    /// Checks that the caps leave room for an event another engine records: `event`
    /// names it, `target_chars` is its longest target in characters, if it has one, and
    /// `detail` its largest detail, such as one built with [`widest_text`]. An engine
    /// runs this for each event it records when it is built, so caps too small for its
    /// own events stop the start instead of refusing those changes later.
    pub fn room_for(
        &self,
        event: &str,
        target_chars: Option<usize>,
        detail: &Value,
    ) -> Result<(), String> {
        let mut problems = Vec::new();
        if let Some(chars) = target_chars
            && chars > self.max_target_chars
        {
            problems.push(format!(
                "max_target_chars is {}, but {event} records targets of up to {chars} \
                 characters",
                self.max_target_chars
            ));
        }
        let bytes = detail_bytes(detail);
        if bytes > self.max_detail_bytes {
            problems.push(format!(
                "max_detail_bytes is {}, but {event} records details of up to {bytes} bytes",
                self.max_detail_bytes
            ));
        }
        if problems.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "the audit policy leaves no room for {event}: {}",
                problems.join("; ")
            ))
        }
    }

    /// Made-up values for Trio's own tests. They are not a recommendation: an
    /// application chooses its own.
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    pub fn for_tests() -> AuditPolicy {
        AuditPolicy {
            events_per_read: 37,
            max_target_chars: 321,
            max_detail_bytes: 4321,
            max_refusal_body_bytes: 2345,
        }
    }
}

/// A text of `chars` characters that takes the most bytes in an event's detail, for
/// [`AuditPolicy::room_for`]: control characters, which JSON escapes as six bytes each,
/// when the text may hold them, and four-byte characters when it may not.
pub fn widest_text(chars: usize, control_characters: bool) -> String {
    let widest = if control_characters {
        '\u{1}'
    } else {
        '\u{10FFFF}'
    };
    std::iter::repeat_n(widest, chars).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_policy_must_hold_together() {
        assert_eq!(AuditPolicy::for_tests().validate(), Ok(()));
        for broken in [
            AuditPolicy {
                events_per_read: 0,
                ..AuditPolicy::for_tests()
            },
            AuditPolicy {
                events_per_read: u32::MAX,
                ..AuditPolicy::for_tests()
            },
            AuditPolicy {
                max_target_chars: 0,
                ..AuditPolicy::for_tests()
            },
            AuditPolicy {
                max_detail_bytes: 0,
                ..AuditPolicy::for_tests()
            },
            AuditPolicy {
                max_detail_bytes: detail_bytes(&json!({"code": "", "key": "", "message": ""})) - 1,
                ..AuditPolicy::for_tests()
            },
            AuditPolicy {
                max_refusal_body_bytes: 0,
                ..AuditPolicy::for_tests()
            },
        ] {
            assert!(broken.validate().is_err(), "{broken:?}");
        }
        // The smallest refusal detail is enough.
        let smallest = AuditPolicy {
            max_detail_bytes: detail_bytes(&json!({"code": "", "key": "", "message": ""})),
            ..AuditPolicy::for_tests()
        };
        assert_eq!(smallest.validate(), Ok(()));
    }

    #[test]
    fn room_is_checked_against_the_caps() {
        let policy = AuditPolicy::for_tests();
        let fits = json!({"text": "x".repeat(policy.max_detail_bytes - r#"{"text": ""}"#.len())});
        assert_eq!(
            policy.room_for("test.fits", Some(policy.max_target_chars), &fits),
            Ok(())
        );
        assert_eq!(policy.room_for("test.no_target", None, &json!({})), Ok(()));
        let long = policy
            .room_for("test.long", Some(policy.max_target_chars + 1), &json!({}))
            .unwrap_err();
        assert!(
            long.contains("test.long") && long.contains("max_target_chars"),
            "{long}"
        );
        let wide = json!({"text": widest_text(policy.max_detail_bytes / 6, true)});
        let big = policy.room_for("test.big", None, &wide).unwrap_err();
        assert!(big.contains("max_detail_bytes"), "{big}");
    }

    #[test]
    fn the_widest_text_is_as_wide_as_json_writes_it() {
        assert_eq!(detail_bytes(&json!(widest_text(3, true))), 2 + 3 * 6);
        assert_eq!(detail_bytes(&json!(widest_text(3, false))), 2 + 3 * 4);
        assert_eq!(widest_text(5, false).chars().count(), 5);
    }
}
