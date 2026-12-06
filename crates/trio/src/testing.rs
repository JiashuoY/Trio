//! Test support for an application's own tests, with the `testing` feature.
//!
//! [`golden`] runs a whole service as several test actors and compares what it answers
//! with files the application commits.

pub mod golden;
