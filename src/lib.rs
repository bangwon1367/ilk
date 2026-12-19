//! Library and credential plumbing shared by the GUI and the CLI.

pub mod core;
pub mod credentials;

pub use core::{BookFormat, BookInfo, Error, Result};
pub use credentials::Credentials;
