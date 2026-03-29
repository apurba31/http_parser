//! Incremental HTTP/1.1 request parser driven by an explicit state machine.

mod parser;
mod types;

pub use parser::{ParseError, ParseOutcome, Parser};
pub use types::{Header, Request};
