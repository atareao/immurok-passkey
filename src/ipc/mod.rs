//! Transport layer: native messaging framing and the immurok daemon client.

pub mod immurok;
pub mod native_msg;

pub use immurok::{DaemonClient, Verification};
pub use native_msg::{MAX_MESSAGE_LEN, read_frame, write_frame};
