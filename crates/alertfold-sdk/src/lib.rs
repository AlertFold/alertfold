#![doc = include_str!("../README.md")]

#[cfg(feature = "client")]
mod client;
mod event;

#[cfg(feature = "client")]
pub use client::{Client, ClientError};
pub use event::{
    Details, Event, Invalid, Link, Nature, Severity, Subject, SubjectKind, UnknownValue,
};
