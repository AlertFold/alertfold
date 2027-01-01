//! Alertfold collects alerts from every tool and sends each one to the right
//! place.
//!
//! A source's payload becomes [`alertfold_sdk::Event`]s ([`sources`]), which
//! open, change or close incidents ([`store`]). [`routing`] picks the
//! destinations, and one [`worker`] per destination brings its channel
//! ([`channels`]) up to date.

pub mod actions;
pub mod api;
pub mod app;
pub mod channels;
pub mod checks;
pub mod config;
pub mod demo;
pub mod grouping;
pub mod http;
pub mod incident;
pub mod jobs;
pub mod modules;
pub mod playground;
pub mod routing;
pub mod samples;
pub mod settings;
pub mod sources;
pub mod store;
pub mod subjects;
pub mod tls_check;
pub mod web;
pub mod worker;
