pub mod config;
pub mod files;
pub mod hardening;
mod history;
pub mod identity;
mod management;
pub mod media;
pub mod protocol;
pub mod server;
pub mod store;
pub mod tls;

pub mod settings;

pub mod permissions;

mod pictures;

#[cfg(test)]
extern crate self as ycall_server;
#[cfg(test)]
#[path = "../tests/common/mod.rs"]
mod test_permissions;
