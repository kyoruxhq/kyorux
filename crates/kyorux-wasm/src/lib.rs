mod changes;
mod diagnostics;
mod factory;
mod host;
mod module;
mod outbound;
pub use outbound::HttpAllow;
mod pool;
mod set;

pub use factory::WasmFactory;
pub use module::{Limits, LoadError, Module};
pub use set::PluginSet;

#[cfg(test)]
#[path = "../tests/support/mod.rs"]
mod test_support;
