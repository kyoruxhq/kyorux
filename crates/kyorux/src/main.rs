//! Kyorux gateway binary.

// Keep short-lived request allocations local to the Linux proxy workers.
#[cfg(target_os = "linux")]
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() -> std::process::ExitCode {
    kyorux::main()
}
