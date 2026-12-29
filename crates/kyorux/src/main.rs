//! Kyorux gateway binary.

// Keep short-lived request allocations local to the Linux proxy workers.
#[cfg(target_os = "linux")]
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() -> std::process::ExitCode {
    kyorux::main()
}

#[test]
fn linked_openssl_is_3_5_10() {
    let version = openssl::version::version();
    assert!(version.starts_with("OpenSSL 3.5.10 "), "{version}");
}

#[test]
fn linked_openssl_has_the_gateway_patches() {
    // SHA-256 of the patched source checksums in ci/build-openssl.sh.
    let expected =
        "-DKYORUX_OPENSSL_PATCHES=4599203d4e3aaf3807055d89d764eba4c116443500b24dbd14e144c8f59ca325";
    let flags = openssl::version::c_flags();
    assert!(
        flags.split_whitespace().any(|flag| flag == expected),
        "{flags}"
    );
}
