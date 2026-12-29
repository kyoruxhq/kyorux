use std::process::Command;

fn main() {
    println!("cargo::rerun-if-changed=../../ci/build-openssl.sh");
    println!("cargo::rerun-if-changed=../../ci/openssl");
    assert!(
        Command::new("../../ci/build-openssl.sh")
            .arg("--check")
            .status()
            .is_ok_and(|status| status.success()),
        "Kyorux requires patched OpenSSL. From the repository root run:\n\
         OPENSSL_DIR=$(ci/build-openssl.sh) && export OPENSSL_DIR OPENSSL_STATIC=1 OPENSSL_NO_VENDOR=1"
    );
}
