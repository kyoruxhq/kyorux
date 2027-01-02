use std::process::Command;

fn main() {
    println!("cargo::rerun-if-changed=../../ci/build-native.sh");
    println!("cargo::rerun-if-changed=../../ci/openssl");
    assert!(
        Command::new("../../ci/build-native.sh")
            .arg("--check")
            .status()
            .is_ok_and(|status| status.success()),
        "Kyorux requires patched OpenSSL and static PCRE2 through pkg-config. From the repository root run:\n\
         OPENSSL_DIR=$(ci/build-native.sh) && export OPENSSL_DIR OPENSSL_STATIC=1 OPENSSL_NO_VENDOR=1\n\
         export PKG_CONFIG_PATH=\"$OPENSSL_DIR/lib/pkgconfig\" LIBPCRE2_8_STATIC=1"
    );
}
