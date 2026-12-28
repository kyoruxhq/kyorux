use kyorux_wasm::{Limits, PluginSet};
use std::{path::Path, process::Command};

fn run(command: &mut Command) {
    let output = command.output().unwrap();
    assert!(output.status.success(), "{command:?}: {output:?}");
}

#[test]
fn generated_component_loads_in_plugin_set() {
    let tmp = tempfile::tempdir().unwrap();
    let sdk = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../sdk");
    let project = tmp.path().join("my-guard");
    let cli = |dir: &Path| {
        let mut cargo = Command::new(env!("CARGO"));
        cargo
            .current_dir(dir)
            .args(["run", "--locked", "--manifest-path"])
            .arg(sdk.join("Cargo.toml"))
            .args(["-p", "kyorux-plugin-cli", "--"]);
        cargo
    };
    run(cli(tmp.path())
        .args(["new", "my-guard", "--sdk-path"])
        .arg(&sdk));
    run(Command::new(env!("CARGO"))
        .current_dir(&project)
        .args(["test", "--offline"]));
    run(cli(&project).arg("build"));
    run(cli(&project).args(["check", "my-guard.wasm"]));

    let set = PluginSet::read(&project, &Limits::default(), &Default::default(), None).unwrap();
    assert!(set.contains("my-guard"));
}
