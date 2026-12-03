//! Records which commit the binary is built from, for the `meta.json` of every run.

use std::{env, process::Command};

fn main() {
    // Build again when the checked-out commit or the staged state changes. An edit that is
    // neither staged nor in this crate does not, so `-dirty` can be missing when it should be
    // there; results for the thesis are produced from a clean build.
    println!("cargo:rerun-if-changed=../../.git/HEAD");
    println!("cargo:rerun-if-changed=../../.git/index");
    // Where there is no repository to ask, as in the container build, whoever builds says.
    println!("cargo:rerun-if-env-changed=TESSERA_COMMIT");
    let told = env::var("TESSERA_COMMIT")
        .ok()
        .filter(|commit| !commit.is_empty());
    let described = || {
        let output = Command::new("git")
            .args(["describe", "--always", "--dirty", "--abbrev=12"])
            .output()
            .ok()?;
        let text = String::from_utf8(output.stdout).ok()?;
        output.status.success().then(|| text.trim().to_owned())
    };
    let commit = told
        .or_else(described)
        .unwrap_or_else(|| "unknown".to_owned());
    println!("cargo:rustc-env=TESSERA_COMMIT={commit}");
}
