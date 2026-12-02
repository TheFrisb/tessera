//! Records which commit the binary is built from, for the `meta.json` of every run.

use std::process::Command;

fn main() {
    // Build again when the checked-out commit or the staged state changes. An edit that is
    // neither staged nor in this crate does not, so `-dirty` can be missing when it should be
    // there; results for the thesis are produced from a clean build.
    println!("cargo:rerun-if-changed=../../.git/HEAD");
    println!("cargo:rerun-if-changed=../../.git/index");
    let described = Command::new("git")
        .args(["describe", "--always", "--dirty", "--abbrev=12"])
        .output();
    let commit = described
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .map_or_else(|| "unknown".to_owned(), |text| text.trim().to_owned());
    println!("cargo:rustc-env=TESSERA_COMMIT={commit}");
}
