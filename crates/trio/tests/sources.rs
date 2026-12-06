//! Trio's own sources read the process environment in one place, `trio::main`, so that
//! nothing reads a variable past the seal and the checks of unknown variables.

use std::{
    fs,
    path::{Path, PathBuf},
};

/// The files that may read the process environment, from the workspace root: the
/// variables `trio::main` hands over, the development tools, which pass the variables
/// the profile names on to the programs they run and read none themselves, the build
/// step, the PostgreSQL adapter's test database helper, and the variable that rewrites an
/// application's golden files.
const ALLOWED: &[&str] = &[
    "crates/trio/src/variables.rs",
    "crates/trio-devtools/src/lib.rs",
    "crates/trio-settings/src/build.rs",
    "crates/trio-postgres/src/testing.rs",
    "crates/trio/src/testing/golden.rs",
];

/// What reading the process environment looks like.
const READERS: &[&str] = &["env::var", "var_os(", "vars()", "vars_os()", "option_env!"];

/// The Rust files under `directory`, added to `files`.
fn rust_files(directory: &Path, files: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, files);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            files.push(path);
        }
    }
}

#[test]
fn the_environment_is_read_in_one_place() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap();
    let mut files = Vec::new();
    for crate_directory in fs::read_dir(root.join("crates")).unwrap() {
        let sources = crate_directory.unwrap().path().join("src");
        if sources.is_dir() {
            rust_files(&sources, &mut files);
        }
    }
    assert!(files.len() > 20, "{files:?}");
    let mut found = Vec::new();
    let mut allowed_read = Vec::new();
    for file in files {
        let relative = file
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        let text = fs::read_to_string(&file).unwrap();
        for reader in READERS {
            if text.contains(reader) {
                if ALLOWED.contains(&relative.as_str()) {
                    allowed_read.push(relative.clone());
                } else {
                    found.push(format!("{relative}: {reader}"));
                }
            }
        }
    }
    assert!(
        found.is_empty(),
        "read the environment elsewhere: {found:#?}"
    );
    // Each allowed file still reads it, so the list stays as short as it can be.
    for allowed in ALLOWED {
        assert!(allowed_read.iter().any(|read| read == allowed), "{allowed}");
    }
}
