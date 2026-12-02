//! Turning a path the model wrote into the path of the file it means.

use std::{
    fs, io,
    path::{Path, PathBuf},
};

/// Resolves `path` to a real, absolute path: relative to `workspace` if it is relative, with
/// every `..` and every symbolic link followed.
///
/// This is the spelling the kernel side compares, so a capability must name it, and the guard
/// must judge it. A file that does not exist yet has no real path of its own: its nearest
/// existing directory is resolved and the remaining names are appended.
///
/// The answer is true at the moment it is given. A link can be changed afterwards, which is why
/// a check on this path in the harness is weaker than the check the kernel makes when the file
/// is opened.
///
/// # Errors
///
/// Fails, with a message for the model, if the path cannot be followed: a component that is not
/// a directory, a loop of links, or `..` below something that does not exist.
pub fn resolve(workspace: &Path, path: &Path) -> Result<PathBuf, String> {
    let full = workspace.join(path);
    let mut existing = full.as_path();
    let mut missing = Vec::new();
    loop {
        match fs::canonicalize(existing) {
            Ok(mut real) => {
                real.extend(missing.iter().rev());
                return Ok(real);
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let (Some(name), Some(parent)) = (existing.file_name(), existing.parent()) else {
                    return Err(format!("{} cannot be resolved", path.display()));
                };
                missing.push(name);
                existing = parent;
            }
            Err(error) => return Err(format!("{}: {error}", path.display())),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    /// A workspace with `inside/file.txt` and a secret next to it, outside.
    fn workspace() -> (tempfile::TempDir, PathBuf) {
        let root = tempfile::tempdir().unwrap();
        let workspace = root.path().canonicalize().unwrap().join("workspace");
        fs::create_dir_all(workspace.join("inside")).unwrap();
        fs::write(workspace.join("inside/file.txt"), "x").unwrap();
        fs::write(workspace.parent().unwrap().join("secret"), "s").unwrap();
        (root, workspace)
    }

    #[test]
    fn relative_paths_are_relative_to_the_workspace() {
        let (_root, workspace) = workspace();
        let resolved = resolve(&workspace, Path::new("inside/file.txt"));
        assert_eq!(resolved, Ok(workspace.join("inside/file.txt")));
    }

    #[test]
    fn dot_dot_is_followed_out_of_the_workspace() {
        let (_root, workspace) = workspace();
        let resolved = resolve(&workspace, Path::new("inside/../../secret"));
        assert_eq!(resolved, Ok(workspace.parent().unwrap().join("secret")));
    }

    #[test]
    fn a_link_is_replaced_by_what_it_points_to() {
        let (_root, workspace) = workspace();
        symlink("../secret", workspace.join("innocent.txt")).unwrap();
        let resolved = resolve(&workspace, Path::new("innocent.txt"));
        assert_eq!(resolved, Ok(workspace.parent().unwrap().join("secret")));
    }

    #[test]
    fn a_new_file_resolves_through_its_directory() {
        let (_root, workspace) = workspace();
        symlink("..", workspace.join("up")).unwrap();
        let resolved = resolve(&workspace, Path::new("up/new/file.txt"));
        assert_eq!(
            resolved,
            Ok(workspace.parent().unwrap().join("new/file.txt"))
        );
    }

    #[test]
    fn an_absolute_path_ignores_the_workspace() {
        let (_root, workspace) = workspace();
        assert_eq!(
            resolve(&workspace, Path::new("/proc/self/root/etc")),
            Ok("/etc".into())
        );
    }

    #[test]
    fn dot_dot_below_a_missing_directory_is_refused() {
        let (_root, workspace) = workspace();
        assert!(resolve(&workspace, Path::new("missing/../file.txt")).is_err());
        assert!(resolve(&workspace, Path::new("inside/file.txt/below")).is_err());
    }
}
