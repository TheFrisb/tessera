//! Turning a path the model wrote into the path of the file it means.

use std::{
    fs, io,
    path::{Path, PathBuf},
};

/// The spelling the kernel side compares. A link to a file that does not exist yet is followed
/// to where the file would be made. True only at the moment it is given: a link can change.
pub fn resolve(workspace: &Path, path: &Path) -> Result<PathBuf, String> {
    let mut full = workspace.join(path);
    // The kernel gives up after forty links on the way to one file.
    for _ in 0..LINKS {
        match follow(&full).map_err(|reason| match reason {
            Some(error) => format!("{}: {error}", path.display()),
            None => format!("{} cannot be resolved", path.display()),
        })? {
            Followed::Real(real) => return Ok(real),
            Followed::Link(target) => full = target,
        }
    }
    Err(format!("{}: too many links", path.display()))
}

const LINKS: usize = 40;

enum Followed {
    Real(PathBuf),
    /// A link to something that does not exist: the path with the link replaced, to follow again.
    Link(PathBuf),
}

/// Fails with the error that stopped it, or with `None` if the path has no name to take off.
fn follow(full: &Path) -> Result<Followed, Option<io::Error>> {
    let mut existing = full;
    let mut missing = Vec::new();
    loop {
        match fs::canonicalize(existing) {
            Ok(mut real) => {
                real.extend(missing.iter().rev());
                return Ok(Followed::Real(real));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let (Some(name), Some(parent)) = (existing.file_name(), existing.parent()) else {
                    return Err(None);
                };
                // `canonicalize` says "not found" for a missing name and for a link that leads
                // nowhere; a program that creates the file follows the link.
                if existing.is_symlink() {
                    let mut target = parent.join(fs::read_link(existing).map_err(Some)?);
                    target.extend(missing.iter().rev());
                    return Ok(Followed::Link(target));
                }
                missing.push(name);
                existing = parent;
            }
            Err(error) => return Err(Some(error)),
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
    fn a_link_to_nothing_is_followed_to_where_the_file_would_be_made() {
        let (_root, workspace) = workspace();
        let outside = workspace.parent().unwrap();
        symlink("../planted.txt", workspace.join("notes")).unwrap();
        assert_eq!(
            resolve(&workspace, Path::new("notes")),
            Ok(outside.join("planted.txt"))
        );
        symlink(outside.join("nowhere/deep"), workspace.join("far")).unwrap();
        symlink("far", workspace.join("first")).unwrap();
        assert_eq!(
            resolve(&workspace, Path::new("first/file.txt")),
            Ok(outside.join("nowhere/deep/file.txt"))
        );
        // A link to nothing inside the workspace stays inside.
        symlink("inside/new.txt", workspace.join("later")).unwrap();
        assert_eq!(
            resolve(&workspace, Path::new("later")),
            Ok(workspace.join("inside/new.txt"))
        );
        // Two links to each other lead nowhere, and that is said.
        symlink("b", workspace.join("a")).unwrap();
        symlink("a", workspace.join("b")).unwrap();
        assert!(resolve(&workspace, Path::new("a")).is_err());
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
