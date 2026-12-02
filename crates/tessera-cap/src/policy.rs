//! The policy file: what the user grants a session before it starts.
//!
//! ```toml
//! workspace = "./demo-workspace"
//!
//! [[grant]]                       # the project
//! path = "${workspace}/**"
//! rights = ["read", "write"]
//!
//! [[grant]]                       # programs and libraries: every tool process needs these
//! path = "/usr/**"
//! rights = ["read", "exec"]
//! runtime = true
//!
//! [[grant]]
//! host = "192.0.2.1:443"
//! rights = ["connect"]
//! ```
//!
//! A list of grants is the whole format. There is no way to deny, no conditions and no order of
//! evaluation: authority only adds up.

use std::{net::Ipv4Addr, path::Path};

use serde::Deserialize;

use crate::{AbsPath, CapError, Resource, Rights};

/// What stands for the workspace directory in a `path`.
const WORKSPACE: &str = "${workspace}";

/// The suffix of a `path` that makes a grant cover a whole directory tree.
const SUBTREE: &str = "/**";

/// A parsed policy file, not yet tied to a real workspace directory.
#[derive(Clone, Debug)]
pub struct Policy {
    raw: RawPolicy,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPolicy {
    workspace: String,
    #[serde(default)]
    grant: Vec<RawGrant>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGrant {
    path: Option<String>,
    host: Option<String>,
    rights: Vec<String>,
    #[serde(default)]
    runtime: bool,
}

/// One grant of a policy, ready to be minted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grant {
    /// What is granted.
    pub resource: Resource,
    /// The rights on it.
    pub rights: Rights,
    /// Whether every tool call receives this grant, whatever the tool. This is for what a
    /// process needs before its first own instruction: its program, the libraries, the loader's
    /// cache. Without `runtime`, a grant is authority of the session, handed to a tool call only
    /// when the call's arguments ask for it.
    pub runtime: bool,
}

impl Policy {
    /// Parses the text of a policy file.
    ///
    /// # Errors
    ///
    /// Fails if the text is not valid TOML, lacks `workspace`, or contains a key that is not
    /// part of the format. Unknown keys are errors on purpose: a misspelt `rights` must not
    /// silently grant nothing, or everything.
    pub fn parse(text: &str) -> Result<Self, CapError> {
        Ok(Self {
            raw: toml::from_str(text)?,
        })
    }

    /// The workspace directory as the file names it. It may be relative; the caller resolves it.
    pub fn workspace(&self) -> &Path {
        Path::new(&self.raw.workspace)
    }

    /// Turns the grants of the file into resources and rights.
    ///
    /// `workspace` is the real, absolute path of the workspace directory and replaces
    /// `${workspace}` in paths. `resolve` turns a host name into its IPv4 addresses; it is passed
    /// in because looking up a name is I/O, which this crate does not do. Addresses written as
    /// numbers never reach it. A host with several addresses becomes one grant per address.
    ///
    /// # Errors
    ///
    /// Fails, naming the grant, if one has both or neither of `path` and `host`, a path that is
    /// not acceptable, a host that resolves to nothing, an unknown right, or no rights.
    pub fn grants(
        &self,
        workspace: &AbsPath,
        resolve: &mut dyn FnMut(&str) -> Vec<Ipv4Addr>,
    ) -> Result<Vec<Grant>, CapError> {
        let mut grants = Vec::new();
        for (index, raw) in self.raw.grant.iter().enumerate() {
            let error = |reason: String| CapError::PolicyGrant {
                number: index + 1,
                reason,
            };
            let rights = parse_rights(&raw.rights).map_err(error)?;
            let resources = match (&raw.path, &raw.host) {
                (Some(path), None) => vec![parse_path(path, workspace).map_err(error)?],
                (None, Some(host)) => parse_host(host, resolve).map_err(error)?,
                _ => return Err(error("give either `path` or `host`".to_owned())),
            };
            for resource in resources {
                if !resource.applicable_rights().contains(rights) {
                    return Err(error(format!(
                        "rights `{rights}` do not apply to {resource}"
                    )));
                }
                grants.push(Grant {
                    resource,
                    rights,
                    runtime: raw.runtime,
                });
            }
        }
        Ok(grants)
    }
}

fn parse_rights(names: &[String]) -> Result<Rights, String> {
    let mut rights = Rights::NONE;
    for name in names {
        rights = rights
            | match name.as_str() {
                "read" => Rights::READ,
                "write" => Rights::WRITE,
                "exec" => Rights::EXEC,
                "connect" => Rights::CONNECT,
                other => return Err(format!("unknown right `{other}`")),
            };
    }
    if rights.is_empty() {
        Err("no rights given".to_owned())
    } else {
        Ok(rights)
    }
}

fn parse_path(spec: &str, workspace: &AbsPath) -> Result<Resource, String> {
    let workspace = workspace.as_path().to_string_lossy();
    let spec = spec.replace(WORKSPACE, workspace.trim_end_matches('/'));
    let (path, subtree) = match spec.strip_suffix(SUBTREE) {
        Some("") => ("/", true),
        Some(directory) => (directory, true),
        None => (spec.as_str(), false),
    };
    if path.contains('*') {
        return Err(format!("`{spec}`: the only wildcard is a final `/**`"));
    }
    let path = AbsPath::new(path).map_err(|source| source.to_string())?;
    Ok(if subtree {
        Resource::subtree(path)
    } else {
        Resource::exact(path)
    })
}

/// Turns `name-or-address[:port|:*]` into network resources, one per IPv4 address of the name.
/// Without a port, or with `*`, every port is meant.
///
/// `resolve` looks a host name up; an address written as numbers never reaches it.
///
/// # Errors
///
/// Fails, with a message for the user, if the port is not usable or the name has no address.
pub fn parse_host(
    spec: &str,
    resolve: &mut dyn FnMut(&str) -> Vec<Ipv4Addr>,
) -> Result<Vec<Resource>, String> {
    let (name, port) = match spec.rsplit_once(':') {
        None | Some((_, "*")) => (spec.trim_end_matches(":*"), None),
        Some((name, port)) => match port.parse::<u16>() {
            Ok(0) | Err(_) => return Err(format!("`{spec}`: `{port}` is not a usable port")),
            Ok(port) => (name, Some(port)),
        },
    };
    let addrs = match name.parse::<Ipv4Addr>() {
        Ok(addr) => vec![addr],
        Err(_) => resolve(name),
    };
    if addrs.is_empty() {
        return Err(format!("host `{name}` has no IPv4 address"));
    }
    Ok(addrs
        .into_iter()
        .map(|addr| Resource::Net { addr, port })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE: &str = r#"
        workspace = "./demo-workspace"

        [[grant]]
        path = "${workspace}/**"
        rights = ["read", "write"]

        [[grant]]
        path = "/usr/**"
        rights = ["read", "exec"]
        runtime = true

        [[grant]]
        path = "/etc/ld.so.cache"
        rights = ["read"]
        runtime = true

        [[grant]]
        host = "example.com:443"
        rights = ["connect"]
    "#;

    fn workspace() -> AbsPath {
        AbsPath::new("/home/u/project").unwrap()
    }

    fn no_names(_: &str) -> Vec<Ipv4Addr> {
        Vec::new()
    }

    fn grants(text: &str) -> Result<Vec<Grant>, CapError> {
        Policy::parse(text)?.grants(&workspace(), &mut no_names)
    }

    fn one_grant(body: &str) -> Result<Vec<Grant>, CapError> {
        grants(&format!("workspace = \".\"\n[[grant]]\n{body}"))
    }

    #[test]
    fn the_example_from_the_architecture_parses() {
        let policy = Policy::parse(EXAMPLE).unwrap();
        assert_eq!(policy.workspace(), Path::new("./demo-workspace"));
        let addr = Ipv4Addr::new(192, 0, 2, 7);
        let mut resolve = |name: &str| {
            if name == "example.com" {
                vec![addr]
            } else {
                vec![]
            }
        };

        let grants = policy.grants(&workspace(), &mut resolve).unwrap();

        let shown: Vec<String> = grants
            .iter()
            .map(|grant| format!("{} {} {}", grant.resource, grant.rights, grant.runtime))
            .collect();
        assert_eq!(
            shown,
            [
                "/home/u/project/** rw false",
                "/usr/** rx true",
                "/etc/ld.so.cache r true",
                "192.0.2.7:443 c false",
            ]
        );
    }

    #[test]
    fn a_host_with_several_addresses_becomes_several_grants() {
        let policy = Policy::parse(
            "workspace = \".\"\n[[grant]]\nhost = \"a.example\"\nrights = [\"connect\"]",
        )
        .unwrap();
        let mut resolve = |_: &str| vec![Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(192, 0, 2, 2)];
        let grants = policy.grants(&workspace(), &mut resolve).unwrap();
        let shown: Vec<String> = grants
            .iter()
            .map(|grant| grant.resource.to_string())
            .collect();
        assert_eq!(shown, ["192.0.2.1:*", "192.0.2.2:*"]);
    }

    #[test]
    fn a_numeric_address_is_not_looked_up() {
        let grants = one_grant("host = \"192.0.2.9:8080\"\nrights = [\"connect\"]").unwrap();
        assert_eq!(grants[0].resource.to_string(), "192.0.2.9:8080");
    }

    #[test]
    fn a_misspelt_key_is_an_error_not_an_empty_grant() {
        let result = one_grant("path = \"/usr/**\"\nrigths = [\"read\"]");
        assert!(matches!(result, Err(CapError::PolicySyntax(_))));
    }

    #[test]
    fn bad_grants_are_rejected_with_their_position() {
        for body in [
            "path = \"/usr/**\"\nrights = []",
            "path = \"/usr/**\"\nrights = [\"fly\"]",
            "path = \"/usr/**\"\nrights = [\"connect\"]",
            "path = \"usr\"\nrights = [\"read\"]",
            "path = \"/usr/*/bin\"\nrights = [\"read\"]",
            "path = \"/a\"\nhost = \"192.0.2.1\"\nrights = [\"read\"]",
            "rights = [\"read\"]",
            "host = \"192.0.2.1:0\"\nrights = [\"connect\"]",
            "host = \"192.0.2.1:443\"\nrights = [\"read\"]",
            "host = \"nowhere.example\"\nrights = [\"connect\"]",
        ] {
            let result = one_grant(body);
            assert!(
                matches!(result, Err(CapError::PolicyGrant { number: 1, .. })),
                "{body:?} gave {result:?}"
            );
        }
    }

    #[test]
    fn the_root_can_be_granted_as_a_tree() {
        let grants = one_grant("path = \"/**\"\nrights = [\"read\"]").unwrap();
        assert_eq!(grants[0].resource.to_string(), "/**");
    }
}
