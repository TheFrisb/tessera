//! The one error type of this crate.

use std::path::PathBuf;

use crate::{CapabilityId, Rights};

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CapError {
    #[error("path {} is not absolute", .0.display())]
    PathNotAbsolute(PathBuf),

    /// What `..` means depends on symbolic links, which only the file system can resolve.
    #[error("path {} contains a `..` component", .0.display())]
    PathHasParentComponent(PathBuf),

    #[error("path {} contains a NUL byte", .0.display())]
    PathContainsNul(PathBuf),

    #[error("path of {len} bytes is too long for a capability: the limit is {max}")]
    PathTooLong { len: usize, max: usize },

    #[error("a capability must grant at least one right")]
    NoRights,

    /// Such as `CONNECT` on a file.
    #[error("rights {rights:?} do not apply to this kind of resource")]
    RightsDoNotApply { rights: Rights },

    /// The kernel side uses port zero for "any port".
    #[error("a capability cannot name port 0")]
    PortZero,

    /// Not valid TOML, or a key this version does not know.
    #[error("the policy file could not be parsed")]
    PolicySyntax(#[from] toml::de::Error),

    #[error("grant {number} in the policy file: {reason}")]
    PolicyGrant {
        /// Counting from one.
        number: usize,
        reason: String,
    },

    /// It may have been revoked.
    #[error("capability {0} does not exist")]
    Unknown(CapabilityId),

    #[error("the resource is not covered by capability {parent}")]
    OutsideParent { parent: CapabilityId },

    #[error("rights {rights:?} exceed those of capability {parent}")]
    RightsExceedParent {
        parent: CapabilityId,
        rights: Rights,
    },
}
