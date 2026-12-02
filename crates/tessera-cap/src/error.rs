//! The one error type of this crate.

use std::path::PathBuf;

use crate::{CapabilityId, Rights};

/// Why a capability could not be made, or was not found.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CapError {
    /// A path does not start at the root directory.
    #[error("path {} is not absolute", .0.display())]
    PathNotAbsolute(PathBuf),

    /// A path contains a `..` component. What that means depends on symbolic links, which only
    /// the file system can resolve.
    #[error("path {} contains a `..` component", .0.display())]
    PathHasParentComponent(PathBuf),

    /// A path contains a NUL byte, which no file name can.
    #[error("path {} contains a NUL byte", .0.display())]
    PathContainsNul(PathBuf),

    /// A path is longer than the kernel side can match in full.
    #[error("path of {len} bytes is too long for a capability: the limit is {max}")]
    PathTooLong {
        /// Length of the rejected path in bytes.
        len: usize,
        /// Longest path a capability may name.
        max: usize,
    },

    /// A capability was asked for with no rights at all.
    #[error("a capability must grant at least one right")]
    NoRights,

    /// The rights do not apply to the kind of resource, such as `CONNECT` on a file.
    #[error("rights {rights:?} do not apply to this kind of resource")]
    RightsDoNotApply {
        /// The rejected rights.
        rights: Rights,
    },

    /// A network capability named port zero, which the kernel side uses for "any port".
    #[error("a capability cannot name port 0")]
    PortZero,

    /// The policy file is not valid TOML or has a key this version does not know.
    #[error("the policy file could not be parsed")]
    PolicySyntax(#[from] toml::de::Error),

    /// One grant in the policy file makes no sense.
    #[error("grant {number} in the policy file: {reason}")]
    PolicyGrant {
        /// Position of the grant in the file, counting from one.
        number: usize,
        /// What is wrong with it.
        reason: String,
    },

    /// No capability with this id exists. It may have been revoked.
    #[error("capability {0} does not exist")]
    Unknown(CapabilityId),

    /// The resource asked for is not inside the parent's resource.
    #[error("the resource is not covered by capability {parent}")]
    OutsideParent {
        /// The capability that was to be attenuated.
        parent: CapabilityId,
    },

    /// The rights asked for include one the parent does not have.
    #[error("rights {rights:?} exceed those of capability {parent}")]
    RightsExceedParent {
        /// The capability that was to be attenuated.
        parent: CapabilityId,
        /// The rejected rights.
        rights: Rights,
    },
}
