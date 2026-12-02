//! The set of rights a capability grants.

use std::{fmt, ops::BitOr};

use tessera_common::rights;

/// A set of rights.
///
/// The bits are the ones the kernel side tests, so a set can be written into a map as it is.
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Rights(u8);

impl Rights {
    /// No rights.
    pub const NONE: Self = Self(0);
    /// Read the contents of a file or list a directory.
    pub const READ: Self = Self(rights::READ);
    /// Change the contents of a file.
    pub const WRITE: Self = Self(rights::WRITE);
    /// Run a file as a program.
    pub const EXEC: Self = Self(rights::EXEC);
    /// Open a network connection to an address.
    pub const CONNECT: Self = Self(rights::CONNECT);

    /// Every right that applies to a file.
    pub const FILE: Self = Self(rights::READ | rights::WRITE | rights::EXEC);

    const NAMES: [(Self, &'static str); 4] = [
        (Self::READ, "READ"),
        (Self::WRITE, "WRITE"),
        (Self::EXEC, "EXEC"),
        (Self::CONNECT, "CONNECT"),
    ];

    /// Builds a set from its bits, or `None` if a bit that is no right is set.
    pub const fn from_bits(bits: u8) -> Option<Self> {
        if bits & !(Self::FILE.0 | Self::CONNECT.0) == 0 {
            Some(Self(bits))
        } else {
            None
        }
    }

    /// The bits, as the kernel side stores them.
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Whether the set is empty.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Whether every right in `other` is in this set too.
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
}

impl BitOr for Rights {
    type Output = Self;

    fn bitor(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

impl fmt::Debug for Rights {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_empty() {
            return f.write_str("NONE");
        }
        let names = Self::NAMES
            .iter()
            .filter(|(right, _)| self.contains(*right));
        for (position, (_, name)) in names.enumerate() {
            if position > 0 {
                f.write_str(" | ")?;
            }
            f.write_str(name)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_set_contains_its_subsets_only() {
        let read_write = Rights::READ | Rights::WRITE;
        assert!(read_write.contains(Rights::READ));
        assert!(read_write.contains(read_write));
        assert!(read_write.contains(Rights::NONE));
        assert!(!read_write.contains(Rights::EXEC));
        assert!(!Rights::READ.contains(read_write));
    }

    #[test]
    fn bits_that_are_no_right_are_rejected() {
        assert_eq!(Rights::from_bits(0b0101), Some(Rights::READ | Rights::EXEC));
        assert_eq!(Rights::from_bits(0b1_0000), None);
    }

    #[test]
    fn debug_output_names_the_rights() {
        assert_eq!(format!("{:?}", Rights::READ | Rights::EXEC), "READ | EXEC");
        assert_eq!(format!("{:?}", Rights::NONE), "NONE");
    }
}
