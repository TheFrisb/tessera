//! The set of rights a capability grants.

use std::{fmt, ops::BitOr, str::FromStr};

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

/// The short form used in the user interface and in logs: one letter per right, as in `rw` or
/// `rx`. `c` stands for connect, `-` for no rights.
impl fmt::Display for Rights {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_empty() {
            return f.write_str("-");
        }
        for (right, letter) in [(Self::READ, "r"), (Self::WRITE, "w"), (Self::EXEC, "x")] {
            if self.contains(right) {
                f.write_str(letter)?;
            }
        }
        if self.contains(Self::CONNECT) {
            f.write_str("c")?;
        }
        Ok(())
    }
}

/// Reads the short form back: `rw`, `rx`, `c`. This is what the user types after `/grant`.
impl FromStr for Rights {
    type Err = String;

    fn from_str(letters: &str) -> Result<Self, String> {
        let mut rights = Self::NONE;
        for letter in letters.chars() {
            rights = rights
                | match letter {
                    'r' => Self::READ,
                    'w' => Self::WRITE,
                    'x' => Self::EXEC,
                    'c' => Self::CONNECT,
                    other => {
                        return Err(format!(
                            "`{other}` is no right: use r (read), w (write), x (execute), c (connect)"
                        ));
                    }
                };
        }
        if rights.is_empty() {
            Err("no rights given".to_owned())
        } else {
            Ok(rights)
        }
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
    fn the_short_form_has_one_letter_per_right() {
        assert_eq!((Rights::READ | Rights::EXEC).to_string(), "rx");
        assert_eq!(Rights::FILE.to_string(), "rwx");
        assert_eq!(Rights::CONNECT.to_string(), "c");
        assert_eq!(Rights::NONE.to_string(), "-");
    }

    #[test]
    fn the_short_form_reads_back() {
        for rights in [
            Rights::READ,
            Rights::READ | Rights::WRITE,
            Rights::READ | Rights::EXEC,
            Rights::FILE,
            Rights::CONNECT,
        ] {
            assert_eq!(rights.to_string().parse(), Ok(rights));
        }
        assert_eq!("wr".parse(), Ok(Rights::READ | Rights::WRITE));
        assert!("rz".parse::<Rights>().unwrap_err().contains("`z`"));
        assert!("".parse::<Rights>().is_err());
        assert!("-".parse::<Rights>().is_err());
    }

    #[test]
    fn debug_output_names_the_rights() {
        assert_eq!(format!("{:?}", Rights::READ | Rights::EXEC), "READ | EXEC");
        assert_eq!(format!("{:?}", Rights::NONE), "NONE");
    }
}
