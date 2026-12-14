//! Binding profiles: which device binding a device must run with.
//!
//! | profile    | device key                                   | counter            |
//! |------------|----------------------------------------------|--------------------|
//! | `hardware` | `--device-key-helper` (TPM, secure element)  | `--counter-helper` |
//! | `keyfile`  | any (`--device-key`, its env var, or helper) | `--counter-helper` |
//! | `dev`      | any or none                                  | any or none        |
//!
//! `hardware` is the production profile; `keyfile` is for devices without a
//! TPM; `dev` (the default) is for tests and development, the only profile
//! that takes a counter file. A profile is a floor, never a ceiling: a run
//! that binds more strongly than its profile asks is accepted.
//!
//! The profile comes from `--profile` and from `STROKEPACK_PROFILE` (set it
//! in the device image); when both are given the stricter wins, so the
//! variable is a floor a launcher can't lower. `seal` writes the profile
//! into the sealed device state and the slot record, under their MACs, and
//! every later run must meet the highest of what it declares and what the
//! files carry: a device sealed at `hardware` refuses to run with a key file
//! or a counter file even when nobody passes `--profile`. The recorded
//! profile only goes up (a save writes the highest seen); lowering it means
//! provisioning the device again.

use crate::error::PackError;
use std::fmt;

/// The variable that sets the profile floor for a device image.
pub const PROFILE_ENV: &str = "STROKEPACK_PROFILE";

/// Ordered weakest first: `max` is the stricter.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum Profile {
    #[default]
    Dev,
    KeyFile,
    Hardware,
}

impl Profile {
    pub const ALL: [Profile; 3] = [Profile::Dev, Profile::KeyFile, Profile::Hardware];

    pub fn name(self) -> &'static str {
        match self {
            Profile::Dev => "dev",
            Profile::KeyFile => "keyfile",
            Profile::Hardware => "hardware",
        }
    }

    /// Exactly one of the names: no case folding, no abbreviations.
    pub fn parse(s: &str) -> Option<Profile> {
        Profile::ALL.into_iter().find(|p| p.name() == s)
    }

    /// The byte stored in sealed files.
    pub fn byte(self) -> u8 {
        self as u8
    }

    pub fn from_byte(b: u8) -> Option<Profile> {
        Profile::ALL.get(usize::from(b)).copied()
    }

    /// What the profile needs, for messages.
    pub fn needs(self) -> &'static str {
        match self {
            Profile::Dev => "nothing",
            Profile::KeyFile => {
                "a device key (--device-key, STROKEPACK_DEVICE_KEY or --device-key-helper) and --counter-helper"
            }
            Profile::Hardware => "--device-key-helper and --counter-helper",
        }
    }

    /// The floor from `STROKEPACK_PROFILE`: unset or empty is none; any
    /// other value must be a profile name (fail closed on a typo).
    pub fn from_env() -> Result<Option<Profile>, PackError> {
        Profile::from_env_value(std::env::var(PROFILE_ENV).ok().as_deref())
    }

    fn from_env_value(v: Option<&str>) -> Result<Option<Profile>, PackError> {
        match v {
            None | Some("") => Ok(None),
            Some(s) => Profile::parse(s).map(Some).ok_or_else(|| {
                PackError::Passphrase(format!("{PROFILE_ENV} must be hardware, keyfile or dev"))
            }),
        }
    }

    /// The profile a run declares: the stricter of the option and the
    /// variable, `dev` when neither is given.
    pub fn declared(option: Option<Profile>) -> Result<Profile, PackError> {
        Ok(option
            .unwrap_or_default()
            .max(Profile::from_env()?.unwrap_or_default()))
    }
}

impl fmt::Display for Profile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_round_trip_and_nothing_else_parses() {
        for p in Profile::ALL {
            assert_eq!(Profile::parse(p.name()), Some(p));
            assert_eq!(Profile::from_byte(p.byte()), Some(p));
            assert_eq!(p.to_string(), p.name());
        }
        for bad in [
            "", "Hardware", "HARDWARE", "hard", "key-file", "none", " dev", "dev ",
        ] {
            assert_eq!(Profile::parse(bad), None, "{bad:?}");
        }
        for b in [3u8, 4, 0x80, 0xff] {
            assert_eq!(Profile::from_byte(b), None);
        }
    }

    #[test]
    fn stricter_is_greater() {
        assert!(Profile::Dev < Profile::KeyFile);
        assert!(Profile::KeyFile < Profile::Hardware);
        assert_eq!(Profile::default(), Profile::Dev);
        assert_eq!(Profile::Hardware.max(Profile::Dev), Profile::Hardware);
    }

    #[test]
    fn env_value_is_a_floor_or_refused() {
        assert_eq!(Profile::from_env_value(None).unwrap(), None);
        assert_eq!(Profile::from_env_value(Some("")).unwrap(), None);
        assert_eq!(
            Profile::from_env_value(Some("hardware")).unwrap(),
            Some(Profile::Hardware)
        );
        for bad in ["prod", "Hardware", "1", "hardware\n"] {
            assert!(matches!(
                Profile::from_env_value(Some(bad)),
                Err(PackError::Passphrase(_))
            ));
        }
    }
}
