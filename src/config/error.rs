use std::fmt;

use crate::core::hide_backup_tokens;

#[derive(Debug)]
#[non_exhaustive]
pub enum ConfigError {
    FileRead(std::io::Error),
    ParseError(String),
    MissingEnvVar {
        var_name: String,
    },
    DotenvParse {
        line: usize,
        message: String,
    },
    ValidationError {
        field: String,
        reason: String,
    },
    RemovedKey {
        key: String,
        feature: &'static str,
        removed_in: &'static str,
        replacement: Option<&'static str>,
    },
    RemovedKeys(Vec<ConfigError>),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hide_backup_tokens(&Unmasked(self).to_string(), "***"))
    }
}

struct Unmasked<'a>(&'a ConfigError);

impl fmt::Display for Unmasked<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            ConfigError::FileRead(err) => write!(f, "failed to read configuration file: {err}"),
            ConfigError::ParseError(msg) => write!(f, "failed to parse configuration: {msg}"),
            ConfigError::MissingEnvVar { var_name } => {
                write!(f, "environment variable not set: {var_name}")
            }
            ConfigError::DotenvParse { line, message } => {
                write!(f, "failed to parse .env file at line {line}: {message}")
            }
            ConfigError::ValidationError { field, reason } => {
                write!(f, "invalid configuration for '{field}': {reason}")
            }
            ConfigError::RemovedKey {
                key,
                feature,
                removed_in,
                replacement,
            } => {
                write!(
                    f,
                    "configuration key '{key}' is no longer supported: {feature} was removed \
                     in Hearth {removed_in}. Remove the key from the configuration."
                )?;
                if let Some(replacement) = replacement {
                    write!(f, " Instead: {replacement}.")?;
                }
                Ok(())
            }
            ConfigError::RemovedKeys(keys) => {
                write!(f, "{} keys are no longer supported:", keys.len())?;
                keys.iter().try_for_each(|key| write!(f, "\n  - {key}"))
            }
        }
    }
}

impl std::error::Error for ConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::FileRead(err) => Some(err),
            Self::ParseError(_)
            | Self::MissingEnvVar { .. }
            | Self::DotenvParse { .. }
            | Self::ValidationError { .. }
            | Self::RemovedKey { .. }
            | Self::RemovedKeys(_) => None,
        }
    }
}

impl From<serde_norway::Error> for ConfigError {
    fn from(err: serde_norway::Error) -> Self {
        Self::ParseError(hide_backup_tokens(&err.to_string(), "***"))
    }
}

impl From<std::io::Error> for ConfigError {
    fn from(err: std::io::Error) -> Self {
        Self::FileRead(err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error;

    #[test]
    fn config_error_display_and_trait() {
        let err = ConfigError::FileRead(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "config.yaml not found",
        ));
        let display = format!("{err}");
        assert!(display.contains("read configuration"), "got: {display}");
        assert!(display.contains("not found"), "got: {display}");

        let err2 = ConfigError::ParseError("unexpected token".to_string());
        let display2 = format!("{err2}");
        assert!(display2.contains("parse"), "got: {display2}");
        assert!(display2.contains("unexpected token"), "got: {display2}");

        let err3 = ConfigError::MissingEnvVar {
            var_name: "HEARTH_SECRET".to_string(),
        };
        let display3 = format!("{err3}");
        assert!(display3.contains("HEARTH_SECRET"), "got: {display3}");

        let err4 = ConfigError::ValidationError {
            field: "server.port".to_string(),
            reason: "must be between 1 and 65535".to_string(),
        };
        let display4 = format!("{err4}");
        assert!(display4.contains("server.port"), "got: {display4}");
        assert!(display4.contains("65535"), "got: {display4}");

        let _: &dyn std::error::Error = &err4;

        let io_err = ConfigError::FileRead(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "access denied",
        ));
        assert!(io_err.source().is_some());
        assert!(err4.source().is_none());
    }
}
