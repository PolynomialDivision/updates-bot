//! The configuration file: `[matrix]` and `[security]` as every bot of the fleet has them,
//! `[updates]` for the bot, and the engine's `[check]`, `[[registries]]` and `[[rules]]`
//! (contract 2), `[prometheus]` and `[[observed]]` (contract 3). Every section refuses keys
//! it does not know.

use std::{path::PathBuf, time::Duration};

use anyhow::{bail, Result};
use chrono::Weekday;
use mxbot_common::{
    clock::Zone,
    config::{MatrixConfig, SecurityConfig, TimeOfDay},
    matrix_sdk::ruma::OwnedRoomId,
};
use serde::Deserialize;
use updates_engine::{
    config::{AdvisorySettings, CheckConfig, EngineConfig, RegistryLogin, RuleConfig, Rules},
    observed::{ObservedConfig, PrometheusConfig},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Only the bot needs it; `--once` runs without.
    pub matrix: Option<MatrixConfig>,
    pub security: Option<SecurityConfig>,
    #[serde(default)]
    pub updates: Settings,
    #[serde(default)]
    pub check: CheckConfig,
    #[serde(default)]
    pub registries: Vec<RegistryLogin>,
    #[serde(default)]
    pub rules: Vec<RuleConfig>,
    pub prometheus: Option<PrometheusConfig>,
    #[serde(default)]
    pub observed: Vec<ObservedConfig>,
    #[serde(default)]
    pub advisories: AdvisorySettings,
}

/// `[updates]`
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// The room the reports go to; its members may ask.
    pub room: Option<OwnedRoomId>,
    /// The software directory (contract 1), mounted read-only.
    #[serde(default = "default_software")]
    pub software: PathBuf,
    /// The engine's database; default `updates.sqlite` in the store directory.
    pub database: Option<PathBuf>,
    /// Time between two rounds (`6h`), varied by a tenth either way.
    #[serde(default = "default_interval", deserialize_with = "duration")]
    pub interval: Duration,
    /// The weekly report: day (`monday`) and time in the bot's zone.
    #[serde(default = "default_report_day", deserialize_with = "weekday")]
    pub report_day: Weekday,
    #[serde(default = "default_report_time")]
    pub report_time: TimeOfDay,
    /// Nothing new, but open findings: a report again after so many weeks without one.
    #[serde(default = "default_reminder_weeks")]
    pub reminder_weeks: u32,
    /// An urgent finding is told at once only between these times (`"08:00-22:00"`), else at
    /// the next start.
    #[serde(default = "default_urgent_hours", deserialize_with = "hours")]
    pub urgent_hours: (TimeOfDay, TimeOfDay),
    /// IANA zone of the report time and the hours; default `TZ`, else Europe/Berlin.
    pub timezone: Option<String>,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            room: None,
            software: default_software(),
            database: None,
            interval: default_interval(),
            report_day: default_report_day(),
            report_time: default_report_time(),
            reminder_weeks: default_reminder_weeks(),
            urgent_hours: default_urgent_hours(),
            timezone: None,
        }
    }
}

fn default_software() -> PathBuf {
    PathBuf::from("/software")
}

fn default_interval() -> Duration {
    Duration::from_secs(6 * 3600)
}

fn default_report_day() -> Weekday {
    Weekday::Mon
}

fn default_report_time() -> TimeOfDay {
    TimeOfDay::new(9, 0)
}

fn default_reminder_weeks() -> u32 {
    4
}

fn default_urgent_hours() -> (TimeOfDay, TimeOfDay) {
    (TimeOfDay::new(8, 0), TimeOfDay::new(22, 0))
}

fn duration<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Duration, D::Error> {
    let text = String::deserialize(d)?;
    parse_duration(&text).ok_or_else(|| {
        serde::de::Error::custom(format!(
            "{text:?} is no duration (a number and m, h, d or w: \"6h\")"
        ))
    })
}

fn weekday<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Weekday, D::Error> {
    let text = String::deserialize(d)?;
    text.parse::<Weekday>()
        .map_err(|_| serde::de::Error::custom(format!("{text:?} is no weekday (\"monday\")")))
}

fn hours<'de, D: serde::Deserializer<'de>>(d: D) -> Result<(TimeOfDay, TimeOfDay), D::Error> {
    let text = String::deserialize(d)?;
    let parsed = text
        .split_once('-')
        .and_then(|(from, until)| Some((from.parse().ok()?, until.parse().ok()?)));
    parsed.ok_or_else(|| {
        serde::de::Error::custom(format!("{text:?}: expected HH:MM-HH:MM (\"08:00-22:00\")"))
    })
}

/// `30m`, `6h`, `7d`, `4w`: a whole number and its unit.
pub fn parse_duration(text: &str) -> Option<Duration> {
    let text = text.trim();
    let unit = text.chars().last()?;
    let number: u64 = text[..text.len() - unit.len_utf8()].parse().ok()?;
    let seconds = match unit.to_ascii_lowercase() {
        'm' => 60,
        'h' => 3600,
        'd' => 86_400,
        'w' => 7 * 86_400,
        _ => return None,
    };
    number
        .checked_mul(seconds)
        .filter(|s| *s > 0)
        .map(Duration::from_secs)
}

/// The bot's part, checked.
pub struct Bot {
    pub matrix: MatrixConfig,
    pub security: SecurityConfig,
    pub room: OwnedRoomId,
}

impl Config {
    /// Read and check a configuration file. The bot's and the engine's sections refuse keys
    /// they do not know; `[matrix]` and `[security]` warn about them as in every bot (refuse
    /// with `MXBOT_STRICT_CONFIG`).
    pub fn load(path: &std::path::Path) -> Result<Config> {
        let config: Config = mxbot_common::config::load_toml(path)?;
        config.settings_problems()?;
        Ok(config)
    }

    fn settings_problems(&self) -> Result<()> {
        let s = &self.updates;
        if s.interval < Duration::from_secs(15 * 60) || s.interval > Duration::from_secs(7 * 86_400)
        {
            bail!("updates.interval: between 15m and 7d");
        }
        if !(1..=52).contains(&s.reminder_weeks) {
            bail!("updates.reminder_weeks: 1 to 52");
        }
        if s.urgent_hours.0 == s.urgent_hours.1 {
            bail!("updates.urgent_hours: the start and the end are the same");
        }
        self.zone()?;
        Ok(())
    }

    /// The engine's settings and compiled rules.
    pub fn engine(&self) -> Result<(EngineConfig, Rules)> {
        EngineConfig {
            check: self.check.clone(),
            rules: self.rules.clone(),
            registries: self.registries.clone(),
            prometheus: self.prometheus.clone(),
            observed: self.observed.clone(),
            advisories: self.advisories.clone(),
        }
        .compile()
        .map_err(|errors| {
            let lines: Vec<String> = errors.iter().map(ToString::to_string).collect();
            anyhow::anyhow!("{}", lines.join("; "))
        })
    }

    /// What the bot itself needs: Matrix, security and its room.
    pub fn bot(&self) -> Result<Bot> {
        let (Some(matrix), Some(security)) = (&self.matrix, &self.security) else {
            bail!("the bot needs [matrix] and [security] (only --once runs without them)");
        };
        let Some(room) = &self.updates.room else {
            bail!("updates.room: the room the reports go to");
        };
        security.validate()?;
        Ok(Bot {
            matrix: matrix.clone(),
            security: security.clone(),
            room: room.clone(),
        })
    }

    pub fn zone(&self) -> Result<Zone> {
        Zone::resolve(self.updates.timezone.as_deref())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn example() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("config.example.toml")
    }

    #[test]
    fn the_example_is_valid_and_complete() {
        let config = Config::load(&example()).unwrap();
        config.engine().unwrap();
        config.bot().unwrap();
        assert_eq!(config.updates.interval, Duration::from_secs(6 * 3600));
        assert_eq!(config.updates.report_day, Weekday::Mon);
        assert_eq!(config.updates.urgent_hours.1, TimeOfDay::new(22, 0));
        assert_eq!(config.advisories.every, 86_400);
        let (_, rules) = config.engine().unwrap();
        assert_eq!(
            rules
                .resolve("docker.io/library/nextcloud")
                .advisory_packages,
            ["nextcloud:Server"]
        );
        assert!(rules
            .resolve("codeberg.org/forgejo/forgejo")
            .security_notes
            .is_some());
    }

    #[test]
    fn typos_and_nonsense_are_refused() {
        let text = std::fs::read_to_string(example()).unwrap();
        for (from, to, says) in [
            ("reminder_weeks = 4", "reminder_wekes = 4", "reminder_wekes"),
            ("interval = \"6h\"", "interval = \"6 hours\"", "no duration"),
            (
                "interval = \"6h\"",
                "interval = \"5m\"",
                "between 15m and 7d",
            ),
            (
                "report_day = \"monday\"",
                "report_day = \"someday\"",
                "no weekday",
            ),
            (
                "urgent_hours = \"08:00-22:00\"",
                "urgent_hours = \"8-22\"",
                "HH:MM-HH:MM",
            ),
            (
                "platform = \"linux/amd64\"",
                "platfrom = \"linux/amd64\"",
                "platfrom",
            ),
            ("every = \"1d\"", "every = \"1 day\"", "whole hours or days"),
            (
                "urgent_from = \"high\"",
                "urgent_from = \"severe\"",
                "unknown variant",
            ),
        ] {
            assert!(text.contains(from), "the example has {from}");
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("config.toml");
            std::fs::write(&path, text.replace(from, to)).unwrap();
            let Err(error) = Config::load(&path) else {
                panic!("{to} was taken");
            };
            let error = format!("{error:#}");
            assert!(error.contains(says), "{to}: {error}");
        }
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration("7d"), Some(Duration::from_secs(7 * 86_400)));
        assert_eq!(parse_duration("4W"), Some(Duration::from_secs(28 * 86_400)));
        assert_eq!(parse_duration("90m"), Some(Duration::from_secs(5400)));
        for nonsense in [
            "",
            "d",
            "0d",
            "-1d",
            "7",
            "7x",
            "1.5d",
            "7 d",
            "99999999999999999w",
        ] {
            assert_eq!(parse_duration(nonsense), None, "{nonsense}");
        }
    }
}
