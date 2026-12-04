//! `/etc/owly/radio.toml`: how the radio is set up on this machine.
//!
//! ```toml
//! backend = "mediatek"     # for a phone with no monitor mode (MediaTek gen4m); else injection
//! station = "wlan0"        # the Wi-Fi interface to use; else the first station
//! allow_untested = false   # run on a card the quirks table doesn't mark tested
//! reconnect_after = true   # overrides the driver's reconnect_after_monitor
//! country = "DE"           # exclusive modes: the regulatory domain to ask for, else the AP's
//! channels = [6]           # exclusive modes: overrides the driver's channel order
//! aggregation = true       # overrides the driver's rx_ampdu: accept the phone's Block Ack session
//! tx_rate = "mcs7"         # the data frame rate: 12, mcs7, or "auto", see below
//! hostapd = "/usr/sbin/hostapd" # for a hidden AP, on cards with no ad-hoc mode; else found on PATH
//! tx_amsdu = true          # send unicast as A-MSDUs where the peer takes them
//! presence = "fixed"       # mediatek only: "fixed" (default) or "shared", see below
//! ```
//!
//! `presence` is read by the MediaTek backend alone. `"fixed"` announces the
//! station's channel in all 16 slots, ranks masters metric-first and sends
//! unicast without ACKs. `"shared"` follows the master's sequence, announces
//! only its slots on our channel, ranks counter-first and sends with ACKs;
//! it needs Wi-Fi on 6, 44 or 149, and is untested on the device.
//!
//! `tx_rate` pins the unicast data rate: a rate in Mbit/s or an HT MCS. `"auto"`
//! picks it per peer from the throughput the peer's TCP acknowledgments show
//! (owly-awdl's `rate_control`). It is the MediaTek backend's default when
//! `tx_rate` is unset, and not available elsewhere: the injection backend
//! reads `"auto"` as unset and keeps its own default.
//!
//! `country` matters where the kernel's regulatory domain is the world's
//! (`00`), which allows no transmitting on 5 GHz: exclusive mode asks for it
//! and waits for the kernel to apply it before choosing a channel. Without
//! it, exclusive mode asks for the country the kernel had from the AP, which
//! it forgets once the station is down; a station that isn't connected has
//! none to keep. Shared mode follows the AP's.

use std::path::{Path, PathBuf};

use owly_awdl::TxRate;
use serde::Deserialize;

use crate::injection::Settings;
use crate::quirks::{self, Quirks};
use crate::rundir::RunDir;

pub const CONFIG: &str = "/etc/owly/radio.toml";

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub backend: Option<String>,
    pub station: Option<String>,
    #[serde(default)]
    pub allow_untested: bool,
    pub reconnect_after: Option<bool>,
    pub country: Option<String>,
    pub channels: Option<Vec<u8>>,
    pub aggregation: Option<bool>,
    pub tx_rate: Option<String>,
    pub hostapd: Option<PathBuf>,
    #[serde(default)]
    pub tx_amsdu: bool,
    pub presence: Option<String>,
}

/// What `tx_rate` asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxRateChoice {
    /// Unset or `"auto"`.
    Auto,
    /// A rate to send every unicast data frame at.
    Fixed(TxRate),
}

/// How the MediaTek backend is present on AWDL (`presence` in radio.toml).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum MediatekPresence {
    #[default]
    Fixed,
    Shared,
    Visit,
    Standalone,
    Auto,
}

impl MediatekPresence {
    pub fn as_str(self) -> &'static str {
        match self {
            MediatekPresence::Fixed => "fixed",
            MediatekPresence::Shared => "shared",
            MediatekPresence::Visit => "visit",
            MediatekPresence::Standalone => "standalone",
            MediatekPresence::Auto => "auto",
        }
    }
}

impl Config {
    /// The file at `path`, or the defaults when there's none.
    pub fn load(path: &Path) -> Result<Self, String> {
        match std::fs::read_to_string(path) {
            Ok(text) => toml::from_str(&text).map_err(|e| format!("{}: {e}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Config::default()),
            Err(e) => Err(format!("{}: {e}", path.display())),
        }
    }

    /// Whether radio.toml selects the MediaTek backend, which has none of
    /// the injection backend's settings.
    pub fn mediatek(&self) -> Result<bool, String> {
        match self.backend.as_deref() {
            None | Some("injection") => Ok(false),
            Some("mediatek") => Ok(true),
            Some(b) => Err(format!(
                "{CONFIG}: backend is \"injection\" or \"mediatek\", not {b:?}"
            )),
        }
    }

    /// `tx_rate`: a pinned rate, or [`TxRateChoice::Auto`] when it is unset
    /// or `"auto"`.
    pub fn tx_rate_choice(&self) -> Result<TxRateChoice, String> {
        match self.tx_rate.as_deref() {
            None | Some("auto") => Ok(TxRateChoice::Auto),
            Some(r) => TxRate::parse(r).map(TxRateChoice::Fixed).ok_or_else(|| {
                format!(
                    "{CONFIG}: tx_rate is \"auto\", a rate in Mbit/s (6, 9, 12, 18, 24, 36, 48 or 54), or mcs0 to mcs15 with an optional -sgi, not {r:?}"
                )
            }),
        }
    }

    /// MediaTek presence; Fixed remains the default, Auto resolves per session.
    pub fn mediatek_presence(&self) -> Result<MediatekPresence, String> {
        match self.presence.as_deref() {
            None | Some("fixed") => Ok(MediatekPresence::Fixed),
            Some("shared") => Ok(MediatekPresence::Shared),
            Some("visit") => Ok(MediatekPresence::Visit),
            Some("standalone") => Ok(MediatekPresence::Standalone),
            Some("auto") => Ok(MediatekPresence::Auto),
            Some(p) => Err(format!(
                "{CONFIG}: presence is \"fixed\", \"shared\", \"visit\", \"standalone\" or \"auto\", not {p:?}"
            )),
        }
    }

    /// The injection backend's settings, with the quirks table and its
    /// overrides from `/etc/owly`.
    pub fn settings(self, run_dir: RunDir) -> Result<Settings, String> {
        if self.presence.is_some() {
            return Err(format!(
                "{CONFIG}: presence is for the mediatek backend only; the injection backend picks its own mode"
            ));
        }
        if let Some(c) = &self.country
            && !(c.len() == 2
                && c.bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit()))
        {
            return Err(format!(
                "{CONFIG}: country is a two-letter code in capitals, such as \"DE\", not {c:?}"
            ));
        }
        let tx_rate = match self.tx_rate_choice()? {
            TxRateChoice::Fixed(r) => Some(r),
            TxRateChoice::Auto => None,
        };
        if let Some(c) = self
            .channels
            .iter()
            .flatten()
            .find(|c| ![6, 44, 149].contains(*c))
        {
            return Err(format!(
                "{CONFIG}: channel {c} isn't one of AirDrop's (6, 44, 149)"
            ));
        }
        Ok(Settings {
            station: self.station,
            allow_untested: self.allow_untested,
            reconnect_after: self.reconnect_after,
            country: self.country,
            channels: self.channels,
            aggregation: self.aggregation,
            tx_rate,
            tx_amsdu: self.tx_amsdu,
            hostapd: self.hostapd.unwrap_or_else(crate::injection::hostapd),
            quirks: Quirks::load(Path::new(quirks::OVERRIDES))?,
            run_dir,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_file_means_defaults() {
        assert_eq!(
            Config::load(Path::new("/nonexistent/radio.toml")).unwrap(),
            Config::default()
        );
    }

    #[test]
    fn reads_its_keys_and_nothing_else() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("radio.toml");
        std::fs::write(&path, "station = \"wlan1\"\nallow_untested = true\n").unwrap();
        let config = Config::load(&path).unwrap();
        assert_eq!(config.station.as_deref(), Some("wlan1"));
        assert!(config.allow_untested);
        assert_eq!(config.reconnect_after, None);
        std::fs::write(&path, "stations = \"wlan1\"\n").unwrap();
        assert!(Config::load(&path).is_err());
    }

    #[test]
    fn values_are_checked() {
        let run = RunDir::new("/nonexistent");
        let bad = Config {
            country: Some("de".into()),
            ..Config::default()
        };
        assert!(bad.settings(run.clone()).is_err());
        let bad = Config {
            channels: Some(vec![6, 36]),
            ..Config::default()
        };
        assert!(bad.settings(run.clone()).is_err());
        let good = Config {
            country: Some("DE".into()),
            channels: Some(vec![149, 6]),
            ..Config::default()
        };
        let s = good.settings(run.clone()).unwrap();
        assert_eq!(s.hostapd, crate::injection::hostapd());
        let bad = Config {
            presence: Some("shared".into()),
            ..Config::default()
        };
        assert!(bad.settings(run.clone()).is_err());
        let bad = Config {
            tx_rate: Some("mcs20".into()),
            ..Config::default()
        };
        assert!(bad.settings(run).is_err());
    }

    #[test]
    fn auto_presence_parses_and_defaults_to_fixed() {
        let config: Config = toml::from_str("backend = \"mediatek\"\npresence = \"auto\"\n").unwrap();
        assert_eq!(config.mediatek_presence(), Ok(MediatekPresence::Auto));
        assert_eq!(Config::default().mediatek_presence(), Ok(MediatekPresence::Fixed));
    }

    #[test]
    fn mediatek_presence_defaults_to_fixed_and_is_checked() {
        let with = |p: Option<&str>| Config {
            presence: p.map(Into::into),
            ..Config::default()
        };
        assert_eq!(with(None).mediatek_presence(), Ok(MediatekPresence::Fixed));
        assert_eq!(with(Some("fixed")).mediatek_presence(), Ok(MediatekPresence::Fixed));
        assert_eq!(with(Some("shared")).mediatek_presence(), Ok(MediatekPresence::Shared));
        for bad in ["Shared", "", "share", "exclusive"] {
            assert!(with(Some(bad)).mediatek_presence().is_err(), "{bad:?}");
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("radio.toml");
        std::fs::write(&path, "backend = \"mediatek\"\npresence = \"shared\"\n").unwrap();
        let config = Config::load(&path).unwrap();
        assert_eq!(config.mediatek_presence(), Ok(MediatekPresence::Shared));
        assert_eq!(config.mediatek(), Ok(true));
    }

    #[test]
    fn tx_rate_auto_is_the_default_and_a_rate_pins() {
        let with = |r: Option<&str>| Config {
            tx_rate: r.map(Into::into),
            ..Config::default()
        };
        assert_eq!(with(None).tx_rate_choice(), Ok(TxRateChoice::Auto));
        assert_eq!(with(Some("auto")).tx_rate_choice(), Ok(TxRateChoice::Auto));
        assert_eq!(
            with(Some("mcs7")).tx_rate_choice(),
            Ok(TxRateChoice::Fixed(TxRate::parse("mcs7").unwrap()))
        );
        assert_eq!(
            with(Some("24")).tx_rate_choice(),
            Ok(TxRateChoice::Fixed(TxRate::Legacy(48)))
        );
        for bad in ["Auto", "", "fast", "mcs20", "13"] {
            assert!(with(Some(bad)).tx_rate_choice().is_err(), "{bad:?}");
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("radio.toml");
        std::fs::write(&path, "backend = \"mediatek\"\ntx_rate = \"auto\"\n").unwrap();
        let config = Config::load(&path).unwrap();
        assert_eq!(config.tx_rate_choice(), Ok(TxRateChoice::Auto));
        // The injection backend reads it as unset.
        let run = RunDir::new(dir.path().join("run"));
        assert_eq!(config.settings(run).unwrap().tx_rate, None);
    }
}
