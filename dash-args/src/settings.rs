//! Settings sources and their merge rules, and `settings.json` I/O.
//!
//! Core: src/util/settings.{h,cpp} at v24.0.0-rc.3. The merge functions keep Core's
//! backwards-compatibility quirks (first config-file value wins, negations in the default
//! section reach network-only options, "zombie" config values after a re-enabled command-line
//! option); the tests port `settings_tests.cpp`.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read, Write};
use std::path::Path;

use crate::paths::{self, path_to_string};
use crate::univalue::{RuntimeError, SettingsValue};

/// Core: `PACKAGE_NAME`, written into `settings.json`'s `_warning_` entry.
pub const PACKAGE_NAME: &str = "Dash Core";

/// Every settings source (Core: `util::Settings`). The maps are ordered by key, as Core's
/// `std::map`s are.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Settings {
    /// Setting name to forced value (`ForceSetArg`, `SoftSetArg`).
    pub forced_settings: BTreeMap<String, SettingsValue>,
    /// Setting name to its command-line values, in order.
    pub command_line_options: BTreeMap<String, Vec<SettingsValue>>,
    /// Setting name to its `settings.json` value.
    pub rw_settings: BTreeMap<String, SettingsValue>,
    /// Config section (`""` for the default section) to setting name to values, in file order.
    pub ro_config: BTreeMap<String, BTreeMap<String, Vec<SettingsValue>>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Source {
    Forced,
    CommandLine,
    RwSettings,
    ConfigFileNetworkSection,
    ConfigFileDefaultSection,
}

/// Core: `SettingsSpan`: a run of values for one setting from one source, where a `false`
/// value is a negation that cancels the values before it.
#[derive(Clone, Copy, Debug)]
pub struct SettingsSpan<'a> {
    pub data: &'a [SettingsValue],
}

impl<'a> SettingsSpan<'a> {
    pub fn new(data: &'a [SettingsValue]) -> Self {
        SettingsSpan {
            data,
        }
    }

    /// The values after the last negation (Core: `[begin(), end())`).
    pub fn values(&self) -> &'a [SettingsValue] {
        &self.data[self.negated()..]
    }

    /// True if there are no non-negated values.
    pub fn empty(&self) -> bool {
        self.data.is_empty() || self.last_negated()
    }

    /// True if the last value is a negation.
    pub fn last_negated(&self) -> bool {
        self.data.last().is_some_and(SettingsValue::is_false)
    }

    /// The number of values up to and including the last negation.
    pub fn negated(&self) -> usize {
        self.data.iter().rposition(SettingsValue::is_false).map_or(0, |i| i + 1)
    }
}

/// Core: `MergeSettings`: visits the sources in precedence order, forced settings first and
/// the default config section last.
fn merge_settings<'a>(
    settings: &'a Settings,
    section: &str,
    name: &str,
    mut f: impl FnMut(SettingsSpan<'a>, Source),
) {
    if let Some(value) = settings.forced_settings.get(name) {
        f(SettingsSpan::new(std::slice::from_ref(value)), Source::Forced);
    }
    if let Some(values) = settings.command_line_options.get(name) {
        f(SettingsSpan::new(values), Source::CommandLine);
    }
    if let Some(value) = settings.rw_settings.get(name) {
        f(SettingsSpan::new(std::slice::from_ref(value)), Source::RwSettings);
    }
    if !section.is_empty()
        && let Some(values) = settings.ro_config.get(section).and_then(|map| map.get(name))
    {
        f(SettingsSpan::new(values), Source::ConfigFileNetworkSection);
    }
    if let Some(values) = settings.ro_config.get("").and_then(|map| map.get(name)) {
        f(SettingsSpan::new(values), Source::ConfigFileDefaultSection);
    }
}

/// Core: `util::GetSetting`: the effective value of a setting.
pub fn get_setting(
    settings: &Settings,
    section: &str,
    name: &str,
    ignore_default_section_config: bool,
    ignore_nonpersistent: bool,
    get_chain_name: bool,
) -> SettingsValue {
    get_setting_ref(
        settings,
        section,
        name,
        ignore_default_section_config,
        ignore_nonpersistent,
        get_chain_name,
        false,
    )
    .clone()
}

/// [`get_setting`] without the copy. With `ignore_forced`, soft-set and force-set values are
/// skipped, so the result is the user's own setting.
pub(crate) fn get_setting_ref<'a>(
    settings: &'a Settings,
    section: &str,
    name: &str,
    ignore_default_section_config: bool,
    ignore_nonpersistent: bool,
    get_chain_name: bool,
    ignore_forced: bool,
) -> &'a SettingsValue {
    let mut result = &SettingsValue::Null;
    let mut done = false;
    merge_settings(settings, section, name, |span, source| {
        // Weird behaviour preserved for backwards compatibility: apply a negated setting even
        // if a non-negated one would be ignored. A negated value in the default section is
        // applied to network-specific options.
        let never_ignore_negated_setting = span.last_negated();

        // Weird behaviour preserved for backwards compatibility: in the config file the
        // first assigned value wins, except for chain name settings.
        let is_config =
            matches!(source, Source::ConfigFileNetworkSection | Source::ConfigFileDefaultSection);
        let reverse_precedence = is_config && !get_chain_name;

        // Weird behaviour preserved for backwards compatibility: negated -regtest and -testnet
        // command-line arguments are accepted but silently ignored.
        let skip_negated_command_line = get_chain_name;

        if done || (ignore_forced && source == Source::Forced) {
            return;
        }
        if ignore_default_section_config
            && source == Source::ConfigFileDefaultSection
            && !never_ignore_negated_setting
        {
            return;
        }
        if ignore_nonpersistent && matches!(source, Source::CommandLine | Source::Forced) {
            return;
        }
        if skip_negated_command_line && span.last_negated() {
            return;
        }
        if !span.empty() {
            let values = span.values();
            result = if reverse_precedence {
                &values[0]
            } else {
                &values[values.len() - 1]
            };
            done = true;
        } else if span.last_negated() {
            result = &SettingsValue::Bool(false);
            done = true;
        }
    });
    result
}

/// Core: `util::GetSettingsList`: every effective value of a multi-value setting.
pub fn get_settings_list(
    settings: &Settings,
    section: &str,
    name: &str,
    ignore_default_section_config: bool,
) -> Vec<SettingsValue> {
    let mut result = Vec::new();
    let mut done = false;
    let mut prev_negated_empty = false;
    merge_settings(settings, section, name, |span, source| {
        // Weird behaviour preserved for backwards compatibility: config file settings come
        // back from the dead when a command-line negation is followed by a non-negated value
        // (earlier command-line values stay ignored).
        let is_config =
            matches!(source, Source::ConfigFileNetworkSection | Source::ConfigFileDefaultSection);
        let add_zombie_config_values = is_config && !prev_negated_empty;

        if ignore_default_section_config && source == Source::ConfigFileDefaultSection {
            return;
        }
        if !done || add_zombie_config_values {
            for value in span.values() {
                match value {
                    SettingsValue::Arr(items) => result.extend(items.iter().cloned()),
                    other => result.push(other.clone()),
                }
            }
        }
        // A negation, or a forced setting, ignores every lower-priority source.
        done |= span.negated() > 0 || source == Source::Forced;
        prev_negated_empty |= span.last_negated() && result.is_empty();
    });
    result
}

/// Core: `util::OnlyHasDefaultSectionSetting`: true if the setting is only set in the default
/// config section (and so is ignored for a network-only option outside mainnet).
pub fn only_has_default_section_setting(settings: &Settings, section: &str, name: &str) -> bool {
    let mut has_default_section_setting = false;
    let mut has_other_setting = false;
    merge_settings(settings, section, name, |span, source| {
        if span.empty() {
            return;
        }
        if source == Source::ConfigFileDefaultSection {
            has_default_section_setting = true;
        } else {
            has_other_setting = true;
        }
    });
    has_default_section_setting && !has_other_setting
}

/// Core: `util::ReadSettings`. On failure `values` is cleared or partial, as in Core, and the
/// errors are Core's messages. `Err` is Core's `filesystem_error` from `exists` or `remove`.
pub fn read_settings(
    path: &Path,
    values: &mut BTreeMap<String, SettingsValue>,
    errors: &mut Vec<String>,
) -> Result<bool, RuntimeError> {
    values.clear();
    errors.clear();

    // Ok for the file to not exist.
    if !paths::exists(path)? {
        return Ok(true);
    }
    let mut file = match fs::File::open(path) {
        Ok(file) => file,
        Err(_) => {
            errors.push(format!("{}. Please check permissions.", path_to_string(path)));
            return Ok(false);
        }
    };
    let mut contents = Vec::new();
    // Core reads with `std::istreambuf_iterator`, which stops at the first read error.
    let read_ok = file.read_to_end(&mut contents).is_ok();
    drop(file);
    // Core's `std::ifstream` reads in text mode.
    #[cfg(windows)]
    let contents = paths::text_mode_read(&contents);

    // An empty settings file is deleted; it is created with defaults later. Core's `peek()`
    // also reports end-of-file when the first read fails, so an empty directory is removed
    // and a non-empty one makes `remove` throw.
    if contents.is_empty() {
        if !paths::remove(path)? {
            errors.push(format!("Unable to delete empty settings file {}", path_to_string(path)));
            return Ok(false);
        }
        return Ok(true);
    }

    Ok(parse(path, &contents, read_ok, true, values, errors))
}

/// [`read_settings`] of a file that is another program's (see
/// [`ArgsManager::set_foreign_files`](crate::ArgsManager::set_foreign_files)).
pub(crate) fn read_foreign_settings(
    path: &Path,
    values: &mut BTreeMap<String, SettingsValue>,
    errors: &mut Vec<String>,
) -> Result<bool, RuntimeError> {
    values.clear();
    errors.clear();
    match paths::read_foreign(path) {
        Ok(None) => Ok(true),
        Ok(Some(contents)) if contents.is_empty() => Ok(true),
        Ok(Some(contents)) => Ok(parse(path, &contents, true, false, values, errors)),
        Err(e) => {
            errors.push(format!("{}: {e}", path_to_string(path)));
            Ok(false)
        }
    }
}

/// The settings in `contents`, the bytes of the file at `path`, by the rules of
/// [`read_settings`]: an empty file has none, and `Err` has its messages.
pub fn parse_settings(
    contents: &[u8],
    path: &Path,
) -> Result<BTreeMap<String, SettingsValue>, Vec<String>> {
    #[cfg(windows)]
    let contents = &paths::text_mode_read(contents)[..];
    let (mut values, mut errors) = (BTreeMap::new(), Vec::new());
    if contents.is_empty() {
        return Ok(values);
    }
    if parse(path, contents, true, true, &mut values, &mut errors) {
        Ok(values)
    } else {
        Err(errors)
    }
}

/// `contents` of the file `path`, which is not empty. An error has what it is about if `quotes`.
fn parse(
    path: &Path,
    contents: &[u8],
    read_ok: bool,
    quotes: bool,
    values: &mut BTreeMap<String, SettingsValue>,
    errors: &mut Vec<String>,
) -> bool {
    let Some(parsed) = SettingsValue::read(contents) else {
        errors.push(format!(
            "Settings file {} does not contain valid JSON. This is probably caused by disk corruption or a crash, \
             and can be fixed by removing the file, which will reset settings to default values.",
            path_to_string(path)
        ));
        return false;
    };
    if !read_ok {
        errors.push(format!("Failed reading settings file {}", path_to_string(path)));
        return false;
    }
    let SettingsValue::Obj(entries) = parsed else {
        if !quotes {
            errors.push(format!("Settings file {} is not a JSON object", path_to_string(path)));
            return false;
        }
        errors.push(format!(
            "Found non-object value {} in settings file {}",
            parsed.write(),
            path_to_string(path)
        ));
        return false;
    };
    for (key, value) in entries {
        if values.contains_key(&key) {
            let key = if quotes {
                format!(" {key}")
            } else {
                String::new()
            };
            errors.push(format!(
                "Found duplicate key{key} in settings file {}",
                path_to_string(path)
            ));
            values.clear();
            break;
        }
        values.insert(key, value);
    }
    errors.is_empty()
}

/// The two syncs that make a settings write durable (BL-512), which Core makes neither of: the
/// written temporary file before it is renamed over `settings.json`, and the directory after.
/// Without them a power cut can keep the rename and lose the contents (ext4 replays the rename
/// and leaves the file's extent unwritten, so it reads as zeros), and the next start refuses the
/// file. A failed file sync keeps the old file: the temporary one is not renamed over it, as
/// Core's `FileCommit` then `RenameOver` (`SerializeFileDB`, addrdb.cpp:78-87); on Unix other than
/// Apple, OS `EINVAL` (a filesystem that cannot sync) counts as synced (`FileCommit`,
/// `src/util/fs_helpers.cpp:140,145`). A failed directory sync is ignored, as Core's
/// `DirectoryCommit`. Either way every result and error text stays Core's.
pub(crate) trait SettingsSync {
    /// Syncs the written temporary file `file` (at `path`).
    fn file(&self, file: &fs::File, path: &Path) -> io::Result<()>;
    /// Syncs `dir`, which holds the renamed file.
    fn dir(&self, dir: &Path);
}

/// The syncs on the real filesystem.
pub(crate) struct OsSync;

impl SettingsSync for OsSync {
    fn file(&self, file: &fs::File, _path: &Path) -> io::Result<()> {
        file.sync_all()
    }

    fn dir(&self, dir: &Path) {
        // Windows has no directory handle to sync; there `MoveFileExW` is the last step.
        #[cfg(unix)]
        if let Ok(dir) = fs::File::open(dir) {
            let _ = dir.sync_all();
        }
        #[cfg(not(unix))]
        let _ = dir;
    }
}

/// Core: `util::WriteSettings`: the values as a pretty-printed object (4-space indent) with
/// Core's `_warning_` entry first unless the values carry one. The file is then synced (BL-512).
pub fn write_settings(
    path: &Path,
    values: &BTreeMap<String, SettingsValue>,
    errors: &mut Vec<String>,
) -> bool {
    !matches!(write_settings_synced(path, values, errors, &OsSync), Written::Failed)
}

/// What [`write_settings_synced`] did.
#[derive(Debug)]
pub(crate) enum Written {
    /// The file could not be opened (Core's `false`) or written, with the error in `errors`.
    Failed,
    /// Written and synced.
    Synced,
    /// Written, but its sync failed: it must not replace the file it was written for.
    Unsynced(io::Error),
}

pub(crate) fn write_settings_synced(
    path: &Path,
    values: &BTreeMap<String, SettingsValue>,
    errors: &mut Vec<String>,
    sync: &dyn SettingsSync,
) -> Written {
    let mut out = SettingsValue::new_object();
    if !values.contains_key("_warning_") {
        out.push_kv_end(
            "_warning_",
            SettingsValue::Str(format!(
                "This file is automatically generated and updated by {PACKAGE_NAME}. Please do not edit this file while the node \
                 is running, as any changes might be ignored or overwritten."
            )),
        );
    }
    for (key, value) in values {
        out.push_kv_end(key.clone(), value.clone());
    }
    let mut file = match fs::File::create(path) {
        Ok(file) => file,
        Err(_) => {
            errors.push(format!(
                "Error: Unable to open settings file {} for writing",
                path_to_string(path)
            ));
            return Written::Failed;
        }
    };
    // Core's `std::ofstream` writes in text mode.
    let text = format!("{}\n", out.write_pretty(4, 1));
    #[cfg(windows)]
    let text = paths::text_mode_write(&text);
    // Core ignores stream errors after a successful open and renames what it could write (BL-1300).
    if let Err(e) = file.write_all(text.as_bytes()) {
        errors.push(format!("Error: Unable to write settings file {}: {e}", path_to_string(path)));
        return Written::Failed;
    }
    match paths::file_sync_result(sync.file(&file, path)) {
        Ok(()) => Written::Synced,
        Err(e) => Written::Unsynced(e),
    }
}

/// Core: `RenameOver`: `rename()` on POSIX, `MoveFileExW(MOVEFILE_REPLACE_EXISTING)` on Windows,
/// which is what `std::fs::rename` does on each.
pub(crate) fn rename_over(src: &Path, dest: &Path) -> bool {
    fs::rename(src, dest).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parsed_settings_are_those_a_start_reads() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        for contents in [
            "",
            "{}",
            "{\"server\": true}",
            "{\r\n\"server\": true\r\n}\r\n",
            "{\"server\": true}\x1a",
            "\x1a{}",
            "{",
            "[]",
            "{\"port\": 1, \"port\": 2}",
        ] {
            fs::write(&path, contents).unwrap();
            let (mut values, mut errors) = (BTreeMap::new(), Vec::new());
            let read = if read_settings(&path, &mut values, &mut errors).unwrap() {
                Ok(values)
            } else {
                Err(errors)
            };
            assert_eq!(parse_settings(contents.as_bytes(), &path), read, "{contents:?}");
        }
    }

    #[test]
    fn span_counts_negations() {
        let values =
            [SettingsValue::from("a"), SettingsValue::Bool(false), SettingsValue::from("b")];
        let span = SettingsSpan::new(&values);
        assert_eq!(span.negated(), 2);
        assert!(!span.empty());
        assert!(!span.last_negated());
        assert_eq!(span.values(), &values[2..]);
    }
}
