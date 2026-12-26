//! The transaction host on the running NixOS system.
use crate::cancellation::ManagedCommand;
use crate::transaction::{Action, Events, Host, Journal, UnitState};
use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::{OpenOptionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SshListener {
    pub addr: Option<IpAddr>,
    pub port: u16,
    pub allow_wildcard: bool,
}

impl SshListener {
    pub fn port_only(port: u16) -> Self {
        Self {
            addr: None,
            port,
            allow_wildcard: true,
        }
    }

    /// Parses `<port>`, `<ipv4>:<port>`, `[<ipv6>]:<port>`, or `<addr>:<port>:wildcard`.
    pub fn parse_spec(spec: &str) -> Result<Self, String> {
        let (addr_port, allow_wildcard) = match spec.strip_suffix(":wildcard") {
            Some(prefix) => (prefix, true),
            None => (spec, false),
        };
        if let Ok(port) = addr_port.parse::<u16>() {
            return Ok(Self::port_only(port));
        }
        let (raw_addr, raw_port) = if let Some(rest) = addr_port.strip_prefix('[') {
            let (ip, after) = rest
                .split_once("]:")
                .ok_or_else(|| format!("invalid IPv6 SSH listener '{spec}'"))?;
            (ip, after)
        } else {
            addr_port
                .rsplit_once(':')
                .ok_or_else(|| format!("invalid SSH listener '{spec}'"))?
        };
        let port: u16 = raw_port
            .parse()
            .map_err(|_| format!("invalid port in SSH listener '{spec}'"))?;
        let addr: IpAddr = raw_addr
            .parse()
            .map_err(|_| format!("invalid IP address in SSH listener '{spec}'"))?;
        Ok(Self {
            addr: Some(addr),
            port,
            allow_wildcard,
        })
    }

    pub fn display_endpoint(&self) -> String {
        match self.addr {
            None => self.port.to_string(),
            Some(IpAddr::V4(v4)) => format!("{v4}:{}", self.port),
            Some(IpAddr::V6(v6)) => format!("[{v6}]:{}", self.port),
        }
    }

    pub fn satisfied_by(&self, endpoints: &BTreeSet<(IpAddr, u16)>) -> bool {
        match self.addr {
            None => endpoints.iter().any(|(_, port)| *port == self.port),
            Some(target) => {
                if endpoints.contains(&(target, self.port)) {
                    return true;
                }
                if !self.allow_wildcard {
                    return false;
                }
                match target {
                    IpAddr::V4(_) => {
                        endpoints.contains(&(IpAddr::V4(Ipv4Addr::UNSPECIFIED), self.port))
                    }
                    IpAddr::V6(_) => {
                        endpoints.contains(&(IpAddr::V6(Ipv6Addr::UNSPECIFIED), self.port))
                    }
                }
            }
        }
    }
}

/// Parses `(local_ip, local_port)` pairs in LISTEN (`0A`) state from `/proc/net/tcp` or `/proc/net/tcp6`.
pub fn listening_endpoints(table: &str, is_v6: bool) -> BTreeSet<(IpAddr, u16)> {
    table
        .lines()
        .skip(1)
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let local = fields.nth(1)?;
            let state = fields.nth(1)?;
            if state != "0A" {
                return None;
            }
            let (hex_ip, hex_port) = local.rsplit_once(':')?;
            let port = u16::from_str_radix(hex_port, 16).ok()?;
            let ip = if is_v6 {
                if hex_ip.len() != 32 {
                    return None;
                }
                let mut octets = [0u8; 16];
                for word_idx in 0..4 {
                    let start = word_idx * 8;
                    let word = u32::from_str_radix(&hex_ip[start..start + 8], 16).ok()?;
                    // /proc/net/tcp6 prints each 32-bit word in host byte order (little-endian on x86_64/aarch64).
                    let bytes = word.to_ne_bytes();
                    octets[word_idx * 4..word_idx * 4 + 4].copy_from_slice(&bytes);
                }
                IpAddr::V6(Ipv6Addr::from(octets))
            } else {
                if hex_ip.len() != 8 {
                    return None;
                }
                let word = u32::from_str_radix(hex_ip, 16).ok()?;
                IpAddr::V4(Ipv4Addr::from(word.to_ne_bytes()))
            };
            Some((ip, port))
        })
        .collect()
}

const KEEPALIVE: Duration = Duration::from_secs(20);
const SWITCH_LOCK: &str = "/run/nixos/switch-to-configuration.lock";
const LOCK_WAIT: Duration = Duration::from_secs(600);
const WATCH_INTERVAL: Duration = Duration::from_secs(2);

/// Units that failed since `baseline`, belong to the running system and
/// have no job left: a unit restarted by the switch may fail while it is
/// stopped and still have its start job queued.
pub fn settled_failures(
    failed: &BTreeSet<String>,
    baseline: &BTreeSet<String>,
    states: &[UnitState],
    jobs: &BTreeSet<String>,
) -> BTreeSet<String> {
    states
        .iter()
        .filter(|state| {
            state.loaded
                && failed.contains(&state.id)
                && !baseline.contains(&state.id)
                && !jobs.contains(&state.id)
        })
        .map(|state| state.id.clone())
        .collect()
}

/// Failed units that count against an update: all but the ignored ones.
/// Every decision of a transaction (watching the switch, the health gate,
/// the repair and the verification of a rollback) reads failures from here.
fn counted(failed: BTreeSet<String>, ignored: &BTreeSet<String>) -> BTreeSet<String> {
    failed.into_iter().filter(|unit| !ignored.contains(unit)).collect()
}

pub struct SystemHost<'a> {
    pub nix_env: &'a Path,
    pub profile: &'a Path,
    pub systemctl: &'a Path,
    pub state_dir: &'a Path,
    /// Where the journal's phase is published to the update account.
    pub phase_file: &'a Path,
    /// Where structured tmpfs transaction status JSON is published.
    pub status_file: Option<&'a Path>,
    pub ssh_listeners: &'a [SshListener],
    pub health_units: &'a [String],
    /// Units whose failure never counts against an update: checks of
    /// outcomes a rollback cannot change. They report on their own.
    pub ignored_units: &'a BTreeSet<String>,
    pub settle: Duration,
    pub health_timeout: Duration,
}

impl SystemHost<'_> {
    fn journal_path(&self) -> PathBuf {
        self.state_dir.join("tx.json")
    }

    fn legacy_journal_path(&self) -> PathBuf {
        self.state_dir.join("transaction.json")
    }

    /// Makes the published phase and status match the journal again, after a
    /// daemon that stopped between the two.
    pub fn republish_phase(&self) -> Result<(), String> {
        let journal = self.read_journal()?;
        self.publish_status(journal.as_ref())?;
        self.publish_phase(journal.map(|j| j.phase))
    }

    fn publish_status(&self, journal: Option<&Journal>) -> Result<(), String> {
        let Some(status_file) = self.status_file else {
            return Ok(());
        };
        let boot_id = self.boot_id().unwrap_or_default();
        let now_boottime = boottime_secs();
        let (state, target_system, deadline_boottime_secs) = match journal {
            None => ("idle", None, None),
            Some(j) => (
                match j.phase {
                    crate::transaction::Phase::Activating => "activating",
                    crate::transaction::Phase::Committing => "committing",
                },
                Some(j.new_system.clone()),
                Some(now_boottime.saturating_add(self.health_timeout.as_secs().max(300))),
            ),
        };
        let payload = serde_json::json!({
            "schemaVersion": 1,
            "bootId": boot_id,
            "state": state,
            "targetSystem": target_system,
            "updatedAtBoottimeSecs": now_boottime,
            "deadlineBoottimeSecs": deadline_boottime_secs,
        });
        let temporary = status_file.with_extension("json.new");
        let error = |e: std::io::Error| {
            format!("publishing update status in {}: {e}", status_file.display())
        };
        if let Some(parent) = status_file.parent() {
            fs::create_dir_all(parent).map_err(error)?;
        }
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o644)
            .open(&temporary)
            .map_err(error)?;
        let bytes = serde_json::to_vec(&payload).map_err(|e| e.to_string())?;
        file.write_all(&bytes).map_err(error)?;
        fs::rename(&temporary, status_file).map_err(error)
    }

    /// Publishes the phase of the journal, and nothing else of it, to the
    /// update account, which may not read the journal; `None` removes it.
    fn publish_phase(&self, phase: Option<crate::transaction::Phase>) -> Result<(), String> {
        use std::os::unix::fs::PermissionsExt;
        let Some(phase) = phase else {
            return match fs::remove_file(self.phase_file) {
                Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                    Err(format!("removing {}: {error}", self.phase_file.display()))
                }
                _ => Ok(()),
            };
        };
        let temporary = self.phase_file.with_extension("new");
        let error = |e: std::io::Error| format!("publishing the update phase in {}: {e}", self.phase_file.display());
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o640)
            .open(&temporary)
            .map_err(error)?;
        // Readable, never writable, by the update group.
        file.set_permissions(fs::Permissions::from_mode(0o640)).map_err(error)?;
        file.write_all(format!("{}\n", phase.word()).as_bytes()).map_err(error)?;
        fs::rename(&temporary, self.phase_file).map_err(error)
    }

    fn systemctl_lines(&self, args: &[&str]) -> Result<Vec<String>, String> {
        let output = Command::new(self.systemctl)
            .args(args)
            .stdin(Stdio::null())
            .stderr(Stdio::inherit())
            .output()
            .map_err(|e| format!("running systemctl: {e}"))?;
        if !output.status.success() {
            return Err(format!("systemctl {} failed: {}", args.join(" "), output.status));
        }
        Ok(String::from_utf8_lossy(&output.stdout)
            .lines()
            .map(str::to_owned)
            .collect())
    }

    fn jobs(&self) -> Result<BTreeSet<String>, String> {
        Ok(self
            .systemctl_lines(&["list-jobs", "--plain", "--no-legend", "--no-pager", "--full"])?
            .iter()
            .filter_map(|line| line.split_whitespace().nth(1).map(str::to_owned))
            .collect())
    }

    fn unit_list(&self, args: &[&str]) -> Result<BTreeSet<String>, String> {
        let mut all = vec!["list-units", "--plain", "--no-legend", "--no-pager", "--full"];
        all.extend_from_slice(args);
        Ok(self
            .systemctl_lines(&all)?
            .iter()
            .filter_map(|line| line.split_whitespace().next().map(str::to_owned))
            .collect())
    }

    fn systemctl_on(
        &self,
        verb: &str,
        units: &BTreeSet<String>,
        events: &mut dyn Events,
        timeout: Option<Duration>,
    ) -> Result<(), String> {
        if units.is_empty() {
            return Ok(());
        }
        let status = polled(
            Command::new(self.systemctl).arg(verb).arg("--").args(units),
            &format!("systemctl {verb}"),
            events,
            timeout,
            None,
        )?;
        if status.success() {
            Ok(())
        } else {
            Err(format!(
                "systemctl {verb} {} failed: {status}",
                units.iter().cloned().collect::<Vec<_>>().join(" ")
            ))
        }
    }
}

/// Waits for `command` while telling the client it is still alive and,
/// with `announce`, when that system becomes the current one.
fn polled(
    command: &mut Command,
    phase: &str,
    events: &mut dyn Events,
    timeout: Option<Duration>,
    announce: Option<&Path>,
) -> Result<ExitStatus, String> {
    polled_watching(command, phase, events, timeout, announce, &mut || None)
}

/// As [`polled`]; once the system is announced, `watch` runs every few
/// seconds and a reason it returns ends the command.
fn polled_watching(
    command: &mut Command,
    phase: &str,
    events: &mut dyn Events,
    timeout: Option<Duration>,
    announce: Option<&Path>,
    watch: &mut dyn FnMut() -> Option<String>,
) -> Result<ExitStatus, String> {
    let mut last_watch = Instant::now();
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .managed_spawn()
        .map_err(|e| format!("{phase}: {e}"))?;
    let start = Instant::now();
    let mut last = start;
    let mut announced = false;
    loop {
        if let Some(system) = announce {
            if !announced && fs::read_link("/run/current-system").is_ok_and(|p| p == system) {
                // Progress means /etc and current-system are installed, not
                // that start jobs succeeded.
                events.activated(system);
                announced = true;
            }
        }
        if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
            return Ok(status);
        }
        if announced && last_watch.elapsed() >= WATCH_INTERVAL {
            last_watch = Instant::now();
            if let Some(reason) = watch() {
                let _ = child.kill();
                let _ = child.wait();
                return Err(reason);
            }
        }
        if timeout.is_some_and(|limit| start.elapsed() >= limit) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("{phase} did not finish within {}s", timeout.unwrap().as_secs()));
        }
        if last.elapsed() >= KEEPALIVE {
            events.waiting(phase);
            last = Instant::now();
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Ports from `/proc/net/tcp`-format text that are in the LISTEN state.
pub fn listening_ports(table: &str) -> BTreeSet<u16> {
    table
        .lines()
        .skip(1)
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let local = fields.nth(1)?;
            let state = fields.nth(1)?;
            let port = local.rsplit_once(':')?.1;
            (state == "0A").then(|| u16::from_str_radix(port, 16).ok()).flatten()
        })
        .collect()
}

/// `systemctl show` output: one block per unit.
pub fn parse_unit_states(text: &str) -> Vec<UnitState> {
    text.split("\n\n")
        .filter_map(|block| {
            let mut id = None;
            let mut load = None;
            let mut active = None;
            for line in block.lines() {
                match line.split_once('=') {
                    Some(("Id", value)) => id = Some(value.to_owned()),
                    Some(("LoadState", value)) => load = Some(value.to_owned()),
                    Some(("ActiveState", value)) => active = Some(value.to_owned()),
                    _ => {}
                }
            }
            Some(UnitState {
                id: id?,
                loaded: load? == "loaded",
                active: active?,
            })
        })
        .collect()
}

impl Host for SystemHost<'_> {
    fn boot_id(&self) -> Result<String, String> {
        fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .map(|id| id.trim().to_owned())
            .map_err(|e| format!("reading the boot id: {e}"))
    }

    fn current_system(&self) -> Option<PathBuf> {
        fs::read_link("/run/current-system").ok()
    }

    fn profile_target(&self) -> Result<Option<PathBuf>, String> {
        match fs::read_link(self.profile) {
            Ok(target) => Ok(Some(target)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(format!("reading the system profile: {error}")),
        }
    }

    fn set_profile(&mut self, system: &Path) -> Result<(), String> {
        crate::verify::checked(
            Command::new(self.nix_env)
                .arg("--profile")
                .arg(self.profile)
                .arg("--set")
                .arg(system),
            "setting system profile",
        )
    }

    fn restore_profile(&mut self, target: Option<&Path>) -> Result<(), String> {
        let Some(target) = target else {
            return match fs::remove_file(self.profile) {
                Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error.to_string()),
                _ => Ok(()),
            };
        };
        // Replace the link atomically, as nix-env does.
        let name = self.profile.file_name().ok_or("profile has no name")?;
        let temporary = self
            .profile
            .with_file_name(format!(".{}-restore-{}", name.to_string_lossy(), std::process::id()));
        let _ = fs::remove_file(&temporary);
        symlink(target, &temporary).map_err(|e| e.to_string())?;
        fs::rename(&temporary, self.profile).map_err(|e| {
            let _ = fs::remove_file(&temporary);
            e.to_string()
        })
    }

    fn switch(
        &mut self,
        system: &Path,
        action: Action,
        watch: Option<&BTreeSet<String>>,
        events: &mut dyn Events,
    ) -> Result<Option<i32>, String> {
        // A failure must be seen twice in a row before it ends the switch.
        let mut seen: Option<BTreeSet<String>> = None;
        let mut check = || {
            let baseline = watch?;
            let failed = self.failed_units().ok()?;
            let candidates: BTreeSet<String> = failed.difference(baseline).cloned().collect();
            if candidates.is_empty() {
                seen = None;
                return None;
            }
            let states = self.unit_states(&candidates).ok()?;
            let jobs = self.jobs().ok()?;
            let now = settled_failures(&failed, baseline, &states, &jobs);
            let confirmed = !now.is_empty() && seen.as_ref() == Some(&now);
            seen = (!now.is_empty()).then(|| now.clone());
            confirmed.then(|| {
                format!(
                    "units failed during activation: {}",
                    now.into_iter().collect::<Vec<_>>().join(", ")
                )
            })
        };
        polled_watching(
            Command::new(system.join("bin/switch-to-configuration")).arg(action.name()),
            &format!("switch-to-configuration {}", action.name()),
            events,
            None,
            watch.map(|_| system),
            &mut check,
        )
        .map(|status| status.code())
    }

    fn wait_switch_lock(&mut self, events: &mut dyn Events) -> Result<(), String> {
        let poll = Duration::from_millis(500);
        crate::switch_lock::wait_released(Path::new(SWITCH_LOCK), LOCK_WAIT, poll, KEEPALIVE, events)
    }

    fn failed_units(&self) -> Result<BTreeSet<String>, String> {
        Ok(counted(self.unit_list(&["--failed", "--all"])?, self.ignored_units))
    }

    fn running_services(&self) -> Result<BTreeSet<String>, String> {
        self.unit_list(&["--type=service", "--state=running"])
    }

    fn unit_states(&self, units: &BTreeSet<String>) -> Result<Vec<UnitState>, String> {
        if units.is_empty() {
            return Ok(Vec::new());
        }
        let mut args = vec!["show", "--property=Id,LoadState,ActiveState", "--no-pager", "--"];
        args.extend(units.iter().map(String::as_str));
        Ok(parse_unit_states(&self.systemctl_lines(&args)?.join("\n")))
    }

    fn reset_failed(&mut self, units: &BTreeSet<String>) -> Result<(), String> {
        let mut args = vec!["reset-failed", "--"];
        args.extend(units.iter().map(String::as_str));
        self.systemctl_lines(&args).map(drop)
    }

    fn restart_units(
        &mut self,
        units: &BTreeSet<String>,
        events: &mut dyn Events,
    ) -> Result<(), String> {
        self.systemctl_on("restart", units, events, Some(self.health_timeout))
    }

    fn run_health_units(
        &mut self,
        skip: &BTreeSet<String>,
        events: &mut dyn Events,
    ) -> Result<(), String> {
        let units: BTreeSet<String> = self
            .health_units
            .iter()
            .filter(|unit| !skip.contains(*unit))
            .cloned()
            .collect();
        self.systemctl_on("start", &units, events, Some(self.health_timeout))
    }

    fn settle(&mut self, events: &mut dyn Events) {
        let start = Instant::now();
        while start.elapsed() < self.settle {
            std::thread::sleep(Duration::from_millis(250));
        }
        events.waiting("checking the system health");
    }

    fn ssh_missing(&self) -> Result<Vec<String>, String> {
        if self.ssh_listeners.is_empty() {
            return Ok(Vec::new());
        }
        let mut endpoints = BTreeSet::new();
        for (table, is_v6) in [("/proc/net/tcp", false), ("/proc/net/tcp6", true)] {
            if let Ok(text) = fs::read_to_string(table) {
                endpoints.extend(listening_endpoints(&text, is_v6));
            }
        }
        Ok(self
            .ssh_listeners
            .iter()
            .filter(|listener| !listener.satisfied_by(&endpoints))
            .map(SshListener::display_endpoint)
            .collect())
    }

    fn write_journal(&mut self, journal: &Journal) -> Result<(), String> {
        fs::create_dir_all(self.state_dir).map_err(|e| e.to_string())?;
        let path = self.journal_path();
        let temporary = path.with_extension("json.new");
        let bytes = serde_json::to_vec(journal).map_err(|e| e.to_string())?;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&temporary)
            .map_err(|e| e.to_string())?;
        file.write_all(&bytes).map_err(|e| e.to_string())?;
        file.sync_all().map_err(|e| e.to_string())?;
        fs::rename(&temporary, &path).map_err(|e| e.to_string())?;
        fs::File::open(self.state_dir)
            .and_then(|dir| dir.sync_all())
            .map_err(|e| e.to_string())?;
        self.publish_status(Some(journal))?;
        self.publish_phase(Some(journal.phase))
    }

    fn read_journal(&self) -> Result<Option<Journal>, String> {
        for candidate in [self.journal_path(), self.legacy_journal_path()] {
            match fs::read(&candidate) {
                Ok(bytes) => {
                    return serde_json::from_slice(&bytes)
                        .map(Some)
                        .map_err(|e| e.to_string());
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error.to_string()),
            }
        }
        Ok(None)
    }

    fn clear_journal(&mut self) -> Result<(), String> {
        for candidate in [self.journal_path(), self.legacy_journal_path()] {
            match fs::remove_file(&candidate) {
                Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                    return Err(error.to_string());
                }
                _ => {}
            }
        }
        fs::File::open(self.state_dir)
            .and_then(|dir| dir.sync_all())
            .or_else(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    Ok(())
                } else {
                    Err(e)
                }
            })
            .map_err(|e| e.to_string())
            .and_then(|()| self.publish_status(None))
            .and_then(|()| self.publish_phase(None))
    }

    fn commit_floor(&mut self, floor: &crate::transaction::PendingFloor) -> Result<(), String> {
        let floor_path = self.state_dir.join("rollback-floor.json");
        crate::envelope::commit_floor_values(
            &floor_path,
            &floor.host_id,
            floor.epoch,
            floor.min_floor,
            &floor.system_path,
        )?;
        Ok(())
    }

    fn floor_committed(&self, floor: &crate::transaction::PendingFloor) -> Result<bool, String> {
        let floor_path = self.state_dir.join("rollback-floor.json");
        let state = crate::envelope::read_floor(&floor_path, &floor.host_id)?;
        Ok(state.last_committed_epoch >= floor.epoch
            && state.min_epoch >= floor.min_floor
            && state.last_system == floor.system_path)
    }
}

fn boottime_secs() -> u64 {
    fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| s.split_whitespace().next()?.split('.').next()?.parse::<u64>().ok())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_listener_matches_exact_addr_and_port_without_masking() {
        // 192.0.2.1 -> 010200C0 (little-endian), 127.0.0.1 -> 0100007F
        let table4 = "  sl  local_address rem_address   st tx_queue rx_queue\n\
           0: 010200C0:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000\n\
           1: 0100007F:0016 00000000:0000 01 00000000:00000000 00:00000000 00000000\n";
        // 2001:db8::1 -> words 20010db8 00000000 00000000 00000001 -> little-endian hex B80D0120 00000000 00000000 01000000
        let table6 = "  sl  local_address                         remote_address                        st\n\
           0: B80D0120000000000000000001000000:0016 00000000000000000000000000000000:0000 0A 0\n\
           1: 00000000000000000000000000000000:08AE 00000000000000000000000000000000:0000 0A 0\n";
        let mut endpoints = listening_endpoints(table4, false);
        endpoints.extend(listening_endpoints(table6, true));

        let exact_v4 = SshListener::parse_spec("192.0.2.1:22").unwrap();
        let other_v4 = SshListener::parse_spec("127.0.0.1:22").unwrap();
        let exact_v6 = SshListener::parse_spec("[2001:db8::1]:22").unwrap();
        let other_v6 = SshListener::parse_spec("[2001:db8::2]:22").unwrap();
        let strict_wildcard = SshListener::parse_spec("[2001:db8::2]:2222").unwrap();
        let allow_wildcard = SshListener::parse_spec("[2001:db8::2]:2222:wildcard").unwrap();
        let v4_on_v6_wildcard = SshListener::parse_spec("192.0.2.9:2222:wildcard").unwrap();

        assert!(exact_v4.satisfied_by(&endpoints));
        assert!(!other_v4.satisfied_by(&endpoints));
        assert!(exact_v6.satisfied_by(&endpoints));
        assert!(!other_v6.satisfied_by(&endpoints));
        assert!(!strict_wildcard.satisfied_by(&endpoints));
        assert!(allow_wildcard.satisfied_by(&endpoints));
        assert!(!v4_on_v6_wildcard.satisfied_by(&endpoints));
    }

    #[test]
    fn ignored_units_never_count_as_failed() {
        let failed = BTreeSet::from(["app.service".to_owned(), "outcome-check.service".to_owned()]);
        let ignored = BTreeSet::from(["outcome-check.service".to_owned(), "other.service".to_owned()]);
        assert_eq!(counted(failed.clone(), &ignored), BTreeSet::from(["app.service".to_owned()]));
        assert_eq!(counted(failed.clone(), &BTreeSet::new()), failed);
    }

    #[test]
    fn only_listening_sockets_count() {
        let table = "  sl  local_address rem_address   st tx_queue rx_queue\n\
           0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000\n\
           1: 0100007F:1F90 0100007F:D2F0 01 00000000:00000000 00:00000000 00000000\n";
        assert_eq!(listening_ports(table), BTreeSet::from([22]));
        let table6 = "  sl  local_address                         remote_address                        st\n\
           0: 00000000000000000000000000000000:0016 00000000000000000000000000000000:0000 0A 0\n";
        assert_eq!(listening_ports(table6), BTreeSet::from([22]));
    }

    #[test]
    fn unit_states_parse_per_block() {
        let states = parse_unit_states(
            "ActiveState=failed\nLoadState=not-found\nId=gone.service\n\nId=a.service\nLoadState=loaded\nActiveState=active\n",
        );
        assert_eq!(
            states,
            [
                UnitState { id: "gone.service".into(), loaded: false, active: "failed".into() },
                UnitState { id: "a.service".into(), loaded: true, active: "active".into() },
            ]
        );
    }

    #[test]
    fn journal_survives_a_daemon_restart_and_the_profile_link_is_restored() {
        let directory = std::env::temp_dir().join(format!("nur-host-{}", std::process::id()));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(&directory).unwrap();
        let profile = directory.join("system");
        symlink("system-1-link", &profile).unwrap();
        let state = directory.join("state");
        let mut host = SystemHost {
            nix_env: Path::new("/nonexistent"),
            profile: &profile,
            systemctl: Path::new("/nonexistent"),
            state_dir: &state,
            phase_file: &directory.join("transaction-phase"),
            status_file: Some(&directory.join("status.json")),
            ssh_listeners: &[],
            health_units: &[],
            ignored_units: &BTreeSet::new(),
            settle: Duration::ZERO,
            health_timeout: Duration::ZERO,
        };
        let journal = Journal {
            boot_id: "b".into(),
            previous_system: "/nix/store/a".into(),
            previous_profile: host.profile_target().unwrap(),
            new_system: "/nix/store/b".into(),
            phase: crate::transaction::Phase::Committing,
            failed_before: BTreeSet::new(),
            running_before: BTreeSet::from(["sshd.service".to_owned()]),
            pending_floor: None,
        };
        let phase = directory.join("transaction-phase");
        host.write_journal(&Journal { phase: crate::transaction::Phase::Activating, ..journal.clone() }).unwrap();
        assert_eq!(fs::read_to_string(&phase).unwrap(), "activating\n");
        host.write_journal(&journal).unwrap();
        assert_eq!(host.read_journal().unwrap(), Some(journal));
        // The update account reads the phase and nothing else of the journal.
        assert_eq!(fs::read_to_string(&phase).unwrap(), "committing\n");
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&phase).unwrap().permissions().mode() & 0o777, 0o640);
        assert_eq!(fs::metadata(state.join("tx.json")).unwrap().permissions().mode() & 0o077, 0);
        let status_val: serde_json::Value =
            serde_json::from_slice(&fs::read(directory.join("status.json")).unwrap()).unwrap();
        assert_eq!(status_val["state"], "committing");
        fs::remove_file(&phase).unwrap();
        host.republish_phase().unwrap();
        assert_eq!(fs::read_to_string(&phase).unwrap(), "committing\n", "a lost phase is published again");
        fs::remove_file(&profile).unwrap();
        symlink("system-2-link", &profile).unwrap();
        host.restore_profile(Some(Path::new("system-1-link"))).unwrap();
        assert_eq!(fs::read_link(&profile).unwrap(), Path::new("system-1-link"));
        host.restore_profile(None).unwrap();
        assert!(fs::symlink_metadata(&profile).is_err());
        host.clear_journal().unwrap();
        assert_eq!(host.read_journal().unwrap(), None);
        assert!(!phase.exists(), "no phase without a transaction");
        fs::write(&phase, "committing\n").unwrap();
        host.republish_phase().unwrap();
        assert!(!phase.exists(), "a stale phase is removed");
        fs::remove_dir_all(&directory).unwrap();
    }
}

#[cfg(test)]
mod watch_tests {
    use super::*;

    #[test]
    fn only_settled_failures_of_the_new_system_end_a_switch() {
        let set = |units: &[&str]| units.iter().map(|u| u.to_string()).collect::<BTreeSet<_>>();
        let state = |id: &str, loaded| UnitState { id: id.into(), loaded, active: "failed".into() };
        let failed = set(&["new.service", "restarting.service", "gone.service", "old.service"]);
        let states = [
            state("new.service", true),
            state("restarting.service", true),
            state("gone.service", false),
            state("old.service", true),
        ];
        assert_eq!(
            settled_failures(&failed, &set(&["old.service"]), &states, &set(&["restarting.service"])),
            set(&["new.service"])
        );
    }
}
