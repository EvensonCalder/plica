use crate::config::{AliasBook, PlicaConfig, current_unix_us, parse_duration_secs};
use crate::keystore::KeyStore;
use crate::local_state::{LocalState, StateError, StoredMessageSummary};
use crate::relay_client::{RelayClientError, RelayConnection};
use plica_pow::PowError;
use plica_protocol::{
    Identity, IdentityId, MAX_ENVELOPE_LEN, MAX_RELAY_RECORD_BYTES, MAX_TEXT_BYTES, Room, RoomId,
    RoomPublic, VerifiedMessage, create_and_seal_message, escape_tsv_text, open_envelope,
};
use plica_relay_client::wire::{
    DIR_FORWARD, READ_STATUS_BOUNDARY, READ_STATUS_MORE, READ_STATUS_NEED_BUDGET, ServerLimits,
    WireError,
};
use rustyline::completion::{Completer, FilenameCompleter, Pair};
use rustyline::error::ReadlineError;
use rustyline::highlight::Highlighter;
use rustyline::hint::Hinter;
use rustyline::history::DefaultHistory;
use rustyline::validate::Validator;
use rustyline::{Context, Editor, ExternalPrinter, Helper};
use std::collections::{BTreeSet, HashSet, VecDeque};
use std::fs;
use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc;
use unicode_width::UnicodeWidthStr;

pub const DEFAULT_READ_BUDGET: u32 = 32 * 1024;
const RECENT_MSG_BUFFER_CAP: usize = 256;
const MAX_HISTORY_DISPLAY: usize = 10_000;

const HELP_COMMANDS: &[(&str, &str)] = &[
    ("/begin, /b [MARKER]", "start multiline input (end: /end)"),
    ("/end", "send multiline buffer"),
    ("/cancel, /c", "discard multiline buffer"),
    ("/editor, /e", "edit buffer in external editor"),
    ("/info, /i [N|id]", "show full metadata of recent message"),
    ("/quote, /qt [N|id]", "quote recent message into buffer"),
    ("/history, /h [N]", "redisplay last N messages"),
    ("/clear, /cls [N]", "clear screen (optionally show last N)"),
    ("/stdout, /o <cmd>", "capture command stdout into buffer"),
    ("/stdout!, /o! <cmd>", "capture command stdout and send now"),
    ("/ttl, /t <dur>", "set message TTL (e.g. 1h, 7d)"),
    ("/identity, /id <target>", "switch active signing identity"),
    ("/rescan, /r", "reset cursor and rescan room"),
    ("/status, /s", "show room, relay, identity & cursor"),
    ("/help, /?", "show this help"),
    ("/quit, /q", "exit session"),
];

/// Output presentation format for `plica open` and `plica log`:
/// - `Tsv`: canonical 5-column single-line TSV (default when STDOUT is piped, or `--tsv`).
/// - `Pretty`: human-readable multi-line expanded format (default on interactive TTY, or `--pretty`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    Tsv,
    Pretty,
}

/// Safely sanitize UTF-8 text for interactive multi-line terminal display:
/// preserves real `\n` and `\t`, while escaping `\r`, other C0/C1/DEL control chars,
/// and Unicode BiDi override characters as `\u{HEX}` so terminal spoofing is impossible.
pub fn sanitize_pretty_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        let cp = ch as u32;
        if ch == '\n' || ch == '\t' {
            out.push(ch);
        } else if ch == '\r'
            || cp <= 0x1F
            || (0x7F..=0x9F).contains(&cp)
            || cp == 0x061C
            || (0x200E..=0x200F).contains(&cp)
            || (0x202A..=0x202E).contains(&cp)
            || (0x2066..=0x2069).contains(&cp)
        {
            out.push_str(&format!("\\u{{{cp:X}}}"));
        } else {
            out.push(ch);
        }
    }
    out
}

/// Format a single canonical 5-column TSV line per PLICA.md Section 14.2:
/// `<timestamp-us>\t<received-at-us>\t<identity-col>\t<message-id-hex>\t<escaped-text>\n`
pub fn format_tsv_line(
    timestamp_us: u64,
    received_at_us: u64,
    identity_id: &IdentityId,
    message_id_hex: &str,
    text: &str,
    aliases: &AliasBook,
    use_alias: bool,
) -> String {
    let id_col = aliases.display_identity(identity_id, use_alias);
    let escaped = escape_tsv_text(text);
    format!("{timestamp_us}\t{received_at_us}\t{id_col}\t{message_id_hex}\t{escaped}\n")
}

#[cfg(unix)]
fn unix_secs_to_local_ymd_hm(secs: u64) -> Option<(i32, u32, u32, u32, u32)> {
    // Reject timestamps past 9999-12-31T23:59:59Z so libc localtime_r never overflows.
    if secs > 253_402_300_799 {
        return None;
    }
    // Infer the exact platform `localtime_r` time parameter without naming musl's deprecated `libc::time_t` alias.
    let t = secs.try_into().ok()?;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    let res = unsafe { libc::localtime_r(&t, &mut tm) };
    if res.is_null() {
        return None;
    }
    Some((
        tm.tm_year + 1900,
        (tm.tm_mon + 1) as u32,
        tm.tm_mday as u32,
        tm.tm_hour as u32,
        tm.tm_min as u32,
    ))
}

#[cfg(not(unix))]
fn unix_secs_to_local_ymd_hm(secs: u64) -> Option<(i32, u32, u32, u32, u32)> {
    if secs > 253_402_300_799 {
        return None;
    }
    // Howard Hinnant's civil-from-days algorithm (UTC fallback on non-Unix).
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = (rem / 3_600) as u32;
    let minute = ((rem % 3_600) / 60) as u32;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = (y + if m <= 2 { 1 } else { 0 }) as i32;
    Some((year, m, d, hour, minute))
}

/// Format a message timestamp for compact human display:
/// - Same local calendar day as `now_us`: `HH:MM`
/// - Different calendar day: `YYYY-MM-DD HH:MM`
/// - Out-of-range extreme timestamp (e.g. `u64::MAX`): raw decimal microseconds.
pub fn format_short_timestamp(timestamp_us: u64, now_us: u64) -> String {
    let Some((y, m, d, hh, mm)) = unix_secs_to_local_ymd_hm(timestamp_us / 1_000_000) else {
        return format!("{timestamp_us}");
    };
    if let Some((ny, nm, nd, _, _)) = unix_secs_to_local_ymd_hm(now_us / 1_000_000)
        && (y, m, d) == (ny, nm, nd)
    {
        return format!("{hh:02}:{mm:02}");
    }
    format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02}")
}

fn format_full_local_timestamp(timestamp_us: u64) -> Option<String> {
    let (y, m, d, hh, mm) = unix_secs_to_local_ymd_hm(timestamp_us / 1_000_000)?;
    let ss = (timestamp_us / 1_000_000) % 60;
    Some(format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02}:{ss:02}"))
}

/// Format a message in clean human-readable multi-line expanded form for interactive TTY display:
/// ```text
/// alice (22:15):
///   hello
///   nice to meet you
/// ```
pub fn format_pretty_message(
    timestamp_us: u64,
    identity_id: &IdentityId,
    text: &str,
    aliases: &AliasBook,
) -> String {
    render_pretty(
        timestamp_us,
        text,
        &aliases.display_identity(identity_id, true),
    )
}

fn render_pretty(timestamp_us: u64, text: &str, sender: &str) -> String {
    let ts = format_short_timestamp(timestamp_us, current_unix_us());
    let body = sanitize_pretty_text(text);
    let mut out = format!("{sender} ({ts}):\n");
    for line in body.split('\n') {
        if line.is_empty() {
            out.push('\n');
        } else {
            out.push_str("  ");
            out.push_str(line);
            out.push('\n');
        }
    }
    out.push('\n');
    out
}

#[allow(clippy::too_many_arguments)]
pub fn format_message_output(
    timestamp_us: u64,
    received_at_us: u64,
    identity_id: &IdentityId,
    message_id_hex: &str,
    text: &str,
    aliases: &AliasBook,
    use_alias: bool,
    format: OutputFormat,
) -> String {
    match format {
        OutputFormat::Tsv => format_tsv_line(
            timestamp_us,
            received_at_us,
            identity_id,
            message_id_hex,
            text,
            aliases,
            use_alias,
        ),
        OutputFormat::Pretty => render_pretty(
            timestamp_us,
            text,
            &aliases.display_identity(identity_id, use_alias),
        ),
    }
}

/// Bounded in-memory ring buffer of recent Room messages powering `/info` and `/quote`
/// in both persistent and `--memory` modes.
#[derive(Debug, Default)]
struct RecentMessageBuffer {
    items: VecDeque<StoredMessageSummary>,
}

impl RecentMessageBuffer {
    fn push(&mut self, msg: StoredMessageSummary) {
        if self.items.iter().any(|existing| {
            existing.message_id == msg.message_id
                && existing.timestamp_us == msg.timestamp_us
                && existing.identity_id == msg.identity_id
                && existing.text == msg.text
        }) {
            return;
        }
        self.items.push_back(msg);
        while self.items.len() > RECENT_MSG_BUFFER_CAP {
            self.items.pop_front();
        }
    }

    fn resolve(
        &self,
        selector: Option<&str>,
        shared: &Arc<Mutex<SharedOpenState>>,
        room_id: &RoomId,
    ) -> Result<StoredMessageSummary, String> {
        let sel = selector.map(str::trim).filter(|s| !s.is_empty());
        match sel {
            None => self.resolve_nth(1, shared, room_id),
            // Explicit `#N` always selects 1-based recency index regardless of digit count
            Some(s) if s.starts_with('#') => {
                let digits = &s[1..];
                if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(format!(
                        "invalid message index '{s}': expected positive integer after '#'"
                    ));
                }
                let n: usize = digits
                    .parse()
                    .map_err(|_| format!("invalid message index '{s}'"))?;
                if n == 0 {
                    return Err("message index starts at 1 (1 = latest message)".into());
                }
                self.resolve_nth(n, shared, room_id)
            }
            Some(s) if s.len() <= 3 && s.bytes().all(|b| b.is_ascii_digit()) => {
                let n: usize = s
                    .parse()
                    .map_err(|_| format!("invalid message index '{s}'"))?;
                if n == 0 {
                    return Err("message index starts at 1 (1 = latest message)".into());
                }
                self.resolve_nth(n, shared, room_id)
            }
            Some(prefix) => {
                let lower = prefix.to_ascii_lowercase();
                if !lower
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                {
                    return Err(format!(
                        "invalid selector '{prefix}': expected positive index #N / N or hex message_id prefix"
                    ));
                }
                // When persistent SQLite is available, query SQLite directly so a short prefix
                // that happens to be unique in the 256-entry ring buffer cannot mask an older
                // colliding message_id in the database!
                let st = shared.lock().unwrap();
                if let Some(ref db) = st.db {
                    let db_matches = db
                        .find_messages_by_id_prefix(room_id, &lower)
                        .map_err(|e| format!("log lookup error: {e}"))?;
                    match db_matches.len() {
                        1 => return Ok(db_matches.into_iter().next().unwrap()),
                        n if n > 1 => {
                            return Err(format!(
                                "ambiguous message_id prefix '{prefix}' (provide more hex chars)"
                            ));
                        }
                        _ => {}
                    }
                }
                drop(st);
                let mut matches: Vec<&StoredMessageSummary> = self
                    .items
                    .iter()
                    .rev()
                    .filter(|m| m.message_id.starts_with(&lower))
                    .collect();
                if matches.len() == 1 {
                    return Ok(matches.remove(0).clone());
                }
                if matches.len() > 1 {
                    return Err(format!(
                        "ambiguous message_id prefix '{prefix}' (matches multiple messages; provide more hex chars)"
                    ));
                }
                Err(format!("no message found matching '{prefix}'"))
            }
        }
    }

    fn resolve_nth(
        &self,
        n: usize,
        shared: &Arc<Mutex<SharedOpenState>>,
        room_id: &RoomId,
    ) -> Result<StoredMessageSummary, String> {
        // In persistent mode, query SQLite FIRST so messages written concurrently by another
        // `plica send` process are immediately visible as `#1` in `/info` and `/quote`!
        let st = shared.lock().unwrap();
        if let Some(ref db) = st.db {
            if let Some(found) = db
                .find_message_by_nth_latest(room_id, n)
                .map_err(|e| format!("log lookup error: {e}"))?
            {
                return Ok(found);
            }
            return Err(format!("no message #{n} available in this room"));
        }
        drop(st);
        if n >= 1 && n <= self.items.len() {
            return Ok(self.items[self.items.len() - n].clone());
        }
        Err(format!("no message #{n} available in this room"))
    }
}

fn format_info_block(msg: &StoredMessageSummary, aliases: &AliasBook) -> String {
    let id_hex = msg.identity_id.to_hex();
    let sender = match aliases.get(&id_hex) {
        Some(a) => format!("{a} ({id_hex})"),
        None => id_hex,
    };
    let ts_fmt = format_full_local_timestamp(msg.timestamp_us)
        .map(|s| format!("{} ({s})", msg.timestamp_us))
        .unwrap_or_else(|| msg.timestamp_us.to_string());
    let recv_fmt = format_full_local_timestamp(msg.received_at_us)
        .map(|s| format!("{} ({s})", msg.received_at_us))
        .unwrap_or_else(|| msg.received_at_us.to_string());
    format!(
        "message_id:  {}\nsender:      {sender}\ntimestamp:   {ts_fmt}\nreceived_at: {recv_fmt}\nbytes:       {}\n",
        msg.message_id,
        msg.text.len()
    )
}

fn format_quote_block(msg: &StoredMessageSummary) -> String {
    // Outgoing quoted text MUST NEVER leak local contact aliases/notes into signed messages
    // (PLICA.md §12/§14); always quote using the sender's public 12-char short fingerprint.
    let id_hex = msg.identity_id.to_hex();
    let sender = &id_hex[..12];
    let mut out = format!("> {sender}:\n");
    for line in msg.text.split('\n') {
        out.push_str("> ");
        out.push_str(line);
        out.push('\n');
    }
    out.pop();
    out
}

fn validate_send_limits(
    envelope_len: usize,
    ttl_secs: u64,
    limits: &ServerLimits,
    ttl_hint: &str,
) -> Result<(), String> {
    if ttl_secs == 0 {
        return Err("requested TTL must be >= 1s".into());
    }
    if ttl_secs > limits.max_ttl {
        return Err(format!(
            "requested TTL ({ttl_secs}s) exceeds relay max_ttl ({}s); {ttl_hint} <= {}s",
            limits.max_ttl, limits.max_ttl
        ));
    }
    if envelope_len as u32 > limits.max_record_len {
        return Err(format!(
            "relay max_record_len ({}) is smaller than envelope ({envelope_len})",
            limits.max_record_len
        ));
    }
    Ok(())
}

/// One-shot `plica send`: seals, strictly validates TTL & envelope size against Relay limits
/// (never silently shortens TTL), uploads to Relay, and persists self-signed Plaintext on `STORED`
/// unless `state` is `None`.
#[allow(clippy::too_many_arguments)]
pub async fn run_send_from_bytes(
    sender: &Identity,
    target_room: &RoomPublic,
    relay_endpoint: &str,
    pin: Option<[u8; 32]>,
    ttl_secs: u64,
    max_pow_attempts: u64,
    text: &str,
    state: Option<&LocalState>,
) -> Result<(VerifiedMessage, u64, u64), Box<dyn std::error::Error>> {
    if ttl_secs == 0 {
        return Err("requested TTL must be >= 1s".into());
    }
    let ts_us = current_unix_us();
    let (verified, envelope) = create_and_seal_message(sender, target_room, ts_us, text)?;

    let mut conn = RelayConnection::connect(relay_endpoint, pin, max_pow_attempts).await?;
    let limits = conn.server_limits().await?;
    validate_send_limits(envelope.len(), ttl_secs, &limits, "retry with --ttl")?;

    let (seq, expires_at) = conn.append(target_room.id().0, &envelope, ttl_secs).await?;

    if let Some(st) = state {
        let recv_us = current_unix_us();
        st.insert_message_if_new(&verified, recv_us)?;
    }

    Ok((verified, seq, expires_at))
}

/// Bounded streaming STDIN reader for `plica send`: stops immediately past `MAX_TEXT_BYTES` to prevent OOM.
/// Always emits `STORED ...` to STDERR before attempting local archiving so callers can distinguish
/// a committed Relay upload with a local archive error from an uncommitted send failure.
pub async fn run_send_stdin(
    sender: &Identity,
    target_room: &RoomPublic,
    relay_endpoint: &str,
    pin: Option<[u8; 32]>,
    ttl_secs: u64,
    max_pow_attempts: u64,
    state: Option<&LocalState>,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut raw = Vec::new();
    io::stdin()
        .take((MAX_TEXT_BYTES + 1) as u64)
        .read_to_end(&mut raw)?;
    if raw.len() > MAX_TEXT_BYTES {
        return Err(format!("STDIN exceeds {MAX_TEXT_BYTES}-byte UTF-8 message limit").into());
    }
    let text = String::from_utf8(raw).map_err(|_| "STDIN input is not valid UTF-8")?;
    let (verified, seq, expires_at) = run_send_from_bytes(
        sender,
        target_room,
        relay_endpoint,
        pin,
        ttl_secs,
        max_pow_attempts,
        &text,
        None,
    )
    .await?;
    eprintln!(
        "STORED seq={seq} expires_at={expires_at} ttl={ttl_secs}s message_id={}",
        hex::encode(verified.message_id)
    );
    if let Some(st) = state {
        let recv_us = current_unix_us();
        if let Err(e) = st.insert_message_if_new(&verified, recv_us) {
            eprintln!(
                "CRITICAL: message STORED on relay (seq={seq}, message_id={}) but local archive failed: {e}",
                hex::encode(verified.message_id)
            );
            return Err(Box::new(e));
        }
    }
    Ok(())
}

/// Stream historical messages (`plica log`) in canonical TSV or human-readable `--pretty` format.
#[allow(clippy::too_many_arguments)]
pub fn run_log_print_with_format(
    state: &LocalState,
    room_id: &RoomId,
    since_us: Option<u64>,
    until_us: Option<u64>,
    by_received: bool,
    last_n: Option<usize>,
    aliases: &AliasBook,
    use_alias: bool,
    format: OutputFormat,
) -> Result<(), Box<dyn std::error::Error>> {
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());
    state.for_each_log_row(
        room_id,
        since_us,
        until_us,
        by_received,
        last_n,
        |ts, recv, iid, mid, text| {
            let line = format_message_output(ts, recv, iid, mid, text, aliases, use_alias, format);
            out.write_all(line.as_bytes())
        },
    )?;
    out.flush()?;
    Ok(())
}

/// Stream historical messages as canonical 5-column TSV (`plica log`) without loading full history into RAM.
#[allow(clippy::too_many_arguments)]
pub fn run_log_print(
    state: &LocalState,
    room_id: &RoomId,
    since_us: Option<u64>,
    until_us: Option<u64>,
    by_received: bool,
    last_n: Option<usize>,
    aliases: &AliasBook,
    use_alias: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    run_log_print_with_format(
        state,
        room_id,
        since_us,
        until_us,
        by_received,
        last_n,
        aliases,
        use_alias,
        OutputFormat::Tsv,
    )
}

pub struct OpenOptions {
    pub room_public: RoomPublic,
    pub room_private: Option<Room>,
    pub sender_identity: Option<Identity>,
    pub relay_endpoint: String,
    pub pin: Option<[u8; 32]>,
    pub initial_ttl_secs: u64,
    pub persistent: bool,
    pub use_alias: bool,
    pub aliases: AliasBook,
    pub config: PlicaConfig,
    pub history_lines: usize,
    pub startup_notice: Option<String>,
    /// Explicitly allow `/stdout` and `/stdout!` when STDIN is not an interactive TTY (default `false`).
    pub allow_stdout_cmd: bool,
    /// Show verbose per-message `STORED ...` and full 64-char hex startup diagnostics on STDERR.
    pub verbose: bool,
    /// Private directory (`0o700`, typically `PLICA_HOME`) used for ephemeral `0o600` `/editor` temp files.
    pub edit_tmp_dir: PathBuf,
    /// Message display format (`Pretty` by default on TTY stdout; `Tsv` when piped or `--tsv`).
    pub output_format: OutputFormat,
}

enum StdinCmd {
    SendText(String),
    SetTtl(u64),
    SetIdentity(String, std::sync::mpsc::SyncSender<Result<(), String>>),
    /// Synchronous barrier so piped local queries (`/info`, `/quote`, `/history`, `/clear`)
    /// observe all preceding queued `SendText` completions and local commits in strict order.
    SyncBarrier(std::sync::mpsc::SyncSender<()>),
    Status,
    Rescan(Option<std::sync::mpsc::SyncSender<Result<(), String>>>),
    Quit,
}

fn is_transient_sqlite_busy(err: &StateError) -> bool {
    matches!(
        err,
        StateError::Sqlite(rusqlite::Error::SqliteFailure(ffi, _))
            if ffi.code == rusqlite::ErrorCode::DatabaseBusy
                || ffi.code == rusqlite::ErrorCode::DatabaseLocked
    )
}

fn access_label(has_room_private: bool, has_sender_identity: bool) -> &'static str {
    match (has_room_private, has_sender_identity) {
        (true, true) => "read-write",
        (true, false) => "read-only",
        (false, true) => "send-only",
        (false, false) => "no-access",
    }
}

/// Explicit multiline buffer mode so `/begin /end` (custom verbatim terminator `"/end"`)
/// is never conflated with default `/begin` mode (where `/cancel` and `/editor` are active).
#[derive(Debug, Clone, PartialEq, Eq)]
enum MultilineMode {
    Default,
    Custom(String),
}

impl MultilineMode {
    fn display_marker(&self) -> &str {
        match self {
            Self::Default => "/end",
            Self::Custom(m) => m.as_str(),
        }
    }
}

fn print_prompt(show: bool, name_lock: &Mutex<String>, multiline: bool) {
    if show {
        let label = name_lock.lock().unwrap().clone();
        if multiline {
            eprint!("{label} ... > ");
        } else {
            eprint!("{label} > ");
        }
        let _ = io::stderr().flush();
    }
}

const MAX_MEM_DEDUP_ENTRIES: usize = 65_536;

/// Bounded FIFO deduplication set used in `--memory` mode so long sessions cannot grow RAM unboundedly.
#[derive(Debug, Default)]
pub struct BoundedDedup {
    set: HashSet<[u8; 32]>,
    order: VecDeque<[u8; 32]>,
    cap: usize,
}

impl BoundedDedup {
    pub fn new(cap: usize) -> Self {
        Self {
            set: HashSet::new(),
            order: VecDeque::new(),
            cap: cap.max(1),
        }
    }

    pub fn insert(&mut self, digest: [u8; 32]) -> bool {
        if !self.set.insert(digest) {
            return false;
        }
        self.order.push_back(digest);
        let cap = self.cap.max(1);
        while self.order.len() > cap {
            if let Some(old) = self.order.pop_front() {
                self.set.remove(&old);
            }
        }
        true
    }

    pub fn len(&self) -> usize {
        self.set.len()
    }

    pub fn is_empty(&self) -> bool {
        self.set.is_empty()
    }
}

pub struct SharedOpenState {
    pub cursor: u64,
    pub ttl_secs: u64,
    pub mem_dedup: BoundedDedup,
    pub db: Option<LocalState>,
}

const BLOCKED_PRICE_PROBE_INTERVAL: u32 = 3;

/// Result of a single receive step, explicitly distinguishing normal progress from backoff-required
/// states (such as stochastic `PowError::BudgetExceeded` or `ProbeIdle`/`BlockedOnPrice`) and
/// recording the committed cursor whenever a local SQLite persistence transaction succeeded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReceiveStepOutcome {
    pub emitted: usize,
    pub should_backoff: bool,
    pub committed_cursor: Option<u64>,
}

/// Explicit state machine for `plica open` receiving loop:
/// - `CatchUp`: keeps pagination budget (`page_budget`) strictly separate from a Relay-confirmed
///   blocked record (`blocked_record`). If pagination exceeds PoW budget, degrades to `ProbeIdle`;
///   only if a confirmed `blocked_record` (or `budget=1`) exceeds nominal PoW budget does it enter
///   `BlockedOnPrice`.
/// - `WaitIdle`: executes `WAIT(min(default_wait_secs, server.max_wait_duration))`;
///   on `TIMEOUT` stays in `WaitIdle` (no redundant full-budget `READ`!);
///   on `WAKE` transitions to `CatchUp`;
///   on `BUSY`/`LIMIT`/budget exceeded transitions to `ProbeIdle`.
/// - `ProbeIdle`: executes `READ(budget=1)`;
///   on `BOUNDARY` sleeps with backoff and stays in `ProbeIdle`;
///   on `NEED_BUDGET` transitions to `CatchUp { page_budget: None, blocked_record: Some(required_bytes) }`.
/// - `BlockedOnPrice`: refreshes `PARAMS` with backoff AND periodically runs a low-cost
///   `READ(budget=1)` probe so if the large blocking record expired and a smaller affordable
///   message is now next, receiving resumes immediately instead of waiting forever!
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecvPhase {
    CatchUp {
        page_budget: Option<u32>,
        blocked_record: Option<u32>,
    },
    WaitIdle,
    ProbeIdle {
        /// Number of consecutive idle `BOUNDARY` probes since degrading from `WAIT`;
        /// periodically retries `WaitIdle` so a transient `BUSY`/price spike never sticks forever.
        idle_probes: u32,
    },
    BlockedOnPrice {
        required_bytes: u32,
        probe_ticks: u32,
    },
}

impl RecvPhase {
    pub fn initial_catchup() -> Self {
        Self::CatchUp {
            page_budget: None,
            blocked_record: None,
        }
    }
}

fn select_catchup_budget(
    page_budget: Option<u32>,
    blocked_record: Option<u32>,
    max_read_budget: u32,
) -> u32 {
    match (blocked_record, page_budget) {
        (Some(req), _) => req.min(max_read_budget).max(1),
        (None, Some(pg)) => pg.min(max_read_budget).max(1),
        (None, None) => DEFAULT_READ_BUDGET.min(max_read_budget).max(1),
    }
}

fn reset_receive_cursor(
    shared: &Arc<Mutex<SharedOpenState>>,
    room_id: &RoomId,
    relay: &str,
    phase: &mut RecvPhase,
) -> Result<(), String> {
    let mut st = shared.lock().unwrap();
    let db_ok = match st.db {
        Some(ref db) => db.reset_cursor(room_id, relay),
        None => Ok(()),
    };
    match db_ok {
        Ok(()) => {
            st.cursor = 0;
            *phase = RecvPhase::initial_catchup();
            eprintln!("rescanning from cursor=0");
            Ok(())
        }
        Err(e) => {
            let msg = format!("rescan db error: {e}");
            eprintln!("{msg}");
            Err(msg)
        }
    }
}

/// Execute one step of the real `plica open` receive state machine (exposed for direct regression testing!).
#[allow(clippy::too_many_arguments)]
pub async fn run_receive_step<W: Write>(
    conn: &mut RelayConnection,
    room_priv: &Room,
    relay: &str,
    shared: &Arc<Mutex<SharedOpenState>>,
    aliases: &AliasBook,
    use_alias: bool,
    cfg: &PlicaConfig,
    phase: &mut RecvPhase,
    out_writer: W,
    cancel: Option<Arc<AtomicBool>>,
) -> Result<ReceiveStepOutcome, Box<dyn std::error::Error + Send + Sync>> {
    run_receive_step_with_format(
        conn,
        room_priv,
        relay,
        shared,
        aliases,
        use_alias,
        cfg,
        phase,
        out_writer,
        cancel,
        OutputFormat::Tsv,
        None,
    )
    .await
}

/// Unified `NEED_BUDGET` cursor & phase transition shared across `CatchUp`, `ProbeIdle`,
/// and `BlockedOnPrice` so confirmed `next_cursor` progress is NEVER dropped!
fn resolve_need_budget_transition(
    required_bytes: u32,
    next_cursor: u64,
    blocked_sequence: Option<u64>,
    oversized_next_phase: RecvPhase,
) -> (u64, RecvPhase) {
    if required_bytes as usize > MAX_RELAY_RECORD_BYTES {
        (
            blocked_sequence.unwrap_or(next_cursor),
            oversized_next_phase,
        )
    } else {
        (
            next_cursor,
            RecvPhase::CatchUp {
                page_budget: None,
                blocked_record: Some(required_bytes),
            },
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn persist_cursor_advance_only<W: Write>(
    shared: &Arc<Mutex<SharedOpenState>>,
    room_id: &RoomId,
    relay: &str,
    cur: u64,
    next_cursor: u64,
    aliases: &AliasBook,
    use_alias: bool,
    out_writer: &mut W,
) -> Result<Option<u64>, Box<dyn std::error::Error + Send + Sync>> {
    if next_cursor != cur {
        emit_and_persist_batch(
            shared,
            room_id,
            relay,
            next_cursor,
            &[],
            aliases,
            use_alias,
            out_writer,
        )?;
        Ok(Some(next_cursor))
    } else {
        Ok(None)
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_receive_step_with_format<W: Write>(
    conn: &mut RelayConnection,
    room_priv: &Room,
    relay: &str,
    shared: &Arc<Mutex<SharedOpenState>>,
    aliases: &AliasBook,
    use_alias: bool,
    cfg: &PlicaConfig,
    phase: &mut RecvPhase,
    mut out_writer: W,
    cancel: Option<Arc<AtomicBool>>,
    output_format: OutputFormat,
    recent: Option<&Arc<Mutex<RecentMessageBuffer>>>,
) -> Result<ReceiveStepOutcome, Box<dyn std::error::Error + Send + Sync>> {
    let room_id = room_priv.id();

    match *phase {
        RecvPhase::CatchUp {
            page_budget,
            blocked_record,
        } => {
            let limits = conn.server_limits().await?;
            let cur = shared.lock().unwrap().cursor;
            let budget = select_catchup_budget(page_budget, blocked_record, limits.max_read_budget);
            let res = match conn
                .read_with_cancel(room_id.0, cur, DIR_FORWARD, budget, cancel)
                .await
            {
                Ok(r) => r,
                Err(RelayClientError::PowBudgetExceeded { needed, max }) => {
                    // Only treat as record-level BlockedOnPrice if `blocked_record` was confirmed by Relay
                    // (or budget == 1); pagination budget overruns degrade cleanly to ProbeIdle!
                    if blocked_record.is_none() && budget > 1 {
                        eprintln!(
                            "READ(budget={budget}) nominal PoW ({needed}) exceeds max_pow_attempts={max}; degrading to READ(budget=1) probe"
                        );
                        *phase = RecvPhase::ProbeIdle { idle_probes: 0 };
                    } else {
                        let req_bytes = blocked_record.unwrap_or(budget);
                        eprintln!(
                            "blocked at cursor={cur}: record requires {req_bytes}B whose nominal PoW ({needed}) exceeds max_pow_attempts={max}; backing off until price drops or record expires"
                        );
                        *phase = RecvPhase::BlockedOnPrice {
                            required_bytes: req_bytes,
                            probe_ticks: 0,
                        };
                    }
                    return Ok(ReceiveStepOutcome {
                        emitted: 0,
                        should_backoff: true,
                        committed_cursor: None,
                    });
                }
                Err(RelayClientError::Pow(PowError::BudgetExceeded)) => {
                    // Nominal workload WAS affordable, stochastic draw exceeded attempts:
                    // `conn.nonce_cursor` has already advanced past the failed interval; ALWAYS back off!
                    eprintln!(
                        "READ(budget={budget}) stochastic PoW search hit attempt cap; backing off before searching next nonce interval"
                    );
                    return Ok(ReceiveStepOutcome {
                        emitted: 0,
                        should_backoff: true,
                        committed_cursor: None,
                    });
                }
                Err(e) => return Err(Box::new(e)),
            };

            let recv_us = current_unix_us();
            let mut valid_batch = Vec::new();
            for rec in res.records {
                if let Ok(msg) = open_envelope(room_priv, &rec.payload) {
                    valid_batch.push((msg, recv_us));
                }
            }

            let mut next_phase = *phase;
            let next_cursor = match res.status {
                READ_STATUS_NEED_BUDGET => {
                    // Note: `validate_read_result_with_limits` already rejected any contradictory
                    // `required_bytes > limits.max_read_budget` or `> limits.max_record_len + 20`.
                    // Only skip records that are valid for the Relay yet exceed Plica V1 max envelope size.
                    let (nc, np) = resolve_need_budget_transition(
                        res.required_bytes,
                        res.next_cursor,
                        res.blocked_sequence,
                        RecvPhase::initial_catchup(),
                    );
                    next_phase = np;
                    nc
                }
                READ_STATUS_MORE => {
                    let affordable = conn
                        .max_affordable_read_budget(DEFAULT_READ_BUDGET, limits.max_read_budget);
                    let next_pg = if affordable < DEFAULT_READ_BUDGET.min(limits.max_read_budget) {
                        Some(affordable)
                    } else {
                        None
                    };
                    next_phase = RecvPhase::CatchUp {
                        page_budget: next_pg,
                        blocked_record: None,
                    };
                    res.next_cursor
                }
                READ_STATUS_BOUNDARY => {
                    next_phase = if cfg.default_wait_secs == 0 {
                        RecvPhase::ProbeIdle { idle_probes: 0 }
                    } else {
                        RecvPhase::WaitIdle
                    };
                    res.next_cursor
                }
                _ => res.next_cursor,
            };

            // Skip opening a no-op SQLite write transaction when an empty BOUNDARY/MORE page
            // yielded no valid messages and did not advance the cursor.
            let (emitted, committed_cursor) = if valid_batch.is_empty() && next_cursor == cur {
                (0, None)
            } else {
                // Commit to SQLite BEFORE updating in-memory cursor!
                let n = emit_and_persist_batch_with_format(
                    shared,
                    &room_id,
                    relay,
                    next_cursor,
                    &valid_batch,
                    aliases,
                    use_alias,
                    output_format,
                    recent,
                    &mut out_writer,
                )?;
                (n, Some(next_cursor))
            };

            *phase = next_phase;
            Ok(ReceiveStepOutcome {
                emitted,
                should_backoff: false,
                committed_cursor,
            })
        }

        RecvPhase::WaitIdle => {
            if cfg.default_wait_secs == 0 {
                // `default_wait_secs = 0` explicitly disables WAIT long-polling in favor of READ(budget=1) probing.
                *phase = RecvPhase::ProbeIdle { idle_probes: 0 };
                return Ok(ReceiveStepOutcome {
                    emitted: 0,
                    should_backoff: false,
                    committed_cursor: None,
                });
            }
            let limits = conn.server_limits().await?;
            let cur = shared.lock().unwrap().cursor;
            let wait_secs = cfg.default_wait_secs.min(limits.max_wait_duration).max(1);
            match conn.wait(room_id.0, cur, wait_secs, cancel).await {
                Ok(Some(_latest)) => {
                    *phase = RecvPhase::initial_catchup();
                    Ok(ReceiveStepOutcome {
                        emitted: 0,
                        should_backoff: false,
                        committed_cursor: None,
                    })
                }
                Ok(None) => Ok(ReceiveStepOutcome {
                    emitted: 0,
                    should_backoff: false,
                    committed_cursor: None,
                }),
                Err(e) if RelayConnection::is_busy_or_limit(&e) => {
                    eprintln!("WAIT unavailable ({e}); degrading to READ(budget=1) probe");
                    *phase = RecvPhase::ProbeIdle { idle_probes: 0 };
                    Ok(ReceiveStepOutcome {
                        emitted: 0,
                        should_backoff: true,
                        committed_cursor: None,
                    })
                }
                Err(e) => Err(Box::new(e)),
            }
        }

        RecvPhase::ProbeIdle { idle_probes } => {
            let cur = shared.lock().unwrap().cursor;
            let probe = match conn
                .read_with_cancel(room_id.0, cur, DIR_FORWARD, 1, cancel)
                .await
            {
                Ok(p) => p,
                Err(RelayClientError::PowBudgetExceeded { needed, max }) => {
                    eprintln!(
                        "blocked at cursor={cur}: even READ(budget=1) nominal PoW ({needed}) exceeds max_pow_attempts={max}; backing off until relay price drops"
                    );
                    *phase = RecvPhase::BlockedOnPrice {
                        required_bytes: 1,
                        probe_ticks: 0,
                    };
                    return Ok(ReceiveStepOutcome {
                        emitted: 0,
                        should_backoff: true,
                        committed_cursor: None,
                    });
                }
                Err(RelayClientError::Pow(PowError::BudgetExceeded)) => {
                    eprintln!(
                        "READ(budget=1) stochastic PoW search hit attempt cap; backing off before next nonce interval"
                    );
                    return Ok(ReceiveStepOutcome {
                        emitted: 0,
                        should_backoff: true,
                        committed_cursor: None,
                    });
                }
                Err(e) => return Err(Box::new(e)),
            };
            match probe.status {
                READ_STATUS_BOUNDARY => {
                    let committed = persist_cursor_advance_only(
                        shared,
                        &room_id,
                        relay,
                        cur,
                        probe.next_cursor,
                        aliases,
                        use_alias,
                        &mut out_writer,
                    )?;
                    let next_probes = idle_probes.saturating_add(1);
                    if cfg.default_wait_secs > 0 && next_probes >= 6 {
                        // Periodically recover back to long-poll `WaitIdle` after 6 idle probes
                        *phase = RecvPhase::WaitIdle;
                    } else {
                        *phase = RecvPhase::ProbeIdle {
                            idle_probes: next_probes,
                        };
                    }
                    Ok(ReceiveStepOutcome {
                        emitted: 0,
                        should_backoff: true,
                        committed_cursor: committed,
                    })
                }
                READ_STATUS_NEED_BUDGET => {
                    let (next_cursor, next_phase) = resolve_need_budget_transition(
                        probe.required_bytes,
                        probe.next_cursor,
                        probe.blocked_sequence,
                        RecvPhase::ProbeIdle { idle_probes: 0 },
                    );
                    let committed = persist_cursor_advance_only(
                        shared,
                        &room_id,
                        relay,
                        cur,
                        next_cursor,
                        aliases,
                        use_alias,
                        &mut out_writer,
                    )?;
                    *phase = next_phase;
                    Ok(ReceiveStepOutcome {
                        emitted: 0,
                        should_backoff: false,
                        committed_cursor: committed,
                    })
                }
                READ_STATUS_MORE => {
                    let committed = persist_cursor_advance_only(
                        shared,
                        &room_id,
                        relay,
                        cur,
                        probe.next_cursor,
                        aliases,
                        use_alias,
                        &mut out_writer,
                    )?;
                    Ok(ReceiveStepOutcome {
                        emitted: 0,
                        should_backoff: false,
                        committed_cursor: committed,
                    })
                }
                _ => Ok(ReceiveStepOutcome {
                    emitted: 0,
                    should_backoff: true,
                    committed_cursor: None,
                }),
            }
        }

        RecvPhase::BlockedOnPrice {
            required_bytes,
            probe_ticks,
        } => {
            // 1. Refresh live prices via free PARAMS; resume immediately if price dropped enough.
            let (prices, _limits) = conn.fetch_params().await?;
            if let Ok(w) = prices.workload_read(required_bytes)
                && w <= conn.max_pow_attempts() as u128
            {
                *phase = RecvPhase::CatchUp {
                    page_budget: None,
                    blocked_record: Some(required_bytes),
                };
                return Ok(ReceiveStepOutcome {
                    emitted: 0,
                    should_backoff: false,
                    committed_cursor: None,
                });
            }

            // 2. Periodically execute a low-cost READ(budget=1) probe so if the large blocking
            //    record expired and a smaller affordable message is now next, we unblock promptly!
            let next_ticks = probe_ticks.saturating_add(1);
            let can_probe = required_bytes > 1
                && next_ticks >= BLOCKED_PRICE_PROBE_INTERVAL
                && prices
                    .workload_read(1)
                    .map(|w| w <= conn.max_pow_attempts() as u128)
                    .unwrap_or(false);

            let mut probe_committed = None;
            if can_probe {
                let cur = shared.lock().unwrap().cursor;
                match conn
                    .read_with_cancel(room_id.0, cur, DIR_FORWARD, 1, cancel)
                    .await
                {
                    Ok(probe) => match probe.status {
                        READ_STATUS_BOUNDARY => {
                            let committed = persist_cursor_advance_only(
                                shared,
                                &room_id,
                                relay,
                                cur,
                                probe.next_cursor,
                                aliases,
                                use_alias,
                                &mut out_writer,
                            )?;
                            *phase = if cfg.default_wait_secs == 0 {
                                RecvPhase::ProbeIdle { idle_probes: 0 }
                            } else {
                                RecvPhase::WaitIdle
                            };
                            return Ok(ReceiveStepOutcome {
                                emitted: 0,
                                should_backoff: false,
                                committed_cursor: committed,
                            });
                        }
                        READ_STATUS_MORE => {
                            let committed = persist_cursor_advance_only(
                                shared,
                                &room_id,
                                relay,
                                cur,
                                probe.next_cursor,
                                aliases,
                                use_alias,
                                &mut out_writer,
                            )?;
                            *phase = RecvPhase::ProbeIdle { idle_probes: 0 };
                            return Ok(ReceiveStepOutcome {
                                emitted: 0,
                                should_backoff: false,
                                committed_cursor: committed,
                            });
                        }
                        READ_STATUS_NEED_BUDGET => {
                            let (next_cursor, candidate_phase) = resolve_need_budget_transition(
                                probe.required_bytes,
                                probe.next_cursor,
                                probe.blocked_sequence,
                                RecvPhase::ProbeIdle { idle_probes: 0 },
                            );
                            // ALWAYS persist confirmed cursor progress past expired gaps even when
                            // the next blocking record happens to have the same `required_bytes`!
                            probe_committed = persist_cursor_advance_only(
                                shared,
                                &room_id,
                                relay,
                                cur,
                                next_cursor,
                                aliases,
                                use_alias,
                                &mut out_writer,
                            )?;
                            if probe.required_bytes as usize > MAX_RELAY_RECORD_BYTES
                                || probe.required_bytes != required_bytes
                            {
                                *phase = candidate_phase;
                                return Ok(ReceiveStepOutcome {
                                    emitted: 0,
                                    should_backoff: false,
                                    committed_cursor: probe_committed,
                                });
                            }
                            *phase = RecvPhase::BlockedOnPrice {
                                required_bytes,
                                probe_ticks: 0,
                            };
                        }
                        _ => {
                            *phase = RecvPhase::BlockedOnPrice {
                                required_bytes,
                                probe_ticks: 0,
                            };
                        }
                    },
                    Err(e) if RelayConnection::is_pow_exhausted(&e) => {
                        *phase = RecvPhase::BlockedOnPrice {
                            required_bytes,
                            probe_ticks: 0,
                        };
                    }
                    Err(e) => return Err(Box::new(e)),
                }
            } else {
                *phase = RecvPhase::BlockedOnPrice {
                    required_bytes,
                    probe_ticks: next_ticks,
                };
            }

            Ok(ReceiveStepOutcome {
                emitted: 0,
                should_backoff: true,
                committed_cursor: probe_committed,
            })
        }
    }
}

/// Interactive `plica open` STDIO session.
/// `archive_db` is `Some` in persistent mode and `None` in `--memory` mode; `cred_db` is always
/// available for read-only credential lookups (e.g., `/identity` switching in `--memory` mode).
/// Unified session exit outcome shared across the STDIN reader thread, background receive task,
/// and main send/command loop so piped input/send failures and fatal recv/STDOUT errors never
/// silently exit with code `0`.
#[derive(Default)]
struct SessionExitState {
    /// Fatal errors applying to BOTH TTY and piped sessions (permanent Relay rejection,
    /// STDOUT BrokenPipe/I/O, unrecoverable SQLite persistence failure).
    fatal_error: Mutex<Option<String>>,
    /// Piped-mode input or send failures (invalid UTF-8, oversized line, unclosed `/begin` at EOF,
    /// STDIN I/O error, state-command failure, send error, `UploadUncertain`, post-`STORED` local archive error).
    piped_error: Mutex<Option<String>>,
    /// Transient local persistence failure (e.g. SQLite `BUSY/LOCKED`) bound to the affected cursor
    /// that has NOT yet recovered via an actual subsequent persistence commit at/past that cursor.
    unresolved_persist_error: Mutex<Option<(u64, String)>>,
}

impl SessionExitState {
    fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn record_fatal(&self, msg: impl Into<String>) {
        let mut slot = self.fatal_error.lock().unwrap();
        if slot.is_none() {
            *slot = Some(msg.into());
        }
    }

    fn record_piped(&self, msg: impl Into<String>) {
        let mut slot = self.piped_error.lock().unwrap();
        if slot.is_none() {
            *slot = Some(msg.into());
        }
    }

    fn set_unresolved_persist(&self, failed_cursor: u64, msg: impl Into<String>) {
        *self.unresolved_persist_error.lock().unwrap() = Some((failed_cursor, msg.into()));
    }

    fn clear_unresolved_persist_if_committed(&self, committed_cursor: Option<u64>) {
        let Some(cur) = committed_cursor else {
            return;
        };
        let mut slot = self.unresolved_persist_error.lock().unwrap();
        if let Some((failed_cursor, _)) = slot.as_ref()
            && cur >= *failed_cursor
        {
            *slot = None;
        }
    }

    fn take_result(&self, stdin_is_tty: bool) -> Result<(), Box<dyn std::error::Error>> {
        if let Some(msg) = self.fatal_error.lock().unwrap().take() {
            return Err(io::Error::other(msg).into());
        }
        if let Some((_, msg)) = self.unresolved_persist_error.lock().unwrap().take() {
            return Err(io::Error::other(msg).into());
        }
        if !stdin_is_tty && let Some(msg) = self.piped_error.lock().unwrap().take() {
            return Err(io::Error::other(msg).into());
        }
        Ok(())
    }
}

pub async fn run_open(
    opts: OpenOptions,
    archive_db: Option<LocalState>,
    cred_db: LocalState,
    keystore: Arc<dyn KeyStore>,
) -> Result<(), Box<dyn std::error::Error>> {
    let room_id = opts.room_public.id();
    let has_room_private = opts.room_private.is_some();
    let mut sender_identity = opts.sender_identity;
    let history_home: Option<PathBuf> = if opts.persistent {
        archive_db
            .as_ref()
            .and_then(|st| st.home_dir().map(Path::to_path_buf))
    } else {
        None
    };
    let initial_cursor = match (&archive_db, opts.persistent) {
        (Some(st), true) => st.get_cursor(&room_id, &opts.relay_endpoint)?,
        _ => 0,
    };

    if let Some(ref notice) = opts.startup_notice {
        eprintln!("{notice}");
    }
    let mode_str = if opts.persistent {
        "persistent"
    } else {
        "memory"
    };
    let access_str = access_label(has_room_private, sender_identity.is_some());
    if opts.verbose {
        eprintln!(
            "opened room={} access={} relay={} identity={} ttl={}s cursor={} mode={}",
            room_id.to_hex(),
            access_str,
            opts.relay_endpoint,
            sender_identity
                .as_ref()
                .map(|i| i.id().to_hex())
                .unwrap_or_else(|| "none".into()),
            opts.initial_ttl_secs,
            initial_cursor,
            mode_str
        );
    } else {
        let room_label = opts
            .aliases
            .get(&room_id.to_hex())
            .map(|a| format!("{a} ({})", room_id.short_hex()))
            .unwrap_or_else(|| room_id.short_hex());
        let id_label = sender_identity
            .as_ref()
            .map(|i| {
                opts.aliases
                    .get(&i.id().to_hex())
                    .map(|a| format!("{a} ({})", i.id().short_hex()))
                    .unwrap_or_else(|| i.id().short_hex())
            })
            .unwrap_or_else(|| "observer".into());
        eprintln!(
            "opened {room_label} access={access_str} as {id_label} mode={mode_str} (type /help)"
        );
    }

    let recent = Arc::new(Mutex::new(RecentMessageBuffer::default()));
    if opts.persistent
        && opts.history_lines > 0
        && let Some(ref st) = archive_db
    {
        let stdout = io::stdout();
        let mut out = io::BufWriter::new(stdout.lock());
        let mut rec_lock = recent.lock().unwrap();
        st.for_each_log_row(
            &room_id,
            None,
            None,
            true,
            Some(opts.history_lines),
            |ts, recv, iid, mid, text| {
                rec_lock.push(StoredMessageSummary {
                    timestamp_us: ts,
                    received_at_us: recv,
                    identity_id: *iid,
                    message_id: mid.to_string(),
                    text: text.to_string(),
                });
                let rendered = format_message_output(
                    ts,
                    recv,
                    iid,
                    mid,
                    text,
                    &opts.aliases,
                    opts.use_alias,
                    opts.output_format,
                );
                out.write_all(rendered.as_bytes())
            },
        )?;
        out.flush()?;
    }

    let shared = Arc::new(Mutex::new(SharedOpenState {
        cursor: initial_cursor,
        ttl_secs: opts.initial_ttl_secs,
        mem_dedup: BoundedDedup::new(MAX_MEM_DEDUP_ENTRIES),
        db: if opts.persistent { archive_db } else { None },
    }));

    let (cmd_tx, mut cmd_rx) = mpsc::channel::<StdinCmd>(32);
    let (rescan_tx, mut rescan_rx) = if has_room_private {
        let (tx, rx) = mpsc::channel::<Option<std::sync::mpsc::SyncSender<Result<(), String>>>>(4);
        (Some(tx), Some(rx))
    } else {
        (None, None)
    };
    let conn_state = Arc::new(Mutex::new(if has_room_private {
        "connecting"
    } else {
        "send-only"
    }));
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let cancel_flag = Arc::new(AtomicBool::new(false));
    let cancel_stdin = Arc::clone(&cancel_flag);
    let shutdown_stdin = shutdown_tx.clone();
    let stdin_is_tty = io::stdin().is_terminal();
    let stdout_is_tty = io::stdout().is_terminal();
    let stdout_cmd_allowed = stdin_is_tty || opts.allow_stdout_cmd;
    let has_sender = Arc::new(AtomicBool::new(sender_identity.is_some()));
    let has_sender_stdin = Arc::clone(&has_sender);

    // Enable full rustyline editing + Up/Down history + Tab completion + ExternalPrinter when BOTH stdin & stdout are interactive TTYs.
    let mut rusty_editor: Option<Editor<PlicaHelper, DefaultHistory>> =
        if stdin_is_tty && stdout_is_tty {
            let mut id_names: Vec<String> = Vec::new();
            if let Ok(ids) = cred_db.list_identities() {
                for rec in ids {
                    if rec.has_private {
                        let hex = rec.id.to_hex();
                        if let Some(alias) = opts.aliases.get(&hex) {
                            id_names.push(alias.to_string());
                        } else {
                            id_names.push(rec.id.short_hex());
                        }
                    }
                }
            }
            id_names.push("none".to_string());
            id_names.sort();
            id_names.dedup();
            Editor::<PlicaHelper, DefaultHistory>::new()
                .ok()
                .map(|mut ed| {
                    ed.set_helper(Some(PlicaHelper::new(id_names)));
                    ed
                })
        } else {
            None
        };
    let ext_printer: Option<Arc<Mutex<Box<dyn ExternalPrinter + Send>>>> = rusty_editor
        .as_mut()
        .and_then(|ed| ed.create_external_printer().ok())
        .map(|p| Arc::new(Mutex::new(Box::new(p) as Box<dyn ExternalPrinter + Send>)));
    let show_raw_prompt = rusty_editor.is_none() && stdin_is_tty && io::stderr().is_terminal();

    let initial_prompt_name = sender_identity
        .as_ref()
        .map(|i| {
            opts.aliases
                .get(&i.id().to_hex())
                .map(|a| a.to_string())
                .unwrap_or_else(|| i.id().short_hex())
        })
        .unwrap_or_else(|| "observer".to_string());
    let prompt_name = Arc::new(Mutex::new(initial_prompt_name));
    let prompt_name_stdin = Arc::clone(&prompt_name);
    let terminal_ui_lock = Arc::new(tokio::sync::Mutex::new(()));
    let terminal_ui_stdin = Arc::clone(&terminal_ui_lock);
    let ext_print_gen = Arc::new(AtomicU64::new(0));
    let ext_print_gen_stdin = Arc::clone(&ext_print_gen);
    let stderr_is_tty = io::stderr().is_terminal();
    let editor_cmd = opts.config.resolved_editor();
    let edit_tmp_dir = opts.edit_tmp_dir.clone();
    let shared_stdin = Arc::clone(&shared);
    let recent_stdin = Arc::clone(&recent);
    let aliases_stdin = opts.aliases.clone();
    let output_format_stdin = opts.output_format;
    let use_alias_stdin = opts.use_alias;
    let default_history_lines = opts.history_lines;
    let exit_state = SessionExitState::new();
    let exit_state_stdin = Arc::clone(&exit_state);
    let persistent_stdin = opts.persistent;

    print_prompt(show_raw_prompt, &prompt_name, false);

    // STDIN reader thread:
    // - On interactive TTY (`rustyline`): Up/Down history (including failed commands!), Left/Right editing, CJK backspace,
    //   ExternalPrinter so incoming messages render cleanly above the active prompt, and automatic cleanup of submitted
    //   prompt / transient multiline draft rows so sent messages are never duplicated on screen.
    // - On piped STDIN (`BufReader`): byte-accurate, never drops trailing empty lines (`\n\n`) as EOF.
    std::thread::spawn(move || {
        let stdin = io::stdin();
        let mut piped_reader = if rusty_editor.is_none() {
            Some(io::BufReader::new(stdin.lock()))
        } else {
            None
        };
        let mut multiline_marker: Option<MultilineMode> = None;
        let mut multiline_buf = String::new();
        let mut multiline_has_lines = false;
        let mut multiline_overflow = false;
        let mut multiline_echo_rows: usize = 0;
        let mut multiline_echo_gen: u64 = 0;
        let mut line_buf = Vec::new();

        loop {
            let line = if let Some(ref mut rl) = rusty_editor {
                let label = prompt_name_stdin.lock().unwrap().clone();
                let prompt = if multiline_marker.is_some() {
                    format!("{label} ... > ")
                } else {
                    format!("{label} > ")
                };
                let cols = rl
                    .dimensions()
                    .map(|(c, _)| usize::from(c))
                    .filter(|&c| c > 0)
                    .unwrap_or(80);
                match rl.readline(&prompt) {
                    Ok(s) => {
                        if !s.trim().is_empty() {
                            let _ = rl.add_history_entry(s.as_str());
                        }
                        let prompt_rows = terminal_rows_for_text(&format!("{prompt}{s}"), cols);
                        let is_multiline_finish = match multiline_marker.as_ref() {
                            Some(MultilineMode::Default) => {
                                matches!(
                                    s.trim(),
                                    "/end" | "/cancel" | "/c" | "/editor" | "/edit" | "/e"
                                )
                            }
                            // Custom marker (e.g. `/begin EOF` or even `/begin /end`): preserve ALL
                            // intermediate lines verbatim until exact match with `marker`!
                            Some(MultilineMode::Custom(marker)) => s == *marker,
                            None => false,
                        };
                        if multiline_marker.is_none() {
                            let _ui_guard = terminal_ui_stdin.blocking_lock();
                            erase_terminal_rows(prompt_rows);
                        } else if is_multiline_finish {
                            let _ui_guard = terminal_ui_stdin.blocking_lock();
                            let gen_now = ext_print_gen_stdin.load(Ordering::Acquire);
                            let total_rows = if gen_now == multiline_echo_gen {
                                multiline_echo_rows.saturating_add(prompt_rows)
                            } else {
                                prompt_rows
                            };
                            erase_terminal_rows(total_rows);
                            multiline_echo_rows = 0;
                        } else {
                            let gen_now = ext_print_gen_stdin.load(Ordering::Acquire);
                            if gen_now == multiline_echo_gen {
                                multiline_echo_rows =
                                    multiline_echo_rows.saturating_add(prompt_rows);
                            } else {
                                multiline_echo_rows = 0;
                            }
                        }
                        if s.len() > MAX_TEXT_BYTES + 64 {
                            eprintln!("error: input line exceeds {MAX_TEXT_BYTES}-byte limit");
                            if multiline_marker.is_some() {
                                multiline_overflow = true;
                            }
                            continue;
                        }
                        s
                    }
                    Err(ReadlineError::Interrupted) => {
                        if multiline_marker.is_some() {
                            multiline_marker = None;
                            multiline_buf.clear();
                            multiline_has_lines = false;
                            multiline_overflow = false;
                            {
                                let _ui_guard = terminal_ui_stdin.blocking_lock();
                                let gen_now = ext_print_gen_stdin.load(Ordering::Acquire);
                                if gen_now == multiline_echo_gen && multiline_echo_rows > 0 {
                                    erase_terminal_rows(multiline_echo_rows);
                                }
                                multiline_echo_rows = 0;
                            }
                            continue;
                        }
                        cancel_stdin.store(true, Ordering::Relaxed);
                        let _ = shutdown_stdin.send(true);
                        let _ = cmd_tx.blocking_send(StdinCmd::Quit);
                        break;
                    }
                    Err(ReadlineError::Eof) | Err(_) => {
                        cancel_stdin.store(true, Ordering::Relaxed);
                        let _ = shutdown_stdin.send(true);
                        let _ = cmd_tx.blocking_send(StdinCmd::Quit);
                        break;
                    }
                }
            } else {
                let reader = piped_reader.as_mut().unwrap();
                line_buf.clear();
                let mut exceeded = false;
                let mut read_any = false;
                let mut ended_with_lf = false;
                loop {
                    let avail = match reader.fill_buf() {
                        Ok([]) => break,
                        Ok(b) => b,
                        Err(e) => {
                            eprintln!("error: stdin read failed: {e}");
                            exit_state_stdin.record_piped(format!("stdin read error: {e}"));
                            let _ = cmd_tx.blocking_send(StdinCmd::Quit);
                            return;
                        }
                    };
                    read_any = true;
                    if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
                        let take = &avail[..pos];
                        if line_buf.len() + take.len() <= MAX_TEXT_BYTES + 64 {
                            line_buf.extend_from_slice(take);
                        } else {
                            exceeded = true;
                        }
                        reader.consume(pos + 1);
                        ended_with_lf = true;
                        break;
                    } else {
                        let n = avail.len();
                        if line_buf.len() + n <= MAX_TEXT_BYTES + 64 {
                            line_buf.extend_from_slice(avail);
                        } else {
                            exceeded = true;
                        }
                        reader.consume(n);
                    }
                }
                if !read_any {
                    break;
                }
                if exceeded {
                    let msg = format!("input line exceeds {MAX_TEXT_BYTES}-byte limit");
                    eprintln!("error: {msg}");
                    exit_state_stdin.record_piped(msg);
                    if !stdin_is_tty {
                        multiline_marker = None;
                        multiline_buf.clear();
                        break;
                    }
                    if multiline_marker.is_some() {
                        multiline_overflow = true;
                    }
                    continue;
                }
                // Strip CR ONLY when it was genuinely part of a CRLF (`\r\n`) line terminator;
                // preserve a trailing `\r` verbatim on an EOF-terminated final line without LF!
                if ended_with_lf && line_buf.last() == Some(&b'\r') {
                    line_buf.pop();
                }
                match String::from_utf8(line_buf.clone()) {
                    Ok(s) => s,
                    Err(_) => {
                        eprintln!("error: input line is not valid UTF-8");
                        exit_state_stdin.record_piped("input line is not valid UTF-8");
                        if !stdin_is_tty {
                            multiline_marker = None;
                            multiline_buf.clear();
                            break;
                        }
                        if multiline_marker.is_some() {
                            // Reject the ENTIRE multiline message rather than signing/sending truncated text!
                            multiline_overflow = true;
                            multiline_buf.clear();
                        }
                        continue;
                    }
                }
            };

            if let Some(ref mode) = multiline_marker {
                let is_end = match mode {
                    MultilineMode::Default => line.trim() == "/end",
                    MultilineMode::Custom(marker) => line == *marker,
                };
                if is_end {
                    multiline_marker = None;
                    multiline_has_lines = false;
                    if multiline_overflow {
                        eprintln!(
                            "error: multiline message exceeded {MAX_TEXT_BYTES}-byte limit or contained invalid UTF-8; entire message discarded"
                        );
                        exit_state_stdin.record_piped(
                            "multiline message exceeded size limit or contained invalid UTF-8",
                        );
                        multiline_buf.clear();
                        multiline_overflow = false;
                        if !stdin_is_tty {
                            break;
                        }
                        print_prompt(show_raw_prompt, &prompt_name_stdin, false);
                    } else {
                        let combined = std::mem::take(&mut multiline_buf);
                        if cmd_tx.blocking_send(StdinCmd::SendText(combined)).is_err() {
                            break;
                        }
                    }
                } else if *mode == MultilineMode::Default && matches!(line.trim(), "/cancel" | "/c")
                {
                    multiline_marker = None;
                    multiline_buf.clear();
                    multiline_has_lines = false;
                    multiline_overflow = false;
                    multiline_echo_rows = 0;
                    if rusty_editor.is_none() {
                        eprintln!("multiline message cancelled");
                    }
                    print_prompt(show_raw_prompt, &prompt_name_stdin, false);
                } else if *mode == MultilineMode::Default
                    && matches!(line.trim(), "/editor" | "/edit" | "/e")
                {
                    if !persistent_stdin {
                        let msg = "/editor is disabled in --memory mode to avoid writing plaintext to disk";
                        eprintln!("error: {msg}");
                        exit_state_stdin.record_piped(msg);
                        if !stdin_is_tty {
                            multiline_marker = None;
                            multiline_buf.clear();
                            break;
                        }
                        print_prompt(show_raw_prompt, &prompt_name_stdin, true);
                    } else if !stdout_cmd_allowed {
                        let msg = "/editor requires an interactive TTY (or --allow-stdout-cmd)";
                        eprintln!("error: {msg}");
                        exit_state_stdin.record_piped(msg);
                        if !stdin_is_tty {
                            multiline_marker = None;
                            multiline_buf.clear();
                            break;
                        }
                        print_prompt(show_raw_prompt, &prompt_name_stdin, true);
                    } else if !has_sender_stdin.load(Ordering::Acquire) {
                        let msg = "no active signing identity (read-only observer mode); use /identity <id|name|fp> first";
                        eprintln!("error: {msg}");
                        exit_state_stdin.record_piped(msg);
                        if !stdin_is_tty {
                            multiline_marker = None;
                            multiline_buf.clear();
                            break;
                        }
                        print_prompt(show_raw_prompt, &prompt_name_stdin, true);
                    } else {
                        let cols = terminal_width_from_editor(&mut rusty_editor);
                        let _ui_guard = terminal_ui_stdin.blocking_lock();
                        match edit_buffer_in_editor(
                            &editor_cmd,
                            &edit_tmp_dir,
                            &multiline_buf,
                            stdin_is_tty,
                        ) {
                            Ok(Some(edited)) => {
                                multiline_echo_gen = ext_print_gen_stdin.load(Ordering::Acquire);
                                let preview =
                                    preview_loaded_buffer(&edited, stdin_is_tty && stderr_is_tty);
                                multiline_echo_rows = if rusty_editor.is_some() && stderr_is_tty {
                                    terminal_rows_for_text(
                                        preview.strip_suffix('\n').unwrap_or(&preview),
                                        cols,
                                    )
                                } else {
                                    0
                                };
                                multiline_buf = edited;
                                multiline_has_lines = true;
                                multiline_overflow = false;
                                print_prompt(show_raw_prompt, &prompt_name_stdin, true);
                            }
                            Ok(None) => {
                                eprintln!(
                                    "editor buffer empty; keeping existing multiline buffer (type /cancel to discard)"
                                );
                                print_prompt(show_raw_prompt, &prompt_name_stdin, true);
                            }
                            Err(msg) => {
                                eprintln!("error: {msg}");
                                exit_state_stdin.record_piped(msg);
                                if !stdin_is_tty {
                                    multiline_marker = None;
                                    multiline_buf.clear();
                                    break;
                                }
                                print_prompt(show_raw_prompt, &prompt_name_stdin, true);
                            }
                        }
                    }
                } else {
                    if !multiline_overflow {
                        let added_len = if multiline_has_lines {
                            line.len() + 1
                        } else {
                            line.len()
                        };
                        if multiline_buf.len() + added_len > MAX_TEXT_BYTES {
                            if !stdin_is_tty {
                                eprintln!(
                                    "error: multiline message exceeded {MAX_TEXT_BYTES}-byte limit; entire message discarded"
                                );
                                exit_state_stdin
                                    .record_piped("multiline message exceeded size limit");
                                multiline_marker = None;
                                multiline_buf.clear();
                                break;
                            }
                            multiline_overflow = true;
                            multiline_buf.clear();
                        } else {
                            if multiline_has_lines {
                                multiline_buf.push('\n');
                            }
                            multiline_buf.push_str(&line);
                            multiline_has_lines = true;
                        }
                    }
                    print_prompt(show_raw_prompt, &prompt_name_stdin, true);
                }
                continue;
            }

            if let Some(rest) = line.strip_prefix("//") {
                let text = format!("/{rest}");
                if text.len() > MAX_TEXT_BYTES {
                    let msg = format!("input line exceeds {MAX_TEXT_BYTES}-byte limit");
                    eprintln!("error: {msg}");
                    exit_state_stdin.record_piped(msg);
                    if !stdin_is_tty {
                        break;
                    }
                    print_prompt(show_raw_prompt, &prompt_name_stdin, false);
                    continue;
                }
                if cmd_tx.blocking_send(StdinCmd::SendText(text)).is_err() {
                    break;
                }
                continue;
            }

            if !line.contains('\n') && line.starts_with('/') {
                let mut parts = line.split_whitespace();
                match parts.next() {
                    Some("/quit") | Some("/q") => {
                        if stdin_is_tty {
                            cancel_stdin.store(true, Ordering::Relaxed);
                            let _ = shutdown_stdin.send(true);
                        }
                        let _ = cmd_tx.blocking_send(StdinCmd::Quit);
                        break;
                    }
                    Some("/status") | Some("/s") => {
                        let _ = cmd_tx.blocking_send(StdinCmd::Status);
                    }
                    Some("/rescan") | Some("/r") => {
                        if !stdin_is_tty {
                            let (tx, rx) = std::sync::mpsc::sync_channel(1);
                            if cmd_tx.blocking_send(StdinCmd::Rescan(Some(tx))).is_err() {
                                break;
                            }
                            match rx.recv() {
                                Ok(Ok(())) => {}
                                Ok(Err(e)) => {
                                    exit_state_stdin.record_piped(e);
                                    break;
                                }
                                Err(_) => {
                                    exit_state_stdin.record_piped("rescan channel closed");
                                    break;
                                }
                            }
                        } else {
                            let _ = cmd_tx.blocking_send(StdinCmd::Rescan(None));
                        }
                    }
                    Some("/ttl") | Some("/t") => {
                        if let (Some(arg), None) = (parts.next(), parts.next()) {
                            match parse_duration_secs(arg) {
                                Ok(secs) => {
                                    let _ = cmd_tx.blocking_send(StdinCmd::SetTtl(secs));
                                }
                                Err(e) => {
                                    eprintln!("error: {e}");
                                    exit_state_stdin.record_piped(format!("invalid /ttl: {e}"));
                                    if !stdin_is_tty {
                                        break;
                                    }
                                    print_prompt(show_raw_prompt, &prompt_name_stdin, false);
                                }
                            }
                        } else {
                            eprintln!("usage: /ttl <duration>");
                            exit_state_stdin.record_piped("usage: /ttl <duration>");
                            if !stdin_is_tty {
                                break;
                            }
                            print_prompt(show_raw_prompt, &prompt_name_stdin, false);
                        }
                    }
                    Some(id_cmd @ ("/identity" | "/id")) => {
                        let arg = line.trim_start().strip_prefix(id_cmd).unwrap_or("").trim();
                        if !arg.is_empty() {
                            // Wait synchronously for the main loop to apply the identity switch
                            // before processing subsequent STDIN lines (eliminates race with
                            // immediately following `/stdout` or `/editor` commands, AND aborts
                            // piped scripts immediately on failure so nothing is sent under the old identity!).
                            let (ack_tx, ack_rx) = std::sync::mpsc::sync_channel(1);
                            if cmd_tx
                                .blocking_send(StdinCmd::SetIdentity(arg.to_string(), ack_tx))
                                .is_err()
                            {
                                break;
                            }
                            match ack_rx.recv() {
                                Ok(Ok(())) => {}
                                Ok(Err(_)) | Err(_) => {
                                    if !stdin_is_tty {
                                        break;
                                    }
                                }
                            }
                        } else {
                            eprintln!("usage: /identity <id|name|fp|none>");
                            exit_state_stdin.record_piped("usage: /identity <id|name|fp|none>");
                            if !stdin_is_tty {
                                break;
                            }
                            print_prompt(show_raw_prompt, &prompt_name_stdin, false);
                        }
                    }
                    Some("/begin") | Some("/b") => {
                        let first_arg = parts.next();
                        if parts.next().is_some() {
                            eprintln!("usage: /begin [marker]");
                            exit_state_stdin.record_piped("usage: /begin [marker]");
                            if !stdin_is_tty {
                                break;
                            }
                            print_prompt(show_raw_prompt, &prompt_name_stdin, false);
                            continue;
                        }
                        let cols = terminal_width_from_editor(&mut rusty_editor);
                        let (mode, hint) = match first_arg {
                            None => (
                                MultilineMode::Default,
                                "entering multiline mode; end with '/end' on its own line, '/e' to edit, or '/cancel' (/c) to discard".to_string(),
                            ),
                            Some(marker) => (
                                MultilineMode::Custom(marker.to_string()),
                                format!(
                                    "entering verbatim multiline mode; all lines preserved until exact '{marker}' (Ctrl-C to cancel)"
                                ),
                            ),
                        };
                        {
                            let _ui_guard = terminal_ui_stdin.blocking_lock();
                            multiline_echo_gen = ext_print_gen_stdin.load(Ordering::Acquire);
                            eprintln!("{hint}");
                            multiline_echo_rows = if rusty_editor.is_some() && stderr_is_tty {
                                terminal_rows_for_text(&hint, cols)
                            } else {
                                0
                            };
                        }
                        multiline_marker = Some(mode);
                        multiline_buf.clear();
                        multiline_has_lines = false;
                        multiline_overflow = false;
                        print_prompt(show_raw_prompt, &prompt_name_stdin, true);
                    }
                    Some("/cancel") | Some("/c") => {
                        eprintln!("not in multiline mode");
                        print_prompt(show_raw_prompt, &prompt_name_stdin, false);
                    }
                    Some(cmd_tok @ ("/stdout" | "/stdout!" | "/o" | "/o!")) => {
                        if !stdout_cmd_allowed {
                            let msg = "/stdout is disabled on non-interactive piped STDIN (pass --allow-stdout-cmd to opt in)";
                            eprintln!("error: {msg}");
                            exit_state_stdin.record_piped(msg);
                            if !stdin_is_tty {
                                break;
                            }
                            print_prompt(show_raw_prompt, &prompt_name_stdin, false);
                        } else if !has_sender_stdin.load(Ordering::Acquire) {
                            let msg = "no active signing identity (read-only observer mode); refusing to execute /stdout — use /identity <id|name|fp> first";
                            eprintln!("error: {msg}");
                            exit_state_stdin.record_piped(msg);
                            if !stdin_is_tty {
                                break;
                            }
                            print_prompt(show_raw_prompt, &prompt_name_stdin, false);
                        } else {
                            let immediate = cmd_tok.ends_with('!');
                            let cmd_str =
                                line.trim_start().strip_prefix(cmd_tok).unwrap_or("").trim();
                            if cmd_str.is_empty() {
                                eprintln!("usage: /stdout[!] <shell-command>");
                                exit_state_stdin.record_piped("usage: /stdout[!] <shell-command>");
                                if !stdin_is_tty {
                                    break;
                                }
                                print_prompt(show_raw_prompt, &prompt_name_stdin, false);
                            } else {
                                match capture_command_stdout(cmd_str) {
                                    Ok(Some(captured)) => {
                                        if immediate {
                                            eprintln!(
                                                "captured {} bytes from command; sending...",
                                                captured.len()
                                            );
                                            if cmd_tx
                                                .blocking_send(StdinCmd::SendText(captured))
                                                .is_err()
                                            {
                                                break;
                                            }
                                        } else {
                                            let cols =
                                                terminal_width_from_editor(&mut rusty_editor);
                                            let _ui_guard = terminal_ui_stdin.blocking_lock();
                                            multiline_echo_gen =
                                                ext_print_gen_stdin.load(Ordering::Acquire);
                                            let preview = preview_loaded_buffer(
                                                &captured,
                                                stdin_is_tty && stderr_is_tty,
                                            );
                                            multiline_echo_rows = if rusty_editor.is_some()
                                                && stderr_is_tty
                                            {
                                                terminal_rows_for_text(
                                                    preview.strip_suffix('\n').unwrap_or(&preview),
                                                    cols,
                                                )
                                            } else {
                                                0
                                            };
                                            multiline_marker = Some(MultilineMode::Default);
                                            multiline_buf = captured;
                                            multiline_has_lines = true;
                                            multiline_overflow = false;
                                            print_prompt(show_raw_prompt, &prompt_name_stdin, true);
                                        }
                                    }
                                    Ok(None) => {
                                        eprintln!("command exited cleanly with no output");
                                        print_prompt(show_raw_prompt, &prompt_name_stdin, false);
                                    }
                                    Err(msg) => {
                                        eprintln!("error: {msg}");
                                        exit_state_stdin.record_piped(msg);
                                        if !stdin_is_tty {
                                            break;
                                        }
                                        print_prompt(show_raw_prompt, &prompt_name_stdin, false);
                                    }
                                }
                            }
                        }
                    }
                    Some("/editor") | Some("/edit") | Some("/e") => {
                        if !persistent_stdin {
                            let msg = "/editor is disabled in --memory mode to avoid writing plaintext to disk";
                            eprintln!("error: {msg}");
                            exit_state_stdin.record_piped(msg);
                            if !stdin_is_tty {
                                break;
                            }
                            print_prompt(show_raw_prompt, &prompt_name_stdin, false);
                        } else if !stdout_cmd_allowed {
                            let msg = "/editor requires an interactive TTY (or --allow-stdout-cmd)";
                            eprintln!("error: {msg}");
                            exit_state_stdin.record_piped(msg);
                            if !stdin_is_tty {
                                break;
                            }
                            print_prompt(show_raw_prompt, &prompt_name_stdin, false);
                        } else if !has_sender_stdin.load(Ordering::Acquire) {
                            let msg = "no active signing identity (read-only observer mode); use /identity <id|name|fp> first";
                            eprintln!("error: {msg}");
                            exit_state_stdin.record_piped(msg);
                            if !stdin_is_tty {
                                break;
                            }
                            print_prompt(show_raw_prompt, &prompt_name_stdin, false);
                        } else {
                            let cols = terminal_width_from_editor(&mut rusty_editor);
                            let _ui_guard = terminal_ui_stdin.blocking_lock();
                            match edit_buffer_in_editor(
                                &editor_cmd,
                                &edit_tmp_dir,
                                "",
                                stdin_is_tty,
                            ) {
                                Ok(Some(edited)) => {
                                    multiline_echo_gen =
                                        ext_print_gen_stdin.load(Ordering::Acquire);
                                    let preview = preview_loaded_buffer(
                                        &edited,
                                        stdin_is_tty && stderr_is_tty,
                                    );
                                    multiline_echo_rows = if rusty_editor.is_some() && stderr_is_tty
                                    {
                                        terminal_rows_for_text(
                                            preview.strip_suffix('\n').unwrap_or(&preview),
                                            cols,
                                        )
                                    } else {
                                        0
                                    };
                                    multiline_marker = Some(MultilineMode::Default);
                                    multiline_buf = edited;
                                    multiline_has_lines = true;
                                    multiline_overflow = false;
                                    print_prompt(show_raw_prompt, &prompt_name_stdin, true);
                                }
                                Ok(None) => {
                                    eprintln!("editor buffer empty; nothing to send");
                                    print_prompt(show_raw_prompt, &prompt_name_stdin, false);
                                }
                                Err(msg) => {
                                    eprintln!("error: {msg}");
                                    exit_state_stdin.record_piped(msg);
                                    if !stdin_is_tty {
                                        break;
                                    }
                                    print_prompt(show_raw_prompt, &prompt_name_stdin, false);
                                }
                            }
                        }
                    }
                    Some("/info") | Some("/i") => {
                        if !stdin_is_tty {
                            let (tx, rx) = std::sync::mpsc::sync_channel(1);
                            if cmd_tx.blocking_send(StdinCmd::SyncBarrier(tx)).is_err()
                                || rx.recv().is_err()
                            {
                                break;
                            }
                        }
                        let selector = parts.next();
                        let res =
                            recent_stdin
                                .lock()
                                .unwrap()
                                .resolve(selector, &shared_stdin, &room_id);
                        match res {
                            Ok(msg) => {
                                eprint!("{}", format_info_block(&msg, &aliases_stdin));
                            }
                            Err(e) => {
                                eprintln!("error: {e}");
                                exit_state_stdin.record_piped(e);
                                if !stdin_is_tty {
                                    break;
                                }
                            }
                        }
                        print_prompt(show_raw_prompt, &prompt_name_stdin, false);
                    }
                    Some("/quote") | Some("/qt") => {
                        if !stdin_is_tty {
                            let (tx, rx) = std::sync::mpsc::sync_channel(1);
                            if cmd_tx.blocking_send(StdinCmd::SyncBarrier(tx)).is_err()
                                || rx.recv().is_err()
                            {
                                break;
                            }
                        }
                        let selector = parts.next();
                        let res =
                            recent_stdin
                                .lock()
                                .unwrap()
                                .resolve(selector, &shared_stdin, &room_id);
                        match res {
                            Ok(msg) => {
                                let quoted = format_quote_block(&msg);
                                if quoted.len() > MAX_TEXT_BYTES {
                                    let err = format!(
                                        "quoted message exceeds {MAX_TEXT_BYTES}-byte limit"
                                    );
                                    eprintln!("error: {err}");
                                    exit_state_stdin.record_piped(err);
                                    if !stdin_is_tty {
                                        break;
                                    }
                                    print_prompt(show_raw_prompt, &prompt_name_stdin, false);
                                } else {
                                    let cols = terminal_width_from_editor(&mut rusty_editor);
                                    let _ui_guard = terminal_ui_stdin.blocking_lock();
                                    multiline_echo_gen =
                                        ext_print_gen_stdin.load(Ordering::Acquire);
                                    let preview = preview_loaded_buffer(
                                        &quoted,
                                        stdin_is_tty && stderr_is_tty,
                                    );
                                    multiline_echo_rows = if rusty_editor.is_some() && stderr_is_tty
                                    {
                                        terminal_rows_for_text(
                                            preview.strip_suffix('\n').unwrap_or(&preview),
                                            cols,
                                        )
                                    } else {
                                        0
                                    };
                                    multiline_marker = Some(MultilineMode::Default);
                                    multiline_buf = quoted;
                                    multiline_has_lines = true;
                                    multiline_overflow = false;
                                    print_prompt(show_raw_prompt, &prompt_name_stdin, true);
                                }
                            }
                            Err(e) => {
                                eprintln!("error: {e}");
                                exit_state_stdin.record_piped(e);
                                if !stdin_is_tty {
                                    break;
                                }
                                print_prompt(show_raw_prompt, &prompt_name_stdin, false);
                            }
                        }
                    }
                    Some("/history") | Some("/h") => {
                        if !stdin_is_tty {
                            let (tx, rx) = std::sync::mpsc::sync_channel(1);
                            if cmd_tx.blocking_send(StdinCmd::SyncBarrier(tx)).is_err()
                                || rx.recv().is_err()
                            {
                                break;
                            }
                        }
                        let requested = match parts.next() {
                            None => Ok(if default_history_lines > 0 {
                                default_history_lines
                            } else {
                                5
                            }),
                            Some(raw) => match raw.parse::<usize>() {
                                Ok(0) => Err("history count must be >= 1".to_string()),
                                Ok(n) if n > MAX_HISTORY_DISPLAY => Err(format!(
                                    "history count exceeds maximum ({MAX_HISTORY_DISPLAY})"
                                )),
                                Ok(n) => Ok(n),
                                Err(_) => {
                                    Err(format!("invalid history count '{raw}': expected integer"))
                                }
                            },
                        };
                        match requested {
                            Err(msg) => {
                                eprintln!("error: {msg}");
                                exit_state_stdin.record_piped(msg);
                                if !stdin_is_tty {
                                    break;
                                }
                            }
                            Ok(count) => {
                                let _ui_guard = terminal_ui_stdin.blocking_lock();
                                let mut out = io::stdout().lock();
                                match stream_recent_history(
                                    history_home.as_deref(),
                                    &recent_stdin,
                                    &room_id,
                                    count,
                                    &aliases_stdin,
                                    use_alias_stdin,
                                    output_format_stdin,
                                    &mut out,
                                ) {
                                    Ok(0) => {
                                        eprintln!("no history available in this room");
                                    }
                                    Ok(_) => {}
                                    Err(HistoryStreamError::Stdout(e)) => {
                                        let err = format!("failed writing history to stdout: {e}");
                                        eprintln!("error: {err}");
                                        exit_state_stdin.record_fatal(err);
                                        cancel_stdin.store(true, Ordering::Relaxed);
                                        let _ = shutdown_stdin.send(true);
                                        let _ = cmd_tx.blocking_send(StdinCmd::Quit);
                                        break;
                                    }
                                    Err(HistoryStreamError::Lookup(msg)) => {
                                        eprintln!("error: {msg}");
                                        exit_state_stdin.record_piped(msg);
                                        if !stdin_is_tty {
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                        print_prompt(show_raw_prompt, &prompt_name_stdin, false);
                    }
                    Some("/clear") | Some("/cls") => {
                        let requested = match parts.next() {
                            None => Ok(0usize),
                            Some(raw) => match raw.parse::<usize>() {
                                Ok(n) if n > MAX_HISTORY_DISPLAY => Err(format!(
                                    "history count exceeds maximum ({MAX_HISTORY_DISPLAY})"
                                )),
                                Ok(n) => Ok(n),
                                Err(_) => {
                                    Err(format!("invalid history count '{raw}': expected integer"))
                                }
                            },
                        };
                        match requested {
                            Err(msg) => {
                                eprintln!("error: {msg}");
                                exit_state_stdin.record_piped(msg);
                                if !stdin_is_tty {
                                    break;
                                }
                            }
                            Ok(count) => {
                                // ALWAYS wait on SyncBarrier BEFORE acquiring `terminal_ui_stdin`
                                // so the main loop can acquire `terminal_ui` to echo prior sent
                                // messages without ABBA deadlock!
                                if count > 0 && !stdin_is_tty {
                                    let (tx, rx) = std::sync::mpsc::sync_channel(1);
                                    if cmd_tx.blocking_send(StdinCmd::SyncBarrier(tx)).is_err()
                                        || rx.recv().is_err()
                                    {
                                        break;
                                    }
                                }
                                let _ui_guard = terminal_ui_stdin.blocking_lock();
                                if let Some(ref mut rl) = rusty_editor {
                                    let _ = rl.clear_screen();
                                } else if stdout_is_tty || io::stderr().is_terminal() {
                                    let mut err = io::stderr().lock();
                                    let _ = err.write_all(b"\x1b[H\x1b[2J");
                                    let _ = err.flush();
                                }
                                if count > 0 {
                                    let mut out = io::stdout().lock();
                                    match stream_recent_history(
                                        history_home.as_deref(),
                                        &recent_stdin,
                                        &room_id,
                                        count,
                                        &aliases_stdin,
                                        use_alias_stdin,
                                        output_format_stdin,
                                        &mut out,
                                    ) {
                                        Ok(_) => {}
                                        Err(HistoryStreamError::Stdout(e)) => {
                                            let err =
                                                format!("failed writing history to stdout: {e}");
                                            eprintln!("error: {err}");
                                            exit_state_stdin.record_fatal(err);
                                            cancel_stdin.store(true, Ordering::Relaxed);
                                            let _ = shutdown_stdin.send(true);
                                            let _ = cmd_tx.blocking_send(StdinCmd::Quit);
                                            break;
                                        }
                                        Err(HistoryStreamError::Lookup(msg)) => {
                                            eprintln!("error: {msg}");
                                            exit_state_stdin.record_piped(msg);
                                            if !stdin_is_tty {
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        print_prompt(show_raw_prompt, &prompt_name_stdin, false);
                    }
                    Some("/help") | Some("/?") => {
                        let width = terminal_width_from_editor(&mut rusty_editor);
                        eprint!("{}", format_help_for_width(width));
                        print_prompt(show_raw_prompt, &prompt_name_stdin, false);
                    }
                    Some(unknown) => {
                        let err = format!("unknown command: {unknown} (type /help for commands)");
                        eprintln!("{err}");
                        exit_state_stdin.record_piped(err);
                        if !stdin_is_tty {
                            break;
                        }
                        print_prompt(show_raw_prompt, &prompt_name_stdin, false);
                    }
                    None => {}
                }
                continue;
            }

            // Validate exact UTF-8 byte length BEFORE enqueuing SendText so lines between
            // 16,385 and 16,448 bytes immediately halt piped input instead of letting later lines send!
            if line.len() > MAX_TEXT_BYTES {
                let msg = format!("input line exceeds {MAX_TEXT_BYTES}-byte limit");
                eprintln!("error: {msg}");
                exit_state_stdin.record_piped(msg);
                if !stdin_is_tty {
                    break;
                }
                print_prompt(show_raw_prompt, &prompt_name_stdin, false);
                continue;
            }

            // On interactive TTY, pressing Enter on an empty/blank line must NOT send a message.
            if stdin_is_tty && line.trim().is_empty() {
                print_prompt(show_raw_prompt, &prompt_name_stdin, false);
                continue;
            }

            if cmd_tx.blocking_send(StdinCmd::SendText(line)).is_err() {
                break;
            }
        }
        if let Some(ref mode) = multiline_marker {
            let marker = mode.display_marker();
            eprintln!(
                "error: reached EOF before closing multiline marker '{marker}'; draft discarded"
            );
            exit_state_stdin.record_piped(format!("unclosed multiline block (missing '{marker}')"));
        }
        let _ = cmd_tx.blocking_send(StdinCmd::Quit);
    });

    // Spawn receive task if we have the Room private key
    let recv_handle = if let Some(room_priv) = opts.room_private.clone() {
        let shared_rx = Arc::clone(&shared);
        let relay = opts.relay_endpoint.clone();
        let pin = opts.pin;
        let aliases = opts.aliases.clone();
        let use_alias = opts.use_alias;
        let cfg = opts.config.clone();
        let mut sd_rx = shutdown_rx.clone();
        let recv_sd_tx = shutdown_tx.clone();
        let recv_cancel = Arc::clone(&cancel_flag);
        let mut rescan_rx = rescan_rx.take().unwrap();
        let terminal_ui_rx = Arc::clone(&terminal_ui_lock);
        let recent_rx = Arc::clone(&recent);
        let output_format_rx = opts.output_format;
        let ext_printer_rx = ext_printer.clone();
        let ext_print_gen_rx = Arc::clone(&ext_print_gen);
        let exit_state_rx = Arc::clone(&exit_state);
        let conn_state_rx = Arc::clone(&conn_state);
        let verbose_rx = opts.verbose;
        let stderr_is_tty_rx = stderr_is_tty;

        Some(tokio::spawn(async move {
            let mut backoff_secs = cfg.poll_min_secs.max(1);
            let mut conn: Option<RelayConnection> = None;
            let mut phase = RecvPhase::initial_catchup();
            let mut consecutive_transient_disconnects: u32 = 0;
            let mut warned_limits = false;

            loop {
                if *sd_rx.borrow() || recv_cancel.load(Ordering::Relaxed) {
                    *conn_state_rx.lock().unwrap() = "disconnected";
                    break;
                }

                while let Ok(ack) = rescan_rx.try_recv() {
                    let r = reset_receive_cursor(&shared_rx, &room_id, &relay, &mut phase);
                    if let Some(tx) = ack {
                        let _ = tx.send(r);
                    }
                }

                if conn.is_none() {
                    *conn_state_rx.lock().unwrap() = "connecting";
                    let connect_fut = RelayConnection::connect(&relay, pin, cfg.max_pow_attempts);
                    let connect_res = tokio::select! {
                        r = connect_fut => r,
                        _ = sd_rx.changed() => {
                            *conn_state_rx.lock().unwrap() = "disconnected";
                            break;
                        }
                    };
                    match connect_res {
                        Ok(mut c) => {
                            let limits_res = tokio::select! {
                                r = c.server_limits() => r,
                                _ = sd_rx.changed() => {
                                    *conn_state_rx.lock().unwrap() = "disconnected";
                                    break;
                                }
                            };
                            match limits_res {
                                Ok(lim) => {
                                    if !warned_limits
                                        && ((lim.max_record_len as usize) < MAX_ENVELOPE_LEN
                                            || (lim.max_read_budget as usize)
                                                < MAX_RELAY_RECORD_BYTES)
                                    {
                                        warned_limits = true;
                                        let msg = format!(
                                            "warning: relay limits (max_record_len={}, max_read_budget={}) are below full plica V1 baseline ({}/{}); large messages may be rejected",
                                            lim.max_record_len,
                                            lim.max_read_budget,
                                            MAX_ENVELOPE_LEN,
                                            MAX_RELAY_RECORD_BYTES
                                        );
                                        emit_recv_diag(
                                            &terminal_ui_rx,
                                            &ext_printer_rx,
                                            &ext_print_gen_rx,
                                            stderr_is_tty_rx,
                                            &msg,
                                        )
                                        .await;
                                    }
                                    conn = Some(c);
                                    *conn_state_rx.lock().unwrap() = "connected";
                                    // Do NOT reset backoff_secs until a protocol step actually succeeds!
                                    phase = RecvPhase::initial_catchup();
                                }
                                Err(e) => {
                                    if *sd_rx.borrow() || recv_cancel.load(Ordering::Relaxed) {
                                        break;
                                    }
                                    emit_recv_diag(
                                        &terminal_ui_rx,
                                        &ext_printer_rx,
                                        &ext_print_gen_rx,
                                        stderr_is_tty_rx,
                                        &format!("receive initial PARAMS error: {e}"),
                                    )
                                    .await;
                                    if RelayConnection::is_permanent_error(&e) {
                                        let msg = format!(
                                            "receive loop terminated after permanent relay protocol rejection during initial PARAMS: {e}"
                                        );
                                        emit_recv_diag(
                                            &terminal_ui_rx,
                                            &ext_printer_rx,
                                            &ext_print_gen_rx,
                                            stderr_is_tty_rx,
                                            &msg,
                                        )
                                        .await;
                                        exit_state_rx.record_fatal(msg);
                                        recv_cancel.store(true, Ordering::Relaxed);
                                        let _ = recv_sd_tx.send(true);
                                        break;
                                    }
                                    // Drop potentially poisoned connection rather than storing it and
                                    // masking the original error as `ConnectionInvalidated`.
                                    drop(c);
                                    let jitter_ms = (current_unix_us() % 500) + 1;
                                    tokio::select! {
                                        _ = tokio::time::sleep(Duration::from_secs(backoff_secs) + Duration::from_millis(jitter_ms)) => {}
                                        _ = sd_rx.changed() => break,
                                    }
                                    backoff_secs = backoff_secs
                                        .saturating_mul(2)
                                        .min(cfg.poll_max_secs.max(2));
                                    continue;
                                }
                            }
                        }
                        Err(e) => {
                            if *sd_rx.borrow() || recv_cancel.load(Ordering::Relaxed) {
                                break;
                            }
                            if RelayConnection::is_permanent_error(&e) {
                                let msg = format!(
                                    "receive loop terminated after permanent relay handshake/configuration error: {e}"
                                );
                                emit_recv_diag(
                                    &terminal_ui_rx,
                                    &ext_printer_rx,
                                    &ext_print_gen_rx,
                                    stderr_is_tty_rx,
                                    &msg,
                                )
                                .await;
                                exit_state_rx.record_fatal(msg);
                                recv_cancel.store(true, Ordering::Relaxed);
                                let _ = recv_sd_tx.send(true);
                                break;
                            }
                            let jitter_ms = (current_unix_us() % 500) + 1;
                            emit_recv_diag(
                                &terminal_ui_rx,
                                &ext_printer_rx,
                                &ext_print_gen_rx,
                                stderr_is_tty_rx,
                                &format!("relay connect error: {e}; retrying in {backoff_secs}s"),
                            )
                            .await;
                            tokio::select! {
                                _ = tokio::time::sleep(Duration::from_secs(backoff_secs) + Duration::from_millis(jitter_ms)) => {}
                                _ = sd_rx.changed() => break,
                            }
                            backoff_secs =
                                backoff_secs.saturating_mul(2).min(cfg.poll_max_secs.max(2));
                            continue;
                        }
                    }
                }

                let c = conn.as_mut().unwrap();
                let mut stdout_buf = Vec::new();
                // Per-step cancellation flag so `/rescan` or shutdown immediately aborts blocking PoW!
                let step_cancel = Arc::new(AtomicBool::new(false));
                let step_fut = run_receive_step_with_format(
                    c,
                    &room_priv,
                    &relay,
                    &shared_rx,
                    &aliases,
                    use_alias,
                    &cfg,
                    &mut phase,
                    &mut stdout_buf,
                    Some(Arc::clone(&step_cancel)),
                    output_format_rx,
                    Some(&recent_rx),
                );

                tokio::select! {
                    res = step_fut => {
                        if !stdout_buf.is_empty() {
                            let _ui_guard = terminal_ui_rx.lock().await;
                            let write_res = emit_terminal_bytes(
                                &ext_printer_rx,
                                &ext_print_gen_rx,
                                &stdout_buf,
                            );
                            if let Err(io_err) = write_res {
                                let msg = if io_err.kind() == io::ErrorKind::BrokenPipe {
                                    "stdout pipe closed (BrokenPipe); stopping receive session"
                                        .to_string()
                                } else {
                                    format!(
                                        "stdout write error ({io_err}); stopping receive session"
                                    )
                                };
                                eprintln!("{msg}");
                                exit_state_rx.record_fatal(msg);
                                recv_cancel.store(true, Ordering::Relaxed);
                                let _ = recv_sd_tx.send(true);
                                break;
                            }
                        }
                        match res {
                            Ok(outcome) => {
                                consecutive_transient_disconnects = 0;
                                exit_state_rx
                                    .clear_unresolved_persist_if_committed(outcome.committed_cursor);
                                if outcome.should_backoff
                                    || matches!(
                                        phase,
                                        RecvPhase::ProbeIdle { .. }
                                            | RecvPhase::BlockedOnPrice { .. }
                                    )
                                {
                                    let jitter_ms = (current_unix_us() % 500) + 1;
                                    *conn_state_rx.lock().unwrap() = match phase {
                                        RecvPhase::BlockedOnPrice { .. } => "blocked-on-price",
                                        RecvPhase::ProbeIdle { .. } => "polling",
                                        _ => "connected",
                                    };
                                    tokio::select! {
                                        _ = tokio::time::sleep(Duration::from_secs(backoff_secs) + Duration::from_millis(jitter_ms)) => {}
                                        Some(ack) = rescan_rx.recv() => {
                                            let r = reset_receive_cursor(&shared_rx, &room_id, &relay, &mut phase);
                                            if let Some(tx) = ack {
                                                let _ = tx.send(r);
                                            }
                                        }
                                        _ = sd_rx.changed() => {
                                            *conn_state_rx.lock().unwrap() = "disconnected";
                                            break;
                                        }
                                    }
                                    backoff_secs = backoff_secs.saturating_mul(2).min(cfg.poll_max_secs.max(2));
                                } else {
                                    *conn_state_rx.lock().unwrap() = match phase {
                                        RecvPhase::WaitIdle => "waiting",
                                        RecvPhase::ProbeIdle { .. } => "polling",
                                        RecvPhase::BlockedOnPrice { .. } => "blocked-on-price",
                                        RecvPhase::CatchUp { .. } => "connected",
                                    };
                                    // Reset backoff only after a healthy non-backoff step succeeds
                                    backoff_secs = cfg.poll_min_secs.max(1);
                                }
                            }
                            Err(e) => {
                                if *sd_rx.borrow() || recv_cancel.load(Ordering::Relaxed) {
                                    *conn_state_rx.lock().unwrap() = "disconnected";
                                    break;
                                }
                                let is_permanent_relay = e
                                    .downcast_ref::<RelayClientError>()
                                    .is_some_and(RelayConnection::is_permanent_error);
                                let state_err = e.downcast_ref::<StateError>();
                                let is_fatal_state = state_err.is_some_and(|se| !is_transient_sqlite_busy(se));
                                let is_transient_state = state_err.is_some_and(is_transient_sqlite_busy);
                                let is_idle_drop = !is_permanent_relay
                                    && !is_fatal_state
                                    && !is_transient_state
                                    && is_transient_idle_disconnect(e.as_ref());
                                if is_idle_drop {
                                    consecutive_transient_disconnects =
                                        consecutive_transient_disconnects.saturating_add(1);
                                } else {
                                    consecutive_transient_disconnects = 0;
                                }

                                if !is_idle_drop || verbose_rx || consecutive_transient_disconnects >= 2 {
                                    emit_recv_diag(
                                        &terminal_ui_rx,
                                        &ext_printer_rx,
                                        &ext_print_gen_rx,
                                        stderr_is_tty_rx,
                                        &format!("receive error: {e}"),
                                    )
                                    .await;
                                }
                                if is_permanent_relay || is_fatal_state {
                                    let msg = if is_fatal_state {
                                        format!("receive loop terminated after unrecoverable local persistence error: {e}")
                                    } else {
                                        format!(
                                            "receive loop terminated after permanent relay protocol rejection: {e}"
                                        )
                                    };
                                    emit_recv_diag(
                                        &terminal_ui_rx,
                                        &ext_printer_rx,
                                        &ext_print_gen_rx,
                                        stderr_is_tty_rx,
                                        &msg,
                                    )
                                    .await;
                                    exit_state_rx.record_fatal(msg);
                                    recv_cancel.store(true, Ordering::Relaxed);
                                    *conn_state_rx.lock().unwrap() = "disconnected";
                                    let _ = recv_sd_tx.send(true);
                                    break;
                                }
                                if is_transient_state {
                                    let failed_cur = shared_rx.lock().unwrap().cursor;
                                    exit_state_rx.set_unresolved_persist(
                                        failed_cur,
                                        format!(
                                            "unresolved local persistence error in receive loop at cursor={failed_cur}: {e}"
                                        ),
                                    );
                                }
                                // Keep the TLS connection alive if it is still synchronized (e.g. clean ERR_BUSY)!
                                if is_idle_drop
                                    || conn.as_ref().map(|c| c.is_invalidated()).unwrap_or(true)
                                {
                                    conn = None;
                                    *conn_state_rx.lock().unwrap() = "reconnecting";
                                }
                                let jitter_ms = (current_unix_us() % 500) + 1;
                                let sleep_dur = if is_idle_drop && consecutive_transient_disconnects == 1 {
                                    // Routine NAT/proxy idle EOF/reset: reconnect transparently after tiny jitter.
                                    Duration::from_millis(200 + jitter_ms)
                                } else {
                                    Duration::from_secs(backoff_secs)
                                        + Duration::from_millis(jitter_ms)
                                };
                                tokio::select! {
                                    _ = tokio::time::sleep(sleep_dur) => {}
                                    _ = sd_rx.changed() => {
                                        *conn_state_rx.lock().unwrap() = "disconnected";
                                        break;
                                    }
                                }
                                if !(is_idle_drop && consecutive_transient_disconnects == 1) {
                                    backoff_secs =
                                        backoff_secs.saturating_mul(2).min(cfg.poll_max_secs.max(2));
                                }
                            }
                        }
                    }
                    Some(ack) = rescan_rx.recv() => {
                        // Immediately cancel any in-flight blocking PoW, drop WAIT connection, and rescan from 0
                        step_cancel.store(true, Ordering::Relaxed);
                        conn = None;
                        let r = reset_receive_cursor(&shared_rx, &room_id, &relay, &mut phase);
                        if let Some(tx) = ack {
                            let _ = tx.send(r);
                        }
                    }
                    _ = sd_rx.changed() => {
                        step_cancel.store(true, Ordering::Relaxed);
                        *conn_state_rx.lock().unwrap() = "disconnected";
                        break;
                    }
                }
            }
        }))
    } else {
        None
    };

    // Main command/send loop (uses a separate TLS connection for sending)
    let mut recv_handle = recv_handle;
    let mut send_conn: Option<RelayConnection> = None;
    let mut send_sd_rx = shutdown_rx.clone();
    loop {
        let cmd = tokio::select! {
            c = cmd_rx.recv() => match c {
                Some(cmd) => cmd,
                None => break,
            },
            join_res = async {
                match recv_handle.as_mut() {
                    Some(h) => h.await,
                    None => std::future::pending().await,
                }
            } => {
                recv_handle = None;
                if let Err(join_err) = join_res {
                    let msg = format!("receive task terminated abnormally: {join_err}");
                    eprintln!("{msg}");
                    exit_state.record_fatal(msg);
                    cancel_flag.store(true, Ordering::Relaxed);
                    let _ = shutdown_tx.send(true);
                    break;
                }
                continue;
            },
            _ = send_sd_rx.changed() => {
                if *send_sd_rx.borrow() {
                    break;
                }
                continue;
            }
        };
        match cmd {
            StdinCmd::Quit => {
                cancel_flag.store(true, Ordering::Relaxed);
                let _ = shutdown_tx.send(true);
                break;
            }
            StdinCmd::SetTtl(secs) => {
                shared.lock().unwrap().ttl_secs = secs;
                eprintln!("TTL set to {secs}s");
                print_prompt(show_raw_prompt, &prompt_name, false);
            }
            StdinCmd::SyncBarrier(ack_tx) => {
                let _ = ack_tx.send(());
            }
            StdinCmd::SetIdentity(arg, ack_tx) => {
                let mut switch_res: Result<(), String> = Ok(());
                if arg == "none" || arg == "-" {
                    sender_identity = None;
                    has_sender.store(false, Ordering::Release);
                    *prompt_name.lock().unwrap() = "observer".to_string();
                    eprintln!(
                        "identity cleared; access={}",
                        access_label(has_room_private, false)
                    );
                } else {
                    let resolved = cred_db
                        .resolve_known_id(&arg, &opts.aliases, false, true)
                        .and_then(|hex_id| {
                            let iid = IdentityId::from_hex(&hex_id)
                                .ok_or_else(|| StateError::Corrupted("identity_id".into()))?;
                            cred_db.load_identity_private(&iid, keystore.as_ref())
                        });
                    match resolved {
                        Ok(id) => {
                            let alias_opt = opts.aliases.get(&id.id().to_hex());
                            let alias_str =
                                alias_opt.map(|a| format!(" ({a})")).unwrap_or_default();
                            *prompt_name.lock().unwrap() = alias_opt
                                .map(|a| a.to_string())
                                .unwrap_or_else(|| id.id().short_hex());
                            eprintln!(
                                "identity set to {}{} access={}",
                                id.id(),
                                alias_str,
                                access_label(has_room_private, true)
                            );
                            sender_identity = Some(id);
                            has_sender.store(true, Ordering::Release);
                        }
                        Err(e) => {
                            let err = format!("error switching identity: {e}");
                            eprintln!("{err}");
                            exit_state.record_piped(err.clone());
                            switch_res = Err(err);
                        }
                    }
                }
                let _ = ack_tx.send(switch_res);
                print_prompt(show_raw_prompt, &prompt_name, false);
            }
            StdinCmd::Status => {
                let st = shared.lock().unwrap();
                let cstate = *conn_state.lock().unwrap();
                eprintln!(
                    "room={} access={} conn={} relay={} identity={} ttl={}s cursor={} mode={}",
                    room_id.to_hex(),
                    access_label(has_room_private, sender_identity.is_some()),
                    cstate,
                    opts.relay_endpoint,
                    sender_identity
                        .as_ref()
                        .map(|i| i.id().to_hex())
                        .unwrap_or_else(|| "none".into()),
                    st.ttl_secs,
                    st.cursor,
                    if opts.persistent {
                        "persistent"
                    } else {
                        "memory"
                    }
                );
                print_prompt(show_raw_prompt, &prompt_name, false);
            }
            StdinCmd::Rescan(ack) => {
                if let Some(ref tx) = rescan_tx {
                    match tx.try_send(ack) {
                        Ok(()) => {}
                        Err(tokio::sync::mpsc::error::TrySendError::Full(ack_back)) => {
                            let msg = "rescan queue full; try again shortly".to_string();
                            eprintln!("error: {msg}");
                            if let Some(a) = ack_back {
                                let _ = a.send(Err(msg));
                            }
                        }
                        Err(tokio::sync::mpsc::error::TrySendError::Closed(ack_back)) => {
                            let msg =
                                "receive task is no longer running; rescan failed".to_string();
                            eprintln!("error: {msg}");
                            if let Some(a) = ack_back {
                                let _ = a.send(Err(msg));
                            }
                        }
                    }
                } else {
                    eprintln!("rescan ignored: room is send-only (no room private key)");
                    if let Some(a) = ack {
                        let _ = a.send(Ok(()));
                    }
                }
                print_prompt(show_raw_prompt, &prompt_name, false);
            }
            StdinCmd::SendText(text) => {
                let Some(ref sender) = sender_identity else {
                    eprintln!(
                        "error: read-only mode (no identity selected); use /identity <id|name|fp>"
                    );
                    exit_state.record_piped("read-only mode (no identity selected)");
                    if !stdin_is_tty {
                        break;
                    }
                    print_prompt(show_raw_prompt, &prompt_name, false);
                    continue;
                };
                let ttl = shared.lock().unwrap().ttl_secs;
                if ttl == 0 {
                    eprintln!("send error: TTL must be >= 1s; use /ttl <duration>");
                    exit_state.record_piped("TTL must be >= 1s");
                    if !stdin_is_tty {
                        break;
                    }
                    print_prompt(show_raw_prompt, &prompt_name, false);
                    continue;
                }
                let ts_us = current_unix_us();
                let (verified, envelope) =
                    match create_and_seal_message(sender, &opts.room_public, ts_us, &text) {
                        Ok(v) => v,
                        Err(e) => {
                            eprintln!("error: {e}");
                            exit_state.record_piped(format!("message sealing error: {e}"));
                            if !stdin_is_tty {
                                break;
                            }
                            print_prompt(show_raw_prompt, &prompt_name, false);
                            continue;
                        }
                    };

                // Try sending using the existing connection; if a reused idle connection was closed
                // by the Relay BEFORE `READY`, reconnect once automatically and reuse the EXACT same
                // sealed `envelope` (same `MessageID`, zero re-signing!).
                let mut attempt = 0u8;
                let mut shutting_down = false;
                let mut sent = false;
                loop {
                    let reused_conn = send_conn
                        .as_ref()
                        .map(|c| !c.is_invalidated())
                        .unwrap_or(false);
                    if !reused_conn {
                        send_conn = None;
                        let connect_fut = RelayConnection::connect(
                            &opts.relay_endpoint,
                            opts.pin,
                            opts.config.max_pow_attempts,
                        );
                        let res = tokio::select! {
                            r = connect_fut => r,
                            _ = send_sd_rx.changed() => {
                                shutting_down = true;
                                break;
                            }
                        };
                        match res {
                            Ok(c) => send_conn = Some(c),
                            Err(e) => {
                                eprintln!("send connect error: {e}");
                                exit_state.record_piped(format!("send connect error: {e}"));
                                break;
                            }
                        }
                    }

                    let c = send_conn.as_mut().unwrap();
                    let lim_res = tokio::select! {
                        r = c.server_limits() => r,
                        _ = send_sd_rx.changed() => {
                            shutting_down = true;
                            break;
                        }
                    };
                    match lim_res {
                        Ok(lim) => {
                            if let Err(msg) =
                                validate_send_limits(envelope.len(), ttl, &lim, "use /ttl")
                            {
                                eprintln!("send error: {msg}");
                                exit_state.record_piped(format!("send error: {msg}"));
                                break;
                            }
                        }
                        Err(e) => {
                            send_conn = None;
                            if reused_conn && attempt == 0 && e.is_pre_ready_transport_failure() {
                                attempt += 1;
                                continue;
                            }
                            eprintln!("send params error: {e}");
                            exit_state.record_piped(format!("send params error: {e}"));
                            break;
                        }
                    }

                    let post_ready = Arc::new(AtomicBool::new(false));
                    let append_fut = c.append_tracked(
                        room_id.0,
                        &envelope,
                        ttl,
                        Some(Arc::clone(&cancel_flag)),
                        Some(Arc::clone(&post_ready)),
                    );
                    let append_res = tokio::select! {
                        r = append_fut => r,
                        _ = send_sd_rx.changed() => {
                            if post_ready.load(Ordering::Acquire) {
                                eprintln!(
                                    "WARNING: send cancelled AFTER READY (commit outcome UNKNOWN, message_id={})",
                                    hex::encode(verified.message_id)
                                );
                            }
                            shutting_down = true;
                            break;
                        }
                    };
                    match append_res {
                        Ok((seq, expires_at)) => {
                            let recv_us = current_unix_us();
                            if opts.verbose {
                                eprintln!(
                                    "STORED seq={seq} expires_at={expires_at} ttl={ttl}s message_id={}",
                                    hex::encode(verified.message_id)
                                );
                            }
                            let mut self_buf = Vec::new();
                            let persist_res = emit_and_persist_self_sent_with_format(
                                &shared,
                                &verified,
                                recv_us,
                                &opts.aliases,
                                opts.use_alias,
                                opts.output_format,
                                Some(&recent),
                                &mut self_buf,
                            );
                            let emit_res = match persist_res {
                                Ok(is_new) => {
                                    if !self_buf.is_empty() {
                                        let _ui_guard = terminal_ui_lock.lock().await;
                                        emit_terminal_bytes(&ext_printer, &ext_print_gen, &self_buf)
                                            .map(|()| is_new)
                                            .map_err(StateError::Io)
                                    } else {
                                        Ok(is_new)
                                    }
                                }
                                Err(e) => Err(e),
                            };
                            match emit_res {
                                Ok(_) => sent = true,
                                Err(StateError::Io(io_err)) => {
                                    let msg = if io_err.kind() == io::ErrorKind::BrokenPipe {
                                        "stdout pipe closed (BrokenPipe); exiting session"
                                            .to_string()
                                    } else {
                                        format!("stdout write error ({io_err}); exiting session")
                                    };
                                    eprintln!("{msg}");
                                    exit_state.record_fatal(msg);
                                    cancel_flag.store(true, Ordering::Relaxed);
                                    let _ = shutdown_tx.send(true);
                                    shutting_down = true;
                                }
                                Err(e) => {
                                    eprintln!(
                                        "CRITICAL: message STORED on relay (seq={seq}) but failed to archive locally: {e}"
                                    );
                                    exit_state.record_piped(format!(
                                        "message STORED on relay but failed to archive locally: {e}"
                                    ));
                                }
                            }
                            break;
                        }
                        Err(RelayClientError::UploadUncertain(reason)) => {
                            send_conn = None;
                            eprintln!(
                                "WARNING: upload interrupted AFTER READY (commit outcome UNKNOWN, message_id={}): {reason}",
                                hex::encode(verified.message_id)
                            );
                            exit_state.record_piped(format!("upload outcome unknown: {reason}"));
                            break;
                        }
                        Err(e) => {
                            if c.is_invalidated() {
                                send_conn = None;
                            }
                            if reused_conn && attempt == 0 && e.is_pre_ready_transport_failure() {
                                attempt += 1;
                                continue;
                            }
                            eprintln!("send error: {e}");
                            exit_state.record_piped(format!("send error: {e}"));
                            break;
                        }
                    }
                }
                if shutting_down || (!stdin_is_tty && !sent) {
                    break;
                }
                print_prompt(show_raw_prompt, &prompt_name, false);
            }
        }
    }

    cancel_flag.store(true, Ordering::Relaxed);
    let _ = shutdown_tx.send(true);
    if let Some(handle) = recv_handle {
        let abort_handle = handle.abort_handle();
        match tokio::time::timeout(Duration::from_secs(2), handle).await {
            Ok(Ok(())) => {}
            Ok(Err(join_err)) => {
                let msg = format!("receive task terminated abnormally: {join_err}");
                eprintln!("{msg}");
                exit_state.record_fatal(msg);
            }
            Err(_) => {
                abort_handle.abort();
                let msg = "receive task did not shut down cleanly within timeout".to_string();
                eprintln!("{msg}");
                exit_state.record_piped(msg);
            }
        }
    }
    exit_state.take_result(stdin_is_tty)
}

/// Persist verified batch + cursor atomically; ONLY advances in-memory `st.cursor` AFTER DB commit succeeds!
/// Propagates STDOUT/writer I/O errors explicitly (never swallows `BrokenPipe`).
#[allow(clippy::too_many_arguments)]
pub fn emit_and_persist_batch<W: Write>(
    shared: &Arc<Mutex<SharedOpenState>>,
    room_id: &RoomId,
    relay: &str,
    new_cursor: u64,
    batch: &[(VerifiedMessage, u64)],
    aliases: &AliasBook,
    use_alias: bool,
    out: &mut W,
) -> Result<usize, StateError> {
    emit_and_persist_batch_with_format(
        shared,
        room_id,
        relay,
        new_cursor,
        batch,
        aliases,
        use_alias,
        OutputFormat::Tsv,
        None,
        out,
    )
}

#[allow(clippy::too_many_arguments)]
fn emit_and_persist_batch_with_format<W: Write>(
    shared: &Arc<Mutex<SharedOpenState>>,
    room_id: &RoomId,
    relay: &str,
    new_cursor: u64,
    batch: &[(VerifiedMessage, u64)],
    aliases: &AliasBook,
    use_alias: bool,
    output_format: OutputFormat,
    recent: Option<&Arc<Mutex<RecentMessageBuffer>>>,
    out: &mut W,
) -> Result<usize, StateError> {
    let added_indices: Vec<usize> = {
        let mut st = shared.lock().unwrap();
        if let Some(ref mut db) = st.db {
            // Commit DB FIRST; if this returns Err, st.cursor stays strictly at the old value!
            let added = db.commit_batch_and_cursor(room_id, relay, new_cursor, batch)?;
            st.cursor = new_cursor;
            added
        } else {
            let mut added = Vec::new();
            for (idx, (msg, _)) in batch.iter().enumerate() {
                if st.mem_dedup.insert(msg.message_digest) {
                    added.push(idx);
                }
            }
            st.cursor = new_cursor;
            added
        }
    };

    let count = added_indices.len();
    for idx in added_indices {
        let (msg, recv_us) = &batch[idx];
        let mid_hex = hex::encode(msg.message_id);
        if let Some(buf) = recent {
            buf.lock().unwrap().push(StoredMessageSummary {
                timestamp_us: msg.timestamp_us,
                received_at_us: *recv_us,
                identity_id: msg.identity_id,
                message_id: mid_hex.clone(),
                text: msg.text.clone(),
            });
        }
        let rendered = format_message_output(
            msg.timestamp_us,
            *recv_us,
            &msg.identity_id,
            &mid_hex,
            &msg.text,
            aliases,
            use_alias,
            output_format,
        );
        out.write_all(rendered.as_bytes())?;
    }
    if count > 0 {
        out.flush()?;
    }
    Ok(count)
}

/// Persist self-sent message after `STORED`, propagating both archive and writer I/O errors explicitly!
pub fn emit_and_persist_self_sent<W: Write>(
    shared: &Arc<Mutex<SharedOpenState>>,
    msg: &VerifiedMessage,
    recv_us: u64,
    aliases: &AliasBook,
    use_alias: bool,
    out: &mut W,
) -> Result<bool, StateError> {
    emit_and_persist_self_sent_with_format(
        shared,
        msg,
        recv_us,
        aliases,
        use_alias,
        OutputFormat::Tsv,
        None,
        out,
    )
}

#[allow(clippy::too_many_arguments)]
fn emit_and_persist_self_sent_with_format<W: Write>(
    shared: &Arc<Mutex<SharedOpenState>>,
    msg: &VerifiedMessage,
    recv_us: u64,
    aliases: &AliasBook,
    use_alias: bool,
    output_format: OutputFormat,
    recent: Option<&Arc<Mutex<RecentMessageBuffer>>>,
    out: &mut W,
) -> Result<bool, StateError> {
    let is_new = {
        let mut st = shared.lock().unwrap();
        if let Some(ref db) = st.db {
            db.insert_message_if_new(msg, recv_us)?
        } else {
            st.mem_dedup.insert(msg.message_digest)
        }
    };
    if is_new {
        let mid_hex = hex::encode(msg.message_id);
        if let Some(buf) = recent {
            buf.lock().unwrap().push(StoredMessageSummary {
                timestamp_us: msg.timestamp_us,
                received_at_us: recv_us,
                identity_id: msg.identity_id,
                message_id: mid_hex.clone(),
                text: msg.text.clone(),
            });
        }
        let rendered = format_message_output(
            msg.timestamp_us,
            recv_us,
            &msg.identity_id,
            &mid_hex,
            &msg.text,
            aliases,
            use_alias,
            output_format,
        );
        out.write_all(rendered.as_bytes())?;
        out.flush()?;
    }
    Ok(is_new)
}

fn is_transient_idle_disconnect(err: &(dyn std::error::Error + Send + Sync + 'static)) -> bool {
    let Some(rce) = err.downcast_ref::<RelayClientError>() else {
        return false;
    };
    match rce {
        RelayClientError::Timeout(_) | RelayClientError::Wire(WireError::Eof) => true,
        RelayClientError::Wire(WireError::Io(io_err)) | RelayClientError::Io(io_err) => matches!(
            io_err.kind(),
            io::ErrorKind::ConnectionReset
                | io::ErrorKind::ConnectionAborted
                | io::ErrorKind::BrokenPipe
                | io::ErrorKind::UnexpectedEof
                | io::ErrorKind::TimedOut
        ),
        _ => false,
    }
}

/// Emit a background receive diagnostic cleanly:
/// - In an interactive terminal session where stdin, stdout, and stderr all point to the TTY,
///   print via `rustyline`'s `ExternalPrinter` so the active input prompt is preserved and redrawn.
/// - Whenever piped or stderr is redirected, write strictly to `stderr` so `stdout` stays pure.
async fn emit_recv_diag(
    terminal_ui: &tokio::sync::Mutex<()>,
    ext_printer: &Option<Arc<Mutex<Box<dyn ExternalPrinter + Send>>>>,
    ext_print_gen: &AtomicU64,
    stderr_is_tty: bool,
    msg: &str,
) {
    if stderr_is_tty && ext_printer.is_some() {
        let _ui_guard = terminal_ui.lock().await;
        let line = format!("{msg}\n");
        if emit_terminal_bytes(ext_printer, ext_print_gen, line.as_bytes()).is_ok() {
            return;
        }
    }
    eprintln!("{msg}");
}

/// Write terminal output cleanly above any active `rustyline` prompt (when interactive TTY),
/// or directly to `io::stdout()` when piped, advancing `ext_print_gen` so prompt/draft cleanup
/// never erases newly printed messages.
fn emit_terminal_bytes(
    ext_printer: &Option<Arc<Mutex<Box<dyn ExternalPrinter + Send>>>>,
    ext_print_gen: &AtomicU64,
    bytes: &[u8],
) -> io::Result<()> {
    ext_print_gen.fetch_add(1, Ordering::Release);
    if let Some(printer) = ext_printer
        && let Ok(text) = std::str::from_utf8(bytes)
    {
        return printer
            .lock()
            .unwrap()
            .print(text.to_string())
            .map_err(|e| io::Error::other(e.to_string()));
    }
    let stdout = io::stdout();
    let mut out = stdout.lock();
    out.write_all(bytes)?;
    out.flush()
}

fn terminal_rows_for_text(text: &str, cols: usize) -> usize {
    let width = cols.max(1);
    let mut total = 0usize;
    for line in text.split('\n') {
        let w = UnicodeWidthStr::width(line);
        total += if w == 0 { 1 } else { w.div_ceil(width) };
    }
    total.max(1)
}

enum HistoryStreamError {
    Lookup(String),
    Stdout(io::Error),
}

#[allow(clippy::too_many_arguments)]
fn stream_recent_history<W: Write>(
    history_home: Option<&Path>,
    recent: &Arc<Mutex<RecentMessageBuffer>>,
    room_id: &RoomId,
    count: usize,
    aliases: &AliasBook,
    use_alias: bool,
    output_format: OutputFormat,
    writer: &mut W,
) -> Result<usize, HistoryStreamError> {
    let mut emitted = 0usize;
    if let Some(home) = history_home {
        // Open an independent read-only SQLite WAL connection so slow STDOUT history streaming
        // NEVER holds `SharedOpenState` mutex or blocks live send/receive!
        let ro_db = LocalState::open_readonly(home)
            .map_err(|e| HistoryStreamError::Lookup(format!("history lookup error: {e}")))?;
        let Some(db) = ro_db else {
            return Ok(0);
        };
        let mut write_err: Option<io::Error> = None;
        let query_res = db.for_each_log_row(
            room_id,
            None,
            None,
            true,
            Some(count),
            |ts, recv, iid, mid, text| {
                emitted += 1;
                let rendered = format_message_output(
                    ts,
                    recv,
                    iid,
                    mid,
                    text,
                    aliases,
                    use_alias,
                    output_format,
                );
                if let Err(e) = writer.write_all(rendered.as_bytes()) {
                    write_err = Some(e);
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "stdout write failed",
                    ));
                }
                Ok(())
            },
        );
        if let Some(io_e) = write_err {
            return Err(HistoryStreamError::Stdout(io_e));
        }
        query_res.map_err(|e| HistoryStreamError::Lookup(format!("history lookup error: {e}")))?;
        if emitted > 0 {
            writer.flush().map_err(HistoryStreamError::Stdout)?;
        }
    } else {
        // Snapshot the bounded memory ring buffer and release the lock BEFORE writing to STDOUT.
        let snapshot: Vec<StoredMessageSummary> = {
            let rec = recent.lock().unwrap();
            let start = rec.items.len().saturating_sub(count);
            rec.items.iter().skip(start).cloned().collect()
        };
        for msg in &snapshot {
            emitted += 1;
            let rendered = format_message_output(
                msg.timestamp_us,
                msg.received_at_us,
                &msg.identity_id,
                &msg.message_id,
                &msg.text,
                aliases,
                use_alias,
                output_format,
            );
            writer
                .write_all(rendered.as_bytes())
                .map_err(HistoryStreamError::Stdout)?;
        }
        if emitted > 0 {
            writer.flush().map_err(HistoryStreamError::Stdout)?;
        }
    }
    Ok(emitted)
}

fn erase_terminal_rows(rows: usize) {
    if rows == 0 {
        return;
    }
    let mut out = io::stdout().lock();
    let _ = write!(out, "\x1b[{rows}A\r\x1b[J");
    let _ = out.flush();
}

/// Execute a local shell command for `/stdout` / `/stdout!`, inheriting STDERR so progress
/// indicators remain visible while safely bounding STDOUT to `MAX_TEXT_BYTES` and never
/// touching the parent process's STDIN.
fn capture_command_stdout(cmd_str: &str) -> Result<Option<String>, String> {
    use std::process::{Command, Stdio};

    #[cfg(unix)]
    let mut cmd = {
        let mut c = Command::new("sh");
        c.arg("-c").arg(cmd_str);
        c
    };
    #[cfg(not(unix))]
    let mut cmd = {
        let mut c = Command::new("cmd");
        c.arg("/C").arg(cmd_str);
        c
    };

    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| format!("failed to spawn command: {e}"))?;

    let mut raw = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        stdout
            .take((MAX_TEXT_BYTES + 1) as u64)
            .read_to_end(&mut raw)
            .map_err(|e| format!("failed reading command stdout: {e}"))?;
    }

    if raw.len() > MAX_TEXT_BYTES {
        let _ = child.kill();
        let _ = child.wait();
        return Err(format!(
            "command stdout exceeds {MAX_TEXT_BYTES}-byte limit; output discarded"
        ));
    }

    let status = child
        .wait()
        .map_err(|e| format!("failed waiting for command: {e}"))?;
    if !status.success() {
        return Err(format!(
            "command exited with status {status}; output discarded"
        ));
    }

    let mut text = String::from_utf8(raw)
        .map_err(|_| "command stdout is not valid UTF-8; output discarded".to_string())?;
    if text.ends_with('\n') {
        text.pop();
        if text.ends_with('\r') {
            text.pop();
        }
    }
    if text.is_empty() {
        return Ok(None);
    }
    Ok(Some(text))
}

/// Redact secret key material from any `capsa://<relay>/<43-char-key>[#<pin>]` URIs before
/// printing a `/stdout` draft preview to STDERR (prevents secret leakage into terminal recordings/logs).
pub fn redact_capsa_uris_for_preview(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(pos) = rest.find("capsa://") {
        out.push_str(&rest[..pos]);
        let after_scheme = &rest[pos + 8..];
        let token_end = after_scheme
            .char_indices()
            .find(|&(_, ch)| {
                ch.is_whitespace()
                    || ch.is_control()
                    || matches!(
                        ch,
                        '\\' | '"' | '\'' | '`' | '<' | '>' | '(' | ')' | '{' | '}' | ',' | ';'
                    )
            })
            .map(|(i, _)| i)
            .unwrap_or(after_scheme.len());
        let token = &after_scheme[..token_end];
        if let Some((authority, key_and_pin)) = token.split_once('/') {
            let pin_suffix = key_and_pin
                .split_once('#')
                .map(|(_, pin)| format!("#{pin}"))
                .unwrap_or_default();
            out.push_str("capsa://");
            out.push_str(authority);
            out.push_str("/<redacted>");
            out.push_str(&pin_suffix);
        } else {
            out.push_str("capsa://");
            out.push_str(token);
        }
        rest = &after_scheme[token_end..];
    }
    out.push_str(rest);
    out
}

fn strip_quote_prefixes(line: &str) -> &str {
    let mut s = line.trim_start();
    while let Some(rest) = s.strip_prefix('>') {
        s = rest.trim_start();
    }
    s
}

/// Redact BOTH `capsa://` secret URI keys AND any `PLICA ... PRIVATE KEY` Armor blocks
/// (including incomplete/unclosed blocks and `> `-quoted private keys) before writing draft
/// previews to diagnostic `STDERR` (PLICA.md §14.3).
pub fn redact_sensitive_for_preview(text: &str) -> String {
    let capsa_redacted = redact_capsa_uris_for_preview(text);
    let mut out = String::with_capacity(capsa_redacted.len());
    let mut in_private_armor = false;
    let mut first = true;
    for raw_line in capsa_redacted.split('\n') {
        let stripped = strip_quote_prefixes(raw_line).trim_end();
        let is_priv_begin = stripped.contains("-----BEGIN PLICA ")
            && (stripped.contains("PRIVATE KEY-----") || stripped.contains("PRIVATE"));
        let is_priv_end =
            stripped.contains("-----END PLICA ") && stripped.contains("PRIVATE KEY-----");
        if is_priv_begin {
            in_private_armor = true;
            if !first {
                out.push('\n');
            }
            first = false;
            out.push_str("[PRIVATE KEY REDACTED]");
            continue;
        }
        if in_private_armor {
            if is_priv_end {
                in_private_armor = false;
            }
            continue;
        }
        if !first {
            out.push('\n');
        }
        first = false;
        out.push_str(raw_line);
    }
    out
}

fn preview_loaded_buffer(buf: &str, interactive: bool) -> String {
    let line_count = buf.lines().count().max(1);
    if !interactive {
        let out = format!(
            "--- buffer ({} bytes, {line_count} lines; content hidden in non-interactive mode) ---\n",
            buf.len()
        );
        eprint!("{out}");
        return out;
    }
    let redacted = redact_sensitive_for_preview(buf);
    let safe = sanitize_pretty_text(&redacted);
    let safe_lines = safe.lines().count().max(1);
    let mut out = format!("--- buffer ({} bytes, {line_count} lines) ---\n", buf.len());
    for preview_line in safe.lines().take(12) {
        out.push_str(preview_line);
        out.push('\n');
    }
    if safe_lines > 12 {
        out.push_str(&format!("... (+{} more lines)\n", safe_lines - 12));
    }
    out.push_str("--- /end to send, /editor to edit, /cancel to discard ---\n");
    eprint!("{out}");
    out
}

struct EditTempGuard {
    path: PathBuf,
}

impl Drop for EditTempGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// Write `initial_content` to an ephemeral `0o600` file inside `tmp_dir`, launch the configured
/// editor (`config.toml` `editor` -> `$VISUAL` -> `$EDITOR` -> `vi`) directly (no shell interpolation
/// of the temp path), read back up to `MAX_TEXT_BYTES` UTF-8, and unconditionally delete the temp file.
fn edit_buffer_in_editor(
    editor_cmd: &str,
    tmp_dir: &Path,
    initial_content: &str,
    attach_tty: bool,
) -> Result<Option<String>, String> {
    use std::process::{Command, Stdio};

    static EDIT_SEQ: AtomicU64 = AtomicU64::new(0);
    let mut parts = editor_cmd.split_whitespace();
    let Some(program) = parts.next() else {
        return Err("configured editor command is empty".into());
    };
    let args: Vec<&str> = parts.collect();

    let dir = if tmp_dir.is_dir() {
        tmp_dir.to_path_buf()
    } else {
        std::env::temp_dir()
    };
    let seq = EDIT_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = dir.join(format!(".plica-edit.{}.{seq}.txt", std::process::id()));

    let mut open_opts = fs::OpenOptions::new();
    open_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.mode(0o600);
    }
    let mut file = open_opts
        .open(&tmp_path)
        .map_err(|e| format!("failed to create editor temp file: {e}"))?;
    let _guard = EditTempGuard {
        path: tmp_path.clone(),
    };

    if !initial_content.is_empty() {
        file.write_all(initial_content.as_bytes())
            .and_then(|_| file.write_all(b"\n"))
            .and_then(|_| file.flush())
            .map_err(|e| format!("failed writing initial editor buffer: {e}"))?;
    }
    drop(file);

    let mut cmd = Command::new(program);
    cmd.args(args).arg(&tmp_path);

    #[cfg(unix)]
    if attach_tty {
        if let Ok(tty_in) = fs::File::open("/dev/tty") {
            cmd.stdin(Stdio::from(tty_in));
        } else {
            cmd.stdin(Stdio::inherit());
        }
        if let Ok(tty_out) = fs::OpenOptions::new().write(true).open("/dev/tty") {
            cmd.stdout(Stdio::from(tty_out));
        } else {
            cmd.stdout(Stdio::inherit());
        }
        if let Ok(tty_err) = fs::OpenOptions::new().write(true).open("/dev/tty") {
            cmd.stderr(Stdio::from(tty_err));
        } else {
            cmd.stderr(Stdio::inherit());
        }
    } else {
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit());
    }
    #[cfg(not(unix))]
    {
        let _ = attach_tty;
        cmd.stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());
    }

    let status = cmd
        .status()
        .map_err(|e| format!("failed to launch editor '{program}': {e}"))?;
    if !status.success() {
        return Err(format!(
            "editor '{program}' exited with status {status}; edit discarded"
        ));
    }

    let f =
        fs::File::open(&tmp_path).map_err(|e| format!("failed reading edited temp file: {e}"))?;
    let mut raw = Vec::new();
    f.take((MAX_TEXT_BYTES + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|e| format!("failed reading edited temp file: {e}"))?;
    if raw.len() > MAX_TEXT_BYTES {
        return Err(format!(
            "edited message exceeds {MAX_TEXT_BYTES}-byte limit; discarded"
        ));
    }

    let mut text = String::from_utf8(raw)
        .map_err(|_| "edited message is not valid UTF-8; discarded".to_string())?;
    if text.ends_with('\n') {
        text.pop();
        if text.ends_with('\r') {
            text.pop();
        }
    }
    if text.is_empty() {
        Ok(None)
    } else {
        Ok(Some(text))
    }
}

const SLASH_COMPLETIONS: &[&str] = &[
    "/begin",
    "/end",
    "/cancel",
    "/editor",
    "/info",
    "/quote",
    "/history",
    "/clear",
    "/stdout",
    "/stdout!",
    "/identity",
    "/ttl",
    "/rescan",
    "/status",
    "/help",
    "/quit",
];

const TTL_COMPLETIONS: &[&str] = &["10m", "1h", "6h", "24h", "7d", "30d"];

struct PlicaHelper {
    file_completer: FilenameCompleter,
    identities: Vec<String>,
}

impl PlicaHelper {
    fn new(identities: Vec<String>) -> Self {
        Self {
            file_completer: FilenameCompleter::new(),
            identities,
        }
    }
}

impl Helper for PlicaHelper {}
impl Highlighter for PlicaHelper {}
impl Hinter for PlicaHelper {
    type Hint = String;
}
impl Validator for PlicaHelper {}

fn is_executable_entry(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        path.extension()
            .and_then(|e| e.to_str())
            .map(|e| {
                matches!(
                    e.to_ascii_lowercase().as_str(),
                    "exe" | "cmd" | "bat" | "com"
                )
            })
            .unwrap_or(false)
    }
}

fn complete_path_executables(prefix: &str) -> Vec<Pair> {
    let Some(path_var) = std::env::var_os("PATH") else {
        return Vec::new();
    };
    let mut matches = BTreeSet::new();
    let max_matches = 200usize;
    for dir in std::env::split_paths(&path_var) {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Some(name_str) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if name_str.starts_with('.') && !prefix.starts_with('.') {
                continue;
            }
            let matched = {
                #[cfg(windows)]
                {
                    name_str
                        .to_ascii_lowercase()
                        .starts_with(&prefix.to_ascii_lowercase())
                }
                #[cfg(not(windows))]
                {
                    name_str.starts_with(prefix)
                }
            };
            if matched && is_executable_entry(&entry.path()) {
                matches.insert(name_str);
                if matches.len() >= max_matches {
                    break;
                }
            }
        }
        if matches.len() >= max_matches {
            break;
        }
    }
    matches
        .into_iter()
        .map(|name| Pair {
            display: name.clone(),
            replacement: name,
        })
        .collect()
}

impl Completer for PlicaHelper {
    type Candidate = Pair;

    fn complete(
        &self,
        line: &str,
        pos: usize,
        ctx: &Context<'_>,
    ) -> rustyline::Result<(usize, Vec<Pair>)> {
        let prefix = &line[..pos];
        let trimmed_start = prefix.len() - prefix.trim_start().len();
        let rest = &prefix[trimmed_start..];
        if !rest.starts_with('/') {
            return Ok((pos, Vec::new()));
        }

        // 1. Completing the slash command itself (no whitespace after `/...` yet)
        let Some(ws_rel) = rest.find(char::is_whitespace) else {
            let pairs: Vec<Pair> = SLASH_COMPLETIONS
                .iter()
                .filter(|c| c.starts_with(rest))
                .map(|&c| Pair {
                    display: c.to_string(),
                    replacement: c.to_string(),
                })
                .collect();
            return Ok((trimmed_start, pairs));
        };

        let cmd = &rest[..ws_rel];
        let after_cmd_ws = &rest[ws_rel..];
        let arg_rel = after_cmd_ws.len() - after_cmd_ws.trim_start().len();
        let arg_start = trimmed_start + ws_rel + arg_rel;
        let arg = &prefix[arg_start..];

        match cmd {
            "/identity" | "/id" => {
                if arg.contains(char::is_whitespace) {
                    return Ok((pos, Vec::new()));
                }
                let pairs: Vec<Pair> = self
                    .identities
                    .iter()
                    .filter(|id| id.starts_with(arg))
                    .map(|id| Pair {
                        display: id.clone(),
                        replacement: id.clone(),
                    })
                    .collect();
                Ok((arg_start, pairs))
            }
            "/ttl" | "/t" => {
                if arg.contains(char::is_whitespace) {
                    return Ok((pos, Vec::new()));
                }
                let pairs: Vec<Pair> = TTL_COMPLETIONS
                    .iter()
                    .filter(|t| t.starts_with(arg))
                    .map(|&t| Pair {
                        display: t.to_string(),
                        replacement: t.to_string(),
                    })
                    .collect();
                Ok((arg_start, pairs))
            }
            "/stdout" | "/stdout!" | "/o" | "/o!" => {
                // Find the current shell command segment after the last `|`, `;`, or `&`
                let seg_sep_end = arg.rfind(['|', ';', '&']).map(|i| i + 1).unwrap_or(0);
                let after_sep = &arg[seg_sep_end..];
                let seg_ws = after_sep.len() - after_sep.trim_start().len();
                let seg_start = arg_start + seg_sep_end + seg_ws;
                let seg = &prefix[seg_start..];

                // First token of segment without path separator -> complete executables on $PATH
                if !seg.contains(char::is_whitespace)
                    && !seg.starts_with('.')
                    && !seg.starts_with('~')
                    && !seg.contains('/')
                    && !seg.contains('\\')
                {
                    let pairs = complete_path_executables(seg);
                    return Ok((seg_start, pairs));
                }

                // Arguments or explicit paths -> delegate current token to FilenameCompleter
                let tok_rel = seg.rfind(char::is_whitespace).map(|i| i + 1).unwrap_or(0);
                let tok_start = seg_start + tok_rel;
                let tok = &prefix[tok_start..];
                let (rel_start, pairs) = self.file_completer.complete(tok, tok.len(), ctx)?;
                Ok((tok_start + rel_start, pairs))
            }
            _ => Ok((pos, Vec::new())),
        }
    }
}

fn terminal_width_from_editor(
    rusty_editor: &mut Option<Editor<PlicaHelper, DefaultHistory>>,
) -> usize {
    if let Some(rl) = rusty_editor.as_mut()
        && let Some((cols, _)) = rl.dimensions()
        && cols > 0
    {
        return usize::from(cols);
    }
    if let Ok(val) = std::env::var("COLUMNS")
        && let Ok(cols) = val.trim().parse::<usize>()
        && cols > 0
    {
        return cols;
    }
    80
}

fn wrap_words(text: &str, max_width: usize) -> Vec<String> {
    let limit = max_width.max(1);
    let mut lines = Vec::new();
    let mut current = String::new();
    for word in text.split_whitespace() {
        let word_len = word.chars().count();
        if current.is_empty() {
            if word_len <= limit {
                current.push_str(word);
            } else {
                let mut chunk = String::new();
                for ch in word.chars() {
                    if chunk.chars().count() == limit {
                        lines.push(std::mem::take(&mut chunk));
                    }
                    chunk.push(ch);
                }
                current = chunk;
            }
        } else if current.chars().count() + 1 + word_len <= limit {
            current.push(' ');
            current.push_str(word);
        } else {
            lines.push(std::mem::take(&mut current));
            if word_len <= limit {
                current.push_str(word);
            } else {
                let mut chunk = String::new();
                for ch in word.chars() {
                    if chunk.chars().count() == limit {
                        lines.push(std::mem::take(&mut chunk));
                    }
                    chunk.push(ch);
                }
                current = chunk;
            }
        }
    }
    if !current.is_empty() || lines.is_empty() {
        lines.push(current);
    }
    lines
}

/// Format `/help` output adaptively to fit the terminal width:
/// - Wide terminals: compact two-column aligned layout.
/// - Medium terminals: single-column aligned table with word-wrapped descriptions.
/// - Narrow terminals: stacked command + wrapped description layout.
pub fn format_help_for_width(term_width: usize) -> String {
    let width = term_width.max(24);
    let mut out = String::from("commands:\n");

    let half = HELP_COMMANDS.len().div_ceil(2);
    let left = &HELP_COMMANDS[..half];
    let right = &HELP_COMMANDS[half..];
    let left_cmd_w = left.iter().map(|(c, _)| c.len()).max().unwrap_or(0);
    let right_cmd_w = right.iter().map(|(c, _)| c.len()).max().unwrap_or(0);
    let left_entry_w = left
        .iter()
        .map(|(_, d)| left_cmd_w + 2 + d.len())
        .max()
        .unwrap_or(0);
    let right_entry_w = right
        .iter()
        .map(|(_, d)| right_cmd_w + 2 + d.len())
        .max()
        .unwrap_or(0);

    // Wide terminal: crisp two-column grid with zero wrapping.
    if 2 + left_entry_w + 3 + right_entry_w <= width {
        for (i, &(lc, ld)) in left.iter().enumerate() {
            let left_cell = format!("{lc:<left_cmd_w$}  {ld}");
            if let Some((rc, rd)) = right.get(i) {
                out.push_str(&format!(
                    "  {left_cell:<left_entry_w$}   {rc:<right_cmd_w$}  {rd}\n"
                ));
            } else {
                out.push_str(&format!("  {left_cell}\n"));
            }
        }
        return out;
    }

    let cmd_w = HELP_COMMANDS
        .iter()
        .map(|(c, _)| c.len())
        .max()
        .unwrap_or(0);
    let prefix_w = 2 + cmd_w + 2;

    // Medium terminal: aligned single-column table with word-wrapped descriptions.
    if width >= prefix_w + 16 {
        let desc_w = width - prefix_w;
        let indent = " ".repeat(prefix_w);
        for (cmd, desc) in HELP_COMMANDS {
            let wrapped = wrap_words(desc, desc_w);
            for (idx, line) in wrapped.iter().enumerate() {
                if idx == 0 {
                    out.push_str(&format!("  {cmd:<cmd_w$}  {line}\n"));
                } else {
                    out.push_str(&format!("{indent}{line}\n"));
                }
            }
        }
        return out;
    }

    // Narrow terminal: stacked layout, both command and description wrapped within `width`.
    let cmd_limit = width.saturating_sub(2).max(1);
    let desc_limit = width.saturating_sub(4).max(1);
    for (cmd, desc) in HELP_COMMANDS {
        for line in wrap_words(cmd, cmd_limit) {
            out.push_str(&format!("  {line}\n"));
        }
        for line in wrap_words(desc, desc_limit) {
            out.push_str(&format!("    {line}\n"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_help_adapts_to_terminal_width() {
        for &w in &[30usize, 40, 60, 80, 100, 130, 160] {
            let rendered = format_help_for_width(w);
            for (cmd, _) in HELP_COMMANDS {
                let first_token = cmd.split_whitespace().next().unwrap();
                assert!(
                    rendered.contains(first_token),
                    "width={w} missing command {first_token}"
                );
            }
            for line in rendered.lines() {
                assert!(
                    line.chars().count() <= w,
                    "width={w} overflowed ({} chars): {line:?}",
                    line.chars().count()
                );
            }
        }
        // Wide terminal should use compact 2-column layout (fewer lines than 1 + HELP_COMMANDS.len())
        let wide = format_help_for_width(140);
        assert!(wide.lines().count() <= 1 + HELP_COMMANDS.len().div_ceil(2));
    }

    #[test]
    fn pretty_message_has_timestamp_and_two_space_indent() {
        let now_us = current_unix_us();
        let same_day = format_short_timestamp(now_us, now_us);
        assert_eq!(same_day.len(), 5, "same-day must be HH:MM, got {same_day}");
        assert_eq!(&same_day[2..3], ":");

        let prev_day_us = now_us.saturating_sub(2 * 86_400 * 1_000_000);
        let diff_day = format_short_timestamp(prev_day_us, now_us);
        assert_eq!(
            diff_day.len(),
            16,
            "different-day must be YYYY-MM-DD HH:MM, got {diff_day}"
        );

        let extreme = format_short_timestamp(u64::MAX, now_us);
        assert_eq!(extreme, u64::MAX.to_string());

        let mut aliases = AliasBook::default();
        let id = IdentityId([0xAB; 32]);
        aliases.set(&id.to_hex(), "alice").unwrap();
        let rendered = format_pretty_message(now_us, &id, "hello\n\nnice to meet you", &aliases);
        let expected = format!("alice ({same_day}):\n  hello\n\n  nice to meet you\n\n");
        assert_eq!(rendered, expected);
        let pretty = format_message_output(
            now_us,
            now_us,
            &id,
            "id",
            "hello",
            &aliases,
            false,
            OutputFormat::Pretty,
        );
        assert!(pretty.starts_with(&id.to_hex()));
    }

    #[test]
    fn terminal_rows_accounts_for_wide_cjk_chars() {
        // "alice > " (8) + 4 CJK chars (8) = 16 cols -> 1 row at 80, 2 rows at 12
        assert_eq!(terminal_rows_for_text("alice > 和以为啊", 80), 1);
        assert_eq!(terminal_rows_for_text("alice > 和以为啊", 12), 2);
        assert_eq!(terminal_rows_for_text("line1\nline2", 80), 2);
    }

    #[test]
    fn transient_timeout_and_stdout_empty_and_tab_completion() {
        // 1. RelayClientError::Timeout is treated as a transient idle disconnect
        let err: Box<dyn std::error::Error + Send + Sync> =
            Box::new(RelayClientError::Timeout("WAIT response"));
        assert!(is_transient_idle_disconnect(err.as_ref()));

        // 2. Empty STDOUT from a cleanly exiting command returns Ok(None), not Err
        #[cfg(unix)]
        let empty_cmd = "true";
        #[cfg(not(unix))]
        let empty_cmd = "rem";
        assert_eq!(capture_command_stdout(empty_cmd).unwrap(), None);

        // 3. Tab completion covers slash commands, /id aliases, /ttl presets, and /o file paths
        let helper = PlicaHelper::new(vec!["alice".into(), "me".into(), "none".into()]);
        let history = DefaultHistory::new();
        let ctx = Context::new(&history);

        let (start, pairs) = helper.complete("/ed", 3, &ctx).unwrap();
        assert_eq!(start, 0);
        assert_eq!(pairs.len(), 1);
        assert_eq!(pairs[0].replacement, "/editor");

        let (start, pairs) = helper.complete("/id a", 5, &ctx).unwrap();
        assert_eq!(start, 4);
        assert_eq!(pairs.len(), 1);
        assert_eq!(pairs[0].replacement, "alice");

        let (start, pairs) = helper.complete("/ttl 2", 6, &ctx).unwrap();
        assert_eq!(start, 5);
        assert_eq!(pairs.len(), 1);
        assert_eq!(pairs[0].replacement, "24h");

        let tmp = std::env::temp_dir().join(format!("plica-comp-{}", current_unix_us()));
        fs::create_dir_all(&tmp).unwrap();
        let target_file = tmp.join("hello_xhx.txt");
        fs::write(&target_file, b"hi").unwrap();
        let line = format!("/o capsa put {}", tmp.join("hel").display());
        let (start, pairs) = helper.complete(&line, line.len(), &ctx).unwrap();
        assert!(start <= line.len());
        assert!(
            pairs
                .iter()
                .any(|p| p.replacement.ends_with("hello_xhx.txt")),
            "expected filename completion for hello_xhx.txt, got: {:?}",
            pairs.iter().map(|p| &p.replacement).collect::<Vec<_>>()
        );
        let _ = fs::remove_dir_all(&tmp);
    }
}
