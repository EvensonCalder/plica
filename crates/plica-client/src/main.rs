use clap::{Parser, Subcommand};
use plica_client::config::{
    AliasBook, PlicaConfig, current_unix_us, parse_duration_secs, parse_time_filter_us,
    plica_home_dir, split_relay_and_pin,
};
use plica_client::keystore::open_configured_keystore;
use plica_client::local_state::LocalState;
use plica_client::stdio::{
    OpenOptions, OutputFormat, run_log_print_with_format, run_open, run_send_stdin,
};
use plica_protocol::{
    Credential, Identity, IdentityId, MAX_ARMOR_INPUT_BYTES, Room, RoomId, RoomPublic,
    export_identity_private, export_identity_public, export_room_private, export_room_public,
    parse_armor,
};
use std::fs::File;
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use zeroize::Zeroizing;

fn open_reconciled_keystore(
    state: &LocalState,
    home: &Path,
    config_keystore: Option<&str>,
) -> Result<Arc<dyn plica_client::keystore::KeyStore>, Box<dyn std::error::Error>> {
    let ks: Arc<dyn plica_client::keystore::KeyStore> =
        Arc::from(open_configured_keystore(home, config_keystore)?);
    let _ = state.reconcile_pending_credentials(ks.as_ref())?;
    Ok(ks)
}

const RESERVED_SUBCOMMANDS: &[&str] = &[
    "identity", "id", "room", "ls", "list", "import", "export", "set", "rename", "send", "open",
    "log", "archive", "help",
];

const TOP_LEVEL_AFTER_HELP: &str = "\
Quick start:
  plica id new me                              Create your identity and name it 'me'
  plica export me > me.pub                     Export your public card to share
  plica import bob.pub bob                     Import a friend's card (auto-detects type)
  plica room new family -R relay.example:7443  Create a room with a default relay
  plica ls                                     List all identities and rooms (TSV when piped)
  plica family me                              Open room 'family' as 'me' (shorthand for 'open')
  plica me                                     Open your own personal inbox
  echo 'hi' | plica send bob me                Send a single message to bob's inbox

Environment & config:
  PLICA_HOME      State/config directory (default: ~/.plica)
  PLICA_KEYSTORE  Override keystore backend: 'keychain' (default) or 'file'
  config.toml     Global settings (default_relay, default_identity, keystore, editor, pins)";

const OPEN_AFTER_HELP: &str = "\
Interactive commands (inside a TTY session):
  /begin, /b [MARK]   Start multiline buffer (finish with /end or MARK)
  /end                Send multiline buffer
  /cancel, /c         Discard multiline buffer
  /editor, /e         Edit current buffer in external editor ($VISUAL/$EDITOR/config.editor)
  /quote, /qt [N|id]  Quote recent message N (or message_id prefix) into buffer
  /info, /i [N|id]    Inspect full metadata of a recent message
  /history, /h [N]    Show last N locally archived messages
  /clear, /cls [N]    Clear screen and optionally reprint last N messages
  /stdout, /o <cmd>   Capture shell command STDOUT into multiline buffer (/o! sends directly)
  /identity, /id [x]  Switch sender identity (or clear to observer mode)
  /ttl <dur>          Change outgoing message TTL (e.g. 1h, 7d, 30d)
  /rescan             Reset cursor to 0 and rescan the relay
  /status, /s         Show room, access mode, relay, identity, cursor, and connection state
  /help, /?           Show command help
  /quit, /q           Exit session";

/// Rewrite shorthand `plica <target|open-flags...> [identity] [flags...]` into
/// `plica open <target|open-flags...> [identity] [flags...]` whenever `argv[1]` is not a
/// top-level help/version flag and not a reserved subcommand.
fn normalize_cli_args(raw_args: Vec<String>) -> Vec<String> {
    if raw_args.len() >= 2 {
        let first = &raw_args[1];
        let is_top_level_flag = matches!(first.as_str(), "-h" | "--help" | "-V" | "--version");
        if !is_top_level_flag && !RESERVED_SUBCOMMANDS.contains(&first.as_str()) {
            let mut rewritten = Vec::with_capacity(raw_args.len() + 1);
            rewritten.push(raw_args[0].clone());
            rewritten.push("open".to_string());
            rewritten.extend_from_slice(&raw_args[1..]);
            return rewritten;
        }
    }
    raw_args
}

#[derive(Parser)]
#[command(
    name = "plica",
    version,
    about = "plica V1 post-quantum encrypted correspondence CLI\n\nTwo core concepts: Identities (people, each with a personal inbox) and Rooms (shared channels).\nShorthand: plica <target> [identity] [-a] [-R <relay>]",
    after_help = TOP_LEVEL_AFTER_HELP
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Create or remove local Identities (ML-DSA-65 signing + ML-KEM-768 personal inbox)
    #[command(
        alias = "id",
        after_help = "Examples:\n  plica id new me\n  plica id new work -R relay.example:7443\n  plica id rm old-id --yes"
    )]
    Identity {
        #[command(subcommand)]
        action: IdentityCmd,
    },
    /// Create or remove local Rooms (ML-KEM-768 shared encrypted channel)
    #[command(
        after_help = "Examples:\n  plica room new family -R relay.example:7443 -t 7d\n  plica room rm old-room --yes"
    )]
    Room {
        #[command(subcommand)]
        action: RoomCmd,
    },
    /// List local Identities and Rooms (human overview on TTY; 6-column TSV when piped)
    #[command(
        alias = "list",
        after_help = "Examples:\n  plica ls                       Human overview on TTY; 6-col TSV when piped\n  plica ls -r --tsv              List rooms only as TSV\n  plica ls | awk '$1==\"room\"'    Filter rooms in shell pipelines"
    )]
    Ls {
        /// Show only Identities
        #[arg(short = 'i', long, conflicts_with = "rooms")]
        identities: bool,
        /// Show only Rooms
        #[arg(short = 'r', long, conflicts_with = "identities")]
        rooms: bool,
        /// Force canonical 6-column TSV output (<kind>\t<id>\t<role>\t<alias>\t<relay>\t<ttl>)
        #[arg(long, conflicts_with = "pretty")]
        tsv: bool,
        /// Force human-readable grouped overview even when piped
        #[arg(long, conflicts_with = "tsv")]
        pretty: bool,
    },
    /// Import an armored Identity or Room credential (auto-detects public/private type)
    #[command(
        after_help = "Examples:\n  plica import bob.pub bob\n  plica import room.key family -R relay.example:7443 -t 7d\n  cat card.pub | plica import - alice"
    )]
    Import {
        /// Armored credential file path, or '-' to read from STDIN
        file: PathBuf,
        /// Optional local alias to assign immediately on import
        name: Option<String>,
        /// Optional default Relay (`host:port` or `host:port#<64-hex-pin>`) for this target
        #[arg(short = 'R', long)]
        relay: Option<String>,
        /// Optional default message TTL (e.g. 1h, 7d, 30d) for this target
        #[arg(short = 't', long)]
        ttl: Option<String>,
    },
    /// Export an Identity or Room credential as ASCII armor (public by default)
    #[command(
        after_help = "Examples:\n  plica export me > me.pub\n  plica export family > family.pub\n  umask 077 && plica export me --private > me.key"
    )]
    Export {
        /// Target Identity or Room (alias, short fingerprint, or 64-hex ID)
        target: String,
        /// Export the private key seed instead of the public card (refuses world/group-readable files)
        #[arg(long)]
        private: bool,
        /// Disambiguate: match only local Identities
        #[arg(short = 'i', long, conflicts_with = "room")]
        identity: bool,
        /// Disambiguate: match only local Rooms
        #[arg(short = 'r', long, conflicts_with = "identity")]
        room: bool,
    },
    /// Set or clear local alias, default Relay, or default TTL on an Identity or Room
    #[command(
        after_help = "Examples:\n  plica set family -R relay.example:7443 -t 7d\n  plica set 2171e1aadf29 family -R relay.example:7443\n  plica set family --clear-relay --clear-ttl"
    )]
    Set {
        /// Target Identity or Room (alias, short fingerprint, or 64-hex ID)
        target: String,
        /// Optional new local alias for this target
        #[arg(conflicts_with = "clear_name")]
        name: Option<String>,
        /// Set default Relay (`host:port` or `host:port#<64-hex-pin>`)
        #[arg(short = 'R', long, conflicts_with = "clear_relay")]
        relay: Option<String>,
        /// Set default message TTL (e.g. 1h, 7d, 30d)
        #[arg(short = 't', long, conflicts_with = "clear_ttl")]
        ttl: Option<String>,
        /// Remove the local alias from this target
        #[arg(long)]
        clear_name: bool,
        /// Remove the per-target default Relay override
        #[arg(long)]
        clear_relay: bool,
        /// Remove the per-target default TTL override
        #[arg(long)]
        clear_ttl: bool,
        /// Disambiguate: match only local Identities
        #[arg(short = 'i', long, conflicts_with = "room")]
        identity: bool,
        /// Disambiguate: match only local Rooms
        #[arg(short = 'r', long, conflicts_with = "identity")]
        room: bool,
    },
    /// Rename a local Identity or Room (preserves its default Relay and TTL)
    #[command(
        after_help = "Examples:\n  plica rename family home\n  plica rename 2171e1aadf29 notes"
    )]
    Rename {
        /// Existing Identity or Room (alias, short fingerprint, or 64-hex ID)
        target: String,
        /// New local alias
        new_name: String,
        /// Disambiguate: match only local Identities
        #[arg(short = 'i', long, conflicts_with = "room")]
        identity: bool,
        /// Disambiguate: match only local Rooms
        #[arg(short = 'r', long, conflicts_with = "identity")]
        room: bool,
    },
    /// Send a single UTF-8 message read from STDIN until EOF (supports multi-line text or keys)
    #[command(
        after_help = "Examples:\n  echo 'hello' | plica send family me\n  echo 'hi bob' | plica send bob me -t 24h\n  plica export family --private | plica send bob me"
    )]
    Send {
        /// Positional target (Room or Identity alias, short fingerprint, or 64-hex ID)
        target: Option<String>,
        /// Positional sender Identity (alias, short fingerprint, or 64-hex ID)
        #[arg(value_name = "SENDER")]
        sender_pos: Option<String>,
        /// Explicitly target a Room (disambiguates if a Room and Identity share a name)
        #[arg(short = 'r', long, conflicts_with = "to")]
        room: Option<String>,
        /// Explicitly target an Identity's personal inbox
        #[arg(long, conflicts_with = "room")]
        to: Option<String>,
        /// Sender Identity used to sign the message (defaults to config.toml `default_identity`)
        #[arg(short = 'i', long)]
        identity: Option<String>,
        /// Relay endpoint (`host:port` or `host:port#<pin>`); overrides target and config defaults
        #[arg(short = 'R', long)]
        relay: Option<String>,
        /// Message retention TTL on the Relay (e.g. 1h, 24h, 30d)
        #[arg(short = 't', long)]
        ttl: Option<String>,
        /// Ephemeral mode: do not archive the sent message in local state.db
        #[arg(short = 'm', long)]
        memory: bool,
    },
    /// Open an interactive STDIO Room or personal inbox session (can omit 'open': `plica family me`)
    #[command(after_help = OPEN_AFTER_HELP)]
    Open {
        /// Positional target (Room or Identity alias, short fingerprint, or 64-hex ID)
        target: Option<String>,
        /// Positional sender Identity (alias, short fingerprint, or 64-hex ID)
        #[arg(value_name = "IDENTITY")]
        identity_pos: Option<String>,
        /// Explicitly open a Room (disambiguates if a Room and Identity share a name)
        #[arg(short = 'r', long, conflicts_with = "inbox")]
        room: Option<String>,
        /// Explicitly open an Identity's personal inbox
        #[arg(long, conflicts_with = "room")]
        inbox: Option<String>,
        /// Sender Identity for outgoing messages (defaults to inbox owner, config default_identity, or observer mode)
        #[arg(short = 'i', long)]
        identity: Option<String>,
        /// Relay endpoint (`host:port` or `host:port#<pin>`); overrides target and config defaults
        #[arg(short = 'R', long)]
        relay: Option<String>,
        /// Persistent mode (default): store verified messages and cursor in local state.db
        #[arg(short = 'p', long, conflicts_with = "memory")]
        persistent: bool,
        /// Ephemeral memory-only mode: do not persist messages or cursor to local state.db
        #[arg(short = 'm', long, conflicts_with = "persistent")]
        memory: bool,
        /// Render known local aliases instead of 12-char short fingerprints
        #[arg(short = 'a', long)]
        alias: bool,
        /// Number of locally archived messages to display on startup (overrides config `open_history_lines`, default 5)
        #[arg(long)]
        history: Option<usize>,
        /// Allow `/stdout` and `/stdout!` commands when STDIN is a non-interactive pipe
        #[arg(long)]
        allow_stdout_cmd: bool,
        /// Show verbose per-message `STORED`, idle reconnect, and full hex diagnostics on STDERR
        #[arg(short = 'v', long)]
        verbose: bool,
        /// Force canonical 5-column TSV output even on an interactive terminal
        #[arg(long, conflicts_with = "pretty")]
        tsv: bool,
        /// Force human-readable expanded multi-line output even when piped
        #[arg(long, conflicts_with = "tsv")]
        pretty: bool,
    },
    /// View or export verified local message history (pretty on TTY; 5-column TSV when piped)
    #[command(
        after_help = "Examples:\n  plica log family -n 20 -a\n  plica log family --since 24h --tsv\n  plica log family | capsa get --all -O ./downloads"
    )]
    Log {
        /// Positional target (Room or Identity alias, short fingerprint, or 64-hex ID)
        target: Option<String>,
        /// Explicitly select a Room's history
        #[arg(short = 'r', long, conflicts_with = "inbox")]
        room: Option<String>,
        /// Explicitly select an Identity's personal inbox history
        #[arg(long, conflicts_with = "room")]
        inbox: Option<String>,
        /// Show messages at or after timestamp (Unix us, RFC 3339, or relative like 24h / 7d)
        #[arg(long)]
        since: Option<String>,
        /// Show messages at or before timestamp (Unix us, RFC 3339, or relative like 1h)
        #[arg(long)]
        until: Option<String>,
        /// Filter and order by local receive time instead of sender timestamp
        #[arg(long)]
        by_received: bool,
        /// Limit output to the last N matching messages
        #[arg(short = 'n', long)]
        last: Option<usize>,
        /// Render known local aliases instead of 12-char short fingerprints
        #[arg(short = 'a', long)]
        alias: bool,
        /// Force canonical 5-column TSV output even on an interactive terminal
        #[arg(long, conflicts_with = "pretty")]
        tsv: bool,
        /// Force human-readable expanded multi-line output even when piped
        #[arg(long, conflicts_with = "tsv")]
        pretty: bool,
    },
    /// Export or import verifiable binary Portable Archives (PLICA-ARCHIVE)
    #[command(
        after_help = "Examples:\n  plica archive export ./backup.plica\n  plica archive export ./family-30d.plica --room family --since 30d\n  plica archive import ./backup.plica"
    )]
    Archive {
        #[command(subcommand)]
        action: ArchiveCmd,
    },
}

#[derive(Subcommand)]
enum IdentityCmd {
    /// Generate a new local Identity (ML-DSA-65 + ML-KEM-768 personal inbox)
    New {
        /// Optional local alias to assign immediately (e.g. `plica id new me`)
        name: Option<String>,
        /// Optional default Relay (`host:port` or `host:port#<pin>`) for this identity's inbox
        #[arg(short = 'R', long)]
        relay: Option<String>,
        /// Optional default message TTL (e.g. 1h, 7d, 30d)
        #[arg(short = 't', long)]
        ttl: Option<String>,
    },
    /// Remove a local Identity (prompts before deleting a private key unless --yes is passed)
    #[command(alias = "rm")]
    Remove {
        /// Identity to remove (alias, short fingerprint, or 64-hex ID)
        id: String,
        /// Confirm deletion of a private key without interactive prompt
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
enum RoomCmd {
    /// Generate a new local Room (ML-KEM-768) with full read-write access
    New {
        /// Optional local alias to assign immediately (e.g. `plica room new family`)
        name: Option<String>,
        /// Optional default Relay (`host:port` or `host:port#<pin>`) for this room
        #[arg(short = 'R', long)]
        relay: Option<String>,
        /// Optional default message TTL (e.g. 1h, 7d, 30d)
        #[arg(short = 't', long)]
        ttl: Option<String>,
    },
    /// Remove a local Room (prompts before deleting a private key unless --yes is passed)
    #[command(alias = "rm")]
    Remove {
        /// Room to remove (alias, short fingerprint, or 64-hex ID)
        id: String,
        /// Confirm deletion of a private key without interactive prompt
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
enum ArchiveCmd {
    /// Export locally archived verified messages to a private Portable Archive file
    Export {
        /// Output archive file path (created atomically with 0600 permissions)
        file: PathBuf,
        /// Export only messages from a specific Room (alias, short fingerprint, or 64-hex ID)
        #[arg(short = 'r', long)]
        room: Option<String>,
        /// Export only messages at or after this sender timestamp (Unix us, RFC 3339, or relative like 7d)
        #[arg(long)]
        since: Option<String>,
        /// Export only messages at or before this sender timestamp (Unix us, RFC 3339, or relative like 24h)
        #[arg(long)]
        until: Option<String>,
        /// Overwrite existing target archive file
        #[arg(short = 'f', long)]
        force: bool,
    },
    /// Verify every signature and import messages from a Portable Archive into state.db
    Import {
        /// Input archive file path
        file: PathBuf,
    },
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = normalize_cli_args(std::env::args().collect());
    let cli = Cli::parse_from(args);
    let home = plica_home_dir();
    let config = PlicaConfig::load(&home.join("config.toml"))?;

    // Pure read-only commands MUST open `state.db` read-only without creating files,
    // running schema migrations, or mutating filesystem permissions.
    match &cli.command {
        Commands::Ls {
            identities,
            rooms,
            tsv,
            pretty,
        } => {
            let is_pretty = if *pretty {
                true
            } else if *tsv {
                false
            } else {
                io::stdout().is_terminal()
            };
            let show_identities = !*rooms;
            let show_rooms = !*identities;

            let Some(state) = LocalState::open_readonly(&home)? else {
                if is_pretty {
                    eprintln!(
                        "(no local identities or rooms — run 'plica id new me' or 'plica room new <name>' to get started)"
                    );
                }
                return Ok(());
            };
            let aliases = state.load_contacts()?;
            let id_rows: Vec<(String, String, &'static str, String, String, String)> =
                if show_identities {
                    state
                        .list_identities()?
                        .into_iter()
                        .map(|rec| {
                            let id_hex = rec.id.to_hex();
                            let short = rec.id.short_hex();
                            let role = if rec.has_private { "private" } else { "public" };
                            let entry = aliases.get_entry(&id_hex);
                            let alias = entry
                                .filter(|e| !e.alias.is_empty())
                                .map(|e| e.alias.clone())
                                .unwrap_or_else(|| "-".to_string());
                            let relay = entry
                                .and_then(|e| e.relay.clone())
                                .unwrap_or_else(|| "-".to_string());
                            let ttl = entry
                                .and_then(|e| e.ttl.clone())
                                .unwrap_or_else(|| "-".to_string());
                            (id_hex, short, role, alias, relay, ttl)
                        })
                        .collect()
                } else {
                    Vec::new()
                };
            let room_rows: Vec<(String, String, &'static str, String, String, String)> =
                if show_rooms {
                    state
                        .list_rooms()?
                        .into_iter()
                        .map(|rec| {
                            let id_hex = rec.id.to_hex();
                            let short = rec.id.short_hex();
                            let role = if rec.has_private {
                                "read-write"
                            } else {
                                "send-only"
                            };
                            let entry = aliases.get_entry(&id_hex);
                            let alias = entry
                                .filter(|e| !e.alias.is_empty())
                                .map(|e| e.alias.clone())
                                .unwrap_or_else(|| "-".to_string());
                            let relay = entry
                                .and_then(|e| e.relay.clone())
                                .unwrap_or_else(|| "-".to_string());
                            let ttl = entry
                                .and_then(|e| e.ttl.clone())
                                .unwrap_or_else(|| "-".to_string());
                            (id_hex, short, role, alias, relay, ttl)
                        })
                        .collect()
                } else {
                    Vec::new()
                };

            if is_pretty {
                if id_rows.is_empty() && room_rows.is_empty() {
                    eprintln!(
                        "(no local identities or rooms — run 'plica id new me' or 'plica room new <name>' to get started)"
                    );
                    return Ok(());
                }
                let print_section = |title: &str,
                                     rows: &[(
                    String,
                    String,
                    &'static str,
                    String,
                    String,
                    String,
                )]| {
                    println!("{title}:");
                    let alias_w = rows
                        .iter()
                        .map(|r| r.3.chars().count())
                        .max()
                        .unwrap_or(1)
                        .max(4);
                    let role_w = rows.iter().map(|r| r.2.len()).max().unwrap_or(6);
                    let relay_w = rows.iter().map(|r| r.4.chars().count()).max().unwrap_or(1);
                    for (_, short, role, alias, relay, ttl) in rows {
                        println!(
                            "  {:<alias_w$}  {short}  {:<role_w$}  {:<relay_w$}  {ttl}",
                            alias, role, relay
                        );
                    }
                };
                if !id_rows.is_empty() {
                    print_section("Identities", &id_rows);
                }
                if !id_rows.is_empty() && !room_rows.is_empty() {
                    println!();
                }
                if !room_rows.is_empty() {
                    print_section("Rooms", &room_rows);
                }
            } else {
                for (id_hex, _, role, alias, relay, ttl) in &id_rows {
                    println!("identity\t{id_hex}\t{role}\t{alias}\t{relay}\t{ttl}");
                }
                for (id_hex, _, role, alias, relay, ttl) in &room_rows {
                    println!("room\t{id_hex}\t{role}\t{alias}\t{relay}\t{ttl}");
                }
            }
            return Ok(());
        }
        Commands::Log {
            target,
            room,
            inbox,
            since,
            until,
            by_received,
            last,
            alias,
            tsv,
            pretty,
        } => {
            let state = LocalState::open_readonly(&home)?.ok_or("no local plica state found")?;
            let aliases = state.load_contacts()?;
            let resolved = resolve_target(
                &state,
                None,
                None,
                &aliases,
                target.clone(),
                room.clone(),
                inbox.clone(),
                true,
                false,
            )?;
            let room_id = resolved.room_id;
            let since_us = since.as_deref().map(parse_time_filter_us).transpose()?;
            let until_us = until.as_deref().map(parse_time_filter_us).transpose()?;
            let output_format = if *pretty {
                OutputFormat::Pretty
            } else if *tsv {
                OutputFormat::Tsv
            } else if io::stdout().is_terminal() {
                OutputFormat::Pretty
            } else {
                OutputFormat::Tsv
            };
            run_log_print_with_format(
                &state,
                &room_id,
                since_us,
                until_us,
                *by_received,
                *last,
                &aliases,
                *alias,
                output_format,
            )?;
            return Ok(());
        }
        _ => {}
    }

    let mut state = LocalState::open(&home)?;
    let aliases = state.load_contacts()?;

    match cli.command {
        Commands::Identity { action } => match action {
            IdentityCmd::New { name, relay, ttl } => {
                LocalState::validate_target_metadata_inputs(
                    name.as_deref(),
                    relay.as_deref(),
                    ttl.as_deref(),
                )?;
                let keystore = open_reconciled_keystore(&state, &home, config.keystore.as_deref())?;
                let id = Identity::generate()?;
                state.save_identity_private(&id, keystore.as_ref())?;
                let id_hex = id.id().to_hex();
                if name.is_some() || relay.is_some() || ttl.is_some() {
                    state.update_target_metadata(
                        &id_hex,
                        name.as_deref().map(Some),
                        relay.as_deref().map(Some),
                        ttl.as_deref().map(Some),
                    )?;
                }
                println!("{id_hex}");
            }
            IdentityCmd::Remove { id, yes } => {
                let keystore = open_reconciled_keystore(&state, &home, config.keystore.as_deref())?;
                let resolved = state.resolve_known_id(&id, &aliases, false, true)?;
                let iid = IdentityId::from_hex(&resolved).ok_or("invalid IdentityID")?;
                let rec = state
                    .get_identity_record(&iid)?
                    .ok_or("identity not found")?;
                let allow_private = if rec.has_private {
                    yes || confirm_private_delete("identity", &resolved)?
                } else {
                    yes
                };
                if rec.has_private && !allow_private {
                    eprintln!("aborted");
                    return Ok(());
                }
                state.remove_identity(&iid, keystore.as_ref(), allow_private)?;
                eprintln!("removed identity {resolved}");
            }
        },

        Commands::Room { action } => match action {
            RoomCmd::New { name, relay, ttl } => {
                LocalState::validate_target_metadata_inputs(
                    name.as_deref(),
                    relay.as_deref(),
                    ttl.as_deref(),
                )?;
                let keystore = open_reconciled_keystore(&state, &home, config.keystore.as_deref())?;
                let room = Room::generate()?;
                state.save_room_private(&room, keystore.as_ref())?;
                let id_hex = room.id().to_hex();
                if name.is_some() || relay.is_some() || ttl.is_some() {
                    state.update_target_metadata(
                        &id_hex,
                        name.as_deref().map(Some),
                        relay.as_deref().map(Some),
                        ttl.as_deref().map(Some),
                    )?;
                }
                println!("{id_hex}");
            }
            RoomCmd::Remove { id, yes } => {
                let keystore = open_reconciled_keystore(&state, &home, config.keystore.as_deref())?;
                let resolved = state.resolve_known_id(&id, &aliases, true, false)?;
                let rid = RoomId::from_hex(&resolved).ok_or("invalid RoomID")?;
                let rec = state.get_room_record(&rid)?.ok_or("room not found")?;
                let allow_private = if rec.has_private {
                    yes || confirm_private_delete("room", &resolved)?
                } else {
                    yes
                };
                if rec.has_private && !allow_private {
                    eprintln!("aborted");
                    return Ok(());
                }
                state.remove_room(&rid, keystore.as_ref(), allow_private)?;
                eprintln!("removed room {resolved}");
            }
        },

        Commands::Ls { .. } => unreachable!("handled in read-only fast path"),

        Commands::Import {
            file,
            name,
            relay,
            ttl,
        } => {
            LocalState::validate_target_metadata_inputs(
                name.as_deref(),
                relay.as_deref(),
                ttl.as_deref(),
            )?;
            let raw = read_bounded_armor_file(&file)?;
            let (id_hex, kind_label) = match parse_armor(&raw)? {
                Credential::IdentityPrivate(id) => {
                    let keystore =
                        open_reconciled_keystore(&state, &home, config.keystore.as_deref())?;
                    state.save_identity_private(&id, keystore.as_ref())?;
                    (id.id().to_hex(), "private identity")
                }
                Credential::IdentityPublic(card) => {
                    state.save_identity_public(&card)?;
                    (card.id().to_hex(), "public identity")
                }
                Credential::RoomPrivate(room) => {
                    let keystore =
                        open_reconciled_keystore(&state, &home, config.keystore.as_deref())?;
                    state.save_room_private(&room, keystore.as_ref())?;
                    (room.id().to_hex(), "private room")
                }
                Credential::RoomPublic(pub_room) => {
                    state.save_room_public(&pub_room)?;
                    (pub_room.id().to_hex(), "public room")
                }
            };
            if name.is_some() || relay.is_some() || ttl.is_some() {
                state.update_target_metadata(
                    &id_hex,
                    name.as_deref().map(Some),
                    relay.as_deref().map(Some),
                    ttl.as_deref().map(Some),
                )?;
            }
            println!("{id_hex}");
            if let Some(alias) = name {
                eprintln!("imported {kind_label} {} as {alias}", &id_hex[..12]);
            } else {
                eprintln!("imported {kind_label} {}", &id_hex[..12]);
            }
        }

        Commands::Export {
            target,
            private,
            identity,
            room,
        } => {
            let search_rooms = !identity;
            let search_identities = !room;
            let resolved =
                state.resolve_known_id(&target, &aliases, search_rooms, search_identities)?;
            let room_rec = if search_rooms {
                RoomId::from_hex(&resolved)
                    .map(|rid| state.get_room_record(&rid))
                    .transpose()?
                    .flatten()
            } else {
                None
            };
            let id_rec = if search_identities {
                IdentityId::from_hex(&resolved)
                    .map(|iid| state.get_identity_record(&iid))
                    .transpose()?
                    .flatten()
            } else {
                None
            };
            match (id_rec, room_rec) {
                (Some(_), Some(_)) => {
                    return Err(format!(
                        "'{target}' matches both an identity and a room; pass -i/--identity or -r/--room to disambiguate"
                    )
                    .into());
                }
                (Some(_), None) => {
                    let iid = IdentityId::from_hex(&resolved).ok_or("invalid IdentityID")?;
                    if private {
                        let keystore =
                            open_reconciled_keystore(&state, &home, config.keystore.as_deref())?;
                        let full = state.load_identity_private(&iid, keystore.as_ref())?;
                        let armor = Zeroizing::new(export_identity_private(&full));
                        write_private_armor(&armor)?;
                    } else {
                        let card = state.load_identity_public_card(&iid)?;
                        print!("{}", export_identity_public(&card));
                    }
                }
                (None, Some(rec)) => {
                    let rid = RoomId::from_hex(&resolved).ok_or("invalid RoomID")?;
                    if private {
                        let keystore =
                            open_reconciled_keystore(&state, &home, config.keystore.as_deref())?;
                        let full = state.load_room_private(&rid, keystore.as_ref())?;
                        let armor = Zeroizing::new(export_room_private(&full));
                        write_private_armor(&armor)?;
                    } else {
                        let pub_room = RoomPublic::from_bytes(&rec.public_key)?;
                        print!("{}", export_room_public(&pub_room));
                    }
                }
                (None, None) => {
                    return Err(format!("identity or room not found: {target}").into());
                }
            }
        }

        Commands::Set {
            target,
            name,
            relay,
            ttl,
            clear_name,
            clear_relay,
            clear_ttl,
            identity,
            room,
        } => {
            if name.is_none()
                && relay.is_none()
                && ttl.is_none()
                && !clear_name
                && !clear_relay
                && !clear_ttl
            {
                return Err(
                    "nothing to update: provide a new name, -R/--relay, -t/--ttl, or --clear-* flag"
                        .into(),
                );
            }
            let search_rooms = !identity;
            let search_identities = !room;
            let resolved =
                state.resolve_known_id(&target, &aliases, search_rooms, search_identities)?;
            let exists_room = search_rooms
                && RoomId::from_hex(&resolved)
                    .map(|rid| state.get_room_record(&rid))
                    .transpose()?
                    .flatten()
                    .is_some();
            let exists_id = search_identities
                && IdentityId::from_hex(&resolved)
                    .map(|iid| state.get_identity_record(&iid))
                    .transpose()?
                    .flatten()
                    .is_some();
            if exists_room && exists_id {
                return Err(format!(
                    "'{target}' matches both an identity and a room; pass -i/--identity or -r/--room to disambiguate"
                )
                .into());
            }
            if !exists_room && !exists_id {
                return Err(format!("identity or room not found: {target}").into());
            }
            let name_upd = if clear_name {
                Some(None)
            } else {
                name.as_deref().map(Some)
            };
            let relay_upd = if clear_relay {
                Some(None)
            } else {
                relay.as_deref().map(Some)
            };
            let ttl_upd = if clear_ttl {
                Some(None)
            } else {
                ttl.as_deref().map(Some)
            };
            state.update_target_metadata(&resolved, name_upd, relay_upd, ttl_upd)?;
            eprintln!("updated {}", &resolved[..12]);
        }

        Commands::Rename {
            target,
            new_name,
            identity,
            room,
        } => {
            let search_rooms = !identity;
            let search_identities = !room;
            let resolved =
                state.resolve_known_id(&target, &aliases, search_rooms, search_identities)?;
            let exists_room = search_rooms
                && RoomId::from_hex(&resolved)
                    .map(|rid| state.get_room_record(&rid))
                    .transpose()?
                    .flatten()
                    .is_some();
            let exists_id = search_identities
                && IdentityId::from_hex(&resolved)
                    .map(|iid| state.get_identity_record(&iid))
                    .transpose()?
                    .flatten()
                    .is_some();
            if exists_room && exists_id {
                return Err(format!(
                    "'{target}' matches both an identity and a room; pass -i/--identity or -r/--room to disambiguate"
                )
                .into());
            }
            if !exists_room && !exists_id {
                return Err(format!("identity or room not found: {target}").into());
            }
            state.update_target_metadata(&resolved, Some(Some(&new_name)), None, None)?;
            eprintln!("renamed {} -> {new_name}", &resolved[..12]);
        }

        Commands::Send {
            target,
            sender_pos,
            room,
            to,
            identity,
            relay,
            ttl,
            memory,
        } => {
            let keystore = open_reconciled_keystore(&state, &home, config.keystore.as_deref())?;
            if identity.is_some() && sender_pos.is_some() {
                return Err(
                    "cannot specify both positional sender identity and -i/--identity".into(),
                );
            }
            let resolved = resolve_target(
                &state,
                None,
                Some(keystore.as_ref()),
                &aliases,
                target,
                room,
                to,
                false,
                true,
            )?;
            let target_key_hex = resolved.contact_key_hex;
            let target_room_pub = resolved
                .room_public
                .ok_or("target room public key not found")?;
            let sender_id_str = identity
                .or(sender_pos)
                .or_else(|| config.default_identity.clone())
                .ok_or("--identity is required (or pass positional sender / set default_identity in config.toml)")?;
            let sender_hex = state.resolve_known_id(&sender_id_str, &aliases, false, true)?;
            let sender_iid = IdentityId::from_hex(&sender_hex).ok_or("invalid IdentityID")?;
            let sender = state.load_identity_private(&sender_iid, keystore.as_ref())?;

            let (relay_endpoint, pin) = resolve_relay(&config, &aliases, &target_key_hex, relay)?;
            let ttl_secs = match ttl {
                Some(t) => parse_duration_secs(&t)?,
                None => match aliases.ttl_secs_for(&target_key_hex)? {
                    Some(t) => t,
                    None => config.default_ttl_secs()?,
                },
            };

            run_send_stdin(
                &sender,
                &target_room_pub,
                &relay_endpoint,
                pin,
                ttl_secs,
                config.max_pow_attempts,
                if memory { None } else { Some(&state) },
            )
            .await?;
        }

        Commands::Open {
            target,
            identity_pos,
            room,
            inbox,
            identity,
            relay,
            persistent: _,
            memory,
            alias,
            history,
            allow_stdout_cmd,
            verbose,
            tsv,
            pretty,
        } => {
            let keystore = open_reconciled_keystore(&state, &home, config.keystore.as_deref())?;
            if identity.is_some() && identity_pos.is_some() {
                return Err("cannot specify both positional identity and -i/--identity".into());
            }
            let is_persistent = !memory;
            let resolved = resolve_target(
                &state,
                Some(keystore.as_ref()),
                Some(keystore.as_ref()),
                &aliases,
                target,
                room,
                inbox,
                false,
                true,
            )?;
            let target_key_hex = resolved.contact_key_hex;
            let room_pub = resolved
                .room_public
                .ok_or("target room public key not found")?;
            let room_priv = resolved.room_private;
            let inbox_owner_identity = resolved.inbox_owner;

            // OS exclusive lock only guards active receive/cursor writers; send-only sessions do not lock
            let _lock = if room_priv.is_some() {
                Some(state.acquire_room_lock(&room_pub.id())?)
            } else {
                None
            };

            let explicit_id = identity.or(identity_pos);
            let (sender_identity, startup_notice) = if let Some(s) = explicit_id {
                let hex = state.resolve_known_id(&s, &aliases, false, true)?;
                let iid = IdentityId::from_hex(&hex).ok_or("invalid IdentityID")?;
                (
                    Some(state.load_identity_private(&iid, keystore.as_ref())?),
                    None,
                )
            } else if let Some(owner_id) = inbox_owner_identity {
                let label = aliases
                    .get(&owner_id.id().to_hex())
                    .map(|a| format!("{a} ({})", owner_id.id().short_hex()))
                    .unwrap_or_else(|| owner_id.id().short_hex());
                (
                    Some(owner_id),
                    Some(format!(
                        "notice: defaulting to inbox owner identity {label} (use /identity to change)"
                    )),
                )
            } else if let Some(ref def_id) = config.default_identity {
                let hex = state.resolve_known_id(def_id, &aliases, false, true)?;
                let iid = IdentityId::from_hex(&hex).ok_or("invalid IdentityID")?;
                (
                    Some(state.load_identity_private(&iid, keystore.as_ref())?),
                    None,
                )
            } else {
                (
                    None,
                    Some(
                        "notice: no identity selected and no default_identity configured; entering observer mode (use /identity <id|name|fp> to send)"
                            .to_string(),
                    ),
                )
            };

            let (relay_endpoint, pin) = resolve_relay(&config, &aliases, &target_key_hex, relay)?;
            let initial_ttl_secs = match aliases.ttl_secs_for(&target_key_hex)? {
                Some(t) => t,
                None => config.default_ttl_secs()?,
            };

            let output_format = if pretty {
                OutputFormat::Pretty
            } else if tsv {
                OutputFormat::Tsv
            } else if io::stdout().is_terminal() {
                OutputFormat::Pretty
            } else {
                OutputFormat::Tsv
            };
            let history_lines = history.unwrap_or(config.open_history_lines);
            let opts = OpenOptions {
                room_public: room_pub,
                room_private: room_priv,
                sender_identity,
                relay_endpoint,
                pin,
                initial_ttl_secs,
                persistent: is_persistent,
                use_alias: alias,
                aliases,
                config,
                history_lines,
                startup_notice,
                allow_stdout_cmd,
                verbose,
                edit_tmp_dir: home.clone(),
                output_format,
            };
            let (archive_db, cred_db) = if is_persistent {
                let cred = LocalState::open(&home)?;
                (Some(state), cred)
            } else {
                (None, state)
            };
            run_open(opts, archive_db, cred_db, keystore).await?;
        }

        Commands::Log { .. } => unreachable!("handled in read-only fast path"),

        Commands::Archive { action } => match action {
            ArchiveCmd::Export {
                file,
                room,
                since,
                until,
                force,
            } => {
                let filter = match room {
                    Some(r) => {
                        let resolved = state.resolve_known_id(&r, &aliases, true, false)?;
                        Some(RoomId::from_hex(&resolved).ok_or("invalid RoomID")?)
                    }
                    None => None,
                };
                let since_us = since.as_deref().map(parse_time_filter_us).transpose()?;
                let until_us = until.as_deref().map(parse_time_filter_us).transpose()?;
                let count = state.export_archive_atomic_filtered(
                    &file,
                    filter.as_ref(),
                    since_us,
                    until_us,
                    force,
                )?;
                eprintln!("exported {count} verified messages to {}", file.display());
            }
            ArchiveCmd::Import { file } => {
                let f = File::open(&file)?;
                let now = current_unix_us();
                let (total, added) = state.import_archive_atomic(io::BufReader::new(f), now)?;
                eprintln!(
                    "verified {total} archive messages ({added} newly imported, {} duplicates skipped)",
                    total - added
                );
            }
        },
    }

    Ok(())
}

type RelayEndpointPin = (String, Option<[u8; 32]>);

fn resolve_relay(
    config: &PlicaConfig,
    aliases: &AliasBook,
    target_key_hex: &str,
    cli_relay: Option<String>,
) -> Result<RelayEndpointPin, Box<dyn std::error::Error>> {
    let raw = cli_relay
        .or_else(|| aliases.relay_for(target_key_hex))
        .or_else(|| config.default_relay.clone())
        .ok_or("--relay is required (or set one with 'plica set <target> -R <relay>' / default_relay in config.toml)")?;
    let (endpoint, inline_pin) = split_relay_and_pin(&raw)?;
    config.check_outbound_relay_policy(&endpoint)?;
    let local_pin = config.pin_for_relay(&endpoint)?;
    let pin = plica_relay_client::resolve_effective_pin(&endpoint, local_pin, inline_pin)?;
    Ok((endpoint, pin))
}

struct ResolvedTarget {
    contact_key_hex: String,
    room_id: RoomId,
    room_public: Option<RoomPublic>,
    room_private: Option<Room>,
    inbox_owner: Option<Identity>,
}

/// Unified target resolver shared by `send`, `open`, and `log`.
#[allow(clippy::too_many_arguments)]
fn resolve_target(
    state: &LocalState,
    load_private_keystore: Option<&dyn plica_client::keystore::KeyStore>,
    verify_inbox_keystore: Option<&dyn plica_client::keystore::KeyStore>,
    aliases: &AliasBook,
    positional: Option<String>,
    room_flag: Option<String>,
    identity_flag: Option<String>,
    allow_raw_deleted_room_id: bool,
    require_verified_inbox_card: bool,
) -> Result<ResolvedTarget, Box<dyn std::error::Error>> {
    let (raw, search_rooms, search_identities) = match (positional, room_flag, identity_flag) {
        (None, Some(r), None) => (r, true, false),
        (None, None, Some(i)) => (i, false, true),
        (Some(t), None, None) => (t, true, true),
        _ => {
            return Err(
                "specify target positionally, or --room <id|name|fp>, or --to/--inbox <id|name|fp>"
                    .into(),
            );
        }
    };

    let resolved_hex = state.resolve_known_id(&raw, aliases, search_rooms, search_identities)?;

    if search_rooms
        && let Some(rid) = RoomId::from_hex(&resolved_hex)
        && let Some(rec) = state.get_room_record(&rid)?
    {
        let pub_room = RoomPublic::from_bytes(&rec.public_key)?;
        let priv_room = match (load_private_keystore, rec.has_private) {
            (Some(ks), true) => Some(state.load_room_private(&rid, ks)?),
            _ => None,
        };
        return Ok(ResolvedTarget {
            contact_key_hex: resolved_hex,
            room_id: rid,
            room_public: Some(pub_room),
            room_private: priv_room,
            inbox_owner: None,
        });
    }

    if search_identities
        && let Some(iid) = IdentityId::from_hex(&resolved_hex)
        && let Some(rec) = state.get_identity_record(&iid)?
    {
        let mut derived_owner: Option<Identity> = None;
        if require_verified_inbox_card && !rec.has_verified_card {
            // Without a verified signed `public_card`, ONLY accept an inbox binding if we can
            // cryptographically derive and cross-check `inbox_pk` directly from our own private seed!
            if rec.has_private
                && let Some(ks) = load_private_keystore.or(verify_inbox_keystore)
            {
                let id = state.load_identity_private(&iid, ks)?;
                if *id.inbox_public_key() != rec.inbox_pk || id.inbox_room_id() != rec.inbox_room_id
                {
                    return Err(format!(
                        "identity {} private seed inbox key mismatches state.db",
                        iid.to_hex()
                    )
                    .into());
                }
                derived_owner = Some(id);
            } else {
                return Err(format!(
                    "identity {} is missing its signed public_card (unverified inbox binding); re-import the identity public card before sending",
                    iid.to_hex()
                )
                .into());
            }
        }
        let pub_room = RoomPublic::from_bytes(&rec.inbox_pk)?;
        let (priv_room, owner) = match (load_private_keystore, rec.has_private) {
            (Some(ks), true) => {
                let id = match derived_owner {
                    Some(id) => id,
                    None => state.load_identity_private(&iid, ks)?,
                };
                let inbox = id.inbox_room();
                (Some(inbox), Some(id))
            }
            _ => (None, None),
        };
        return Ok(ResolvedTarget {
            contact_key_hex: resolved_hex,
            room_id: rec.inbox_room_id,
            room_public: Some(pub_room),
            room_private: priv_room,
            inbox_owner: owner,
        });
    }

    if allow_raw_deleted_room_id
        && search_rooms
        && let Some(rid) = RoomId::from_hex(&resolved_hex)
    {
        return Ok(ResolvedTarget {
            contact_key_hex: resolved_hex,
            room_id: rid,
            room_public: None,
            room_private: None,
            inbox_owner: None,
        });
    }

    Err(format!("target not found: {raw}").into())
}

/// The shell creates redirected files before we start. Do not write seeds to
/// a group- or world-accessible regular file. Pipes to encryptors remain valid.
fn write_private_armor(armor: &str) -> io::Result<()> {
    let stdout = io::stdout();
    #[cfg(unix)]
    {
        use std::os::fd::AsFd;
        use std::os::unix::fs::PermissionsExt;
        let meta = File::from(stdout.as_fd().try_clone_to_owned()?).metadata()?;
        if meta.is_file() && meta.permissions().mode() & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "private credential output must be owner-only. Pipe to an encryptor or use a new file with umask 077",
            ));
        }
    }
    let mut out = stdout.lock();
    out.write_all(armor.as_bytes())?;
    out.flush()
}

fn read_bounded_armor_file(
    path: &std::path::Path,
) -> Result<Zeroizing<String>, Box<dyn std::error::Error>> {
    let f: Box<dyn Read> = if path == std::path::Path::new("-") {
        Box::new(io::stdin().lock())
    } else {
        Box::new(File::open(path)?)
    };
    let mut raw_bytes = Zeroizing::new(Vec::new());
    f.take((MAX_ARMOR_INPUT_BYTES + 1) as u64)
        .read_to_end(&mut raw_bytes)?;
    if raw_bytes.len() > MAX_ARMOR_INPUT_BYTES {
        return Err(format!(
            "credential file exceeds {MAX_ARMOR_INPUT_BYTES}-byte maximum armor size"
        )
        .into());
    }
    let text =
        String::from_utf8(raw_bytes.to_vec()).map_err(|_| "credential file is not valid UTF-8")?;
    Ok(Zeroizing::new(text))
}

fn confirm_private_delete(kind: &str, id_hex: &str) -> io::Result<bool> {
    eprint!("Delete local private {kind} {id_hex}? Make sure you have a backup. [y/N]: ");
    io::stderr().flush()?;
    let mut input = String::new();
    io::stdin().read_line(&mut input)?;
    Ok(matches!(
        input.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shorthand_cli_rewriting() {
        let r1 = normalize_cli_args(vec!["plica".into(), "family".into(), "me".into()]);
        assert_eq!(r1, vec!["plica", "open", "family", "me"]);

        let r2 = normalize_cli_args(vec![
            "plica".into(),
            "family".into(),
            "me".into(),
            "-a".into(),
        ]);
        assert_eq!(r2, vec!["plica", "open", "family", "me", "-a"]);

        // Reserved subcommands and flags are never rewritten
        let r3 = normalize_cli_args(vec!["plica".into(), "log".into(), "family".into()]);
        assert_eq!(r3, vec!["plica", "log", "family"]);

        let r4 = normalize_cli_args(vec!["plica".into(), "--help".into()]);
        assert_eq!(r4, vec!["plica", "--help"]);

        for sub in ["id", "ls", "list", "import", "export", "set", "rename"] {
            let r = normalize_cli_args(vec!["plica".into(), sub.into()]);
            assert_eq!(r, vec!["plica", sub]);
        }
    }
}
