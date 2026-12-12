use clap::{Parser, Subcommand};
use plica_client::config::{
    AliasBook, PlicaConfig, current_unix_us, parse_duration_secs, parse_time_filter_us,
    plica_home_dir, split_relay_and_pin,
};
use plica_client::keystore::open_default_keystore;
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
) -> Result<Arc<dyn plica_client::keystore::KeyStore>, Box<dyn std::error::Error>> {
    let ks: Arc<dyn plica_client::keystore::KeyStore> = Arc::from(open_default_keystore(home)?);
    let _ = state.reconcile_pending_credentials(ks.as_ref())?;
    Ok(ks)
}

const RESERVED_SUBCOMMANDS: &[&str] = &[
    "identity", "room", "contact", "alias", "send", "open", "log", "archive", "help",
];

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
    about = "plica V1 post-quantum encrypted correspondence CLI\n\nShorthand: plica <room|inbox|fp> [identity] [-a] [-R <relay>]"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Manage local Identities (ML-DSA-65 signing + ML-KEM-768 personal inbox)
    Identity {
        #[command(subcommand)]
        action: IdentityCmd,
    },
    /// Manage local Rooms (ML-KEM-768)
    Room {
        #[command(subcommand)]
        action: RoomCmd,
    },
    /// Manage local contacts/targets in state.db (exported as TSV)
    #[command(alias = "alias")]
    Contact {
        #[command(subcommand)]
        action: ContactCmd,
    },
    /// Send a single UTF-8 message read from STDIN until EOF (supports multi-line / keys)
    Send {
        /// Positional target (Room or Identity ID / short fingerprint / contact name)
        target: Option<String>,
        /// Positional sender Identity (ID / short fingerprint / contact name)
        sender_pos: Option<String>,
        #[arg(short = 'r', long, conflicts_with = "to")]
        room: Option<String>,
        #[arg(long, conflicts_with = "room")]
        to: Option<String>,
        #[arg(short = 'i', long)]
        identity: Option<String>,
        #[arg(short = 'R', long)]
        relay: Option<String>,
        #[arg(short = 't', long)]
        ttl: Option<String>,
        #[arg(short = 'm', long)]
        memory: bool,
    },
    /// Open an interactive STDIO Room or personal inbox session (can omit `open`: `plica family me`)
    Open {
        /// Positional target (Room or Identity ID / short fingerprint / contact name)
        target: Option<String>,
        /// Positional sender Identity (ID / short fingerprint / contact name)
        identity_pos: Option<String>,
        #[arg(short = 'r', long, conflicts_with = "inbox")]
        room: Option<String>,
        #[arg(long, conflicts_with = "room")]
        inbox: Option<String>,
        #[arg(short = 'i', long)]
        identity: Option<String>,
        #[arg(short = 'R', long)]
        relay: Option<String>,
        #[arg(short = 'p', long, conflicts_with = "memory")]
        persistent: bool,
        #[arg(short = 'm', long, conflicts_with = "persistent")]
        memory: bool,
        #[arg(short = 'a', long)]
        alias: bool,
        #[arg(long)]
        history: Option<usize>,
        /// Allow `/stdout` and `/stdout!` commands when STDIN is a non-interactive pipe
        #[arg(long)]
        allow_stdout_cmd: bool,
        /// Show verbose per-message `STORED` and full hex diagnostics on STDERR
        #[arg(short = 'v', long)]
        verbose: bool,
        /// Force canonical 5-column TSV output even on an interactive terminal
        #[arg(long, conflicts_with = "pretty")]
        tsv: bool,
        /// Force human-readable expanded multi-line output even when piped
        #[arg(long, conflicts_with = "tsv")]
        pretty: bool,
    },
    /// Export verified local message history (5-column TSV when piped; human-readable on TTY or `--pretty`)
    Log {
        /// Positional target (Room or Identity ID / short fingerprint / contact name)
        target: Option<String>,
        #[arg(short = 'r', long, conflicts_with = "inbox")]
        room: Option<String>,
        #[arg(long, conflicts_with = "room")]
        inbox: Option<String>,
        #[arg(long)]
        since: Option<String>,
        #[arg(long)]
        until: Option<String>,
        #[arg(long)]
        by_received: bool,
        #[arg(short = 'n', long)]
        last: Option<usize>,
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
    Archive {
        #[command(subcommand)]
        action: ArchiveCmd,
    },
}

#[derive(Subcommand)]
enum IdentityCmd {
    New,
    List,
    Import {
        /// Armored credential file, or - to read directly from stdin
        file: PathBuf,
    },
    Export {
        id: String,
        #[arg(long)]
        private: bool,
    },
    Remove {
        id: String,
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
enum RoomCmd {
    New,
    List,
    Import {
        /// Armored credential file, or - to read directly from stdin
        file: PathBuf,
    },
    Export {
        id: String,
        #[arg(long)]
        private: bool,
    },
    Remove {
        id: String,
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
enum ContactCmd {
    List,
    Set {
        id: String,
        name: String,
        #[arg(short = 'R', long)]
        relay: Option<String>,
        #[arg(short = 't', long)]
        ttl: Option<String>,
    },
    Remove {
        id: String,
    },
}

#[derive(Subcommand)]
enum ArchiveCmd {
    Export {
        file: PathBuf,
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
    Import {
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
        Commands::Identity {
            action: IdentityCmd::List,
        } => {
            if let Some(state) = LocalState::open_readonly(&home)? {
                let aliases = state.load_contacts()?;
                for rec in state.list_identities()? {
                    let role = if rec.has_private { "private" } else { "public" };
                    let alias = aliases.get(&rec.id.to_hex()).unwrap_or("-");
                    println!("{}\t{}\t{}\t{}", rec.id, rec.inbox_room_id, role, alias);
                }
            }
            return Ok(());
        }
        Commands::Room {
            action: RoomCmd::List,
        } => {
            if let Some(state) = LocalState::open_readonly(&home)? {
                let aliases = state.load_contacts()?;
                for rec in state.list_rooms()? {
                    let role = if rec.has_private {
                        "read-write"
                    } else {
                        "send-only"
                    };
                    let alias = aliases.get(&rec.id.to_hex()).unwrap_or("-");
                    println!("{}\t{}\t{}", rec.id, role, alias);
                }
            }
            return Ok(());
        }
        Commands::Contact {
            action: ContactCmd::List,
        } => {
            if let Some(state) = LocalState::open_readonly(&home)? {
                for (id, entry) in state.list_contacts()? {
                    println!(
                        "{id}\t{}\t{}\t{}",
                        entry.alias,
                        entry.relay.as_deref().unwrap_or("-"),
                        entry.ttl.as_deref().unwrap_or("-")
                    );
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
            IdentityCmd::New => {
                let keystore = open_reconciled_keystore(&state, &home)?;
                let id = Identity::generate()?;
                state.save_identity_private(&id, keystore.as_ref())?;
                println!("{}\t{}", id.id(), id.inbox_room_id());
            }
            IdentityCmd::List => unreachable!("handled in read-only fast path"),
            IdentityCmd::Import { file } => {
                let raw = read_bounded_armor_file(&file)?;
                match parse_armor(&raw)? {
                    Credential::IdentityPrivate(id) => {
                        let keystore = open_reconciled_keystore(&state, &home)?;
                        state.save_identity_private(&id, keystore.as_ref())?;
                        eprintln!(
                            "imported private identity {} (inbox {})",
                            id.id(),
                            id.inbox_room_id()
                        );
                    }
                    Credential::IdentityPublic(card) => {
                        state.save_identity_public(&card)?;
                        eprintln!(
                            "imported public identity {} (inbox {})",
                            card.id(),
                            card.inbox_room_id()
                        );
                    }
                    _ => return Err("file does not contain a plica identity credential".into()),
                }
            }
            IdentityCmd::Export { id, private } => {
                let resolved = state.resolve_known_id(&id, &aliases, false, true)?;
                let iid = IdentityId::from_hex(&resolved).ok_or("invalid IdentityID")?;
                if private {
                    let keystore = open_reconciled_keystore(&state, &home)?;
                    let full = state.load_identity_private(&iid, keystore.as_ref())?;
                    let armor = Zeroizing::new(export_identity_private(&full));
                    write_private_armor(&armor)?;
                } else {
                    let card = state.load_identity_public_card(&iid)?;
                    print!("{}", export_identity_public(&card));
                }
            }
            IdentityCmd::Remove { id, yes } => {
                let keystore = open_reconciled_keystore(&state, &home)?;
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
            RoomCmd::New => {
                let keystore = open_reconciled_keystore(&state, &home)?;
                let room = Room::generate()?;
                state.save_room_private(&room, keystore.as_ref())?;
                println!("{}", room.id());
            }
            RoomCmd::List => unreachable!("handled in read-only fast path"),
            RoomCmd::Import { file } => {
                let raw = read_bounded_armor_file(&file)?;
                match parse_armor(&raw)? {
                    Credential::RoomPrivate(room) => {
                        let keystore = open_reconciled_keystore(&state, &home)?;
                        state.save_room_private(&room, keystore.as_ref())?;
                        eprintln!("imported private room {}", room.id());
                    }
                    Credential::RoomPublic(pub_room) => {
                        state.save_room_public(&pub_room)?;
                        eprintln!("imported public room {}", pub_room.id());
                    }
                    _ => return Err("file does not contain a plica room credential".into()),
                }
            }
            RoomCmd::Export { id, private } => {
                let resolved = state.resolve_known_id(&id, &aliases, true, false)?;
                let rid = RoomId::from_hex(&resolved).ok_or("invalid RoomID")?;
                if private {
                    let keystore = open_reconciled_keystore(&state, &home)?;
                    let room = state.load_room_private(&rid, keystore.as_ref())?;
                    let armor = Zeroizing::new(export_room_private(&room));
                    write_private_armor(&armor)?;
                } else {
                    let rec = state.get_room_record(&rid)?.ok_or("room not found")?;
                    let pub_room = RoomPublic::from_bytes(&rec.public_key)?;
                    print!("{}", export_room_public(&pub_room));
                }
            }
            RoomCmd::Remove { id, yes } => {
                let keystore = open_reconciled_keystore(&state, &home)?;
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

        Commands::Contact { action } => match action {
            ContactCmd::List => unreachable!("handled in read-only fast path"),
            ContactCmd::Set {
                id,
                name,
                relay,
                ttl,
            } => {
                let resolved = state.resolve_known_id(&id, &aliases, true, true)?;
                state.set_contact(&resolved, &name, relay, ttl)?;
                eprintln!("contact set: {resolved} -> {name}");
            }
            ContactCmd::Remove { id } => {
                let resolved = state.resolve_known_id(&id, &aliases, true, true)?;
                if state.remove_contact(&resolved)? {
                    eprintln!("removed contact {resolved}");
                } else {
                    eprintln!("no contact found for {resolved}");
                }
            }
        },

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
            let keystore = open_reconciled_keystore(&state, &home)?;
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
            let keystore = open_reconciled_keystore(&state, &home)?;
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
        .ok_or("--relay is required (or set relay on contact / default_relay in config.toml)")?;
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
    }
}
