// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2026 Zainium Dynamics

//! zsentinel: the command-line tool.

use std::ffi::{OsStr, OsString};
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use anyhow::{Context, Result, bail};
use clap::{CommandFactory, Parser, Subcommand};

mod verify;
#[cfg(feature = "watch")]
mod watch;
use zsentinel_core::{Coverage, MIN_ABI, Policy, Workspace};

/// Run a program inside a Landlock sandbox and watch it with eBPF.
#[derive(Parser)]
#[command(name = "zsentinel", version)]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run a program in its sandbox: `zsentinel run claude`.
    #[command(alias = "guard")]
    Run(RunArgs),
    /// Try known escapes from inside an agent sandbox and report which this
    /// machine blocks.
    #[command(alias = "verify")]
    Check {
        /// Also run the probes when the kernel leaves known escapes open.
        #[arg(long)]
        allow_weaker: bool,
    },
    /// List the installed policies, the names `run -p` takes.
    List,
    /// Write a starter policy file you can edit.
    #[command(alias = "init-policy")]
    Init {
        /// Where to write it.
        #[arg(short, long, default_value = "policy.toml")]
        output: PathBuf,
        /// Overwrite the file if it already exists.
        #[arg(long)]
        force: bool,
        /// Write an AI-agent policy: the agent may write only its workspace.
        #[arg(long)]
        agent: bool,
        /// The agent's workspace (implies --agent). Default:
        /// /overlayer/agents/workspace on Zainium, ~/agent-workspace elsewhere.
        #[arg(short = 'C', long = "dir", alias = "workspace")]
        dir: Option<PathBuf>,
        /// Install the policies that come with zsentinel (claude, codex, ...)
        /// in ~/.local/share/zsentinel/policies, for `cargo install` users.
        #[arg(long, conflicts_with_all = ["output", "agent", "dir"])]
        policies: bool,
    },
    /// Like run, and print every file the program opens, program it runs
    /// and socket it uses (needs root: run with elevate).
    #[cfg(feature = "watch")]
    Watch {
        #[command(flatten)]
        run: RunArgs,
        /// Write the events to this file instead of stderr.
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Run a program like watch does and write a policy for what it did
    /// (needs root), or with --from write one from a watch log.
    Learn {
        /// The policy to start from and to run under. Default: the one
        /// named after the program. Needed with --from.
        #[arg(short, long)]
        policy: Option<PathBuf>,
        /// The project or workspace folder, instead of the policy's.
        #[arg(short = 'C', long = "dir", alias = "workspace")]
        dir: Option<PathBuf>,
        /// Run an agent even when this kernel leaves known escapes open.
        #[arg(long)]
        allow_weaker: bool,
        /// Where to write the policy. The events go next to it, in
        /// FILE.events.
        #[arg(short, long)]
        output: PathBuf,
        /// Overwrite the policy file if it already exists.
        #[arg(long)]
        force: bool,
        /// Learn from this watch log instead of running anything.
        #[arg(long, conflicts_with = "command")]
        from: Option<PathBuf>,
        /// The program and its arguments, as for run.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<OsString>,
    },
    /// Print shell completions: `zsentinel completions bash > zsentinel.bash`.
    Completions { shell: clap_complete::Shell },
    /// Print the man page, in roff.
    #[command(hide = true)]
    Manpage,
    #[command(name = "__probe", hide = true)]
    Probe { name: String, arg: String },
}

/// What run and watch take.
#[derive(clap::Args)]
struct RunArgs {
    /// The policy: a file, or the name of an installed one. Default: the
    /// one named after the program (`claude` for `claude`).
    #[arg(short, long)]
    policy: Option<PathBuf>,
    /// The project or workspace folder, instead of the policy's.
    #[arg(short = 'C', long = "dir", alias = "workspace")]
    dir: Option<PathBuf>,
    /// Run an agent even when this kernel leaves known escapes open.
    #[arg(long)]
    allow_weaker: bool,
    /// The program and its arguments. Everything after the program goes to
    /// it, so `zsentinel run claude -p hi` passes `-p hi` to claude.
    #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
    command: Vec<OsString>,
}

fn main() -> Result<ExitCode> {
    let cli = Cli::parse();
    match cli.command {
        Cmd::Check { allow_weaker } => verify::verify(allow_weaker),
        #[cfg(feature = "watch")]
        Cmd::Watch { run, output } => watch::watch(watch::Args {
            policy: policy_for(
                run.policy.as_deref(),
                &run.command,
                &zsentinel_core::policy_dirs(),
            )?,
            workspace: run.dir,
            allow_weaker: run.allow_weaker,
            output,
            command: run.command,
        }),
        Cmd::Probe { name, arg } => Ok(verify::probe(&name, &arg)),
        Cmd::Completions { shell } => {
            clap_complete::generate(shell, &mut Cli::command(), "zsentinel", &mut io::stdout());
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Manpage => {
            clap_mangen::Man::new(Cli::command()).render(&mut io::stdout())?;
            Ok(ExitCode::SUCCESS)
        }
        Cmd::List => list().map(|()| ExitCode::SUCCESS),
        Cmd::Init {
            force,
            policies: true,
            ..
        } => install_shipped(force).map(|()| ExitCode::SUCCESS),
        Cmd::Init {
            output,
            force,
            agent,
            dir,
            ..
        } => init_policy(output, force, agent, dir).map(|()| ExitCode::SUCCESS),
        Cmd::Learn {
            policy,
            dir,
            allow_weaker,
            output,
            force,
            from,
            command,
        } => {
            if !force && output.exists() {
                bail!(
                    "{} already exists (use --force to overwrite)",
                    output.display()
                );
            }
            if let Some(from) = from {
                let policy = policy.context("--from needs -p, the policy the watched run used")?;
                let policy = zsentinel_core::find_policy(&policy, &zsentinel_core::policy_dirs())?;
                return learn_from(&policy, dir.as_deref(), &from, &output)
                    .map(|()| ExitCode::SUCCESS);
            }
            if command.is_empty() {
                bail!("give a program to learn from, or --from a watch log");
            }
            learn_live(policy, dir, allow_weaker, output, command)
        }
        Cmd::Run(run) => {
            // run only returns if the program never started: the sandbox
            // couldn't be set up, or exec failed. Say so with its own exit
            // code, as env and timeout do, so learn can tell it apart from
            // the program failing.
            let started = policy_for(
                run.policy.as_deref(),
                &run.command,
                &zsentinel_core::policy_dirs(),
            )
            .and_then(|policy| run_sandboxed(policy, run.dir, run.allow_weaker, run.command));
            match started {
                Ok(()) => Ok(ExitCode::SUCCESS),
                Err(e) => {
                    eprintln!("Error: {e:?}");
                    Ok(ExitCode::from(RUN_FAILED))
                }
            }
        }
    }
}

/// The exit code of `zsentinel run` when the program could not be started.
pub const RUN_FAILED: u8 = 125;

/// The policy file for `-p`, or without it the installed policy named
/// after the program. Never a policy file that merely sits in the current
/// folder under the program's name.
fn policy_for(arg: Option<&Path>, command: &[OsString], dirs: &[PathBuf]) -> Result<PathBuf> {
    if let Some(arg) = arg {
        if arg.exists() || arg.components().count() != 1 {
            return Ok(arg.to_path_buf());
        }
        return installed_or_shipped(arg, dirs);
    }
    let name = Path::new(&command[0])
        .file_name()
        .context("the program has no file name")?;
    installed_or_shipped(Path::new(name), dirs).with_context(|| {
        format!(
            "no policy is named after {}: pass one with -p (zsentinel list shows them)",
            name.to_string_lossy()
        )
    })
}

/// The installed policy called `name`. If there is none but zsentinel ships
/// one by that name, it is written to the shipped policy folder first, the
/// way `init --policies` would, so `zsentinel run claude` works right after
/// `cargo install`. Not as root: the file would belong to root.
fn installed_or_shipped(name: &Path, dirs: &[PathBuf]) -> Result<PathBuf> {
    let missing = match zsentinel_core::find_installed_policy(name, dirs) {
        Ok(path) => return Ok(path),
        Err(e) => e,
    };
    let stem = name.to_string_lossy();
    let stem = stem.strip_suffix(".toml").unwrap_or(&stem);
    let Some((_, text)) = SHIPPED.iter().find(|(n, _)| *n == stem) else {
        return Err(missing);
    };
    // SAFETY: geteuid never fails.
    if unsafe { libc::geteuid() } == 0 {
        return Err(missing.context(format!(
            "zsentinel ships a {stem} policy: install it first, as yourself, with zsentinel init --policies"
        )));
    }
    let dir = zsentinel_core::shipped_policy_dir().context("HOME is not set")?;
    let path = dir.join(format!("{stem}.toml"));
    std::fs::create_dir_all(&dir).with_context(|| format!("could not create {}", dir.display()))?;
    std::fs::write(&path, text).with_context(|| format!("could not write {}", path.display()))?;
    eprintln!(
        "zsentinel: installed the shipped {stem} policy as {}",
        path.display()
    );
    Ok(path)
}

/// learn with a program: watch it, then learn from the log as the user.
#[cfg(feature = "watch")]
fn learn_live(
    policy: Option<PathBuf>,
    dir: Option<PathBuf>,
    allow_weaker: bool,
    output: PathBuf,
    command: Vec<OsString>,
) -> Result<ExitCode> {
    let policy = policy_for(policy.as_deref(), &command, &zsentinel_core::policy_dirs())?;
    let policy = std::fs::canonicalize(&policy)
        .with_context(|| format!("cannot open {}", policy.display()))?;
    let mut events = output.clone().into_os_string();
    events.push(".events");
    let mut again: Vec<OsString> = vec!["-p".into(), policy.clone().into()];
    if let Some(d) = &dir {
        again.extend(["-C".into(), d.clone().into()]);
    }
    again.extend([
        "--force".into(),
        "--from".into(),
        events.clone(),
        "-o".into(),
        output.into(),
    ]);
    watch::learn(
        watch::Args {
            policy,
            workspace: dir,
            allow_weaker,
            output: Some(events.into()),
            command,
        },
        again,
    )
}

#[cfg(not(feature = "watch"))]
fn learn_live(
    _: Option<PathBuf>,
    _: Option<PathBuf>,
    _: bool,
    _: PathBuf,
    _: Vec<OsString>,
) -> Result<ExitCode> {
    bail!("this zsentinel was built without watch, so it can only learn --from a watch log")
}

/// Build a policy from a watch log and the policy the run used.
fn learn_from(policy_path: &Path, dir: Option<&Path>, from: &Path, output: &Path) -> Result<()> {
    use zsentinel_core::learn;
    let base = Policy::load(policy_path)?;
    let log =
        std::fs::read_to_string(from).with_context(|| format!("cannot read {}", from.display()))?;
    let home = std::env::var_os("HOME").context("HOME is not set")?;
    let home = std::fs::canonicalize(&home).unwrap_or_else(|_| PathBuf::from(home));

    // What the run was allowed, the same way run works it out.
    let paths = zsentinel_core::resolve_paths(&base);
    let mut read_write = paths.read_write;
    let workspace = dir
        .map(Path::to_path_buf)
        .or_else(|| base.workspace.clone())
        .and_then(|w| zsentinel_core::workspace::expand_home(&w).ok())
        .and_then(|w| std::fs::canonicalize(w).ok());
    if let Some(ws) = &workspace {
        read_write.push(ws.clone());
        if base.keep_home {
            read_write.push(home.join(".cache/zsentinel/tmp").join(&base.name));
        }
    }
    let allowed = learn::Allowed {
        read_only: paths.read_only,
        read_write,
        home: home.clone(),
        workspace,
    };

    let events: Vec<learn::Event> = log.lines().filter_map(learn::parse_line).collect();
    let learned = learn::learn(&events, &allowed);
    let dropped = learn::lost_events(&log);
    std::fs::write(output, learn::render(&base, &learned, &home, dropped))
        .with_context(|| format!("cannot write {}", output.display()))?;
    let ports = learned.tcp_connect.len() + learned.tcp_bind.len() + learned.udp_connect.len();
    eprintln!(
        "zsentinel: wrote {} from {} events: {} paths and {ports} ports added, {} things not granted",
        output.display(),
        events.len(),
        learned.paths.len(),
        learned.not_granted.len()
    );
    if dropped > 0 {
        eprintln!("zsentinel: warning: {dropped} events were lost, so the policy is incomplete");
    }
    Ok(())
}

/// Each policy folder, and the policies in it with the first line of
/// their header comment.
fn list() -> Result<()> {
    let mut out = String::new();
    for dir in zsentinel_core::policy_dirs() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            out += &format!("{} (none)\n", dir.display());
            continue;
        };
        out += &format!("{}\n", dir.display());
        let mut files: Vec<PathBuf> = entries
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().is_some_and(|e| e == "toml"))
            .collect();
        files.sort();
        for file in files {
            let name = file.file_stem().unwrap_or_default().to_string_lossy();
            let text = std::fs::read_to_string(&file).unwrap_or_default();
            let about = text
                .lines()
                .next()
                .and_then(|l| l.strip_prefix('#'))
                .map(|l| l.trim().trim_start_matches("zsentinel policy:").trim())
                .unwrap_or("")
                .trim_end_matches('.');
            out += &format!("  {name:<16} {about}\n");
        }
    }
    // `zsentinel list | head` closes the pipe early; that's not an error.
    match std::io::stdout().write_all(out.as_bytes()) {
        Err(e) if e.kind() != std::io::ErrorKind::BrokenPipe => Err(e.into()),
        _ => Ok(()),
    }
}

/// The policies in `policies/`, built into the binary so that a zsentinel
/// from `cargo install` can install them.
const SHIPPED: &[(&str, &str)] = &[
    ("ai-agent", include_str!("../policies/ai-agent.toml")),
    (
        "ai-agent-linux",
        include_str!("../policies/ai-agent-linux.toml"),
    ),
    ("aider", include_str!("../policies/aider.toml")),
    ("build", include_str!("../policies/build.toml")),
    ("claude", include_str!("../policies/claude.toml")),
    ("codex", include_str!("../policies/codex.toml")),
    ("copilot", include_str!("../policies/copilot.toml")),
    (
        "cursor-agent",
        include_str!("../policies/cursor-agent.toml"),
    ),
    ("gemini", include_str!("../policies/gemini.toml")),
    ("goose", include_str!("../policies/goose.toml")),
    ("opencode", include_str!("../policies/opencode.toml")),
    ("qwen", include_str!("../policies/qwen.toml")),
    ("read-only", include_str!("../policies/read-only.toml")),
];

/// Writes SHIPPED to the shipped policy folder. Files that are already
/// there are kept unless `force`, since you may have edited them.
fn install_shipped(force: bool) -> Result<()> {
    let dir = zsentinel_core::shipped_policy_dir().context("HOME is not set")?;
    std::fs::create_dir_all(&dir).with_context(|| format!("could not create {}", dir.display()))?;
    let (mut written, mut kept) = (0, Vec::new());
    for (name, text) in SHIPPED {
        let path = dir.join(format!("{name}.toml"));
        if path.exists() && !force {
            kept.push(*name);
            continue;
        }
        std::fs::write(&path, text)
            .with_context(|| format!("could not write {}", path.display()))?;
        written += 1;
    }
    println!("zsentinel: {written} policies written to {}", dir.display());
    if !kept.is_empty() {
        println!(
            "zsentinel: kept your copies of {} (--force replaces them)",
            kept.join(", ")
        );
    }
    Ok(())
}

fn init_policy(
    output: PathBuf,
    force: bool,
    agent: bool,
    workspace: Option<PathBuf>,
) -> Result<()> {
    if output.exists() && !force {
        bail!(
            "{} already exists (use --force to overwrite)",
            output.display()
        );
    }
    let flavour = if zsentinel_core::is_zainium() {
        "Zainium OS"
    } else {
        "Linux"
    };
    let (text, kind) = if agent || workspace.is_some() {
        let ws = workspace.unwrap_or_else(zsentinel_core::default_workspace);
        (zsentinel_core::agent_policy(&ws), "AI-agent")
    } else {
        (zsentinel_core::starter_policy().to_string(), "starter")
    };
    std::fs::write(&output, text).with_context(|| format!("cannot write {}", output.display()))?;
    eprintln!(
        "zsentinel: wrote a {flavour} {kind} policy to {}",
        output.display()
    );
    Ok(())
}

fn run_sandboxed(
    policy_path: PathBuf,
    workspace: Option<PathBuf>,
    allow_weaker: bool,
    command: Vec<OsString>,
) -> Result<()> {
    let policy_path = zsentinel_core::find_policy(&policy_path, &zsentinel_core::policy_dirs())?;
    let policy = Policy::load(&policy_path)?;

    // The workspace, if any: create it private (0700) before anything else,
    // or with keep_home check the project folder. Then the agent's own
    // folders, which must exist before Landlock can grant them.
    let workspace = match workspace.or_else(|| policy.workspace.clone()) {
        Some(path) if policy.keep_home => Some(Workspace::project(&path, &policy.name)?),
        Some(path) => Some(Workspace::prepare(&path)?),
        None => None,
    };
    zsentinel_core::create_agent_dirs(&policy.agent_dirs)?;

    // What this kernel can enforce. An agent is not started if something
    // it needs is missing, unless the user accepts that with --allow-weaker.
    let cov = Coverage::detect();
    let gaps = if cov.abi >= MIN_ABI {
        cov.gaps(&policy.network)
    } else {
        Vec::new()
    };
    if !gaps.is_empty() {
        let list = gaps.join("\n  - ");
        if workspace.is_some() && !allow_weaker {
            bail!(
                "this kernel (Landlock ABI {}) leaves these open for an agent:\n  - {list}\n\
                 The agent was NOT started. Upgrade the kernel, or pass --allow-weaker \
                 to run it anyway.",
                cov.abi
            );
        }
        eprintln!(
            "zsentinel: warning: Landlock ABI {} leaves these open:\n  - {list}",
            cov.abi
        );
    }

    // Resolve the policy's paths; the workspace and its tmp are writable.
    let mut paths = zsentinel_core::resolve_paths(&policy);
    if let Some(ws) = &workspace {
        paths.read_write.push(ws.root.clone());
        if ws.keep_home {
            paths.read_write.push(ws.tmp.clone());
        }
    }
    for p in &paths.not_real {
        eprintln!(
            "zsentinel: note: {} is not a real path here (on Zainium OS it only \
             exists through libsys_resolver), skipped; use the /overlayer path",
            p.display()
        );
    }
    for p in &paths.missing {
        eprintln!(
            "zsentinel: note: {} does not exist here, skipped",
            p.display()
        );
    }

    // Landlock, then seccomp for what Landlock does not cover. No way back.
    zsentinel_core::apply(&paths, &policy.network, cov)?;
    zsentinel_core::seccomp::install(!policy.network.udp_connect.is_empty())?;
    eprintln!(
        "zsentinel: policy \"{}\" enforced (Landlock ABI {})",
        policy.name, cov.abi
    );

    // A clean environment: the allowlist, then (for an agent) TMPDIR, and
    // unless keep_home also HOME and the XDG folders, inside the workspace.
    let mut cmd = match zainium_loader_for(&command[0]) {
        Some((loader, program)) => {
            let mut c = Command::new(loader);
            c.arg(program).args(&command[1..]);
            c
        }
        None => {
            let mut c = Command::new(&command[0]);
            c.args(&command[1..]);
            c
        }
    };
    cmd.env_clear()
        .envs(zsentinel_core::env::allowed_env(&policy.env_allow));
    if let Some(ws) = &workspace {
        eprintln!("zsentinel: workspace {}", ws.root.display());
        cmd.envs(ws.env()).current_dir(&ws.root);
    }

    // File descriptors opened before Landlock are not covered by it, so
    // none but stdin, stdout and stderr survive the exec.
    close_inherited_fds()?;

    // exec() replaces this process with the program, which keeps the
    // sandbox. It only returns if it failed.
    let err = cmd.exec();
    Err(err).with_context(|| format!("could not start {:?}", command[0]))
}

/// Where Zainium OS keeps its musl loader; there is no /lib.
const ZAINIUM_LOADER: &str = "/overlayer/syshub/x86_64-zainium-linux-musl/lib/ld-musl-x86_64.so.1";

/// Programs built elsewhere, Claude Code among them, name their ELF loader
/// by an FHS path such as /lib/ld-musl-x86_64.so.1. On Zainium OS that
/// path only exists through libsys_resolver, which a static zsentinel (the
/// one `cargo install` builds) doesn't load, so exec fails with ENOENT. In
/// that case run the program through the system's loader, which takes the
/// program as its first argument. Returns the loader and the program's path.
fn zainium_loader_for(program: &OsStr) -> Option<(&'static str, PathBuf)> {
    if !zsentinel_core::is_zainium() {
        return None;
    }
    let path = find_program(program)?;
    let interp = elf_interpreter(&path)?;
    let musl = interp.file_name()?.to_str()?.starts_with("ld-musl-x86_64");
    (musl && !interp.exists() && Path::new(ZAINIUM_LOADER).exists())
        .then_some((ZAINIUM_LOADER, path))
}

/// `program` as exec would find it: a path as given, else the first match
/// in PATH.
fn find_program(program: &OsStr) -> Option<PathBuf> {
    let p = Path::new(program);
    if p.components().count() > 1 {
        return Some(p.to_path_buf());
    }
    std::env::split_paths(&std::env::var_os("PATH")?)
        .map(|d| d.join(p))
        .find(|f| f.is_file())
}

/// The PT_INTERP path of a 64-bit little-endian ELF file, if it has one.
fn elf_interpreter(path: &Path) -> Option<PathBuf> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = std::fs::File::open(path).ok()?;
    let mut head = [0u8; 64];
    f.read_exact(&mut head).ok()?;
    // ELF magic, ELFCLASS64, ELFDATA2LSB.
    if head[..4] != *b"\x7fELF" || head[4] != 2 || head[5] != 1 {
        return None;
    }
    let u16_at = |b: &[u8], o: usize| u16::from_le_bytes([b[o], b[o + 1]]) as u64;
    let u64_at = |b: &[u8], o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap());
    let (phoff, phentsize, phnum) = (
        u64_at(&head, 0x20),
        u16_at(&head, 0x36),
        u16_at(&head, 0x38),
    );
    let mut ph = [0u8; 56];
    for i in 0..phnum {
        f.seek(SeekFrom::Start(phoff + i * phentsize)).ok()?;
        f.read_exact(&mut ph).ok()?;
        const PT_INTERP: u32 = 3;
        if u32::from_le_bytes(ph[..4].try_into().unwrap()) != PT_INTERP {
            continue;
        }
        let (off, len) = (u64_at(&ph, 8), u64_at(&ph, 32));
        let mut name = vec![0u8; len.min(4096) as usize];
        f.seek(SeekFrom::Start(off)).ok()?;
        f.read_exact(&mut name).ok()?;
        let name = name.split(|&b| b == 0).next()?;
        return Some(PathBuf::from(std::ffi::OsStr::from_bytes(name)));
    }
    None
}

/// Mark every descriptor above stderr close-on-exec (Linux 5.11+).
fn close_inherited_fds() -> Result<()> {
    // SAFETY: close_range only changes descriptor flags; it touches no memory.
    let r = unsafe {
        libc::syscall(
            libc::SYS_close_range,
            3 as libc::c_uint,
            libc::c_uint::MAX,
            libc::CLOSE_RANGE_CLOEXEC,
        )
    };
    if r != 0 {
        bail!(
            "could not close inherited file descriptors: {}",
            std::io::Error::last_os_error()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_args(argv: &[&str]) -> RunArgs {
        match Cli::try_parse_from(argv).unwrap().command {
            Cmd::Run(r) => r,
            _ => panic!("not run: {argv:?}"),
        }
    }

    #[test]
    fn flags_after_the_program_go_to_the_program() {
        let r = run_args(&["zsentinel", "run", "claude", "-p", "hi"]);
        assert!(r.policy.is_none());
        assert_eq!(r.command, ["claude", "-p", "hi"]);

        let r = run_args(&[
            "zsentinel",
            "run",
            "-p",
            "build",
            "-C",
            "/w",
            "--",
            "cargo",
            "-q",
        ]);
        assert_eq!(r.policy, Some(PathBuf::from("build")));
        assert_eq!(r.dir, Some(PathBuf::from("/w")));
        assert_eq!(r.command, ["cargo", "-q"]);
    }

    #[test]
    fn old_names_still_work() {
        let r = run_args(&[
            "zsentinel",
            "guard",
            "-p",
            "x",
            "--workspace",
            "/w",
            "--",
            "true",
        ]);
        assert_eq!(r.dir, Some(PathBuf::from("/w")));
        assert!(matches!(
            Cli::try_parse_from(["zsentinel", "verify"])
                .unwrap()
                .command,
            Cmd::Check { .. }
        ));
        assert!(matches!(
            Cli::try_parse_from(["zsentinel", "init-policy", "--agent"])
                .unwrap()
                .command,
            Cmd::Init { agent: true, .. }
        ));
    }

    #[test]
    fn every_policy_file_is_built_in() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("policies");
        let mut files: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| {
                e.unwrap()
                    .path()
                    .file_stem()
                    .unwrap()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        files.sort();
        let names: Vec<&str> = SHIPPED.iter().map(|(n, _)| *n).collect();
        assert_eq!(files, names);
        for (name, text) in SHIPPED {
            zsentinel_core::Policy::from_toml_str(text).unwrap_or_else(|e| panic!("{name}: {e:#}"));
        }
    }

    #[test]
    fn run_needs_a_program() {
        assert!(Cli::try_parse_from(["zsentinel", "run"]).is_err());
        assert!(Cli::try_parse_from(["zsentinel", "run", "-p", "x"]).is_err());
    }

    #[test]
    fn the_policy_is_named_after_the_program_file() {
        let dir = std::env::temp_dir().join(format!("zs-pf-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("claude.toml"), "").unwrap();
        let dirs = [dir.clone()];
        let found = |prog: &str| policy_for(None, &[prog.into()], &dirs);
        assert_eq!(
            found("/home/u/.local/bin/claude").unwrap(),
            dir.join("claude.toml")
        );
        let err = format!("{:#}", found("sh").unwrap_err());
        assert!(err.contains("no policy is named after sh"), "{err}");
        // -p wins over the program name.
        let p = policy_for(Some(Path::new("/x.toml")), &["claude".into()], &dirs).unwrap();
        assert_eq!(p, PathBuf::from("/x.toml"));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
