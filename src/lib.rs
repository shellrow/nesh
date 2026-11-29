//! Command-line entry point for nesh. The versioned automation interface is CLI JSON output.

mod capabilities;
mod change;
mod cli;
mod dns;
mod error;
mod inspect;
mod model;
mod output;
mod platform;
mod stream;
use cli::Query;
use error::{Error, Result};
use std::{
    ffi::OsString,
    io::{self, Write},
};
fn run(mut args: Vec<OsString>, machine: bool, path: &mut Option<String>) -> Result<()> {
    let root = cli::grammar();
    let top = args
        .iter()
        .enumerate()
        .skip(1)
        .find(|(_, s)| s.as_os_str() != "--json")
        .map(|(i, _)| i);
    if top.is_none() {
        return print_plain(&root.clone().render_long_help().to_string());
    }
    let top = top.unwrap();
    if args[top] == "help" {
        let mut cmd = root.clone();
        cmd.build();
        let mut depth = 0;
        for token in args
            .iter()
            .skip(top + 1)
            .filter(|a| a.as_os_str() != "--json")
        {
            cmd = cmd
                .find_subcommand(token.to_str().unwrap_or(""))
                .cloned()
                .ok_or_else(|| Error::usage(format!("Unknown help path at {token:?}")))?;
            depth += 1;
            if depth > 2 {
                return Err(Error::usage("Unexpected help argument"));
            }
        }
        return print_plain(&cmd.render_long_help().to_string());
    }
    if let Some((_, _, verbs)) = cli::GROUPS
        .iter()
        .find(|(g, a, _)| args[top] == *g || (!a.is_empty() && args[top] == *a))
    {
        let next = args
            .iter()
            .skip(top + 1)
            .find(|s| s.as_os_str() != "--json");
        if next.is_none()
            || next
                .is_some_and(|s| s.to_string_lossy().starts_with('-') && s != "--help" && s != "-h")
        {
            args.insert(top + 1, verbs[0].into());
        }
    }
    let matches = match root.try_get_matches_from(args) {
        Ok(m) => m,
        Err(e) => match e.kind() {
            clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion => {
                return print_plain(e.to_string().trim_end());
            }
            _ => return Err(Error::usage(e.to_string().trim_end())),
        },
    };
    let Some((g, parent)) = matches.subcommand() else {
        return print_plain(&cli::grammar().render_long_help().to_string());
    };
    let (v, m) = parent.subcommand().unwrap_or(("", parent));
    let q = Query {
        group: g.into(),
        verb: v.into(),
        args: m.clone(),
    };
    *path = Some(q.path());
    cli::validate(&q)?;
    stream::install_interrupt_handler();
    if q.verb == "watch" || q.group == "monitor" {
        return stream::run(&q, machine);
    }
    let (p, inv) = if matches!(
        v,
        "add" | "replace" | "set" | "delete" | "clear" | "propose"
    ) {
        (change::run(&q)?, None)
    } else {
        inspect::snapshot_for_output(&q, machine)?
    };
    if let Err(mut e) = stream::interrupt() {
        if p.kind == "mutation" {
            e.details().observed = p.data["after"].as_array().and_then(|a| a.first()).cloned();
            e.details().target = p.data["target"].as_str().map(str::to_owned);
        }
        return Err(e);
    }
    output::emit(&q, p, machine, inv.as_ref())
}
fn print_plain(s: &str) -> Result<()> {
    writeln!(io::stdout().lock(), "{}", s.trim_end()).map_err(|e| {
        if e.kind() == io::ErrorKind::BrokenPipe {
            Error::new(0, "closed_pipe", "Output pipe closed")
        } else {
            Error::io("stdout", e)
        }
    })
}
/// Execute the process arguments and return the CLI exit status.
///
/// Call once from the executable's main function. Commands write to the process's
/// standard streams and may install a process-wide interrupt handler.
pub fn main_entry() -> u8 {
    let args = std::env::args_os().collect::<Vec<_>>();
    let machine = args
        .iter()
        .skip(1)
        .take_while(|s| s.as_os_str() != "--")
        .any(|s| s == "--json");
    let mut path = None;
    match run(args, machine, &mut path) {
        Ok(()) => 0,
        Err(e) => {
            if e.exit != 0 {
                let message = if machine {
                    e.diagnostic(path.as_deref()).to_string()
                } else {
                    e.human()
                };
                let _ = writeln!(io::stderr().lock(), "{message}");
            }
            e.exit
        }
    }
}
