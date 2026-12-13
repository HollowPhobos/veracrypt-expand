mod crc;
mod crypto;
mod expand;
mod header;
mod inuse;
mod kdf;
mod keyfile;
mod logging;

use std::io::{BufRead, IsTerminal, Write};
use std::path::PathBuf;

use anyhow::{Result, bail};
use clap::Parser;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    version,
    about = "Expand a VeraCrypt file container",
    long_about = "Grows the container, fills the new space with random data, and rewrites both volume headers \
                  for the new size. The filesystem inside is not touched; grow it afterwards with its own tool."
)]
struct Args {
    #[arg(help = "The container file; it must not be mounted")]
    container: PathBuf,

    #[arg(
        short,
        long,
        help = "New total size (\"80G\") or growth (\"+30G\"); K, M, G, T are binary units"
    )]
    size: String,

    #[arg(
        short,
        long = "keyfile",
        help = "Keyfile or keyfile directory; repeat for several"
    )]
    keyfiles: Vec<PathBuf>,

    #[arg(
        long,
        default_value_t = 0,
        help = "The volume's PIM, if it was created with one"
    )]
    pim: u32,

    #[arg(
        long,
        help = "Hash/KDF of the volume (sha512, whirlpool, sha256, blake2s, streebog, argon2id); default: try all"
    )]
    hash: Option<String>,

    #[arg(
        long,
        help = "Leave the new space unfilled: faster, but reveals how much of the volume holds data"
    )]
    quick: bool,

    #[arg(
        long,
        help = "Confirm there is no hidden volume inside; expansion destroys it and it cannot be detected"
    )]
    no_hidden_volume: bool,

    #[arg(short, long, help = "Don't ask for confirmation")]
    yes: bool,

    #[arg(long, help = "Read the password from the first line of stdin")]
    password_stdin: bool,

    #[arg(long, help = "Check everything and print the plan, but write nothing")]
    dry_run: bool,

    #[arg(short, long, help = "Print the step log to stderr")]
    verbose: bool,

    #[arg(long, help = "Append the step log to this file")]
    log_file: Option<PathBuf>,
}

fn main() {
    let args = Args::parse();
    if let Err(e) = logging::init(args.verbose, args.log_file.as_deref()) {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
    if let Err(e) = run(args) {
        log!("failed: {e:#}");
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}

fn run(args: Args) -> Result<()> {
    log!(
        "veracrypt-expand {} start: container {}, size {}, hash {}, pim {}, {} keyfile(s), quick {}, dry run {}",
        env!("CARGO_PKG_VERSION"),
        args.container.display(),
        args.size,
        args.hash.as_deref().unwrap_or("auto"),
        if args.pim == 0 { "default" } else { "custom" },
        args.keyfiles.len(),
        args.quick,
        args.dry_run
    );
    let users = inuse::users(&args.container);
    log!(
        "in-use check: {}",
        if users.is_empty() {
            "not in use".to_string()
        } else {
            users.join("; ")
        }
    );
    if !users.is_empty() {
        bail!(
            "{} is in use; dismount it first:\n  {}",
            args.container.display(),
            users.join("\n  ")
        );
    }

    let new_size = expand::parse_size(&args.size)?;
    let prfs = match &args.hash {
        Some(h) => vec![kdf::Prf::parse(h)?],
        None => kdf::ALL.to_vec(),
    };

    let password = read_password(&args)?;
    let kdf_input = keyfile::apply(&password, &args.keyfiles)?;
    drop(password);

    eprintln!(
        "decrypting header{}",
        if args.hash.is_none() {
            " (trying all KDFs)"
        } else {
            ""
        }
    );
    let plan = expand::prepare(&expand::Request {
        path: &args.container,
        password: &kdf_input,
        pim: args.pim,
        prfs: &prfs,
        new_size,
        quick: args.quick,
    })?;

    eprintln!("{}:\n{}", args.container.display(), plan.summary());
    if plan.master_key_vulnerable() {
        eprintln!(
            "warning: this volume's XTS master keys are identical, which VeraCrypt flags as vulnerable; consider re-creating it"
        );
    }
    if args.dry_run {
        log!("dry run: nothing written");
        eprintln!("dry run: nothing written");
        return Ok(());
    }

    if !args.no_hidden_volume
        && !confirm(
            "Does this volume contain a hidden volume? Expansion would destroy it. Type 'no' to continue: ",
            "no",
        )?
    {
        bail!("aborted");
    }
    if !args.yes
        && !confirm(
            "Expand? Back up the container first. Type 'yes' to continue: ",
            "yes",
        )?
    {
        bail!("aborted");
    }

    let users = inuse::users(&args.container);
    if !users.is_empty() {
        bail!(
            "{} was mounted while waiting for confirmation:\n  {}",
            args.container.display(),
            users.join("\n  ")
        );
    }
    expand::run(plan, &kdf_input, args.pim)?;

    eprintln!(
        "done. To grow the filesystem, map the volume without mounting it and run its grow tool, e.g.\n  \
         veracrypt --text --mount --filesystem=none {} \n  sudo resize2fs /dev/mapper/veracryptN",
        args.container.display()
    );
    Ok(())
}

fn read_password(args: &Args) -> Result<Zeroizing<Vec<u8>>> {
    let line = if args.password_stdin {
        let mut s = String::new();
        std::io::stdin().lock().read_line(&mut s)?;
        let trimmed = s.trim_end_matches(['\n', '\r']).to_owned();
        zeroize::Zeroize::zeroize(&mut s);
        trimmed
    } else {
        rpassword::prompt_password(format!("Password for {}: ", args.container.display()))?
    };
    Ok(Zeroizing::new(line.into_bytes()))
}

fn confirm(prompt: &str, expected: &str) -> Result<bool> {
    if !std::io::stdin().is_terminal() {
        bail!("confirmation needed but stdin is not a terminal; pass --yes and --no-hidden-volume");
    }
    eprint!("{prompt}");
    std::io::stderr().flush()?;
    let mut answer = String::new();
    std::io::stdin().lock().read_line(&mut answer)?;
    Ok(answer.trim() == expected)
}
