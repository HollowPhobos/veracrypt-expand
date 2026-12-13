# veracrypt-expand

Expands VeraCrypt file containers on Linux. VeraCrypt's own expander exists
only for Windows.

It grows the container, fills the new space with random data and rewrites both
volume headers for the new size. The master key stays the same, so the data
inside is untouched. It supports every VeraCrypt cipher and cascade, every
KDF (PBKDF2 with SHA-512, SHA-256, Whirlpool, BLAKE2s or Streebog, and
Argon2id), PIM and keyfiles.

Licensed under the [Apache License 2.0](LICENSE). Not affiliated with
[VeraCrypt](https://github.com/veracrypt/VeraCrypt), whose expander defines the
procedure this tool follows.

## Before you use it

- **Back up the container.**
- **Hidden volumes are destroyed.** Expanding an outer volume destroys a hidden
  volume inside it, and the tool cannot detect one. Hidden volumes themselves
  cannot be expanded.
- File containers only: no partitions, no system encryption.
- The container must be dismounted.
- The filesystem inside is not grown. Grow it afterwards with its own tool
  (see below). FAT and exFAT cannot be grown in place.

## Usage

```sh
veracrypt --text --dismount ~/vault.hc
veracrypt-expand ~/vault.hc --size +20G           # or an absolute size: --size 80G

veracrypt --text --mount --filesystem=none ~/vault.hc
sudo resize2fs /dev/mapper/veracrypt1             # the device `veracrypt --text --list` shows
veracrypt --text --dismount ~/vault.hc
```

It asks for the password and for two confirmations. `--dry-run` checks
everything and writes nothing. `--keyfile`, `--pim` and `--hash` work as in
VeraCrypt. `--quick` skips the random fill, but then the volume reveals how much
of it holds data. `--verbose` and `--log-file` record every step.
`veracrypt-expand --help` lists all options.

## Install

Needs a Rust toolchain.

```sh
cargo install --locked --git https://github.com/HollowPhobos/veracrypt-expand
```

## Uninstall

```sh
cargo uninstall veracrypt-expand
```

## Test

`tests/compat.sh` checks the tool against an installed VeraCrypt. It expands
containers for every cipher and KDF, checks that VeraCrypt opens them through
both headers with their data intact, grows an ext4 inside, and checks the
refusal cases. It needs sudo for mounting and touches only containers under
`target/compat/`.
