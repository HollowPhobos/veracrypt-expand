#!/usr/bin/env bash

set -uo pipefail

cd "$(dirname "$0")/.."
cargo build --release --quiet || exit 1

RUN=$PWD/target/compat/$(date +%Y%m%d-%H%M%S)
WORK=$RUN/work
LOG=$RUN/compat.log
mkdir -p "$WORK"
BIN=$RUN/veracrypt-expand
cp target/release/veracrypt-expand "$BIN"
exec > >(tee -a "$LOG") 2>&1

MAPPED=()
MOUNTED=""
cleanup() {
  [[ -n $MOUNTED ]] && sudo umount "$MOUNTED" >>"$LOG" 2>&1
  for v in "${MAPPED[@]}"; do sudo veracrypt --text --non-interactive --dismount "$v" >>"$LOG" 2>&1; done
}
trap cleanup EXIT

PW='correct horse battery staple'
LONG_PW="$PW $PW $PW"
KEYFILE=$WORK/keyfile
head -c 64 /dev/urandom > "$KEYFILE"

KIB=1024
MIB=$((1024 * 1024))
RESERVED=$((256 * KIB))
GROUP=$((128 * KIB))

pass=0
fail=0
case_ok=yes

log()  { echo "$*" >>"$LOG"; }
q()    { log "+ $*"; "$@" >>"$LOG" 2>&1; }
bad()  { echo "      FAIL: $*"; case_ok=no; }
begin(){ case_ok=yes; log ""; log "=== $1"; }
finish() {
  if [[ $case_ok == yes ]]; then echo "PASS  $1"; pass=$((pass + 1)); else echo "FAIL  $1"; fail=$((fail + 1)); fi
}

create() {
  q veracrypt --text --non-interactive --create "$1" --size="$2" --volume-type=normal \
    --encryption="$3" --hash="$4" --filesystem=none --password="$6" --pim="$5" \
    --keyfiles="$7" --random-source=/dev/urandom
}

map() {
  local vol=$1 pw=$2 pim=$3 kf=$4; shift 4
  q sudo veracrypt --text --non-interactive --mount "$vol" --filesystem=none --password="$pw" \
    --pim="$pim" --keyfiles="$kf" --protect-hidden=no "$@" || return 1
  MAPPED+=("$vol")
  sudo veracrypt --text --non-interactive --list "$vol" | awk '{print $3}'
}

unmap() {
  q sudo veracrypt --text --non-interactive --dismount "$1"
  local keep=() v
  for v in "${MAPPED[@]}"; do [[ $v != "$1" ]] && keep+=("$v"); done
  MAPPED=("${keep[@]}")
}

expand() {
  local vol=$1 pw=$2 pim=$3 kf=$4 size=$5; shift 5
  local kf_args=()
  [[ -n $kf ]] && kf_args=(-k "$kf")
  log "+ veracrypt-expand $vol --size $size --pim $pim ${kf_args[*]} $*"
  printf '%s\n' "$pw" | "$BIN" "$vol" --size "$size" --pim "$pim" "${kf_args[@]}" \
    --password-stdin --log-file "$LOG" "$@" >>"$LOG" 2>&1
}

sha() { sha256sum "$1" | cut -d' ' -f1; }
dev_sha() { sudo head -c "$2" "$1" | sha256sum | cut -d' ' -f1; }
stamps() { stat -c '%x|%y' "$1"; }

check_opens() {
  local vol=$1 pw=$2 pim=$3 kf=$4 expected=$5 pattern=$6 header dev size
  for header in primary backup; do
    local opts=()
    [[ $header == backup ]] && opts=(--mount-options=headerbak)
    if ! dev=$(map "$vol" "$pw" "$pim" "$kf" "${opts[@]}"); then
      bad "VeraCrypt cannot open it via the $header header"; continue
    fi
    size=$(sudo blockdev --getsize64 "$dev")
    [[ $size == "$expected" ]] || bad "$header header: data area $size bytes, expected $expected"
    [[ $(dev_sha "$dev" "$(stat -c %s "$pattern")") == $(sha "$pattern") ]] \
      || bad "$header header: data written before expansion did not survive"
    unmap "$vol"
  done
}

write_pattern() {
  local vol=$1 pw=$2 pim=$3 kf=$4 pattern=$5 dev
  dev=$(map "$vol" "$pw" "$pim" "$kf") || { bad "VeraCrypt cannot open the fresh container"; return 1; }
  head -c "$(sudo blockdev --getsize64 "$dev")" /dev/urandom > "$pattern"
  q sudo dd if="$pattern" of="$dev" bs=64K conv=fsync status=none
  [[ $(dev_sha "$dev" "$(stat -c %s "$pattern")") == $(sha "$pattern") ]] || bad "pattern did not read back before expansion"
  unmap "$vol"
}

looks_random() {
  local file=$1 off=$2 len=$3 packed
  packed=$(tail -c +$((off + 1)) "$file" | head -c "$len" | gzip -c | wc -c)
  (( packed * 100 >= len * 99 ))
}

check_old_backup_gone() {
  local vol=$1 pre=$2 old=$3 pw=$4 pim=$5 kf=$6 splice=$WORK/splice.hc
  cp "$pre" "$splice"
  q dd if="$vol" of="$splice" bs=$GROUP skip=$(((old - GROUP) / GROUP)) seek=$(((old - GROUP) / GROUP)) count=1 conv=notrunc status=none
  if map "$splice" "$pw" "$pim" "$kf" --mount-options=headerbak >/dev/null; then
    bad "the old backup header still opens with the password"
    unmap "$splice"
  fi
  rm -f "$splice"
}

echo "log: $LOG"
echo

CASES=(
  "AES|sha512|1|$PW|"
  "Serpent|sha512|1|$PW|"
  "Twofish|sha512|1|$PW|"
  "Camellia|sha512|1|$PW|"
  "Kuznyechik|sha512|1|$PW|"
  "AES-Twofish|sha512|1|$PW|"
  "AES-Twofish-Serpent|sha512|1|$PW|"
  "Camellia-Kuznyechik|sha512|1|$PW|"
  "Camellia-Serpent|sha512|1|$PW|"
  "Kuznyechik-AES|sha512|1|$PW|"
  "Kuznyechik-Serpent-Camellia|sha512|1|$PW|"
  "Kuznyechik-Twofish|sha512|1|$PW|"
  "Serpent-AES|sha512|1|$PW|"
  "Serpent-Twofish-AES|sha512|1|$PW|"
  "Twofish-Serpent|sha512|1|$PW|"
  "AES|whirlpool|1|$PW|"
  "AES|sha256|1|$PW|"
  "AES|blake2s|1|$PW|"
  "AES|streebog|1|$PW|"
  "AES|argon2|1|$PW|"
  "Serpent-Twofish-AES|argon2|1|$PW|"
  "AES|sha512|0|$PW|"
  "AES|sha512|1|$PW|$KEYFILE"
  "AES|sha512|1|$LONG_PW|$KEYFILE"
)

OLD=$MIB
NEW=$((2 * MIB))
for c in "${CASES[@]}"; do
  IFS='|' read -r enc hash pim pw kf <<< "$c"
  name="$enc / $hash / pim $pim / pw ${#pw}B / keyfile $([[ -n $kf ]] && echo yes || echo no)"
  begin "$name"
  vol=$WORK/vol.hc pre=$WORK/pre.hc pattern=$WORK/pattern
  rm -f "$vol"
  if ! create "$vol" $OLD "$enc" "$hash" "$pim" "$pw" "$kf"; then
    bad "VeraCrypt could not create the container"; finish "$name"; continue
  fi
  write_pattern "$vol" "$pw" "$pim" "$kf" "$pattern" || { finish "$name"; continue; }
  cp "$vol" "$pre"
  if ! map "$pre" "$pw" "$pim" "$kf" --mount-options=headerbak >/dev/null; then
    bad "control failed: the original backup header does not open"
  else
    unmap "$pre"
  fi

  before=$(stamps "$vol")
  if ! expand "$vol" "$pw" "$pim" "$kf" +$((NEW - OLD)) --yes --no-hidden-volume; then
    bad "expansion failed"; finish "$name"; continue
  fi
  [[ $(stamps "$vol") == "$before" ]] || bad "timestamps changed: $before -> $(stamps "$vol")"
  [[ $(stat -c %s "$vol") == "$NEW" ]] || bad "container is $(stat -c %s "$vol") bytes, expected $NEW"
  looks_random "$vol" $OLD $((NEW - OLD - GROUP)) || bad "new space is not random"
  check_opens "$vol" "$pw" "$pim" "$kf" $((NEW - RESERVED)) "$pattern"
  check_old_backup_gone "$vol" "$pre" $OLD "$pw" "$pim" "$kf"
  finish "$name"
done

name="offsets past 4 GiB (1 MiB -> 5 GiB quick -> +1 MiB full)"
begin "$name"
vol=$WORK/big.hc pattern=$WORK/pattern pre=$WORK/pre.hc
rm -f "$vol"
if create "$vol" $MIB AES sha512 1 "$PW" "" && write_pattern "$vol" "$PW" 1 "" "$pattern"; then
  BIG=$((5 * 1024 * MIB))
  if expand "$vol" "$PW" 1 "" $BIG --quick --yes --no-hidden-volume; then
    check_opens "$vol" "$PW" 1 "" $((BIG - RESERVED)) "$pattern"
    cp --sparse=always "$vol" "$pre"
    if expand "$vol" "$PW" 1 "" +$MIB --yes --no-hidden-volume; then
      check_opens "$vol" "$PW" 1 "" $((BIG + MIB - RESERVED)) "$pattern"
      check_old_backup_gone "$vol" "$pre" $BIG "$PW" 1 ""
    else
      bad "second expansion failed"
    fi
    rm -f "$pre"
  else
    bad "quick expansion to 5 GiB failed"
  fi
else
  bad "setup failed"
fi
rm -f "$vol"
finish "$name"

name="ext4: files survive, resize2fs grows, fsck clean"
begin "$name"
vol=$WORK/ext4.hc mnt=$WORK/mnt
mkdir -p "$mnt"
rm -f "$vol"
if create "$vol" $((32 * MIB)) AES sha512 1 "$PW" "" && dev=$(map "$vol" "$PW" 1 ""); then
  q sudo mkfs.ext4 -q "$dev"
  q sudo mount "$dev" "$mnt" && MOUNTED=$mnt
  for i in $(seq 1 10); do sudo dd if=/dev/urandom of="$mnt/f$i" bs=1M count=2 status=none; done
  (cd "$mnt" && sudo sha256sum f*) > "$WORK/manifest"
  old_blocks=$(sudo df --output=size "$mnt" | tail -1)
  q sudo umount "$mnt"; MOUNTED=""
  unmap "$vol"

  if expand "$vol" "$PW" 1 "" $((96 * MIB)) --yes --no-hidden-volume && dev=$(map "$vol" "$PW" 1 ""); then
    q sudo e2fsck -f -n "$dev" || bad "fsck before resize2fs reports errors"
    q sudo resize2fs "$dev" || bad "resize2fs failed"
    q sudo e2fsck -f -n "$dev" || bad "fsck after resize2fs reports errors"
    q sudo mount "$dev" "$mnt" && MOUNTED=$mnt
    (cd "$mnt" && sudo sha256sum -c --quiet "$WORK/manifest") >>"$LOG" 2>&1 || bad "files changed"
    new_blocks=$(sudo df --output=size "$mnt" | tail -1)
    (( new_blocks > old_blocks * 2 )) || bad "filesystem did not grow ($old_blocks -> $new_blocks KiB)"
    q sudo dd if=/dev/urandom of="$mnt/big" bs=1M count=50 conv=fsync status=none \
      || bad "cannot fill the new space with 50 MiB"
    q sudo umount "$mnt"; MOUNTED=""
    q sudo e2fsck -f -n "$dev" || bad "fsck after using the new space reports errors"
    unmap "$vol"
  else
    bad "expansion or remap failed"
  fi
else
  bad "setup failed"
fi
rm -f "$vol"
finish "$name"

refuse() {
  local name=$1 msg=$2 vol=$3 pw=$4 pim=$5 size=$6; shift 6
  begin "$name"
  local before
  before=$(sha "$vol")
  if expand "$vol" "$pw" "$pim" "" "$size" "$@"; then
    bad "the tool succeeded"
  elif ! tail -n 15 "$LOG" | grep -q "$msg"; then
    bad "failed without the expected message '$msg'"
  fi
  [[ $(sha "$vol") == "$before" ]] || bad "the container was modified"
  [[ $(stat -c %s "$vol") == "$MIB" ]] || bad "the container size changed"
  finish "$name"
}

vol=$WORK/neg.hc
rm -f "$vol"
create "$vol" $MIB AES sha512 1 "$PW" "" || bad "setup failed"
refuse "refuses a wrong password"           "could not decrypt"       "$vol" "wrong password, wrong" 1 +1M --yes --no-hidden-volume
refuse "refuses growth under 64 KiB"        "at least 64 KiB"         "$vol" "$PW" 1 +32K --yes --no-hidden-volume
refuse "refuses a size off the sector grid" "multiple of the volume"  "$vol" "$PW" 1 +1000000 --yes --no-hidden-volume
refuse "refuses shrinking"                  "at least 64 KiB"         "$vol" "$PW" 1 512K --yes --no-hidden-volume
refuse "asks about hidden volumes"          "not a terminal"          "$vol" "$PW" 1 +1M --yes

if map "$vol" "$PW" 1 "" >/dev/null; then
  refuse "refuses a mounted container"      "in use"                  "$vol" "$PW" 1 +1M --yes --no-hidden-volume
  unmap "$vol"
else
  bad "setup: cannot map"; finish "refuses a mounted container"
fi

begin "rolls back when growing fails"
before=$(sha "$vol")
log "+ (ulimit -f 1536; veracrypt-expand $vol --size +1M)"
if (trap '' XFSZ; ulimit -f 1536; printf '%s\n' "$PW" | "$BIN" "$vol" --size +1M --pim 1 \
      --password-stdin --yes --no-hidden-volume --log-file "$LOG" >>"$LOG" 2>&1); then
  bad "the tool succeeded despite the size limit"
fi
[[ $(stat -c %s "$vol") == "$MIB" ]] || bad "the container was not truncated back"
[[ $(sha "$vol") == "$before" ]] || bad "the container was modified"
finish "rolls back when growing fails"

hidden=$WORK/hidden.hc
rm -f "$hidden"
HIDDEN_PW='a different hidden volume password'
begin "refuses a hidden volume's password"
if create "$hidden" $((2 * MIB)) AES sha512 1 "$PW" "" \
   && q veracrypt --text --non-interactive --create "$hidden" --size=$((512 * KIB)) --volume-type=hidden \
        --encryption=AES --hash=sha512 --filesystem=none --password="$HIDDEN_PW" --pim=1 --keyfiles= \
        --random-source=/dev/urandom; then
  before=$(sha "$hidden")
  expand "$hidden" "$HIDDEN_PW" 1 "" +1M --yes --no-hidden-volume && bad "the tool succeeded"
  [[ $(sha "$hidden") == "$before" ]] || bad "the container was modified"
else
  bad "setup failed"
fi
finish "refuses a hidden volume's password"

echo
echo "$pass passed, $fail failed"
if (( fail == 0 )); then
  rm -rf "$WORK"
  echo "log kept: $LOG"
else
  echo "containers and log kept: $RUN"
fi
(( fail == 0 ))
