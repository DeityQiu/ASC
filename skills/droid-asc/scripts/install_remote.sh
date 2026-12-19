#!/usr/bin/env bash
# Install or upgrade the pinned Droid ASC on the remote host. Run on this machine,
# from a checkout of the repository. Safe to run again.
#
#   install_remote.sh                      install commit 0536c39 and make it current
#   install_remote.sh --commit <rev>       install another commit and make it current
#   install_remote.sh --commit <rev> --no-activate   install it, keep `current` as it is
#   install_remote.sh --activate <version> switch `current` to an installed version
#   install_remote.sh --rollback           switch `current` back to the previous version
#   install_remote.sh --list               show the installed versions
#
# Options: --host <ssh host> (default: $DROIDASC_REMOTE_HOST or bst), --no-jdk,
#          --legacy-jar <path to org.apache.http.legacy.jar>
#
# Everything goes under ~/.local/share/droidasc-remote/ on the host. Older versions
# stay installed; nothing outside that directory is touched.
set -euo pipefail

HOST=${DROIDASC_REMOTE_HOST:-bst}
COMMIT=0536c39
ACTIVATE=yes
WITH_JDK=yes
MODE=install
TARGET=
LEGACY_JAR=${DROIDASC_LEGACY_JAR:-$HOME/.cache/asc-tools/platform-36/org.apache.http.legacy.jar}
REMOTE_ROOT=.local/share/droidasc-remote

while [ $# -gt 0 ]; do
  case "$1" in
    --host) HOST=$2; shift 2;;
    --commit) COMMIT=$2; shift 2;;
    --no-activate) ACTIVATE=no; shift;;
    --no-jdk) WITH_JDK=no; shift;;
    --legacy-jar) LEGACY_JAR=$2; shift 2;;
    --activate) MODE=activate; TARGET=$2; shift 2;;
    --rollback) MODE=rollback; shift;;
    --list) MODE=list; shift;;
    -h|--help) sed -n '2,16p' "$0"; exit 0;;
    *) echo "unknown option: $1" >&2; exit 2;;
  esac
done

SSH=(ssh -o BatchMode=yes -o ConnectTimeout=20 "$HOST")
HERE=$(cd "$(dirname "$0")" && pwd)

show() {
  "${SSH[@]}" "cd $REMOTE_ROOT && for m in */MANIFEST.json; do cat \"\$m\"; echo; done; echo \"current -> \$(readlink current 2>/dev/null)\"; echo \"previous -> \$(readlink previous 2>/dev/null)\""
}

switch() {  # $1: version directory name
  case "$1" in *[!0-9a-f]*|'') echo "bad version: $1" >&2; exit 2;; esac
  "${SSH[@]}" "cd $REMOTE_ROOT && test -f $1/MANIFEST.json && old=\$(readlink current 2>/dev/null || true) && if [ -n \"\$old\" ] && [ \"\$old\" != $1 ]; then ln -sfn \"\$old\" previous; fi && ln -sfn $1 .current.new && mv -T .current.new current"
  show
}

case "$MODE" in
  list) show; exit 0;;
  activate) switch "$TARGET"; exit 0;;
  rollback)
    PREV=$("${SSH[@]}" "readlink $REMOTE_ROOT/previous")
    switch "$PREV"; exit 0;;
esac

REPO=$(git -C "$HERE" rev-parse --show-toplevel)
FULL=$(git -C "$REPO" rev-parse --verify "$COMMIT^{commit}")
VERSION=$(git -C "$REPO" rev-parse --short=7 "$FULL")

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
git -C "$REPO" archive --format=tar.gz --prefix=src/ -o "$WORK/src.tar.gz" "$FULL"
cp "$HERE/../remote/asc_remote_host.py" "$HERE/../remote/setup_host.sh" "$WORK/"
if [ -f "$LEGACY_JAR" ]; then
  cp "$LEGACY_JAR" "$WORK/org.apache.http.legacy.jar"
else
  echo "note: $LEGACY_JAR not found; installing without org.apache.http.legacy.jar" >&2
fi

STAGE=$REMOTE_ROOT/.stage-$VERSION-$$
echo "[install] $HOST: version $VERSION (commit $FULL)"
COPYFILE_DISABLE=1 tar --no-xattrs -C "$WORK" -cf - . | "${SSH[@]}" "mkdir -p $STAGE && tar -C $STAGE -xf -"
"${SSH[@]}" "bash $STAGE/setup_host.sh $VERSION $FULL $ACTIVATE $WITH_JDK; rc=\$?; rm -rf $STAGE; exit \$rc"
