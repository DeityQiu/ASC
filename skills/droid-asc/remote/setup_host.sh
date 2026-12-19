#!/usr/bin/env bash
# Runs ON THE REMOTE HOST, started by scripts/install_remote.sh from a staging
# directory that holds: src.tar.gz (git archive of the pinned commit),
# asc_remote_host.py, and optionally org.apache.http.legacy.jar.
#
# Installs into ~/.local/share/droidasc-remote/ only:
#   <version>/venv, <version>/wheels, <version>/bin   one directory per version
#   current -> <version>                              the version the launcher runs
#   jdk/<release>, jdk/current                        a private JDK for verify_compile
#   classpath/*.jar                                   Android classes for javac
#   apks/, cache/                                     created on first use
# Safe to run again: finished steps are skipped.
set -euo pipefail

VERSION=$1          # short commit, the directory name
COMMIT=$2           # full commit hash, recorded in MANIFEST.json
ACTIVATE=${3:-yes}  # yes: point `current` at this version
WITH_JDK=${4:-yes}

STAGE=$(cd "$(dirname "$0")" && pwd)
ROOT=$HOME/.local/share/droidasc-remote
V=$ROOT/$VERSION

JDK_RELEASE=jdk-26.0.2.1+1
ANDROID_ALL=android-all-13-robolectric-9030017.jar
ANDROID_ALL_URL=https://repo1.maven.org/maven2/org/robolectric/android-all/13-robolectric-9030017/$ANDROID_ALL
ANDROID_ALL_SHA256=6e67dca81d30295e31ee6a28cfb601b6b66aaeaee51a92386ed099a64cea5996

say() { printf '[setup] %s\n' "$*"; }

case "$VERSION" in *[!0-9a-f]*|'') echo "bad version: $VERSION" >&2; exit 2;; esac
mkdir -p "$ROOT" "$ROOT/classpath" "$ROOT/jdk" "$ROOT/apks" "$ROOT/cache"
chmod 700 "$ROOT/cache"

# 1. venv + wheel, built in a temporary directory and moved into place when complete.
if [ -f "$V/MANIFEST.json" ]; then
  say "version $VERSION is already installed"
else
  TMP=$ROOT/.build-$VERSION-$$
  trap 'rm -rf "$TMP"' EXIT
  mkdir -p "$TMP/wheels" "$TMP/bin"
  tar -xzf "$STAGE/src.tar.gz" -C "$TMP"          # -> $TMP/src
  # The server reports its package version in serverInfo.version, and adds the git
  # hash only in a git checkout. Stamp the commit into the version of the wheel
  # (a PEP 440 local version), so that an installed server says what it runs.
  sed -i -E "s/^version = \"([^\"+]+)\"/version = \"\1+g$VERSION\"/" "$TMP/src/pyproject.toml"
  grep -q "^version = \".*+g$VERSION\"" "$TMP/src/pyproject.toml"
  say "creating venv"
  python3 -m venv "$TMP/venv"
  say "building the wheel"
  nice -n 10 "$TMP/venv/bin/pip" wheel --quiet --no-deps -w "$TMP/wheels" "$TMP/src"
  say "installing the wheel and its dependencies"
  nice -n 10 "$TMP/venv/bin/pip" install --quiet "$TMP"/wheels/droidasc-*.whl
  "$TMP/venv/bin/pip" freeze --all > "$TMP/requirements.lock"
  rm -rf "$TMP/src"
  # A venv records its own path: build it where it will live.
  rm -rf "$TMP/venv"
  mkdir -p "$V"
  python3 -m venv "$V/venv"
  nice -n 10 "$V/venv/bin/pip" install --quiet "$TMP"/wheels/droidasc-*.whl
  mv "$TMP/wheels" "$TMP/requirements.lock" "$V/"
  mkdir -p "$V/bin"
  "$V/venv/bin/python" -c 'import droidasc.mcp_server as m; print("[setup] droidasc imports;", len(m.MCP_TOOLS), "MCP tools")'
  WHEEL=$(basename "$V"/wheels/droidasc-*.whl)
  cat > "$V/MANIFEST.json" <<EOF
{"version": "$VERSION", "commit": "$COMMIT", "wheel": "$WHEEL",
 "wheel_sha256": "$(sha256sum "$V/wheels/$WHEEL" | cut -d' ' -f1)",
 "python": "$("$V/venv/bin/python" -c 'import platform; print(platform.python_version())')",
 "installed_at": "$(date -u +%Y-%m-%dT%H:%M:%SZ)"}
EOF
  rm -rf "$TMP"
  trap - EXIT
fi

# 2. The host helper is ours, not part of the pinned commit: always refresh it.
install -m 755 "$STAGE/asc_remote_host.py" "$V/bin/asc_remote_host.py"

# 2b. The agent guide of this commit. The wheel does not carry docs/, and the server
# reads <parent of the droidasc package>/docs/AGENT_GUIDE.md for resources/read:
# keep the file in the version directory and link it at that place in the venv.
mkdir -p "$V/docs"
tar -xzf "$STAGE/src.tar.gz" -O src/docs/AGENT_GUIDE.md > "$V/docs/AGENT_GUIDE.md"
SITE=$("$V/venv/bin/python" -c 'import droidasc, os; print(os.path.dirname(os.path.dirname(os.path.abspath(droidasc.__file__))))')
if [ ! -e "$SITE/docs" ]; then ln -s "$V/docs" "$SITE/docs"; fi

# 3. JDK for verify_compile. The measurements in docs/ROADMAP.md compiled with JDK 26.
if [ "$WITH_JDK" = yes ] && [ ! -x "$ROOT/jdk/$JDK_RELEASE/bin/javac" ]; then
  case "$(uname -m)" in aarch64|arm64) ARCH=aarch64;; x86_64) ARCH=x64;; *) echo "unsupported arch" >&2; exit 2;; esac
  FILE=OpenJDK26U-jdk_${ARCH}_linux_hotspot_26.0.2.1_1.tar.gz
  URL=https://github.com/adoptium/temurin26-binaries/releases/download/${JDK_RELEASE/+/%2B}/$FILE
  say "downloading $FILE"
  curl -fsSL --retry 3 -o "$ROOT/jdk/$FILE.part" "$URL"
  EXPECT=$(curl -fsSL --retry 3 "$URL.sha256.txt" | cut -d' ' -f1)
  GOT=$(sha256sum "$ROOT/jdk/$FILE.part" | cut -d' ' -f1)
  if [ "$EXPECT" != "$GOT" ]; then rm -f "$ROOT/jdk/$FILE.part"; echo "JDK checksum mismatch" >&2; exit 3; fi
  rm -rf "$ROOT/jdk/.unpack"; mkdir "$ROOT/jdk/.unpack"
  nice -n 10 tar -xzf "$ROOT/jdk/$FILE.part" -C "$ROOT/jdk/.unpack"
  mv "$ROOT/jdk/.unpack/$JDK_RELEASE" "$ROOT/jdk/$JDK_RELEASE"
  rm -rf "$ROOT/jdk/.unpack" "$ROOT/jdk/$FILE.part"
fi
if [ -x "$ROOT/jdk/$JDK_RELEASE/bin/javac" ]; then
  ln -sfn "$JDK_RELEASE" "$ROOT/jdk/current"
  say "javac: $("$ROOT/jdk/current/bin/javac" -version 2>&1)"
else
  say "no private JDK; verify_compile will use: $(command -v javac || echo 'nothing (unavailable)')"
fi

# 4. Android classes for javac: the same two jars the repository measurements use.
if [ ! -f "$ROOT/classpath/$ANDROID_ALL" ]; then
  say "downloading $ANDROID_ALL"
  curl -fsSL --retry 3 -o "$ROOT/classpath/$ANDROID_ALL.part" "$ANDROID_ALL_URL"
  GOT=$(sha256sum "$ROOT/classpath/$ANDROID_ALL.part" | cut -d' ' -f1)
  if [ "$GOT" != "$ANDROID_ALL_SHA256" ]; then rm -f "$ROOT/classpath/$ANDROID_ALL.part"; echo "android-all checksum mismatch" >&2; exit 3; fi
  mv "$ROOT/classpath/$ANDROID_ALL.part" "$ROOT/classpath/$ANDROID_ALL"
fi
if [ -f "$STAGE/org.apache.http.legacy.jar" ] && [ ! -f "$ROOT/classpath/org.apache.http.legacy.jar" ]; then
  install -m 644 "$STAGE/org.apache.http.legacy.jar" "$ROOT/classpath/org.apache.http.legacy.jar"
fi
say "classpath: $(ls "$ROOT/classpath" | tr '\n' ' ')"

# 5. Switch `current` in one step.
if [ "$ACTIVATE" = yes ]; then
  OLD=$(readlink "$ROOT/current" 2>/dev/null || true)
  if [ -n "$OLD" ] && [ "$OLD" != "$VERSION" ]; then
    ln -sfn "$OLD" "$ROOT/previous"     # kept for `install_remote.sh --rollback`
  fi
  ln -sfn "$VERSION" "$ROOT/.current.$$"
  mv -T "$ROOT/.current.$$" "$ROOT/current"
fi
say "current -> $(readlink "$ROOT/current" 2>/dev/null || echo '(not set)')"
cat "$V/MANIFEST.json"
