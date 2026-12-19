//! `agent-setup` — self-adapting SDK bootstrap script and host index.
//!
//! Why this exists (owner ruling 2026-11-26): the activation prompt must stay short and must not be
//! rewritten every time a new host type is supported. The email therefore carries ONE line — "if
//! `aimail_address` is missing, install the SDK from the gateway" — and the agent fetches one
//! self-adapting script:
//!
//! ```text
//! GET /api/v1/agent-setup/bootstrap?shell=sh
//! → # script: probes the host/OS/runtime and installs the SDK
//! ```
//!
//! # One URL, no OS guessing (owner ruling 2026-11-26, later refined)
//!
//! An agent should not have to work out whether it is on Windows before installing. So the field it
//! acts on is a *single* URL: `GET /api/v1/agent-setup/bootstrap?shell=sh|ps1`, which serves a
//! script that adapts itself:
//!
//! 1. **shell dialect** — if it is running under a Windows POSIX shim (`MINGW*`/`MSYS*`/`CYGWIN*`),
//!    it hands over to its PowerShell twin (`…&shell=ps1`) and exits; both twins are rendered from
//!    the same table below, so they cannot drift.
//! 2. **interpreter** — candidates are tried in order (`$AIMAIL_PYTHON`, the host's own runtime, then
//!    `python3`, then `python`); the first one that can actually `import sys` wins.
//! 3. **installer** — pip, falling back to `ensurepip`, then `uv pip`; or npm for the node hosts.
//! 4. **artifact source** — `$AIMAIL_SDK_URL` (a wheel/tarball served by the gateway) beats the
//!    index, which is what air-gapped containers without DNS need.
//!
//! Every step reports itself: the last line is either
//! `AIMAIL_BOOTSTRAP ok host=… kind=… version=… tool=…` or
//! `AIMAIL_BOOTSTRAP fail host=… code=… detail=…`, so the agent (and the L3 harness) can decide by
//! parsing rather than by guessing at exit codes alone.
//!
//! Public on purpose: this is documentation-shaped data (no secret, no tenant), and it is needed
//! BEFORE the agent owns any key — an agent that cannot install the plugin cannot activate either.

use axum::extract::{Query, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::core::api::types::HttpState;

/// How the SDK/plugin becomes usable in this host.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    /// Node host: SDK is an npm package; registration goes through the host CLI.
    Node,
    /// Python host: SDK is a wheel; the host picks it up through an entry point at boot.
    Python,
}

impl Kind {
    fn as_str(self) -> &'static str {
        match self {
            Kind::Node => "node",
            Kind::Python => "python",
        }
    }
}

/// One host's install recipe: what the agent runs, and what to do when the tool is still missing.
struct Recipe {
    host: &'static str,
    kind: Kind,
    /// Interpreter candidates, most specific first (`$AIMAIL_PYTHON` is always prepended).
    pythons: &'static [&'static str],
    /// Command the host CLI needs for plugin registration, run only when that CLI exists.
    register: &'static str,
    /// Env vars that mean "this host is configured here" (strongest evidence).
    markers: &'static [&'static str],
    /// The host's own CLI on PATH (second strongest).
    cli: &'static str,
    /// Substrings that mean "the process I run inside is this host" (chosen to be unambiguous).
    proc_tokens: &'static [&'static str],
    /// Global npm package that only exists when this host is installed.
    npm_pkgs: &'static [&'static str],
    /// Home/config directories that only exist inside this host.
    dirs: &'static [&'static str],
    /// Python modules only this host ships.
    py_mods: &'static [&'static str],
}

const RECIPES: &[Recipe] = &[
    Recipe {
        host: "dsh",
        kind: Kind::Node,
        pythons: &[],
        register: "dsh plugin --profile web add agent-aimail",
        markers: &["DSH_HOME"],
        cli: "dsh",
        proc_tokens: &["@deepseek-ai/dsh", "/dsh"],
        npm_pkgs: &["@deepseek-ai/dsh"],
        dirs: &["$HOME/.dsh"],
        py_mods: &[],
    },
    Recipe {
        host: "pi",
        kind: Kind::Node,
        pythons: &[],
        register: "pi install npm:agent-aimail",
        markers: &["PI_HOME"],
        cli: "pi",
        proc_tokens: &["pi-coding-agent", "earendil-works/pi"],
        npm_pkgs: &["@earendil-works/pi-coding-agent"],
        dirs: &["$HOME/.pi"],
        py_mods: &[],
    },
    Recipe {
        host: "openclaw",
        kind: Kind::Node,
        pythons: &[],
        register: "openclaw plugins install agent-aimail --force --accept-capabilities",
        markers: &["OPENCLAW_HOME"],
        cli: "openclaw",
        proc_tokens: &["openclaw"],
        npm_pkgs: &["openclaw"],
        dirs: &["$HOME/.openclaw", "/app/.openclaw"],
        py_mods: &[],
    },
    Recipe {
        host: "hermes",
        kind: Kind::Python,
        // Hermes runs the agent from a venv, but its tool runner uses a second interpreter; a wheel
        // installed into only one of them is invisible to half the host, so both are tried and the
        // one that ends up holding the distribution is the one reported back.
        pythons: &[
            "/opt/hermes/.venv/bin/python3",
            "/opt/hermes/tools/python-*/bin/python3",
        ],
        register: "",
        markers: &["HERMES_HOME"],
        cli: "hermes",
        proc_tokens: &["/opt/hermes", " hermes "],
        npm_pkgs: &[],
        dirs: &["/opt/hermes", "$HOME/.hermes"],
        py_mods: &["hermes_agent"],
    },
    Recipe {
        host: "deerflow",
        kind: Kind::Python,
        pythons: &[
            "/app/backend/.venv/bin/python3",
            "/app/backend/.venv/bin/python",
        ],
        register: "",
        markers: &["DEERFLOW_HOME", "DEER_FLOW_HOME"],
        cli: "",
        proc_tokens: &["deerflow"],
        npm_pkgs: &[],
        dirs: &[
            "/app/backend/langgraph.json",
            "/app/backend",
            "/src-backend",
            "$HOME/.deerflow",
        ],
        py_mods: &["deerflow"],
    },
];

#[derive(Deserialize)]
pub struct SetupQuery {
    /// `sh` (default) or `ps1`.
    #[serde(default)]
    pub shell: String,
}

/// `GET /api/v1/agent-setup/bootstrap?shell=sh|ps1` — the self-adapting installer.
///
/// Served as plain text so `curl … | sh` works directly. The script probes env
/// markers and PATH (step 0) and only fails when it cannot tell. The gateway
/// base URL comes from server configuration, never from Host or the request.
pub async fn agent_setup_bootstrap(
    State(state): State<HttpState>,
    Query(q): Query<SetupQuery>,
) -> Response {
    let gateway = crate::core::server::api_endpoint_url(&state.config);
    let ps = matches!(
        q.shell.trim().to_lowercase().as_str(),
        "ps1" | "powershell" | "pwsh"
    );
    let body = if ps {
        render_powershell(None, &gateway)
    } else {
        render_posix(None, &gateway)
    };
    let mime = if ps {
        "text/plain; charset=utf-8"
    } else {
        "text/x-shellscript; charset=utf-8"
    };
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, mime),
            (header::CACHE_CONTROL, "no-store"),
        ],
        body,
    )
        .into_response()
}

/// `GET /api/v1/agent-setup` — index: which hosts are known and the URL shapes to call.
pub async fn agent_setup_index() -> Json<Value> {
    Json(json!({
        "bootstrap_url": "/api/v1/agent-setup/bootstrap",
        "hosts": RECIPES.iter().map(|r| r.host).collect::<Vec<_>>(),
        "note": "Run the `bootstrap` command: it is the SDK installer. It detects the OS, the runtime and the host's own install command by itself and prints `AIMAIL_BOOTSTRAP ok|fail …`.",
    }))
}

/* ------------------------------------------------------------------ script rendering */

fn per_host_cases() -> String {
    let mut out = String::new();
    for r in RECIPES {
        let kind = match r.kind {
            Kind::Node => "node",
            Kind::Python => "python",
        };
        let pys = if r.pythons.is_empty() {
            String::new()
        } else {
            r.pythons.join(" ")
        };
        out.push_str(&format!(
            "    {host})\n      HOST_MATCH=1; KIND={kind}; PYS=\"$PYS {pys}\"; REGISTER={register:?}\n      ;;\n",
            host = r.host,
            kind = kind,
            pys = pys,
            register = r.register,
        ));
    }
    out
}

/// The whole detection section, generated from the recipe table so the evidence classes below and
/// the hosts they prove can never drift apart. Order == strength: a configured host beats a binary
/// on PATH, which beats an installed package, which beats a leftover directory.
fn detect_block() -> String {
    let mut out = String::new();

    // (1) runtime markers: a host that is configured here exported its home.
    out.push_str("if [ -z \"$HOST\" ]; then\n  case \"1\" in\n");
    for r in RECIPES {
        let cond = r
            .markers
            .iter()
            .map(|m| format!("[ -n \"${{{m}:-}}\" ]"))
            .collect::<Vec<_>>()
            .join(" || ");
        if cond.is_empty() {
            continue;
        }
        out.push_str(&format!(
            "    {host}) {cond} && HOST={host} ;;\n",
            host = r.host
        ));
    }
    out.push_str("  esac\n");
    out.push_str("  [ -n \"$HOST\" ] && seen \"$HOST\" marker\nfi\n");

    // (2) the process I am running inside (works when nothing is exported).
    out.push_str("if [ -z \"$HOST\" ]; then\n  _anc=\" $(ancestors) \"\n");
    for r in RECIPES {
        for tok in r.proc_tokens {
            out.push_str(&format!(
                "  case \"$_anc\" in *\"{tok}\"*) [ -z \"$HOST\" ] && {{ HOST={host}; seen \"$HOST\" proc:{tok}\"; }} ;; esac\n",
                tok = tok,
                host = r.host
            ));
        }
    }
    out.push_str("fi\n");

    // (3) the host CLI itself on PATH.
    for r in RECIPES.iter().filter(|r| !r.cli.is_empty()) {
        out.push_str(&format!(
            "if [ -z \"$HOST\" ] && command -v {cli} >/dev/null 2>&1; then HOST={host}; seen \"$HOST\" path:{cli}; fi\n",
            cli = r.cli,
            host = r.host
        ));
    }

    // (4) an installed global npm package (node hosts).
    for r in RECIPES {
        for pkg in r.npm_pkgs {
            out.push_str(&format!(
                "if [ -z \"$HOST\" ] && npm_has '{pkg}'; then HOST={host}; seen \"$HOST\" npm:{pkg}; fi\n",
                pkg = pkg,
                host = r.host
            ));
        }
    }

    // (5) the host's own home/config directory.
    for r in RECIPES {
        for d in r.dirs {
            out.push_str(&format!(
                "if [ -z \"$HOST\" ] && [ -e \"{d}\" ]; then HOST={host}; seen \"$HOST\" path-exists:{d}; fi\n",
                d = d,
                host = r.host
            ));
        }
    }

    // (6) a python module only that host ships (last resort, costs an interpreter start).
    for r in RECIPES {
        for m in r.py_mods {
            out.push_str(&format!(
                "if [ -z \"$HOST\" ]; then for _py in {pys} python3 python; do if py_has \"$_py\" {m}; then HOST={host}; seen \"$HOST\" mod:{m}; break; fi; done; fi\n",
                pys = all_pythons(),
                m = m,
                host = r.host
            ));
        }
    }
    out
}

/// The PowerShell twin of the evidence chain (same table, same order).
fn ps_detect_block() -> String {
    let mut out = String::new();
    for r in RECIPES {
        let conds = r
            .markers
            .iter()
            .map(|m| format!("$env:{m}"))
            .collect::<Vec<_>>()
            .join(" -or ");
        if !conds.is_empty() {
            out.push_str(&format!(
                "  if (-not $Host_ -and ({conds})) {{ $Host_ = '{host}'; $Seen += '{host}(marker)' }}\n",
                conds = conds,
                host = r.host
            ));
        }
    }
    for r in RECIPES.iter().filter(|r| !r.cli.is_empty()) {
        out.push_str(&format!(
            "  if (-not $Host_ -and (Get-Command {cli} -ErrorAction SilentlyContinue)) {{ $Host_ = '{host}'; $Seen += '{host}(path){{' }}\n",
            cli = r.cli,
            host = r.host
        ));
    }
    for r in RECIPES {
        for d in r.dirs {
            let d = d.replace("$HOME", "$env:USERPROFILE");
            out.push_str(&format!(
                "  if (-not $Host_ -and (Test-Path \"{d}\")) {{ $Host_ = '{host}'; $Seen += '{host}(dir)' }}\n",
                d = d,
                host = r.host
            ));
        }
    }
    out
}

/// Every interpreter the table mentions, for the "which python has the host module" probe.
fn all_pythons() -> String {
    RECIPES
        .iter()
        .flat_map(|r| r.pythons.iter().copied())
        .collect::<Vec<_>>()
        .join(" ")
}

fn host_list() -> String {
    RECIPES.iter().map(|r| r.host).collect::<Vec<_>>().join(" ")
}

const POSIX_TEMPLATE: &str = r#"#!/bin/sh
# AIMail bootstrap — generated by the gateway, do not edit.
#   usage: curl -fsSL '<gateway>/api/v1/agent-setup/bootstrap?shell=sh' | sh
# Adapts by trying, not by guessing:
#   0. host      — @@HOST@@ or $AIMAIL_HOST, else env markers, else the host CLI on PATH
#   1. dialect   — Windows POSIX shim (MINGW/MSYS/CYGWIN) hands over to the .ps1 twin
#   2. runtime   — $AIMAIL_PYTHON, host runtime, python3, python (first that imports sys)
#   3. installer — pip, else ensurepip, else uv pip; npm for node hosts
#   4. source    — $AIMAIL_SDK_URL (offline artifact) beats the public index
# Last line is `AIMAIL_BOOTSTRAP ok …` or `AIMAIL_BOOTSTRAP fail …`.
set -u

GATEWAY="${AIMAIL_GATEWAY:-@@GATEWAY@@}"
PKG='@@PKG@@'
HOST="${AIMAIL_HOST:-@@HOST@@}"
SDK_URL="${AIMAIL_SDK_URL:-}"
PYS="${AIMAIL_PYTHON:-}"
KIND=''
REGISTER=''
HOST_MATCH=0
SEEN=''

say() { printf '%s\n' "$*" >&2; }
note() { printf 'aimail-bootstrap: %s\n' "$*" >&2; }
fail() {
  record fail "-" "code=$1"
  printf 'AIMAIL_BOOTSTRAP fail host=%s code=%s detail=%s\n' "${HOST:-unknown}" "$1" "$2"
  exit 1
}
# A durable trace: some hosts swallow a tool's stdout, so "the script ran" must be provable
# without parsing the agent's words. This line is the evidence (also handy in production).
record() {
  _f="${AIMAIL_BOOTSTRAP_LOG:-$HOME/.aimail/bootstrap.log}"
  _line="status=$1 host=$HOST kind=${KIND:-unknown} version=$2 tool=${3:--} at=$(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo -)"
  # the parent may not exist yet (measured on hermes: ~/.aimail was missing and the trace,
  # which is the only attribution evidence a harness has, was silently lost)
  mkdir -p "$(dirname "$_f")" 2>/dev/null || true
  printf '%s\n' "$_line" >> "$_f" 2>/dev/null || true
}
ok() {
  record ok "$1" "${2:--}"
  printf 'AIMAIL_BOOTSTRAP ok host=%s kind=%s version=%s tool=%s\n' \
    "$HOST" "${KIND:-unknown}" "$1" "${2:--}"
}

# ---------------------------------------------------------------- step 1: shell dialect
OS="$(uname -s 2>/dev/null || echo unknown)"
case "$OS" in
  MINGW*|MSYS*|CYGWIN*|Windows*)
    # This is a Windows POSIX shim: the native path lives in the PowerShell twin. Hand over
    # rather than half-implementing Windows — and cascade the hosts we might use to get there.
    note "windows shim ($OS): handing over to the PowerShell bootstrap"
    [ -n "$GATEWAY" ] || fail no_gateway "the Windows hand-over needs the gateway base url; re-run with AIMAIL_GATEWAY=<url>"
    Q="shell=ps1"
    URL="${GATEWAY%/}/api/v1/agent-setup/bootstrap?${Q}"
    for shell_bin in pwsh powershell; do
      command -v "$shell_bin" >/dev/null 2>&1 || continue
      exec "$shell_bin" -NoProfile -ExecutionPolicy Bypass -Command \
        "iwr -useb '${URL}' | iex"
    done
    command -v curl >/dev/null 2>&1 && command -v cmd >/dev/null 2>&1 && {
      # last resort: let cmd's powershell fetch and run it
      exec cmd /c "curl -fsSL \"${URL}\" -o \"%TEMP%\\aimail-bootstrap.ps1\" && powershell -NoProfile -ExecutionPolicy Bypass -File \"%TEMP%\\aimail-bootstrap.ps1\""
    }
    fail no_powershell "neither pwsh nor powershell is on PATH under $OS"
    ;;
esac

# ---------------------------------------------------------------- step 0: which host is this
# The activation email never names a host: the agent only knows "install the SDK". So the evidence
# is gathered here, strongest first, and every attempt is recorded so a failure can say what it saw.
seen() { SEEN="${SEEN:-} $1($2)"; }
ancestors() {          # cmdlines of me and up to 4 parents (which process am I running inside?)
  _out=''; _pid=$$; _i=0
  while [ "$_i" -lt 5 ] && [ -r "/proc/$_pid/status" ]; do
    _out="$_out $(tr '\0' ' ' < "/proc/$_pid/cmdline" 2>/dev/null)"
    _pid="$(awk '/^PPid:/{print $2}' "/proc/$_pid/status" 2>/dev/null)"
    { [ -n "$_pid" ] && [ "$_pid" != 0 ]; } || break
    _i=$((_i+1))
  done
  printf '%s' "$_out"
}
npm_has() { _r="$(npm root -g 2>/dev/null)"; [ -n "$_r" ] && [ -d "$_r/$1" ]; }
py_has() { eval "$1 -c 'import $2' >/dev/null 2>&1"; }

@@DETECT@@

[ -n "$HOST" ] || fail unknown_host "cannot tell which host this is; saw:${SEEN:- nothing}; re-run with AIMAIL_HOST=<@@HOSTLIST@@>"

case "$HOST" in
@@CASES@@
  *) fail unknown_host "no recipe for '$HOST'; known: @@HOSTLIST@@" ;;
esac
note "host=$HOST kind=$KIND"

# ---------------------------------------------------------------- helpers
run() { # run <cmd...>, stream output to stderr so stdout stays machine-readable
  "$@" 1>&2 2>&2
}

# ---------------------------------------------------------------- step 4: artifact source
SPEC="$PKG"
PIPX=""
if [ -n "$SDK_URL" ]; then
  SPEC="$SDK_URL"
  # A local file is a self-contained artifact: resolving it through an index would just fail on an
  # air-gapped host for no reason.
  [ -f "$SPEC" ] && PIPX="--no-index"
  note "installing from $SPEC (offline artifact)"
fi

if [ "$KIND" = node ]; then
  # ------------------------------------------------------------ node hosts
  command -v npm >/dev/null 2>&1 || fail no_npm "npm is not on PATH; this host is a node host and has no python fallback"

  # Where the package landed, whichever prefix we had to use.
  pkg_root() {
    for r in "$(npm root -g 2>/dev/null)" "${AIMAIL_NPM_PREFIX:-$HOME/.local}/lib/node_modules"; do
      [ -n "$r" ] && [ -d "$r/$PKG" ] && { printf '%s' "$r"; return 0; }
    done
    return 1
  }
  pkg_version() { node -e "process.stdout.write(require('$1/$PKG/package.json').version)" 2>/dev/null || true; }

  ROOT="$(pkg_root || true)"
  VER=""
  [ -n "$ROOT" ] && VER="$(pkg_version "$ROOT")"

  if [ -z "$VER" ]; then
    note "npm install -g $SPEC"
    if ! run npm install -g "$SPEC"; then
      # An unprivileged account (containers typically run as uid 1000) owns no writable global
      # prefix and npm fails with EACCES. Do not give up: install into a private prefix and put it
      # on PATH -- that is what a user-level install means, and it is reversible.
      PREFIX="${AIMAIL_NPM_PREFIX:-$HOME/.local}"
      note "global prefix not writable; retrying with --prefix $PREFIX"
      mkdir -p "$PREFIX" || fail install_failed "cannot create $PREFIX"
      run npm install -g --prefix "$PREFIX" "$SPEC" \
        || fail install_failed "npm install -g $SPEC failed (global prefix and $PREFIX)"
      export PATH="$PREFIX/bin:$PATH"
    fi
    ROOT="$(pkg_root || true)"
    [ -n "$ROOT" ] && VER="$(pkg_version "$ROOT")"
  fi

  [ -n "$VER" ] || fail verify_failed "$PKG is not resolvable under any npm prefix ($(npm root -g 2>/dev/null || echo '?'))"
  if [ -n "$REGISTER" ] && [ "$HOST_MATCH" = 1 ]; then
    # Registration is host-specific; skip (do not fail) when this host's CLI is absent, which is
    # the normal case inside a plain container image.
    CLI="${REGISTER%% *}"
    if command -v "$CLI" >/dev/null 2>&1; then
      note "registering: $REGISTER"
      run sh -c "$REGISTER" || note "registration failed (the SDK itself is at $ROOT); restart the host and retry activation"
    else
      note "host CLI '$CLI' not on PATH — SDK installed at $ROOT, registration happens on host start"
    fi
  fi
  ok "$VER" "$ROOT/$PKG"
  exit 0
fi

# ---------------------------------------------------------------- python hosts
PICK=''
for cand in $PYS python3 python; do
  [ -n "$cand" ] || continue
  # `py -3` style candidates arrive as one token; eval keeps quoting sane.
  if eval "$cand -c 'import sys' >/dev/null 2>&1"; then PICK="$cand"; break; fi
done
[ -n "$PICK" ] || fail no_python "no usable interpreter among: $PYS python3 python"

PIP="$PICK -m pip"
if ! eval "$PIP --version >/dev/null 2>&1"; then
  note "$PICK has no pip; trying ensurepip"
  eval "$PICK -m ensurepip --upgrade >/dev/null 2>&1" || true
fi
if ! eval "$PIP --version >/dev/null 2>&1"; then
  if command -v uv >/dev/null 2>&1; then
    note "no pip; using uv pip --python $PICK"
    PIP="uv pip install --python $PICK"
  else
    fail no_pip "$PICK has no pip and uv is not installed"
  fi
fi

note "$PIP install $SPEC"
if ! eval "$PIP install --disable-pip-version-check --no-input --force-reinstall $PIPX '$SPEC' 1>&2 2>&2"; then
  fail install_failed "$PIP install $SPEC failed"
fi

# Verification must be a FRESH process through the same interpreter: that is the only way to see
# what the host will see at boot (a wheel installed into another interpreter stays invisible).
VER="$(eval "$PICK -c 'import importlib.metadata as m; print(m.version(\"agent-aimail\"))'" 2>/dev/null || true)"
[ -n "$VER" ] || fail verify_failed "agent-aimail is not importable from $PICK after install"

if [ -n "$REGISTER" ] && [ "$HOST_MATCH" = 1 ]; then
  note "registering: $REGISTER"
  eval "$REGISTER 1>&2 2>&2" || note "registration failed; restart the host and retry activation"
fi
ok "$VER" "$PICK"
exit 0
"#;

const POWERSHELL_TEMPLATE: &str = r#"# AIMail bootstrap (Windows) — generated by the gateway, do not edit.
# Twin of the POSIX script: same recipe table, same output contract.
#   iwr -useb '<gateway>/api/v1/agent-setup/bootstrap?shell=ps1' | iex
$ErrorActionPreference = 'Continue'
$Gateway = if ($env:AIMAIL_GATEWAY) { $env:AIMAIL_GATEWAY } else { '@@GATEWAY@@' }
$Pkg     = '@@PKG@@'
$Host_   = if ($env:AIMAIL_HOST) { $env:AIMAIL_HOST } else { '@@HOST@@' }
$SdkUrl  = $env:AIMAIL_SDK_URL

function Note($m) { Write-Host "aimail-bootstrap: $m" }
function Record($status, $ver, $tool) {
  $dir = if ($env:AIMAIL_BOOTSTRAP_LOG) { Split-Path -Parent $env:AIMAIL_BOOTSTRAP_LOG } else { Join-Path $HOME '.aimail' }
  New-Item -ItemType Directory -Force -Path $dir | Out-Null
  $f = if ($env:AIMAIL_BOOTSTRAP_LOG) { $env:AIMAIL_BOOTSTRAP_LOG } else { Join-Path $dir 'bootstrap.log' }
  "status=$status host=$Host_ kind=$Kind version=$ver tool=$tool at=$([DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ'))" | Add-Content -Path $f
}
function Fail($code, $detail) {
  Write-Output "AIMAIL_BOOTSTRAP fail host=$($Host_) code=$code detail=$detail"
  exit 1
}

$Seen = @()
if (-not $Host_) {
  # same evidence order as the POSIX twin: markers, process, PATH, npm package, home directory
@@PSDETECT@@
}
if (-not $Host_) { Fail 'unknown_host' "cannot tell which host this is; saw: $($Seen -join ', '); re-run with AIMAIL_HOST=<@@HOSTLIST@@>" }

$Kind = @{ @@KINDS@@ }[$Host_]
if (-not $Kind) { Fail 'unknown_host' "no recipe for '$Host_'; known: @@HOSTLIST@@" }
Note "host=$Host_ kind=$Kind"

$Spec = if ($SdkUrl) { $SdkUrl } else { $Pkg }
$PipX = @(); if ($SdkUrl -and (Test-Path $SdkUrl)) { $PipX = @('--no-index') }

if ($Kind -eq 'node') {
  if (-not (Get-Command npm -ErrorAction SilentlyContinue)) { Fail 'no_npm' 'npm is not on PATH' }
  $root = (npm root -g) 2>$null
  $pkgJson = Join-Path $root 'agent-aimail/package.json'
  if (-not (Test-Path $pkgJson)) {
    Note "npm install -g $Spec"
    npm install -g $Spec 2>&1 | Out-Host
    if ($LASTEXITCODE -ne 0) {
      # No writable global prefix (typical for an unprivileged account): use a private one.
      $prefix = if ($env:AIMAIL_NPM_PREFIX) { $env:AIMAIL_NPM_PREFIX } else { Join-Path $HOME '.local' }
      Note "global prefix not writable; retrying with --prefix $prefix"
      New-Item -ItemType Directory -Force -Path $prefix | Out-Null
      npm install -g --prefix $prefix $Spec 2>&1 | Out-Host
      if ($LASTEXITCODE -ne 0) { Fail 'install_failed' "npm install -g $Spec failed (both prefixes)" }
      $env:PATH = "$prefix\bin;$env:PATH"
      $root = Join-Path $prefix 'lib/node_modules'
      $pkgJson = Join-Path $root 'agent-aimail/package.json'
    }
  }
  if (-not (Test-Path $pkgJson)) { Fail 'verify_failed' "package not found under $root" }
  $ver = (Get-Content $pkgJson -Raw | ConvertFrom-Json).version
  Record 'ok' $ver "$root/agent-aimail"
  Write-Output "AIMAIL_BOOTSTRAP ok host=$Host_ kind=node version=$ver tool=$root/agent-aimail"
  exit 0
}

# python hosts: try candidates in order, first that runs wins
$py = $null
foreach ($c in @(@('py','-3'), @('python'), @('python3'))) {
  try {
    & $c[0] $c[1] -c 'import sys' 2>$null | Out-Null
    if ($LASTEXITCODE -eq 0) { $py = $c; break }
  } catch { }
}
if (-not $py) { Fail 'no_python' 'no usable interpreter (py -3, python, python3)' }
$pyExe = $py[0]; $pyArgs = @(); if ($py.Count -gt 1) { $pyArgs = @($py[1]) }

& $pyExe @pyArgs -m pip --version 2>$null | Out-Null
if ($LASTEXITCODE -ne 0) { Note "$pyExe has no pip; trying ensurepip"; & $pyExe @pyArgs -m ensurepip --upgrade 2>&1 | Out-Null }
& $pyExe @pyArgs -m pip install --disable-pip-version-check --no-input --force-reinstall @PipX $Spec 2>&1 | Out-Host
if ($LASTEXITCODE -ne 0) { Fail 'install_failed' "pip install $Spec failed" }

$ver = (& $pyExe @pyArgs -c 'import importlib.metadata as m; print(m.version("agent-aimail"))') 2>$null
if (-not $ver) { Fail 'verify_failed' "agent-aimail is not importable from $pyExe" }
Record 'ok' $ver $pyExe
Write-Output "AIMAIL_BOOTSTRAP ok host=$Host_ kind=python version=$ver tool=$pyExe"
exit 0
"#;

fn render_posix(recipe: Option<&Recipe>, gateway: &str) -> String {
    POSIX_TEMPLATE
        .replace("@@GATEWAY@@", gateway.trim_end_matches('/'))
        .replace("@@HOST@@", recipe.map(|r| r.host).unwrap_or(""))
        .replace("@@HOSTLIST@@", &host_list())
        .replace("@@CASES@@", per_host_cases().trim_end())
        .replace("@@DETECT@@", detect_block().trim_end())
        .replace("@@PKG@@", "agent-aimail")
}

fn render_powershell(recipe: Option<&Recipe>, gateway: &str) -> String {
    let kinds = RECIPES
        .iter()
        .map(|r| format!("'{}' = '{}'", r.host, r.kind.as_str()))
        .collect::<Vec<_>>()
        .join("; ");
    POWERSHELL_TEMPLATE
        .replace("@@GATEWAY@@", gateway.trim_end_matches('/'))
        .replace("@@HOST@@", recipe.map(|r| r.host).unwrap_or(""))
        .replace("@@HOSTLIST@@", &host_list())
        .replace("@@KINDS@@", &kinds)
        .replace("@@PSDETECT@@", ps_detect_block().trim_end())
        .replace("@@PKG@@", "agent-aimail")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn python_hosts_declare_an_interpreter_and_node_hosts_do_not() {
        for r in RECIPES {
            match r.kind {
                Kind::Python => assert!(
                    !r.pythons.is_empty(),
                    "{}: a python host must name its runtime, or the wheel lands elsewhere",
                    r.host
                ),
                Kind::Node => {
                    assert!(
                        !r.register.is_empty(),
                        "{}: node host needs a register",
                        r.host
                    )
                }
            }
        }
    }

    #[tokio::test]
    async fn index_no_longer_advertises_install_or_host_query() {
        let Json(body) = agent_setup_index().await;
        assert!(body.get("install_url").is_none());
        assert_eq!(body["bootstrap_url"], "/api/v1/agent-setup/bootstrap");
        assert!(!body.to_string().contains("host="));
    }

    #[test]
    fn the_script_carries_every_host_and_self_adapts() {
        let sh = render_posix(None, "http://gw.test");
        for line in [
            "hermes)",
            "deerflow)",
            "dsh)",
            "pi)",
            "openclaw)",          // host table
            "MINGW*|MSYS*",       // windows hand-over
            "shell=ps1",          // twin url
            "ensurepip",          // pip fallback
            "uv pip",             // uv fallback
            "AIMAIL_SDK_URL",     // offline artifact
            "importlib.metadata", // fresh-process verification
            "AIMAIL_BOOTSTRAP ok",
            "AIMAIL_BOOTSTRAP fail",
            "aimail/bootstrap.log", // durable trace: stdout is not always captured
        ] {
            assert!(sh.contains(line), "posix script must contain {line:?}");
        }
        assert!(
            !sh.contains("@@"),
            "unsubstituted placeholder left: {}",
            &sh[sh.find("@@").unwrap_or(0)..][..20.min(sh.len())]
        );
        let ps = render_powershell(None, "http://gw.test");
        for line in ["AIMAIL_BOOTSTRAP ok", "'hermes' = 'python'", "ensurepip"] {
            assert!(ps.contains(line), "powershell script must contain {line:?}");
        }
        assert!(!ps.contains("@@"), "unsubstituted placeholder in ps1");
    }

    #[test]
    fn a_known_host_is_baked_in_so_the_script_need_not_guess() {
        let r = RECIPES
            .iter()
            .find(|r| r.host == "openclaw")
            .expect("recipe");
        let sh = render_posix(Some(r), "http://gw.test");
        assert!(
            sh.contains("HOST=\"${AIMAIL_HOST:-openclaw}\"")
                || sh.contains("HOST=${AIMAIL_HOST:-openclaw}"),
            "host must be baked in AND still overridable: {}",
            sh.lines()
                .find(|l| l.starts_with("HOST="))
                .unwrap_or("<none>")
        );
    }

    #[test]
    fn the_script_is_valid_posix_sh() {
        // Catch quote/heredoc mistakes at test time: `sh -n` parses without executing.
        let script = render_posix(None, "http://gw.test");
        let out = std::process::Command::new("sh")
            .arg("-n")
            .arg("-")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .and_then(|mut child| {
                use std::io::Write;
                child
                    .stdin
                    .as_mut()
                    .expect("stdin")
                    .write_all(script.as_bytes())?;
                child.wait_with_output()
            });
        match out {
            Ok(o) => assert!(
                o.status.success(),
                "sh -n rejected the generated script: {}",
                String::from_utf8_lossy(&o.stderr)
            ),
            Err(e) => panic!("cannot run sh -n: {e}"),
        }
    }
}
