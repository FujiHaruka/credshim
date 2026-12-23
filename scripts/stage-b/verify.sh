#!/usr/bin/env bash
set -uo pipefail

state=${CREDSHIM_STATE:-/var/lib/credshim}
agent=${CREDSHIM_AGENT_DIR:-/var/lib/credshim-ssh}
view=${CREDSHIM_VIEW_DIR:-/var/lib/credshim-view}
public=${CREDSHIM_PUBLIC:-/etc/credshim}
addr=${CREDSHIM_ADDR:-127.0.0.1:8787}
failures=0

pass() { printf 'PASS  %s\n' "$1"; }
fail() { printf 'FAIL  %s\n' "$1"; failures=$((failures + 1)); }
check() {
  local what=$1
  shift
  if "$@"; then pass "$what"; else fail "$what"; fi
}

if [[ $EUID -eq 0 ]]; then
  echo "run this as the development user, not root" >&2
  exit 2
fi

case $(uname -s) in
  Darwin)
    service_user=_credshim
    service_file=/Library/LaunchDaemons/dev.credshim.proxy.plist
    bin=/Library/CredShim/bin/credshim
    owner_of() { stat -f %Su "$1"; }
    mode_of() { stat -f %Lp "$1"; }
    ;;
  *)
    service_user=credshim
    service_file=/etc/systemd/system/credshim.service
    bin=/usr/local/libexec/credshim/credshim
    owner_of() { stat -c %U "$1"; }
    mode_of() { stat -c %a "$1"; }
    ;;
esac

cannot_read() { [[ ! -r $1 ]] && ! cat "$1" >/dev/null 2>&1; }
cannot_write() { [[ ! -w $1 ]] && ! { : >>"$1"; } 2>/dev/null; }
cannot_list() { ! ls "$1" >/dev/null 2>&1; }
cannot_create_in() {
  if touch "$1/.credshim-verify" 2>/dev/null; then
    rm -f "$1/.credshim-verify"
    return 1
  fi
}
no_sudo() { ! sudo -n true 2>/dev/null; }
not_admin() { ! id -Gn | tr ' ' '\n' | grep -qxE 'sudo|wheel|admin'; }
immutable_path() {
  local path=$1
  if [[ -d $path ]]; then
    cannot_create_in "$path" || { echo "      writable: $path"; return 1; }
  else
    cannot_write "$path" || { echo "      writable: $path"; return 1; }
  fi
  while [[ $path != / ]]; do
    path=$(dirname "$path")
    cannot_create_in "$path" || { echo "      writable: $path"; return 1; }
  done
}

check "development user cannot sudo without a password" no_sudo
check "development user is not in an administrator group (sudo, wheel, admin)" not_admin
check "service user '$service_user' exists" id -u "$service_user"
check "state directory $state exists" test -d "$state"
check "state directory $state is owned by $service_user" test "$(owner_of "$state" 2>/dev/null)" = "$service_user"
check "service definition $service_file exists" test -f "$service_file"
check "service definition and its directories are not writable" immutable_path "$service_file"
check "state directory $state is not listable" cannot_list "$state"
check "state directory $state is not writable" cannot_create_in "$state"
check "status socket, which turns rules on, cannot be opened" test ! -w "$state/status.sock"
check "saved switches are not writable" cannot_write "$state/switches.json"
for file in config.toml secrets.age secrets.lock secrets.key ca/ca-key.pem oauth-vault.age audit.jsonl; do
  check "cannot read $state/$file" cannot_read "$state/$file"
  check "cannot write $state/$file" cannot_write "$state/$file"
done
check "ssh agent directory $agent exists" test -d "$agent"
check "ssh agent directory $agent is owned by $service_user" test "$(owner_of "$agent" 2>/dev/null)" = "$service_user"
check "ssh agent directory $agent is not writable" immutable_path "$agent"
if [[ -S $agent/agent.sock ]]; then
  check "ssh agent socket is owned by $service_user" test "$(owner_of "$agent/agent.sock")" = "$service_user"
  agent_reachable() {
    SSH_AUTH_SOCK="$agent/agent.sock" ssh-add -l >/dev/null 2>&1
    [[ $? -ne 2 ]]
  }
  check "development user can list the ssh agent's keys" agent_reachable
else
  echo "SKIP  no ssh agent socket in $agent (no [[ssh_key]] rules)"
fi
if [[ -S $view/view.sock ]]; then
  check "view socket directory $view is not writable" immutable_path "$view"
  check "view socket, which shows the rules and the audit log, is owned by $service_user" test "$(owner_of "$view/view.sock")" = "$service_user"
else
  echo "SKIP  no view socket in $view (no [view] section, so no credshim dashboard)"
fi
if [[ -S $view/view.sock && -x $bin ]]; then
  scratch=$(mktemp -d)
  printf 'OPENAI_API_KEY=verify-not-a-real-key-0123456789\n' > "$scratch/key.env"
  printf '[view]\nclient_uids = [0]\n' > "$scratch/view.toml"
  refused_with() {
    local pattern=$1 out
    shift
    out=$(CREDSHIM_VIEW_SOCKET="$view/view.sock" "$bin" "$@" 2>&1) && return 1
    grep -qE "$pattern" <<<"$out"
  }
  check "credshim add cannot take a name kept for CredShim's own secrets" \
    refused_with "kept for CredShim's own secrets|turned off adding rules" add openai --name credshim-oauth-vault-key --from-env-file "$scratch/key.env"
  check "credshim propose cannot change settings other than the rules" \
    refused_with 'is for the admin' propose "$scratch/view.toml"
  check "credshim review, which writes the service's config, needs root" \
    refused_with 'run it with sudo' review
  check "credshim op read hands out no item that is not registered" \
    refused_with 'is not registered with CredShim' op read op://credshim-verify/none/password
  check "credshim op import needs a person at a terminal" \
    bash -c '! "$1" op import --all </dev/null >/dev/null 2>&1' _ "$bin"
  rm -rf "$scratch"
fi
check "public CA certificate is readable" test -r "$public/ca.pem"
check "trust bundle is readable" test -r "$public/bundle.pem"
check "shell environment file is readable" test -r "$public/env"
check "dummy keys file is readable" test -r "$public/keys.env"
check "dummy keys file is owned by the development user" test "$(owner_of "$public/keys.env" 2>/dev/null)" = "$(id -un)"
private_to_owner() { (( (8#$(mode_of "$1") & 8#077) == 0 )); }
check "dummy keys file is not readable by other users" private_to_owner "$public/keys.env"
check "rules summary is readable" test -r "$public/policy.txt"
check "rules summary is owned by the development user" test "$(owner_of "$public/policy.txt" 2>/dev/null)" = "$(id -un)"
check "rules summary is not readable by other users" private_to_owner "$public/policy.txt"
dummies_absent_from_policy() {
  local value
  for value in $(sed -n "s/^[A-Za-z_][A-Za-z0-9_]*=['\"]\{0,1\}\([^'\"]*\).*/\1/p" "$public/keys.env"); do
    if [[ -n $value ]] && grep -qF -- "$value" "$public/policy.txt"; then return 1; fi
  done
}
check "rules summary holds none of the dummy keys" dummies_absent_from_policy
keys_absent_from_env() {
  local name
  for name in $(sed -n 's/^\([A-Za-z_][A-Za-z0-9_]*\)=.*/\1/p' "$public/keys.env"); do
    if grep -q "^export $name=" "$public/env"; then return 1; fi
  done
}
check "shell environment file exports none of the dummy keys" keys_absent_from_env
env_value() { sed -n "s/^export $1='\(.*\)'\$/\1/p" "$public/env"; }
check "shell environment points AWS_CA_BUNDLE at the readable trust bundle" \
  bash -c "[[ -r '$(env_value AWS_CA_BUNDLE)' && '$(env_value AWS_CA_BUNDLE)' == '$public/bundle.pem' ]]"
check "shell environment points NIX_SSL_CERT_FILE at the trust bundle" test "$(env_value NIX_SSL_CERT_FILE)" = "$public/bundle.pem"
nix_config_from_env() { env -u NIX_CONFIG sh -c ". '$public/env' && printf %s \"\$NIX_CONFIG\""; }
check "shell environment sets Nix's ssl-cert-file to the trust bundle" test "$(nix_config_from_env)" = "ssl-cert-file = $public/bundle.pem"
if grep -q '^export CREDSHIM_VIEW_SOCKET=' "$public/env"; then
  check "shell environment points CREDSHIM_VIEW_SOCKET at the view socket" test "$(env_value CREDSHIM_VIEW_SOCKET)" = "$view/view.sock"
fi
if grep -q '^export SSH_AUTH_SOCK=' "$public/env"; then
  check "shell environment points SSH_AUTH_SOCK at the agent socket" test "$(env_value SSH_AUTH_SOCK)" = "$agent/agent.sock"
fi
check "public CA directory holds no private key" bash -c "! grep -q 'PRIVATE KEY' '$public'/*.pem"

pid=$(pgrep -u "$service_user" -f 'credshim run' | head -n 1)
if [[ -z $pid ]]; then
  fail "proxy is running as $service_user"
else
  pass "proxy is running as $service_user (pid $pid)"
  binary=$(ps -o args= -p "$pid" | awk '{print $1}')
  check "proxy binary $binary and its directories are not writable" immutable_path "$binary"
  check "cannot signal the proxy" bash -c "! kill -0 $pid 2>/dev/null"
  if [[ -d /proc/$pid ]]; then
    check "cannot read the proxy's environment" cannot_read "/proc/$pid/environ"
    check "cannot read the proxy's memory" cannot_read "/proc/$pid/mem"
  fi
fi

host=${addr%:*}
port=${addr##*:}
check "proxy accepts connections on $addr" bash -c "exec 3<>/dev/tcp/$host/$port"

connect_reply() {
  local target=$1 line reply=
  exec 3<>"/dev/tcp/$host/$port" 2>/dev/null || return 1
  printf 'CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n' "$target" "$target" >&3
  while IFS= read -r -t 10 line <&3; do
    line=${line%$'\r'}
    [[ -z $line ]] && break
    reply+="$line"$'\n'
  done
  exec 3<&-
  printf '%s' "$reply"
}
refused_by_proxy() {
  local reply
  reply=$(connect_reply "$1")
  [[ $reply == "HTTP/1.1 403"* ]] && grep -qix 'credshim-error: deny' <<<"$reply"
}
check "proxy refuses a tunnel to the cloud metadata address" refused_by_proxy 169.254.169.254:80
check "proxy refuses a tunnel to the AWS SSO portal, where a person could be asked to approve a login" refused_by_proxy portal.sso.us-east-1.amazonaws.com:443

if [[ $failures -gt 0 ]]; then
  echo "$failures check(s) failed"
  exit 1
fi
echo "all checks passed"
