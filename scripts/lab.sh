# Helpers for driving Aegis from a shell during the Shirudo VM runbook. Source this file:
#   source scripts/lab.sh      (needs curl and jq; set AEGIS_URL, default http://127.0.0.1:8443)
# NOTE: enables `set -o pipefail` in your shell, so that an API error is not hidden by the trailing jq.
set -o pipefail
: "${AEGIS_URL:=http://127.0.0.1:8443}"

# Print stdin (a JSON body) unless it is an {"error": ...} object, in which case print the error and fail.
_chk() {
  local b; b=$(cat)
  if jq -e 'type == "object" and has("error")' <<<"$b" >/dev/null 2>&1; then
    echo "ERROR: $(jq -r .error <<<"$b")" >&2; return 1
  fi
  printf '%s' "$b"
}

# aegis_login <user> <password>  -> prints a bearer token
aegis_login() {
  curl -sS "$AEGIS_URL/api/login" -d "$(jq -nc --arg u "$1" --arg p "$2" '{username:$u,password:$p}')" | _chk | jq -r .token
}

# aegis <METHOD> <path> <token> [curl args...]  -> prints the JSON response, fails on {"error":...}
aegis() {
  local m=$1 p=$2 t=$3; shift 3
  curl -sS -X "$m" -H "Authorization: Bearer $t" "$@" "$AEGIS_URL$p" | _chk
}

# aegis_new_shield <analyst-token> <approver-token> <CVE-id|-> <name> <upatch> <unload>
#   with a CVE id, <name> picks the catalog package when several fix it (e.g. cve-2026-31431-af-alg-block);
#   pass "-" to let Aegis use the only candidate. Without a CVE, <name> names the uploaded shield.
# Walks one shield all the way to `approved` (finding -> catalog/upload -> artifacts -> sandbox ->
# request -> approval by a different user). Prints the shield id on stdout; progress on stderr.
aegis_new_shield() {
  local A=$1 B=$2 cve=$3 name=$4 up=$5 un=$6 f sid res
  if [ "$cve" != "-" ]; then
    f=$(aegis POST /api/findings "$A" -d "$(jq -nc --arg c "$cve" '{cve:$c,title:("Lab: "+$c),severity:"high",detail:"shirudo VM runbook"}')" | jq -r .id) || return 1
    local body='{}'; [ "$name" = "-" ] || body=$(jq -nc --arg p "$name" '{package:$p}')
    sid=$(aegis POST "/api/findings/$f/propose" "$A" -d "$body" | jq -r .shield_id) || return 1
    echo "finding #$f -> shield #$sid (catalog)" >&2
  else
    sid=$(aegis POST /api/shields "$A" -d "$(jq -nc --arg n "$name" '{name:$n}')" | jq -r .id) || return 1
    echo "shield #$sid created (upload)" >&2
  fi
  jq -nc --arg u "$(base64 -w0 "$up")" --arg n "$(base64 -w0 "$un")" '{upatch_b64:$u,unload_b64:$n}' |
    aegis PUT "/api/shields/$sid/artifact" "$A" -d @- >/dev/null || return 1
  echo "artifacts attached; running sandbox validation (this boots nothing, it loads into the sandbox VM; can take minutes)..." >&2
  res=$(aegis POST "/api/shields/$sid/validate/sandbox" "$A" -d '{}') || return 1
  echo "sandbox: $res" >&2
  [ "$(jq -r .passed <<<"$res")" = true ] || { echo "sandbox validation FAILED; stopping" >&2; return 1; }
  aegis POST "/api/shields/$sid/request-approval" "$A" -d '{}' >/dev/null || return 1
  aegis POST "/api/shields/$sid/decision" "$B" -d '{"decision":"approve","comment":"runbook"}' >/dev/null || return 1
  echo "shield #$sid approved" >&2
  echo "$sid"
}

# aegis_deploy <approver-token> <shield-id> <host-id>
aegis_deploy() { aegis POST "/api/shields/$2/deploy" "$1" -d "$(jq -nc --argjson h "$3" '{host_ids:[$h]}')"; }

# aegis_rollback <approver-token> <shield-id>
aegis_rollback() { aegis POST "/api/shields/$2/rollback" "$1" -d '{}'; }

# aegis_shield <token> <shield-id>  -> state + deployments + validations, compact
aegis_shield() {
  aegis GET "/api/shields/$2" "$1" | jq '{id,name,state,sha:.artifact_sha256,validations:[.validations[]|{kind,passed,detail}],deployments:[.deployments[]|{host,state,reason}]}'
}
