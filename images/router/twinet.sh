# /etc/bash/twinet.sh: Twinet command reports for interactive bash.
# Active only when the gateway set a nonce and fd 73 is open. The gateway pairs
# start and end reports; this file keeps no state beyond the shell's id.
[[ $- == *i* && ${TWINET_COLLECTION_NONCE-} =~ ^[0-9a-f]{32}$ && -e /dev/fd/73 ]] || return 0
[[ -n ${__twinet_shell-} ]] && return 0     # already loaded in this shell

printf -v __twinet_shell '%08x%08x' "$SRANDOM" "$SRANDOM"
shopt -s cmdhist lithist
set -o history
readonly HISTCONTROL= HISTIGNORE= HISTSIZE=100000 __twinet_shell

# Hex-encode $1 into __twinet_hex with builtins only (no extra process).
__twinet_hexify() {
  local LC_ALL=C s=$1 i n h
  __twinet_hex=
  for ((i = 0; i < ${#s}; i++)); do
    printf -v n '%d' "'${s:i:1}"
    printf -v h '%02x' $((n & 255))      # musl's C locale returns 0xDF00+byte above 0x7f
    __twinet_hex+=$h
  done
}
__twinet_emit() { printf '\033]777;twinet=%s;sh;1;%s;%s\007' "$TWINET_COLLECTION_NONCE" "$__twinet_shell" "$1" >&73; }
# PS0: after a non-empty line is read, before it runs (in a forked subshell, no exec).
__twinet_start() {
  local line
  line=$(HISTTIMEFORMAT= builtin history 1)
  [[ $line =~ ^\ *[0-9]+\ \ (.*)$ ]] && line=${BASH_REMATCH[1]}   # drop the history number
  __twinet_hexify "$line"; local c=$__twinet_hex
  __twinet_hexify "$PWD"
  __twinet_emit "start;$HISTCMD;$__twinet_hex;$c"
}
# PROMPT_COMMAND: before every prompt, in the shell itself.
__twinet_end() {
  local p=$2 note=
  # `set +o history` can't be undone from here (bash restores its history flag after PROMPT_COMMAND),
  # so report it; the gateway then flags start reports whose HISTCMD didn't advance.
  [[ -o history ]] || note=history_off
  shopt -q cmdhist && shopt -q lithist || { shopt -s cmdhist lithist; note+=${note:+,}shopt_reset; }
  __twinet_emit "end;$1;${p// /,};$note"
}

PS0='$(__twinet_start)'
PROMPT_COMMAND='__twinet_end "$?" "${PIPESTATUS[*]}"'
readonly PS0 PROMPT_COMMAND
readonly -f __twinet_hexify __twinet_emit __twinet_start __twinet_end
__twinet_emit "ready;$$;$PPID;$SHLVL;$BASH_VERSION"
