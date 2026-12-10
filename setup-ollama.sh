#!/usr/bin/env bash
# Set up Ollama on another Linux machine like the vdevgen machine:
#   Ollama 0.32.14 as a systemd service with
#     OLLAMA_CONTEXT_LENGTH=81920   default context when a request doesn't set num_ctx
#     OLLAMA_KV_CACHE_TYPE=q8_0     8-bit KV cache: a 98k context fits next to the 27B model on 24 GB
#     OLLAMA_HOST=0.0.0.0:11434     reachable from other machines (no authentication!)
#   and the model qwen3.8:27b-gpu = qwen3.8:27b-mtp-q4_K_M + PARAMETER num_gpu 66 (all 65 blocks +
#   output on GPU). The exact library build is pulled (digest 22130167c4c2, with the MTP draft head):
#   the plain qwen3.8:27b tag now points to another build.
#
# Safe on a machine that already has Ollama:
#   * an installed Ollama is never reinstalled, upgraded or removed (too old for the model: it stops
#     and tells you; it does not upgrade it for you)
#   * the service settings go to their own file (ollama.service.d/vdevgen.conf); an earlier version
#     of that file is backed up first; nothing else is changed; the service is not enabled for boot
#   * Ollama is restarted only when the settings changed, and if models are loaded it asks first
#   * an existing model is never overwritten or deleted
#
# Usage:  sudo -v && bash setup-ollama.sh
# Options (environment variables):
#   NUM_GPU=66        layers on the GPU(s); 66 = all of them (needs >= 24 GB VRAM in total). Smaller: lower it,
#                     or NUM_GPU=auto to let Ollama decide (then no -gpu model is made)
#   KV_CACHE_TYPE=    q8_0 | f16. Default is picked from the GPUs: 1x24 GB -> q8_0, >= 40 GB total -> f16
#                     (q8_0 = the same as the 4090 machine: use it to compare benchmarks between machines)
#   SPREAD=           1 = split the model evenly over all GPUs (OLLAMA_SCHED_SPREAD). Default: 1 with 2+ GPUs
#   QUANT=q4          q4: qwen3.8:27b-mtp-q4_K_M (17 GB) as qwen3.8:27b-gpu, the 4090 setup (default)
#                     q8: qwen3.8:27b-mtp-q8_0 (30 GB) as qwen3.8:27b-q8-gpu, closer to the full model but
#                         slower; needs ~40 GB VRAM in total (2x RTX 3090, or one 48 GB card)
#   GPU_MODEL=        name of the model to create (default qwen3.8:27b-gpu, with QUANT=q8 qwen3.8:27b-q8-gpu)
#   LISTEN=0.0.0.0    0.0.0.0 = whole network; 127.0.0.1 = this machine only
#   SKIP_TEST=1       don't load the model once at the end to check it runs fully on the GPU
#   ASSUME_YES=1      answer yes to the questions (restart with models loaded, test load)
#
# GPU profiles (auto-detected from nvidia-smi):
#   1 x 24 GB (4090)       q8_0 KV cache, model + 98k context squeezed on the one card
#   2 x 24 GB (2x 3090)    f16 KV cache (better quality), model spread over both cards, plenty of headroom
set -euo pipefail

OLLAMA_VERSION=${OLLAMA_VERSION:-0.32.14}
MIN_OLLAMA=0.32.12                  # the oldest Ollama that runs the qwen3.8 model
QUANT=${QUANT:-q4}
case "$QUANT" in   # MIN_VRAM_MIB: model + 98k context + working memory, in MiB over all GPUs
    q4) BASE_MODEL=qwen3.8:27b-mtp-q4_K_M; MODEL_SIZE="17 GB"; MIN_VRAM_MIB=23000
        GPU_MODEL=${GPU_MODEL:-qwen3.8:27b-gpu} ;;
    q8) BASE_MODEL=qwen3.8:27b-mtp-q8_0;   MODEL_SIZE="30 GB"; MIN_VRAM_MIB=40000
        GPU_MODEL=${GPU_MODEL:-qwen3.8:27b-q8-gpu} ;;
    *)  printf 'QUANT must be q4 or q8 (got %s)\n' "$QUANT" >&2; exit 1 ;;
esac
NUM_GPU=${NUM_GPU:-66}
LISTEN=${LISTEN:-0.0.0.0}
CONTEXT_LENGTH=81920
KV_CACHE_TYPE=${KV_CACHE_TYPE:-}
SPREAD=${SPREAD:-}
TEST_NUM_CTX=98304          # what vdevgen asks for per request
DROPIN_DIR=${DROPIN_DIR:-/etc/systemd/system/ollama.service.d}
API=http://127.0.0.1:11434

say()  { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m!!\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31mxx\033[0m %s\n' "$*" >&2; exit 1; }
# yes/no question on the terminal; without a terminal the answer is no (unless ASSUME_YES=1)
confirm() {
    [ "${ASSUME_YES:-0}" = 1 ] && return 0
    local a
    { exec 3</dev/tty; } 2>/dev/null || return 1
    read -r -u 3 -p "$1 [y/N] " a || a=
    exec 3<&-
    [[ "$a" =~ ^[yY] ]]
}
api_up() { curl -fs "$API/api/version" >/dev/null 2>&1; }
loaded_models() { ollama ps 2>/dev/null | tail -n +2 | awk 'NF {print $1}'; }

[ "$(uname -s)" = Linux ] || die "Linux only"
command -v curl >/dev/null || die "needs curl"
SUDO=; [ "$(id -u)" = 0 ] || SUDO=sudo

# ---------------------------------------------------------------- GPU (nothing is changed before this passes)
if command -v nvidia-smi >/dev/null; then
    nvidia-smi --query-gpu=name,memory.total --format=csv,noheader | sed 's/^/    GPU: /'
    ngpu=$(nvidia-smi --query-gpu=name --format=csv,noheader | wc -l)
    mib=$(nvidia-smi --query-gpu=memory.total --format=csv,noheader,nounits | tr -dc '0-9\n' | awk '{s+=$1} END{print s+0}')
    say "$ngpu GPU(s), $mib MiB VRAM in total"
    if [ "$NUM_GPU" != auto ] && [ "${mib:-0}" -lt "$MIN_VRAM_MIB" ]; then
        die "$mib MiB VRAM in total: $BASE_MODEL ($MODEL_SIZE) needs about $MIN_VRAM_MIB MiB with all layers on the GPU. Nothing was changed.
   Use QUANT=q4 (if this was q8), a lower NUM_GPU, or NUM_GPU=auto."
    fi
else
    warn "nvidia-smi not found: install the NVIDIA driver first, or Ollama runs on the CPU (very slow)"
    ngpu=0; mib=0
fi
# pick the profile from what was found, unless the user set it
[ -n "$KV_CACHE_TYPE" ] || { [ "$mib" -ge 40000 ] && KV_CACHE_TYPE=f16 || KV_CACHE_TYPE=q8_0; }
[ -n "$SPREAD" ] || { [ "$ngpu" -ge 2 ] && SPREAD=1 || SPREAD=0; }

# ---------------------------------------------------------------- Ollama: install only if absent
if command -v ollama >/dev/null; then
    have=$(ollama --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | tail -1 || true)
    say "Ollama ${have:-(version unknown)} is already installed ($(command -v ollama)): not installing or changing it"
    if [ -n "$have" ] && [ "$(printf '%s\n%s\n' "$MIN_OLLAMA" "$have" | sort -V | head -1)" != "$MIN_OLLAMA" ]; then
        die "Ollama $have is too old for $BASE_MODEL (needs $MIN_OLLAMA or newer). Nothing was changed.
   Upgrade it yourself when it suits you, e.g.:  curl -fsSL https://ollama.com/install.sh | OLLAMA_VERSION=$OLLAMA_VERSION sh"
    fi
    [ -z "$have" ] || [ "$have" = "$OLLAMA_VERSION" ] || warn "the vdevgen machine runs $OLLAMA_VERSION; this one keeps $have"
    installed_now=0
else
    say "Ollama not found: installing $OLLAMA_VERSION"
    curl -fsSL https://ollama.com/install.sh | $SUDO env OLLAMA_VERSION="$OLLAMA_VERSION" sh
    command -v ollama >/dev/null || die "the Ollama installer did not install the ollama command"
    installed_now=1
fi

# ---------------------------------------------------------------- service settings
new_conf=$(cat <<EOF
[Service]
Environment="OLLAMA_CONTEXT_LENGTH=$CONTEXT_LENGTH"
Environment="OLLAMA_KV_CACHE_TYPE=$KV_CACHE_TYPE"
Environment="OLLAMA_HOST=$LISTEN:11434"
Environment="OLLAMA_FLASH_ATTENTION=1"
$( [ "$SPREAD" = 1 ] && echo 'Environment="OLLAMA_SCHED_SPREAD=1"' )
EOF
)
dropin=$DROPIN_DIR/vdevgen.conf
if ! command -v systemctl >/dev/null || ! systemctl cat ollama.service >/dev/null 2>&1; then
    warn "no systemd service 'ollama' here (Ollama started another way): its settings are not changed."
    warn "To match the vdevgen machine, start the Ollama server with these environment variables:"
    printf '%s\n' "$new_conf" | sed -n 's/^Environment="\(.*\)"$/      \1/p' >&2
    api_up || die "no Ollama server answers on $API: start it, then run this script again"
else
    say "service settings: context $CONTEXT_LENGTH, KV cache $KV_CACHE_TYPE, spread over GPUs: $SPREAD, listening on $LISTEN:11434"
    changed=0
    if [ -f "$dropin" ] && [ "$(cat "$dropin")" = "$new_conf" ]; then
        say "  $dropin already has these settings"
    else
        if [ -f "$dropin" ]; then
            backup="$dropin.bak-$(date +%Y%m%d-%H%M%S)"
            $SUDO cp -p "$dropin" "$backup"
            say "  previous $dropin saved as $backup"
        fi
        $SUDO mkdir -p "$DROPIN_DIR"
        printf '%s\n' "$new_conf" | $SUDO tee "$dropin" >/dev/null
        say "  wrote $dropin"
        changed=1
    fi
    # other drop-in files that set the same variables (left as they are; reported if they win)
    for f in "$DROPIN_DIR"/*.conf; do
        [ -f "$f" ] && [ "$f" != "$dropin" ] && grep -qE 'OLLAMA_(CONTEXT_LENGTH|KV_CACHE_TYPE|HOST|FLASH_ATTENTION|SCHED_SPREAD)=' "$f" \
            && warn "  $f also sets Ollama variables (not changed)"
    done
    active=0; systemctl is-active --quiet ollama && active=1
    if [ "$changed" = 1 ] || [ "$active" = 0 ]; then
        models=$( [ "$active" = 1 ] && loaded_models || true )
        if [ -n "$models" ]; then
            warn "models are loaded right now (maybe in use): restarting Ollama unloads them:"
            printf '      %s\n' $models >&2
            confirm "Restart Ollama now?" || die "Ollama was not restarted. The new settings are saved in $dropin and apply at its next restart
   (sudo systemctl restart ollama); run this script again afterwards for the model and the test."
        fi
        $SUDO systemctl daemon-reload
        if [ "$active" = 1 ]; then say "restarting Ollama"; $SUDO systemctl restart ollama
        else say "starting Ollama"; $SUDO systemctl start ollama; fi
        for _ in $(seq 60); do api_up && break; sleep 1; done
    fi
    api_up || die "the Ollama service did not come up: journalctl -u ollama"
    # what the service really runs with (a later drop-in may override ours)
    envs=$(systemctl show ollama -p Environment --value 2>/dev/null || true)
    for kv in "OLLAMA_CONTEXT_LENGTH=$CONTEXT_LENGTH" "OLLAMA_KV_CACHE_TYPE=$KV_CACHE_TYPE" "OLLAMA_HOST=$LISTEN:11434"; do
        grep -qw -- "$kv" <<<"$envs" || warn "the service does not run with $kv (another drop-in file overrides it?)"
    done
fi
say "Ollama $(curl -fs "$API/api/version" | grep -oE '[0-9]+\.[0-9]+\.[0-9]+') running"

# ---------------------------------------------------------------- model (never overwritten)
say "pulling $BASE_MODEL (~$MODEL_SIZE; nothing is downloaded if it is already here)"
ollama pull "$BASE_MODEL"
MODEL=$BASE_MODEL
if [ "$NUM_GPU" != auto ]; then
    MODEL=$GPU_MODEL
    if ollama show "$GPU_MODEL" >/dev/null 2>&1; then
        # same weights (FROM blobs) and the same num_gpu: it is this setup's model already
        want_from=$(ollama show "$BASE_MODEL" --modelfile | grep '^FROM' | sort)
        have_from=$(ollama show "$GPU_MODEL" --modelfile | grep '^FROM' | sort)
        have_gpu=$(ollama show "$GPU_MODEL" --modelfile | awk '$1 == "PARAMETER" && $2 == "num_gpu" {print $3}')
        if [ "$want_from" = "$have_from" ] && [ "$have_gpu" = "$NUM_GPU" ]; then
            say "$GPU_MODEL already exists and matches ($BASE_MODEL + num_gpu $NUM_GPU)"
        else
            warn "$GPU_MODEL already exists but is different (other weights, or num_gpu ${have_gpu:-unset}). It was NOT changed."
            warn "Pick another name (GPU_MODEL=qwen3.8:27b-gpu2 bash setup-ollama.sh), or remove it yourself (ollama rm $GPU_MODEL) and run again."
            exit 1
        fi
    else
        say "creating $GPU_MODEL ($BASE_MODEL + num_gpu $NUM_GPU)"
        mf=$(mktemp)
        printf 'FROM %s\nPARAMETER num_gpu %s\n' "$BASE_MODEL" "$NUM_GPU" > "$mf"
        ollama create "$GPU_MODEL" -f "$mf"
        rm -f "$mf"
    fi
    ollama show "$GPU_MODEL" --modelfile | grep -E '^(PARAMETER|RENDERER|PARSER)' | sed 's/^/    /'
fi

# ---------------------------------------------------------------- check
if [ "${SKIP_TEST:-0}" != 1 ]; then
    others=$(loaded_models | grep -vx "$MODEL" || true)
    if [ -n "$others" ] && ! confirm "Other models are loaded ($(echo $others)); the test may unload them. Run the test?"; then
        warn "test skipped (other models loaded)"
    else
        say "test: load $MODEL with num_ctx $TEST_NUM_CTX (as vdevgen does) and check the GPU share"
        curl -fs "$API/api/generate" -d "{\"model\":\"$MODEL\",\"prompt\":\"Say OK.\",\"stream\":false,\"think\":false,\"options\":{\"num_ctx\":$TEST_NUM_CTX,\"num_predict\":8}}" \
            | grep -o '"response":"[^"]*"' || die "test generation failed: journalctl -u ollama"
        ollama ps
        command -v nvidia-smi >/dev/null && nvidia-smi --query-gpu=memory.used --format=csv,noheader | sed "s/^/    VRAM used: /"
        ollama ps | grep "100% GPU" >/dev/null || warn "not 100% on the GPU: lower NUM_GPU, or the context does not fit"
    fi
fi

# (not every hostname has -I; ip(8) as the fallback)
ip=$( { hostname -I 2>/dev/null || ip -4 -o route get 1.1.1.1 2>/dev/null | grep -o 'src [0-9.]*' | cut -d' ' -f2; } | awk 'NR==1 {print $1}' || true)
cat <<EOF

Done. In the vdevgen TUI (LLM panel), backend ollama:
  host         http://${ip:-<this machine>}:11434   (http://localhost:11434 if vdevgen runs here)
  model        $MODEL
  num_ctx      98304
  num_predict  40960
  temperature  0.6
  think        on
EOF
[ "$installed_now" = 1 ] && say "Ollama was installed now (the installer enables it at boot)"
[ "$LISTEN" = 0.0.0.0 ] && warn "Ollama listens on the whole network without a password: allow port 11434 only from your vdevgen machine (firewall), or re-run with LISTEN=127.0.0.1"
exit 0
