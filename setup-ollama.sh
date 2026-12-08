#!/usr/bin/env bash
# Set up Ollama on another Linux machine exactly like the vdevgen machine:
#   Ollama 0.32.14 as a systemd service with
#     OLLAMA_CONTEXT_LENGTH=81920   default context when a request doesn't set num_ctx
#     OLLAMA_KV_CACHE_TYPE=q8_0     8-bit KV cache: a 98k context fits next to the 27B model on 24 GB
#     OLLAMA_HOST=0.0.0.0:11434     reachable from other machines (no authentication!)
#   and the model qwen3.8:27b-gpu = qwen3.8:27b + PARAMETER num_gpu 66 (all 65 blocks + output on GPU)
#
# Usage:  sudo -v && bash setup-ollama.sh
# Options (environment variables):
#   NUM_GPU=66        layers on the GPU(s); 66 = all of them (needs >= 24 GB VRAM in total). Smaller: lower it,
#                     or NUM_GPU=auto to let Ollama decide (then no -gpu model is made)
#   KV_CACHE_TYPE=    q8_0 | f16. Default is picked from the GPUs: 1x24 GB -> q8_0, >= 40 GB total -> f16
#   SPREAD=           1 = split the model evenly over all GPUs (OLLAMA_SCHED_SPREAD). Default: 1 with 2+ GPUs
#
# GPU profiles (auto-detected from nvidia-smi):
#   1 x 24 GB (4090)       q8_0 KV cache, model + 98k context squeezed on the one card
#   2 x 24 GB (2x 3090)    f16 KV cache (better quality), model spread over both cards, plenty of headroom
#   LISTEN=0.0.0.0    0.0.0.0 = whole network; 127.0.0.1 = this machine only
#   SKIP_TEST=1       don't load the model once at the end to check it runs fully on the GPU
set -euo pipefail

OLLAMA_VERSION=${OLLAMA_VERSION:-0.32.14}
BASE_MODEL=qwen3.8:27b
GPU_MODEL=qwen3.8:27b-gpu
NUM_GPU=${NUM_GPU:-66}
LISTEN=${LISTEN:-0.0.0.0}
CONTEXT_LENGTH=81920
KV_CACHE_TYPE=${KV_CACHE_TYPE:-}
SPREAD=${SPREAD:-}
TEST_NUM_CTX=98304          # what vdevgen asks for per request

say()  { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m!!\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31mxx\033[0m %s\n' "$*" >&2; exit 1; }

[ "$(uname -s)" = Linux ] || die "Linux only"
command -v systemctl >/dev/null || die "needs systemd (the Ollama service is configured through it)"
command -v curl >/dev/null || die "needs curl"
SUDO=; [ "$(id -u)" = 0 ] || SUDO=sudo

# ---------------------------------------------------------------- GPU
if command -v nvidia-smi >/dev/null; then
    nvidia-smi --query-gpu=name,memory.total --format=csv,noheader | sed 's/^/    GPU: /'
    ngpu=$(nvidia-smi --query-gpu=name --format=csv,noheader | wc -l)
    mib=$(nvidia-smi --query-gpu=memory.total --format=csv,noheader,nounits | tr -dc '0-9\n' | awk '{s+=$1} END{print s+0}')
    say "$ngpu GPU(s), $mib MiB VRAM in total"
    if [ "$NUM_GPU" != auto ] && [ "${mib:-0}" -lt 23000 ]; then
        warn "less than 24 GB VRAM: num_gpu $NUM_GPU will not fit. Re-run with a lower NUM_GPU or NUM_GPU=auto."
        exit 1
    fi
else
    warn "nvidia-smi not found: install the NVIDIA driver first, or Ollama runs on the CPU (very slow)"
    ngpu=0; mib=0
fi
# pick the profile from what was found, unless the user set it
[ -n "$KV_CACHE_TYPE" ] || { [ "$mib" -ge 40000 ] && KV_CACHE_TYPE=f16 || KV_CACHE_TYPE=q8_0; }
[ -n "$SPREAD" ] || { [ "$ngpu" -ge 2 ] && SPREAD=1 || SPREAD=0; }

# ---------------------------------------------------------------- Ollama
have=$(ollama --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | tail -1 || true)
if [ "$have" = "$OLLAMA_VERSION" ]; then
    say "Ollama $have already installed"
else
    say "installing Ollama $OLLAMA_VERSION (found: ${have:-none})"
    curl -fsSL https://ollama.com/install.sh | $SUDO env OLLAMA_VERSION="$OLLAMA_VERSION" sh
fi

# ---------------------------------------------------------------- service settings
say "service settings: context $CONTEXT_LENGTH, KV cache $KV_CACHE_TYPE, spread over GPUs: $SPREAD, listening on $LISTEN:11434"
$SUDO mkdir -p /etc/systemd/system/ollama.service.d
$SUDO tee /etc/systemd/system/ollama.service.d/vdevgen.conf >/dev/null <<EOF
[Service]
Environment="OLLAMA_CONTEXT_LENGTH=$CONTEXT_LENGTH"
Environment="OLLAMA_KV_CACHE_TYPE=$KV_CACHE_TYPE"
Environment="OLLAMA_HOST=$LISTEN:11434"
Environment="OLLAMA_FLASH_ATTENTION=1"
$( [ "$SPREAD" = 1 ] && echo 'Environment="OLLAMA_SCHED_SPREAD=1"' )
EOF
$SUDO systemctl daemon-reload
$SUDO systemctl enable ollama >/dev/null 2>&1 || true
$SUDO systemctl restart ollama
for _ in $(seq 60); do curl -fs http://127.0.0.1:11434/api/version >/dev/null && break; sleep 1; done
curl -fs http://127.0.0.1:11434/api/version >/dev/null || die "the Ollama service did not come up: journalctl -u ollama"
say "Ollama $(curl -fs http://127.0.0.1:11434/api/version | grep -oE '[0-9]+\.[0-9]+\.[0-9]+') running"

# ---------------------------------------------------------------- model
say "pulling $BASE_MODEL (~17 GB)"
ollama pull "$BASE_MODEL"
MODEL=$BASE_MODEL
if [ "$NUM_GPU" != auto ]; then
    say "creating $GPU_MODEL ($BASE_MODEL + num_gpu $NUM_GPU)"
    mf=$(mktemp)
    printf 'FROM %s\nPARAMETER num_gpu %s\n' "$BASE_MODEL" "$NUM_GPU" > "$mf"
    ollama create "$GPU_MODEL" -f "$mf"
    rm -f "$mf"
    MODEL=$GPU_MODEL
    ollama show "$GPU_MODEL" --modelfile | grep -E '^(PARAMETER|RENDERER|PARSER)' | sed 's/^/    /'
fi

# ---------------------------------------------------------------- check
if [ "${SKIP_TEST:-0}" != 1 ]; then
    say "test: load $MODEL with num_ctx $TEST_NUM_CTX (as vdevgen does) and check the GPU share"
    curl -fs http://127.0.0.1:11434/api/generate -d "{\"model\":\"$MODEL\",\"prompt\":\"Say OK.\",\"stream\":false,\"think\":false,\"options\":{\"num_ctx\":$TEST_NUM_CTX,\"num_predict\":8}}" \
        | grep -o '"response":"[^"]*"' || die "test generation failed: journalctl -u ollama"
    ollama ps
    command -v nvidia-smi >/dev/null && nvidia-smi --query-gpu=memory.used --format=csv,noheader | sed "s/^/    VRAM used: /"
    ollama ps | grep -q "100% GPU" || warn "not 100% on the GPU: lower NUM_GPU, or the context does not fit"
fi

ip=$(hostname -I 2>/dev/null | awk '{print $1}')
cat <<EOF

Done. In the vdevgen TUI (LLM panel), backend ollama:
  host         http://${ip:-<this machine>}:11434   (http://localhost:11434 if vdevgen runs here)
  model        $MODEL
  num_ctx      98304
  num_predict  40960
  temperature  0.6
  think        on
EOF
[ "$LISTEN" = 0.0.0.0 ] && warn "Ollama listens on the whole network without a password: allow port 11434 only from your vdevgen machine (firewall), or re-run with LISTEN=127.0.0.1"
exit 0
