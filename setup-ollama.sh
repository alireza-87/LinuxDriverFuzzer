#!/usr/bin/env bash
# Set up Ollama and a model for vdevgen on a Linux machine with NVIDIA GPUs.
#
#   bash setup-ollama.sh            menus (in a terminal): the model and its quantization, how much of it goes
#                                   on the GPUs, the KV cache, the context, the network. Before anything changes
#                                   it shows the plan with every command it will run, and asks.
#   bash setup-ollama.sh --plan     only print that plan for the settings below (changes nothing)
#   sudo -v && MODEL_TAG=qwen4:35b-a3b-q4_K_M bash setup-ollama.sh --no-tui      no menus
#
# What it sets up:
#   * Ollama as a systemd service, with its settings in their own file (ollama.service.d/vdevgen.conf):
#       OLLAMA_CONTEXT_LENGTH=81920   context for requests that don't set num_ctx (vdevgen sets its own: 98304)
#       OLLAMA_KV_CACHE_TYPE=q8_0     8-bit KV cache: a 98k context fits next to the 27B model on 24 GB
#       OLLAMA_FLASH_ATTENTION=1
#       OLLAMA_HOST=0.0.0.0:11434     reachable from other machines (no authentication!)
#   * the model build (ollama pull), and a copy of it with PARAMETER num_gpu = all of its layers, so that
#     Ollama never moves layers to the CPU (qwen3.8:27b-gpu = qwen3.8:27b-mtp-q4_K_M + num_gpu 66; the copy
#     shares the weights: nothing is downloaded or stored twice)
#
# Quantization: the Ollama library has each model in builds that are already quantized: the q4_K_M,
# q8_0, bf16 in the tag (4-bit, 8-bit, unquantized 16-bit). Choosing the quantization = choosing the build.
# On Linux, Ollama does not quantize GGUF models itself (only safetensors imports for Apple's MLX); that
# would need llama.cpp's llama-quantize. The library's nvfp4/mxfp8/mlx builds are safetensors for the MLX
# engine (Apple, or Ollama's separate MLX package): not offered here.
#
# Safe on a machine that already has Ollama:
#   * an installed Ollama is never reinstalled, upgraded or removed (too old for the model: it stops
#     and tells you; it does not upgrade it for you)
#   * the service settings go to their own file; an earlier version of that file is backed up first;
#     nothing else is changed; the service is not enabled for boot
#   * Ollama is restarted only when the settings changed, and if models are loaded it asks first
#   * an existing model is never overwritten or deleted
#
# Settings without menus (environment variables):
#   MODEL_TAG=        one of the builds listed by --help (default qwen3.8:27b-mtp-q4_K_M)
#   FAMILY= QUANT=    the older form: FAMILY=qwen3.8|qwen4 with QUANT=q4|q8|bf16
#   NUM_GPU=          layers on the GPU(s); default all of them (66 for qwen3.8, 42 for qwen4); auto = Ollama
#                     decides and keeps the rest in CPU RAM (slower; then no copy is made); or a number
#   KV_CACHE_TYPE=    q8_0 | f16 | q4_0. Default from the GPUs: under 40 GB in total -> q8_0, else f16
#                     (q8_0 = the same as the 4090 machine: use it to compare benchmarks between machines)
#   SPREAD=           1 = split the model evenly over all GPUs (OLLAMA_SCHED_SPREAD). Default: 1 with 2+ GPUs
#   CONTEXT_LENGTH=   OLLAMA_CONTEXT_LENGTH (default 81920)
#   GPU_MODEL=        name of the copy (default per build, e.g. qwen3.8:27b-gpu, qwen4:35b-a3b-gpu)
#   LISTEN=0.0.0.0    0.0.0.0 = whole network; 127.0.0.1 = this machine only
#   SKIP_TEST=1       don't load the model once at the end to check it runs fully on the GPU
#   ASSUME_YES=1      answer yes to the questions (restart with models loaded, test load)
set -euo pipefail

# ---------------------------------------------------------------- builds offered
# The GGUF builds of the Ollama library (the format Ollama runs on NVIDIA GPUs), as read from the registry
# on 2026-12-10. Fields: tag | what it is | size GB | oldest Ollama that runs it (the library's "requires") |
# Ollama installed when there is none | layers (num_gpu for all of it: blocks + output) | MiB of VRAM for
# all of it on the GPUs with a 98k context and the q8_0 KV cache | extra MiB with the f16 KV cache | copy name
CATALOG='qwen3.8:27b-mtp-q4_K_M|Qwen3.8 27B dense, 4-bit (the 4090 setup)|17.7|0.32.12|0.32.14|66|23000|3300|qwen3.8:27b-gpu
qwen3.8:27b-mtp-q8_0|Qwen3.8 27B dense, 8-bit|30.0|0.32.12|0.32.14|66|40000|3300|qwen3.8:27b-q8-gpu
qwen3.8:27b-mtp-bf16|Qwen3.8 27B dense, 16-bit (unquantized)|55.6|0.32.12|0.32.14|66|62000|3300|qwen3.8:27b-bf16-gpu
qwen4:35b-a3b-q4_K_M|Qwen4 35B-A3B experts (~3B active), 4-bit|37.0|0.40.21|0.40.21|42|42000|1000|qwen4:35b-a3b-gpu
qwen4:35b-a3b-bf16|Qwen4 35B-A3B experts, 16-bit (unquantized)|113.7|0.40.21|0.40.21|42|115000|1000|qwen4:35b-a3b-bf16-gpu'

TEST_NUM_CTX=98304          # what vdevgen asks for per request
DROPIN_DIR=${DROPIN_DIR:-/etc/systemd/system/ollama.service.d}
API=http://127.0.0.1:11434
DRY_RUN=${DRY_RUN:-0}

say()  { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m!!\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31mxx\033[0m %s\n' "$*" >&2; exit 1; }
# a command as it is run (DRY_RUN=1: only shown)
show_cmd() { printf '    \033[2m$ %s\033[0m\n' "$*"; }
run() { show_cmd "$*"; [ "$DRY_RUN" = 1 ] || "$@"; }
# yes/no question on the terminal; without a terminal the answer is no (unless ASSUME_YES=1)
confirm() {
    [ "${ASSUME_YES:-0}" = 1 ] && return 0
    if [ "$DRY_RUN" = 1 ]; then say "(you will be asked: $1)"; return 0; fi
    local a
    { exec 3</dev/tty; } 2>/dev/null || return 1
    read -r -u 3 -p "$1 [y/N] " a || a=
    exec 3<&-
    [[ "$a" =~ ^[yY] ]]
}
api_up() { curl -fs "$API/api/version" >/dev/null 2>&1; }
loaded_models() { ollama ps 2>/dev/null | tail -n +2 | awk 'NF {print $1}'; }
version_ge() { [ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -1)" = "$2" ]; }   # $1 >= $2
catalog_entry() { printf '%s\n' "$CATALOG" | awk -F'|' -v t="$1" '$1 == t'; }
# MiB of VRAM a build needs with all layers on the GPUs: <catalog entry> <KV cache type>
need_mib() {
    local base extra; base=$(cut -d'|' -f7 <<<"$1"); extra=$(cut -d'|' -f8 <<<"$1")
    case "$2" in f16) echo $((base + extra)) ;; q4_0) echo $((base - extra / 2)) ;; *) echo "$base" ;; esac
}
detect() {      # GPUs and Ollama: read only
    ngpu=0; mib=0; gpus=
    if command -v nvidia-smi >/dev/null; then
        gpus=$(nvidia-smi --query-gpu=name,memory.total --format=csv,noheader 2>/dev/null || true)
        ngpu=$(printf '%s\n' "$gpus" | grep -c . || true)
        mib=$(nvidia-smi --query-gpu=memory.total --format=csv,noheader,nounits 2>/dev/null | tr -dc '0-9\n' | awk '{s+=$1} END{print s+0}')
    fi
    have=
    if command -v ollama >/dev/null; then
        have=$(ollama --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | tail -1 || true)
    fi
}

usage() {
    sed -n '2,/^set -euo/p' "$0" | sed '$d; s/^# \{0,1\}//'
    printf '\nBuilds offered:\n'
    printf '%s\n' "$CATALOG" | awk -F'|' '{printf "  %-24s %6.1f GB  %s (needs Ollama >= %s)\n", $1, $3, $2, $4}'
}

TUI=auto
for a in "$@"; do
    case "$a" in
        --no-tui) TUI=no ;;
        --tui)    TUI=yes ;;
        --plan)   DRY_RUN=1; TUI=no ;;
        -h|--help) usage; exit 0 ;;
        *) die "unknown argument $a (see --help)" ;;
    esac
done

# ================================================================ menus
UI=text
ui_size() { local s; s=$(stty size </dev/tty 2>/dev/null || echo "24 80"); ROWS=${s% *}; COLS=${s#* }
            W=$(( COLS - 4 < 110 ? COLS - 4 : 110 )); }
# a choice from a list: <title> <text> <default tag> <tag> <description> ...; prints the tag (status 1: cancelled)
ui_menu() {
    local title=$1 text=$2 def=$3; shift 3
    local n=$(( $# / 2 )) lines h
    lines=$(printf '%s\n' "$text" | wc -l)
    if [ "$UI" != text ]; then
        ui_size; h=$(( n + lines + 8 )); [ "$h" -le $((ROWS - 2)) ] || h=$((ROWS - 2))
        "$UI" --title "$title" --default-item "$def" --menu "$text" "$h" "$W" "$(( h - lines - 7 ))" "$@" 3>&1 1>&2 2>&3
        return
    fi
    local i=0 d=1 a tags=()
    printf '\n\033[1m== %s\033[0m\n%s\n' "$title" "$text" >/dev/tty
    while [ $# -gt 0 ]; do
        i=$((i + 1)); tags+=("$1"); [ "$1" = "$def" ] && d=$i
        printf '  %d) %-24s %s\n' "$i" "$1" "$2" >/dev/tty; shift 2
    done
    printf 'choice (q = quit) [%s]: ' "$d" >/dev/tty
    read -r a </dev/tty || return 1
    a=${a:-$d}
    [[ "$a" =~ ^[0-9]+$ ]] && [ "$a" -ge 1 ] && [ "$a" -le "$i" ] || return 1
    printf '%s' "${tags[$((a - 1))]}"
}
ui_input() {    # <title> <text> <default>
    if [ "$UI" != text ]; then
        ui_size; "$UI" --title "$1" --inputbox "$2" 10 "$W" "$3" 3>&1 1>&2 2>&3; return
    fi
    local a; printf '\n\033[1m== %s\033[0m\n%s\n[%s]: ' "$1" "$2" "$3" >/dev/tty
    read -r a </dev/tty || return 1
    printf '%s' "${a:-$3}"
}
ui_show() {     # <title> <file>
    if [ "$UI" = whiptail ]; then ui_size; whiptail --title "$1" --scrolltext --textbox "$2" $((ROWS - 2)) "$W"
    elif [ "$UI" = dialog ]; then ui_size; dialog --title "$1" --textbox "$2" $((ROWS - 2)) "$W"
    else printf '\n\033[1m== %s\033[0m\n' "$1" >/dev/tty; cat "$2" >/dev/tty; fi
}

menus() {
    if command -v whiptail >/dev/null; then UI=whiptail; elif command -v dialog >/dev/null; then UI=dialog; fi
    UI=${TUI_UI:-$UI}           # TUI_UI=text: plain numbered menus
    [ -f "$0" ] || die "run the script from a file (bash setup-ollama.sh), not through a pipe"
    detect
    local info tag entry n kv place spread ctx listen name test plan rc choice
    info=$( {
        echo "Nothing changes until you have seen the plan, with every command it runs, and said yes."
        echo
        echo "This machine:"
        if [ "$ngpu" -gt 0 ]; then printf '%s\n' "$gpus" | awk '{print "  GPU " NR-1 ": " $0}'; echo "  in total: $mib MiB VRAM"
        else echo "  no NVIDIA GPU found (nvidia-smi): Ollama would run on the CPU, very slowly"; fi
        if [ -n "$have" ]; then echo "  Ollama $have installed (never upgraded or removed by this script)"
        else echo "  Ollama not installed (the plan installs it)"; fi
        [ -f "$DROPIN_DIR/vdevgen.conf" ] && echo "  settings from an earlier run: $DROPIN_DIR/vdevgen.conf"
        true; } )
    # the choices so far (environment variables, or the defaults)
    tag=${MODEL_TAG:-qwen3.8:27b-mtp-q4_K_M}; kv=${KV_CACHE_TYPE:-}; place=${NUM_GPU:-all}; spread=${SPREAD:-}
    ctx=${CONTEXT_LENGTH:-81920}; listen=${LISTEN:-0.0.0.0}; name=${GPU_MODEL:-}; test=1
    [ "${SKIP_TEST:-0}" = 1 ] && test=0
    while true; do
        if [ "$UI" = text ]; then printf '\n%s\n' "$info" >/dev/tty
        else ui_size; "$UI" --title "vdevgen: set up Ollama" --msgbox "$info" $(( $(printf '%s\n' "$info" | wc -l) + 7 )) "$W" || exit 0; fi

        local items=() t d gb mino fits
        while IFS='|' read -r t d gb mino _ _ _ _ _; do
            entry=$(catalog_entry "$t")
            if [ -n "$have" ] && ! version_ge "$have" "$mino"; then fits="needs Ollama $mino"
            elif [ "$ngpu" -eq 0 ]; then fits="no GPU"
            elif [ "$(need_mib "$entry" q8_0)" -le "$mib" ]; then fits="fits on the GPUs"
            else fits="partly in CPU RAM"; fi
            items+=("$t" "$(printf '%5s GB  %-42s %s' "$gb" "$d" "$fits")")
        done <<<"$CATALOG"
        tag=$(ui_menu "Model and quantization" "The q in the tag is the quantization: q4_K_M = 4-bit (smallest, fastest),
q8_0 = 8-bit (closer to the full model, twice the memory), bf16 = unquantized.
Ollama downloads these already quantized. Sizes are the download." "$tag" "${items[@]}") || exit 0
        entry=$(catalog_entry "$tag"); n=$(cut -d'|' -f6 <<<"$entry")

        [ -n "$kv" ] || { [ "$mib" -ge 40000 ] && kv=f16 || kv=q8_0; }
        kv=$(ui_menu "KV cache" "The model's memory of the context (98k tokens for vdevgen)." "$kv" \
            q8_0 "8-bit: half the memory; as on the 4090 machine (compare benchmarks)" \
            f16  "16-bit: full quality; ~$(cut -d'|' -f8 <<<"$entry") MiB more than q8_0" \
            q4_0 "4-bit: least memory, lowest quality") || exit 0

        local need; need=$(need_mib "$entry" "$kv")
        [ "$place" = all ] || [ "$place" = auto ] || place=all
        [ -n "${NUM_GPU:-}" ] || { [ "$need" -le "$mib" ] && place=all || place=auto; }
        place=$(ui_menu "GPU or CPU" "All of the model on the GPUs needs about $need MiB VRAM; this machine has $mib MiB." "$place" \
            all  "all $n layers on the GPU(s): fastest$( [ "$need" -le "$mib" ] || echo ' - DOES NOT FIT here')" \
            auto "Ollama decides: what does not fit stays in CPU RAM (slower)") || exit 0

        if [ "$ngpu" -ge 2 ]; then
            [ -n "$spread" ] || spread=1
            spread=$(ui_menu "Several GPUs" "$ngpu GPUs found." "$spread" \
                1 "split every model evenly over all $ngpu GPUs (OLLAMA_SCHED_SPREAD=1)" \
                0 "fill the first GPU first; the others only when it is full") || exit 0
        else spread=0; fi

        ctx=$(ui_menu "Default context" "OLLAMA_CONTEXT_LENGTH: the context of requests that don't set num_ctx.
vdevgen always sends its own (TUI field num_ctx, 98304 recommended)." "$ctx" \
            32768 "32k" 65536 "64k" 81920 "80k (as on the vdevgen machine)" 98304 "96k" 131072 "128k") || exit 0

        listen=$(ui_menu "Network" "Who can use this Ollama server (port 11434)." "$listen" \
            0.0.0.0   "the whole network: vdevgen on another machine can use it (no password!)" \
            127.0.0.1 "this machine only") || exit 0

        if [ "$place" = all ]; then
            [ -n "$name" ] && [ "${name_for:-}" = "$tag" ] || name=$(cut -d'|' -f9 <<<"$entry")
            name=$(ui_input "Name of the GPU copy" "The copy of $tag that keeps all $n layers on the GPU
(the same weights: nothing is downloaded twice). vdevgen uses this name." "$name") || exit 0
            name_for=$tag
        fi

        test=$(ui_menu "Test" "At the end, load the model once as vdevgen does (num_ctx $TEST_NUM_CTX)?" "$test" \
            1 "yes: and check that it runs fully on the GPU" 0 "no") || exit 0

        # the plan: this script itself with DRY_RUN=1, so the commands shown are the ones that run
        envs=(MODEL_TAG="$tag" NUM_GPU="$( [ "$place" = all ] && echo "$n" || echo auto)" KV_CACHE_TYPE="$kv"
              SPREAD="$spread" CONTEXT_LENGTH="$ctx" LISTEN="$listen" SKIP_TEST="$((1 - test))")
        [ "$place" = all ] && envs+=(GPU_MODEL="$name")
        plan=$(mktemp)
        { echo "PLAN - nothing has been changed yet. Each \$ line is a command the setup runs."
          echo
          echo "The same setup without the menus:"
          echo "  sudo -v && ${envs[*]} bash $(basename "$0") --no-tui"
          echo; } > "$plan"
        rc=0; env "${envs[@]}" DRY_RUN=1 bash "$0" --no-tui 2>&1 | sed 's/\x1b\[[0-9;]*m//g' >> "$plan" || rc=$?
        grep -q '^xx ' "$plan" && rc=1
        ui_show "The plan - arrows/PgDn scroll, Tab then Enter to go on" "$plan"
        if [ "$rc" != 0 ]; then
            choice=$(ui_menu "The plan cannot run" "The plan stops with an error (the xx line). Nothing was changed." change \
                change "change the options" quit "quit") || choice=quit
        else
            choice=$(ui_menu "Run it?" "Run the plan now? sudo asks for your password where needed." run \
                run "run it now" change "change the options" quit "quit without changing anything") || choice=quit
        fi
        rm -f "$plan"
        case "$choice" in
            run)  [ "$UI" = text ] || clear; exec env "${envs[@]}" bash "$0" --no-tui ;;
            quit) echo "Nothing was changed."; exit 0 ;;
        esac
    done
}

if [ "$TUI" = yes ] || { [ "$TUI" = auto ] && [ -t 0 ] && [ -t 1 ] \
        && [ -z "${MODEL_TAG:-}${FAMILY:-}${QUANT:-}${NUM_GPU:-}${KV_CACHE_TYPE:-}${SPREAD:-}${LISTEN:-}${GPU_MODEL:-}${CONTEXT_LENGTH:-}${ASSUME_YES:-}" ]; }; then
    menus
    exit 0
fi

# ================================================================ the setup
if [ -z "${MODEL_TAG:-}" ]; then
    case "${FAMILY:-qwen3.8}/${QUANT:-q4}" in
        qwen3.8/q4)   MODEL_TAG=qwen3.8:27b-mtp-q4_K_M ;;
        qwen3.8/q8)   MODEL_TAG=qwen3.8:27b-mtp-q8_0 ;;
        qwen3.8/bf16) MODEL_TAG=qwen3.8:27b-mtp-bf16 ;;
        qwen4/q4)     MODEL_TAG=qwen4:35b-a3b-q4_K_M ;;
        qwen4/bf16)   MODEL_TAG=qwen4:35b-a3b-bf16 ;;
        qwen4/*)      die "Qwen4-35B-A3B is in the Ollama library only as q4 (37 GB) or bf16 (114 GB): use QUANT=q4" ;;
        qwen3.8/*)    die "QUANT must be q4, q8 or bf16 (got ${QUANT:-})" ;;
        *)            die "FAMILY must be qwen3.8 or qwen4 (got ${FAMILY:-})" ;;
    esac
fi
entry=$(catalog_entry "$MODEL_TAG")
[ -n "$entry" ] || die "MODEL_TAG=$MODEL_TAG is not one of the builds offered (see --help)"
IFS='|' read -r BASE_MODEL TITLE SIZE_GB MIN_OLLAMA DEFAULT_OLLAMA LAYERS _ _ DEFAULT_COPY <<<"$entry"
OLLAMA_VERSION=${OLLAMA_VERSION:-$DEFAULT_OLLAMA}
GPU_MODEL=${GPU_MODEL:-$DEFAULT_COPY}
NUM_GPU=${NUM_GPU:-$LAYERS}
LISTEN=${LISTEN:-0.0.0.0}
CONTEXT_LENGTH=${CONTEXT_LENGTH:-81920}
KV_CACHE_TYPE=${KV_CACHE_TYPE:-}
SPREAD=${SPREAD:-}
case "$KV_CACHE_TYPE" in ""|q8_0|f16|q4_0) ;; *) die "KV_CACHE_TYPE must be q8_0, f16 or q4_0" ;; esac
[[ "$NUM_GPU" =~ ^([0-9]+|auto)$ ]] || die "NUM_GPU must be a number or auto"

[ "$(uname -s)" = Linux ] || die "Linux only"
command -v curl >/dev/null || die "needs curl"
SUDO=; [ "$(id -u)" = 0 ] || SUDO=sudo
[ "$DRY_RUN" = 1 ] && say "plan only (DRY_RUN): nothing is changed"
say "model: $BASE_MODEL - $TITLE, $SIZE_GB GB"

# ---------------------------------------------------------------- GPU (nothing is changed before this passes)
detect
if [ "$ngpu" -gt 0 ]; then
    printf '%s\n' "$gpus" | sed 's/^/    GPU: /'
    # pick the profile from what was found, unless it was set
    [ -n "$KV_CACHE_TYPE" ] || { [ "$mib" -ge 40000 ] && KV_CACHE_TYPE=f16 || KV_CACHE_TYPE=q8_0; }
    need=$(need_mib "$entry" "$KV_CACHE_TYPE")
    say "$ngpu GPU(s), $mib MiB VRAM in total; $BASE_MODEL with all layers on the GPU and a 98k context ($KV_CACHE_TYPE KV cache) needs about $need MiB"
    if [ "$NUM_GPU" != auto ] && [ "$NUM_GPU" -ge "$LAYERS" ] && [ "${mib:-0}" -lt "$need" ]; then
        die "not enough VRAM for all of $BASE_MODEL ($SIZE_GB GB) on the GPU. Nothing was changed.
   Use a smaller build, the q8_0 KV cache (if this was f16), a lower NUM_GPU, or NUM_GPU=auto (Ollama keeps what does not fit in CPU RAM: slower)."
    fi
else
    warn "nvidia-smi not found: install the NVIDIA driver first, or Ollama runs on the CPU (very slow)"
    [ -n "$KV_CACHE_TYPE" ] || KV_CACHE_TYPE=q8_0
fi
[ -n "$SPREAD" ] || { [ "$ngpu" -ge 2 ] && SPREAD=1 || SPREAD=0; }

# ---------------------------------------------------------------- Ollama: install only if absent
if [ -n "$have" ] || command -v ollama >/dev/null; then
    say "Ollama ${have:-(version unknown)} is already installed ($(command -v ollama)): not installing or changing it"
    if [ -n "$have" ] && ! version_ge "$have" "$MIN_OLLAMA"; then
        die "Ollama $have is too old for $BASE_MODEL (needs $MIN_OLLAMA or newer). Nothing was changed.
   Upgrade it yourself when it suits you (it replaces the installed Ollama; your models stay), e.g.:
     curl -fsSL https://ollama.com/install.sh | OLLAMA_VERSION=$OLLAMA_VERSION sh"
    fi
    [ -z "$have" ] || [ "$have" = "$OLLAMA_VERSION" ] || warn "this setup was made with Ollama $OLLAMA_VERSION; this machine keeps $have"
    installed_now=0
else
    say "Ollama not found: installing $OLLAMA_VERSION"
    show_cmd "curl -fsSL https://ollama.com/install.sh | ${SUDO:+$SUDO }env OLLAMA_VERSION=$OLLAMA_VERSION sh"
    if [ "$DRY_RUN" != 1 ]; then
        curl -fsSL https://ollama.com/install.sh | $SUDO env OLLAMA_VERSION="$OLLAMA_VERSION" sh
        command -v ollama >/dev/null || die "the Ollama installer did not install the ollama command"
    fi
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
restarting=0
if [ "$installed_now" = 1 ] && [ "$DRY_RUN" = 1 ]; then
    say "service settings ($dropin, after the install): context $CONTEXT_LENGTH, KV cache $KV_CACHE_TYPE, spread over GPUs: $SPREAD, listening on $LISTEN:11434"
    show_cmd "${SUDO:+$SUDO }mkdir -p $DROPIN_DIR"
    show_cmd "${SUDO:+$SUDO }tee $dropin <<'EOF'"; printf '%s\n' "$new_conf" | sed 's/^/        /'; printf '        EOF\n'
    show_cmd "${SUDO:+$SUDO }systemctl daemon-reload"; show_cmd "${SUDO:+$SUDO }systemctl restart ollama"
    restarting=1
elif ! command -v systemctl >/dev/null || ! systemctl cat ollama.service >/dev/null 2>&1; then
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
            say "  keep a copy of the previous $dropin"
            run $SUDO cp -p "$dropin" "$backup"
        fi
        say "  write $dropin"
        run $SUDO mkdir -p "$DROPIN_DIR"
        show_cmd "${SUDO:+$SUDO }tee $dropin <<'EOF'"; printf '%s\n' "$new_conf" | sed 's/^/        /'; printf '        EOF\n'
        [ "$DRY_RUN" = 1 ] || printf '%s\n' "$new_conf" | $SUDO tee "$dropin" >/dev/null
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
        run $SUDO systemctl daemon-reload
        if [ "$active" = 1 ]; then say "restart Ollama"; run $SUDO systemctl restart ollama
        else say "start Ollama"; run $SUDO systemctl start ollama; fi
        restarting=1
        if [ "$DRY_RUN" != 1 ]; then for _ in $(seq 60); do api_up && break; sleep 1; done; fi
    fi
    if [ "$DRY_RUN" != 1 ]; then
        api_up || die "the Ollama service did not come up: journalctl -u ollama"
        # what the service really runs with (a later drop-in may override ours)
        envs=$(systemctl show ollama -p Environment --value 2>/dev/null || true)
        for kv in "OLLAMA_CONTEXT_LENGTH=$CONTEXT_LENGTH" "OLLAMA_KV_CACHE_TYPE=$KV_CACHE_TYPE" "OLLAMA_HOST=$LISTEN:11434"; do
            grep -qw -- "$kv" <<<"$envs" || warn "the service does not run with $kv (another drop-in file overrides it?)"
        done
    fi
fi
[ "$DRY_RUN" = 1 ] || say "Ollama $(curl -fs "$API/api/version" | grep -oE '[0-9]+\.[0-9]+\.[0-9]+') running"

# ---------------------------------------------------------------- model (never overwritten)
say "download $BASE_MODEL ($SIZE_GB GB, already quantized; nothing is downloaded if it is here already)"
run ollama pull "$BASE_MODEL"
MODEL=$BASE_MODEL
if [ "$NUM_GPU" != auto ]; then
    MODEL=$GPU_MODEL
    # read-only checks need the server (in the plan: only if it is running now)
    can_check=1; [ "$DRY_RUN" = 1 ] && { [ "$installed_now" = 0 ] && api_up || can_check=0; }
    if [ "$can_check" = 1 ] && ollama show "$GPU_MODEL" >/dev/null 2>&1; then
        # same weights (FROM blobs) and the same num_gpu: it is this setup's model already
        want_from=$(ollama show "$BASE_MODEL" --modelfile 2>/dev/null | grep '^FROM' | sort || true)
        have_from=$(ollama show "$GPU_MODEL" --modelfile | grep '^FROM' | sort || true)
        have_gpu=$(ollama show "$GPU_MODEL" --modelfile | awk '$1 == "PARAMETER" && $2 == "num_gpu" {print $3}')
        if [ -z "$want_from" ] && [ "$DRY_RUN" = 1 ]; then
            say "$GPU_MODEL exists already: after the download it is compared with $BASE_MODEL (if it differs, the setup stops there without changing it)"
        elif [ "$want_from" = "$have_from" ] && [ "$have_gpu" = "$NUM_GPU" ]; then
            say "$GPU_MODEL already exists and matches ($BASE_MODEL + num_gpu $NUM_GPU)"
        else
            die "$GPU_MODEL already exists but is different (other weights, or num_gpu ${have_gpu:-unset}). It was NOT changed.
   Pick another name (GPU_MODEL=... or in the menus), or remove it yourself (ollama rm $GPU_MODEL) and run again."
        fi
    else
        say "make $GPU_MODEL: $BASE_MODEL with all $NUM_GPU layers on the GPU (same weights, no second download)"
        mf=$( [ "$DRY_RUN" = 1 ] && echo Modelfile || mktemp )
        show_cmd "printf 'FROM $BASE_MODEL\\nPARAMETER num_gpu $NUM_GPU\\n' > $mf"
        [ "$DRY_RUN" = 1 ] || printf 'FROM %s\nPARAMETER num_gpu %s\n' "$BASE_MODEL" "$NUM_GPU" > "$mf"
        run ollama create "$GPU_MODEL" -f "$mf"
        [ "$DRY_RUN" = 1 ] || rm -f "$mf"
    fi
    [ "$DRY_RUN" = 1 ] || ollama show "$GPU_MODEL" --modelfile | grep -E '^(PARAMETER|RENDERER|PARSER)' | sed 's/^/    /'
fi

# ---------------------------------------------------------------- check
if [ "${SKIP_TEST:-0}" != 1 ]; then
    others=$( [ "$restarting" = 1 ] && [ "$DRY_RUN" = 1 ] || loaded_models | grep -vx "$MODEL" || true)
    if [ -n "$others" ] && ! confirm "Other models are loaded ($(echo $others)); the test may unload them. Run the test?"; then
        warn "test skipped (other models loaded)"
    else
        say "test: load $MODEL with num_ctx $TEST_NUM_CTX (as vdevgen does) and check the GPU share"
        body="{\"model\":\"$MODEL\",\"prompt\":\"Say OK.\",\"stream\":false,\"think\":false,\"options\":{\"num_ctx\":$TEST_NUM_CTX,\"num_predict\":8}}"
        show_cmd "curl -fs $API/api/generate -d '$body'"
        if [ "$DRY_RUN" != 1 ]; then
            curl -fs "$API/api/generate" -d "$body" | grep -o '"response":"[^"]*"' || die "test generation failed: journalctl -u ollama"
        fi
        run ollama ps
        if [ "$DRY_RUN" != 1 ]; then
            command -v nvidia-smi >/dev/null && nvidia-smi --query-gpu=memory.used --format=csv,noheader | sed "s/^/    VRAM used: /"
            ollama ps | grep "100% GPU" >/dev/null || warn "not 100% on the GPU: lower NUM_GPU, or the context does not fit"
        fi
    fi
fi

# (not every hostname has -I; ip(8) as the fallback)
ip=$( { hostname -I 2>/dev/null || ip -4 -o route get 1.1.1.1 2>/dev/null | grep -o 'src [0-9.]*' | cut -d' ' -f2; } | awk 'NR==1 {print $1}' || true)
cat <<EOF

$( [ "$DRY_RUN" = 1 ] && echo "Afterwards" || echo "Done."), in the vdevgen TUI (LLM panel), backend ollama:
  host         http://${ip:-<this machine>}:11434   (http://localhost:11434 if vdevgen runs here)
  model        $MODEL
  num_ctx      98304
  num_predict  $( case "$BASE_MODEL" in qwen4:*) echo 61440 ;; *) echo 40960 ;; esac )
  temperature  0.6
  think        on
EOF
case "$BASE_MODEL" in qwen4:*)
    warn "Qwen4 thinks long: at its default thinking level (high) it was still thinking at 40960 tokens in 8 of 10"
    warn "test runs (3w-9xxx driver, a 35k-token prompt), hence num_predict 61440 (what a 98304 context leaves)" ;;
esac
[ "$installed_now" = 1 ] && say "Ollama $( [ "$DRY_RUN" = 1 ] && echo "will be" || echo "was") installed now (the installer enables it at boot)"
[ "$LISTEN" = 0.0.0.0 ] && warn "Ollama listens on the whole network without a password: allow port 11434 only from your vdevgen machine (firewall), or choose this machine only (LISTEN=127.0.0.1)"
[ "$DRY_RUN" = 1 ] && say "plan only: nothing was changed"
exit 0
