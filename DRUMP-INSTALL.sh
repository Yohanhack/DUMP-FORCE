
#!/usr/bin/env bash
# ==============================================================
#  DRUMP HYDRA BUILDER v3.0
#  Developer : Yohan Hack
#  Project   : DRUMP
#  Target    : Termux / Kali / Debian / Ubuntu
#  Engine    : Native source compilation
# ==============================================================

set -Eeuo pipefail

# ==============================================================
# COLOR ENGINE
# ==============================================================

if [[ -t 1 && -z "${NO_COLOR:-}" ]]; then
    RED=$'\033[38;5;196m'
    GREEN=$'\033[38;5;46m'
    YELLOW=$'\033[38;5;226m'
    BLUE=$'\033[38;5;39m'
    PURPLE=$'\033[38;5;165m'
    CYAN=$'\033[38;5;51m'
    WHITE=$'\033[38;5;255m'
    GRAY=$'\033[38;5;245m'
    ORANGE=$'\033[38;5;208m'
    BOLD=$'\033[1m'
    DIM=$'\033[2m'
    RESET=$'\033[0m'
else
    RED='' GREEN='' YELLOW='' BLUE=''
    PURPLE='' CYAN='' WHITE='' GRAY=''
    ORANGE='' BOLD='' DIM='' RESET=''
fi

# ==============================================================
# CONFIGURATION
# ==============================================================

APP="DRUMP HYDRA BUILDER"
VERSION="3.0"

REPO="https://github.com/vanhauser-thc/thc-hydra.git"

BASE_DIR="$HOME/.drump"
WORK_DIR="$BASE_DIR/hydra-builder"
SOURCE_DIR="$WORK_DIR/source"
LOG_DIR="$BASE_DIR/logs"

mkdir -p "$WORK_DIR" "$LOG_DIR"

LOG_FILE="$LOG_DIR/hydra-$(date +%Y%m%d-%H%M%S).log"

OS="unknown"
ARCH="unknown"
PREFIX_PATH=""
JOBS=1
FAILED_STEP="Initialisation"

# Keep colors on screen, strip them only from the log.
exec > >(tee >(sed -u -E \
    's/\x1B\[[0-9;]*[[:alpha:]]//g' >> "$LOG_FILE")) 2>&1

# ==============================================================
# UI ENGINE
# ==============================================================

clear_screen() {
    printf '\033[2J\033[H'
}

line() {
    printf '%s━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━%s\n' \
        "$CYAN" "$RESET"
}

info() {
    printf '%s[ INFO ]%s %s\n' "$BLUE" "$RESET" "$*"
}

success() {
    printf '%s[  OK  ]%s %s\n' "$GREEN" "$RESET" "$*"
}

warning() {
    printf '%s[ WARN ]%s %s\n' "$YELLOW" "$RESET" "$*"
}

error() {
    printf '%s[ERROR ]%s %s\n' "$RED" "$RESET" "$*"
}

title() {
    echo
    printf '%s%s━━━ %s ━━━%s\n' "$PURPLE" "$BOLD" "$*" "$RESET"
}

pause() {
    echo
    read -r -p "Appuie sur Entrée pour continuer..." _
}

banner() {
    clear_screen

    printf '%s' "$CYAN"
    cat <<'EOF'

  ██████╗ ██████╗ ██╗   ██╗███╗   ███╗██████╗
  ██╔══██╗██╔══██╗██║   ██║████╗ ████║██╔══██╗
  ██║  ██║██████╔╝██║   ██║██╔████╔██║██████╔╝
  ██║  ██║██╔══██╗██║   ██║██║╚██╔╝██║██╔═══╝
  ██████╔╝██║  ██║╚██████╔╝██║ ╚═╝ ██║██║
  ╚═════╝ ╚═╝  ╚═╝ ╚═════╝ ╚═╝     ╚═╝╚═╝

            HYDRA BUILDER v3.0

EOF
    printf '%s' "$RESET"

    line
    printf '%s Developer : %sYohan Hack\n' "$WHITE" "$GREEN"
    printf '%s Module    : %sHydra Source Builder\n' "$WHITE" "$CYAN"
    printf '%s Platform  : %sAndroid / Linux\n' "$WHITE" "$CYAN"
    printf '%s Log       : %s%s\n' "$WHITE" "$GRAY" "$LOG_FILE"
    line
}

# ==============================================================
# COMMAND ENGINE
# ==============================================================

run() {
    local arg

    printf '\n%s%sDRUMP%s %s➜ %s' \
        "$ORANGE" "$BOLD" "$RESET" "$WHITE" "$CYAN"

    for arg in "$@"; do
        printf '%q ' "$arg"
    done

    printf '%s\n' "$RESET"

    "$@"
}

# ==============================================================
# ERROR MANAGEMENT
# ==============================================================

error_handler() {
    local code=$?
    local line_number="${1:-unknown}"

    trap - ERR

    echo
    line
    error "PROCESSUS INTERROMPU"
    error "Code retour : $code"
    error "Ligne       : $line_number"
    error "Étape       : $FAILED_STEP"
    warning "Journal : $LOG_FILE"
    line

    exit "$code"
}

trap 'error_handler "$LINENO"' ERR

# ==============================================================
# ENVIRONMENT DETECTION
# ==============================================================

detect_environment() {
    FAILED_STEP="Détection de l'environnement"

    title "ENVIRONMENT DETECTION"

    ARCH="$(uname -m)"

    if [[ -n "${TERMUX_VERSION:-}" ]] ||
       [[ "${PREFIX:-}" == *com.termux* ]]; then

        OS="termux"
        PREFIX_PATH="${PREFIX:?PREFIX absent}"

    elif [[ -f /etc/os-release ]]; then

        . /etc/os-release

        case "${ID:-}" in
            kali)
                OS="kali"
                ;;
            debian|ubuntu|linuxmint|pop)
                OS="debian"
                ;;
            *)
                OS="unsupported"
                ;;
        esac

        PREFIX_PATH="/usr/local"

    else
        OS="unsupported"
    fi

    if [[ "$OS" == "termux" ]]; then
        JOBS=1
    else
        JOBS="$(nproc 2>/dev/null || echo 1)"
    fi

    success "Système       : $OS"
    success "Architecture  : $ARCH"
    success "Préfixe       : $PREFIX_PATH"
    success "CPU jobs      : $JOBS"

    if [[ "$OS" == "unsupported" ]]; then
        error "Système non pris en charge."
        return 1
    fi
}

# ==============================================================
# PRIVILEGES
# ==============================================================

get_sudo() {
    if [[ "$EUID" -eq 0 ]]; then
        SUDO=()
    elif command -v sudo >/dev/null 2>&1; then
        SUDO=(sudo)
    else
        error "sudo absent. Lance le script en root."
        return 1
    fi
}

# ==============================================================
# TERMUX DEPENDENCIES
# ==============================================================

install_termux_dependencies() {
    FAILED_STEP="Installation des dépendances Termux"

    title "TERMUX DEPENDENCY ENGINE"

    command -v pkg >/dev/null 2>&1 || {
        error "Gestionnaire pkg introuvable."
        return 1
    }

    run pkg update -y

    run pkg install -y \
        git \
        clang \
        make \
        openssl \
        openssl-tool \
        libssh2 \
        libidn2 \
        pcre2 \
        wget \
        coreutils

    success "Dépendances Termux installées."
}

# ==============================================================
# LINUX DEPENDENCIES
# ==============================================================

install_linux_dependencies() {
    FAILED_STEP="Installation des dépendances Linux"

    title "LINUX DEPENDENCY ENGINE"

    get_sudo

    run "${SUDO[@]}" apt-get update

    run "${SUDO[@]}" apt-get install -y \
        git \
        build-essential \
        gcc \
        make \
        pkg-config \
        libssl-dev \
        libssh-dev \
        libidn2-dev \
        libpcre3-dev \
        libpq-dev \
        libncurses-dev \
        ca-certificates

    success "Dépendances Linux installées."
}

install_dependencies() {
    case "$OS" in
        termux)
            install_termux_dependencies
            ;;
        kali|debian)
            install_linux_dependencies
            ;;
        *)
            error "Système incompatible."
            return 1
            ;;
    esac
}

# ==============================================================
# SOURCE MANAGER
# ==============================================================

download_source() {
    FAILED_STEP="Téléchargement des sources officielles"

    title "OFFICIAL SOURCE MANAGER"

    command -v git >/dev/null 2>&1 || {
        error "Git absent."
        return 1
    }

    if [[ -d "$SOURCE_DIR" ]]; then
        warning "Une ancienne source existe."

        echo
        printf '%s[1]%s Actualiser les sources\n' "$GREEN" "$RESET"
        printf '%s[2]%s Supprimer et télécharger à nouveau\n' "$GREEN" "$RESET"
        printf '%s[0]%s Annuler\n' "$RED" "$RESET"

        read -r -p "DRUMP >> " choice

        case "$choice" in
            1)
                run git -C "$SOURCE_DIR" fetch --depth 1 origin
                run git -C "$SOURCE_DIR" reset --hard FETCH_HEAD
                ;;
            2)
                rm -rf "$SOURCE_DIR"
                run git clone --depth 1 "$REPO" "$SOURCE_DIR"
                ;;
            *)
                warning "Téléchargement annulé."
                return 1
                ;;
        esac
    else
        run git clone --depth 1 "$REPO" "$SOURCE_DIR"
    fi

    success "Sources téléchargées."
}

# ==============================================================
# CONFIGURATION ENGINE
# ==============================================================

configure_source() {
    FAILED_STEP="Configuration du compilateur"

    title "CONFIGURATION ENGINE"

    cd "$SOURCE_DIR"

    if [[ ! -x ./configure ]]; then
        error "Script configure introuvable."
        return 1
    fi

    run ./configure --prefix="$PREFIX_PATH"

    success "Configuration terminée."
}

# ==============================================================
# COMPILATION ENGINE
# ==============================================================

compile_source() {
    FAILED_STEP="Compilation de Hydra"

    title "COMPILATION ENGINE"

    cd "$SOURCE_DIR"

    if [[ "$OS" == "termux" ]]; then
        JOBS=1
    fi

    info "Compilation avec $JOBS job(s)."

    run make "-j$JOBS"

    success "Compilation terminée."
}

# ==============================================================
# INSTALL ENGINE
# ==============================================================

install_source() {
    FAILED_STEP="Installation de Hydra"

    title "INSTALLATION ENGINE"

    cd "$SOURCE_DIR"

    if [[ "$OS" == "termux" ]]; then
        run make install
    else
        get_sudo
        run "${SUDO[@]}" make install
    fi

    success "Installation terminée."
}

# ==============================================================
# VERIFICATION ENGINE
# ==============================================================

verify_hydra() {
    FAILED_STEP="Vérification du binaire"

    title "BINARY VERIFICATION"

    local BINARY="$PREFIX_PATH/bin/hydra"

    if [[ ! -x "$BINARY" ]]; then
        error "Binaire introuvable : $BINARY"
        return 1
    fi

    success "Binaire détecté."
    info "Chemin : $BINARY"

    run "$BINARY" -h

    success "Vérification terminée."
}

# ==============================================================
# FULL BUILD
# ==============================================================

full_build() {
    banner
    detect_environment

    echo
    warning "Compilation native depuis le dépôt officiel."
    warning "Cette opération nécessite une connexion Internet."

    echo
    read -r -p "Confirmer la compilation ? [y/N] " answer

    [[ "$answer" =~ ^[Yy]$ ]] || {
        warning "Opération annulée."
        return 0
    }

    install_dependencies
    download_source
    configure_source
    compile_source
    install_source
    verify_hydra

    echo
    line
    success "BUILD SUCCESSFUL"
    success "DRUMP HYDRA BUILDER v3.0"
    line
}

# ==============================================================
# APT INSTALLATION
# ==============================================================

apt_install() {
    FAILED_STEP="Installation APT"

    if [[ "$OS" == "termux" ]]; then
        error "APT n'est pas disponible dans Termux."
        return 1
    fi

    title "APT INSTALLER"

    get_sudo

    run "${SUDO[@]}" apt-get update
    run "${SUDO[@]}" apt-get install -y hydra

    if ! command -v hydra >/dev/null 2>&1; then
        error "Hydra non détecté après installation."
        return 1
    fi

    success "Hydra installé depuis les dépôts."
    run hydra -h
}

# ==============================================================
# DIAGNOSTICS
# ==============================================================

diagnostics() {
    title "SYSTEM DIAGNOSTICS"

    detect_environment

    echo
    info "Git      : $(command -v git || echo absent)"
    info "Compiler : $(command -v clang || command -v gcc || echo absent)"
    info "Make     : $(command -v make || echo absent)"
    info "OpenSSL  : $(command -v openssl || echo absent)"
    info "Hydra    : $(command -v hydra || echo absent)"

    echo
    info "Espace disque :"
    df -h "$HOME"

    echo
    info "Dossier de compilation : $SOURCE_DIR"
    info "Journal : $LOG_FILE"
}

# ==============================================================
# MENU
# ==============================================================

menu() {
    while true; do

        banner
        detect_environment

        echo
        printf '%s%s INSTALLATION MENU %s\n' "$WHITE" "$BOLD" "$RESET"
        line

        printf '%s[1]%s Compiler Hydra depuis GitHub\n' "$GREEN" "$RESET"
        printf '%s[2]%s Installer Hydra depuis APT\n' "$GREEN" "$RESET"
        printf '%s[3]%s Vérifier Hydra\n' "$GREEN" "$RESET"
        printf '%s[4]%s Diagnostic système\n' "$GREEN" "$RESET"
        printf '%s[5]%s Afficher les sources téléchargées\n' "$GREEN" "$RESET"
        printf '%s[6]%s Afficher le journal\n' "$GREEN" "$RESET"
        printf '%s[0]%s Quitter\n' "$RED" "$RESET"

        echo
        line

        read -r -p "DRUMP >> " choice

        case "$choice" in
            1)
                full_build
                pause
                ;;
            2)
                apt_install
                pause
                ;;
            3)
                detect_environment
                verify_hydra
                pause
                ;;
            4)
                diagnostics
                pause
                ;;
            5)
                if [[ -d "$SOURCE_DIR" ]]; then
                    run ls -lah "$SOURCE_DIR"
                else
                    warning "Aucune source téléchargée."
                fi
                pause
                ;;
            6)
                run tail -n 60 "$LOG_FILE"
                pause
                ;;
            0)
                success "DRUMP SHUTDOWN."
                exit 0
                ;;
            *)
                warning "Choix invalide."
                sleep 1
                ;;
        esac
    done
}

# ==============================================================
# START
# ==============================================================

menu
