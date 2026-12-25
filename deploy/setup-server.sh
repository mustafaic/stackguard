#!/usr/bin/env bash
# StackGuard'i sirket sunucusuna kurar, gunceller ya da kurulumu denetler (docs/RUNBOOK.md 1).
#
#   bash deploy/setup-server.sh           on kosullar -> sirlar -> .env -> derle/baslat -> saglik
#                                         -> ilk admin -> yedek cron'u -> elle yapilacaklar listesi
#   bash deploy/setup-server.sh --check   yalniz denetler; hicbir dosyaya ve konteynere dokunmaz
#
# Tekrar calistirmak guvenlidir: var olan anahtarlar, .env ve veritabani ASLA ezilmez ya da silinmez.
# Calisan bir kurulumda once sifreli yedek alir, sonra guncel kodu derleyip baslatir (RUNBOOK 1.10).
# Elle kalanlar sonda listelenir: guvenlik duvari, TLS reverse proxy, panel ayarlari,
# anahtarlarin parola yoneticisine kaydi, yedeklerin sunucu disina kopyalanmasi.
set -euo pipefail
umask 077
export LC_ALL=C

ROOT=$(cd "$(dirname "$0")/.." && pwd)
DEPLOY="$ROOT/deploy"
COMPOSE_FILE="$DEPLOY/docker-compose.yml"
ENV_FILE="$DEPLOY/.env"
ENV_EXAMPLE="$DEPLOY/.env.example"
SECRETS="$DEPLOY/secrets"
EXEC_PW="$DEPLOY/executor-secrets/db/password"
DOMAINS_FILE="$DEPLOY/proxy/egress-allow/domains.txt"
CRON_FILE=/etc/cron.d/secscan-backup
PROJECT=${COMPOSE_PROJECT_NAME:-deploy}
EXECUTOR_UID=10002

FERNET_RE='^[A-Za-z0-9_-]{43}=$'
URL_RE='^https?://[A-Za-z0-9.-]+(:[0-9]+)?(/[A-Za-z0-9._~/?=&%:-]*)?$'
DOMAINS_RE='^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+( *, *[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+)*$'
NUM_RE='^[0-9]+$'
USER_RE='^[A-Za-z0-9._@-]{2,64}$'
PROXY_RE=$'^https?://([^@/[:space:]$"\'\\\\#]+@)?[A-Za-z0-9.-]+(:[0-9]+)?/?$'
NOPROXY_RE='^[A-Za-z0-9.*_/:-]+(,[A-Za-z0-9.*_/:-]+)*$'

CHECK_ONLY=false
case "${1:-}" in
  "") ;;
  --check) CHECK_ONLY=true ;;
  -h|--help) sed -n '2,11p' "$0"; exit 0 ;;
  *) echo "Bilinmeyen secenek: $1 (bkz. --help)" >&2; exit 64 ;;
esac

OK_N=0; WARN_N=0; FAIL_N=0
DOCKER_OK=false; STACK_EXISTS=false; BACKUP_DONE=false; NEW_KEYS=false
NEED_PROXY=false; DAEMON_PROXY=""
SHELL_PROXY=${HTTPS_PROXY:-${https_proxy:-${HTTP_PROXY:-${http_proxy:-}}}}
SHELL_NOPROXY=${NO_PROXY:-${no_proxy:-}}
TMP_ENV=""
trap '[ -z "$TMP_ENV" ] || rm -f "$TMP_ENV"' EXIT

if [ -t 1 ]; then G=$'\033[32m'; Y=$'\033[33m'; R=$'\033[31m'; B=$'\033[1m'; N=$'\033[0m'; else G=; Y=; R=; B=; N=; fi
ok()   { OK_N=$((OK_N + 1));     printf '  %s[TAMAM]%s %s\n' "$G" "$N" "$*"; }
warn() { WARN_N=$((WARN_N + 1)); printf '  %s[UYARI]%s %s\n' "$Y" "$N" "$*"; }
fail() { FAIL_N=$((FAIL_N + 1)); printf '  %s[HATA ]%s %s\n' "$R" "$N" "$*"; }
info() { printf '          %s\n' "$*"; }
step() { printf '\n%s== %s%s\n' "$B" "$*" "$N"; }
die()  { printf '\n%sDURDU:%s %s\n' "$R" "$N" "$*" >&2; exit 1; }
indent() { sed 's/^/          | /'; }

as_root() { if [ "$(id -u)" -eq 0 ]; then "$@"; else sudo "$@"; fi; }
SUDO_STATE=""
can_sudo() { # sudo yetkisi yoksa sudo hic denenmez (basarisiz deneme yoneticilere raporlanabilir)
  [ "$(id -u)" -eq 0 ] && return 0
  case $SUDO_STATE in yes) return 0 ;; no) return 1 ;; esac
  if sudo -n true 2>/dev/null || id -nG | tr ' ' '\n' | grep -qxE 'wheel|sudo|admin'; then SUDO_STATE=yes; return 0; fi
  if $CHECK_ONLY || [ ! -t 0 ]; then SUDO_STATE=no; return 1; fi
  if ask_yn "Sonraki adim sudo ister. Bu kullanicinin sudo yetkisi var mi?" h; then SUDO_STATE=yes; return 0; fi
  SUDO_STATE=no; return 1
}
mask_url() { printf '%s' "$1" | sed -E 's#(://)[^@/]*@#\1***@#'; }
clean_list() { printf '%s' "$1" | tr -d '[:space:]' | tr ',' '\n' | awk 'NF && !seen[$0]++' | paste -sd, -; }

dc() {
  if [ -f "$ENV_FILE" ]; then docker compose -f "$COMPOSE_FILE" --env-file "$ENV_FILE" "$@"
  else docker compose -f "$COMPOSE_FILE" "$@"; fi
}

# --- girdi -------------------------------------------------------------------------------------
ask() { # SORU [VARSAYILAN] -> ANS
  local a=""
  if [ -n "${2:-}" ]; then printf '  > %s [%s]: ' "$1" "$2" >&2; else printf '  > %s: ' "$1" >&2; fi
  if ! IFS= read -r a && [ -z "$a" ]; then
    echo >&2
    die "Girdi bitti: bu betik etkilesimli terminalde calistirilmali (varsayilanlarla sessizce kurulum yapilmaz)."
  fi
  a=${a%$'\r'}
  a="${a#"${a%%[![:space:]]*}"}"; a="${a%"${a##*[![:space:]]}"}"
  ANS=${a:-${2:-}}
}
ask_yn() { # SORU VARSAYILAN(e/h) -> 0 = evet
  local a
  while :; do
    ask "$1 (e/h)" "$2"
    a=$(printf '%s' "$ANS" | tr '[:upper:]' '[:lower:]')
    case $a in e|evet|y|yes) return 0 ;; h|hayir|n|no) return 1 ;; esac
    echo "    e ya da h yazin." >&2
  done
}
ask_match() { # SORU VARSAYILAN REGEX HATA_METNI [zorunlu] -> ANS (bos yanit yalniz zorunlu degilse)
  while :; do
    ask "$1" "$2"
    if [ -z "$ANS" ] && [ -z "${5:-}" ]; then return 0; fi
    if [[ $ANS =~ $3 ]]; then return 0; fi
    echo "    $4" >&2
  done
}
ask_file() { # SORU ICERIK_ISARETI -> ANS (var olan dosya yolu)
  while :; do
    ask "$1" ""
    ANS=${ANS/#\~/$HOME}
    if [ -f "$ANS" ] && grep -q -- "$2" "$ANS" 2>/dev/null; then return 0; fi
    echo "    Dosya yok ya da beklenen icerik ('$2') yok." >&2
  done
}

# --- .env --------------------------------------------------------------------------------------
env_get() { # ANAHTAR [DOSYA] -> deger (son tanim; tirnak ve satir sonu yorumu atilir)
  local line v
  line=$(grep -E "^[[:space:]]*(export[[:space:]]+)?$1[[:space:]]*=" "${2:-$ENV_FILE}" 2>/dev/null | tail -n 1) || true
  [ -n "$line" ] || return 0
  v=${line#*=}
  v=${v%$'\r'}
  v="${v#"${v%%[![:space:]]*}"}"
  case $v in
    \"*) v=${v#\"}; v=${v%%\"*} ;;
    \'*) v=${v#\'}; v=${v%%\'*} ;;
    *) v=$(printf '%s' "$v" | sed -E 's/[[:space:]]+#.*$//; s/[[:space:]]+$//') ;;
  esac
  printf '%s' "$v"
}
env_set() { # DOSYA ANAHTAR DEGER (deger dogrulanmis olmali: ters bolu, $, tirnak, bosluk icermez)
  local tmp
  tmp=$(mktemp "$DEPLOY/.env.set.XXXXXX")
  awk -v k="$2" -v v="$3" 'index($0, k "=") == 1 { if (!d) print k "=" v; d = 1; next } { print } END { if (!d) print k "=" v }' "$1" > "$tmp"
  chmod 0600 "$tmp"
  mv "$tmp" "$1"
}
host_secret() { # /run/secrets/x -> deploy/secrets/x
  case $1 in /run/secrets/?*) printf '%s/%s' "$SECRETS" "${1#/run/secrets/}" ;; esac
}
install_secret() { # KAYNAK AD -> deploy/secrets/AD (0400); var olani sormadan ezmez
  local dst="$SECRETS/$2"
  if [ -e "$dst" ]; then
    if cmp -s "$1" "$dst"; then ok "deploy/secrets/$2 zaten ayni"; return 0; fi
    if ! ask_yn "deploy/secrets/$2 zaten var ve farkli. Yenisiyle degistirilsin mi?" h; then
      ok "deploy/secrets/$2 korundu"; return 0
    fi
    rm -f "$dst"
  fi
  cp -- "$1" "$dst"
  chmod 0400 "$dst"
  ok "deploy/secrets/$2 kopyalandi (0400)"
}

# --- 1. sistem ---------------------------------------------------------------------------------
check_system() {
  step "1/8 Sistem ve kod"
  if [ "$(id -u)" -eq 0 ] && [ -n "${SUDO_USER:-}" ]; then
    fail "Betigi sudo ile degil, kendi kullanicinizla calistirin (bash deploy/setup-server.sh): dosyalar root'a ait olur ve sonraki 'docker compose' komutlari .env'i okuyamaz. Gereken yerde betik sudo'yu kendisi ister."
  fi
  if [ "$(uname -s)" != Linux ]; then
    fail "Isletim sistemi Linux degil ($(uname -s)). Linux sunucuda ya da Windows'ta WSL2 (Ubuntu) icinde calistirin."
    return 0
  fi
  local pretty id mem_mb cpus
  pretty=$( . /etc/os-release 2>/dev/null && printf '%s' "${PRETTY_NAME:-}" ) || pretty=""
  id=$( . /etc/os-release 2>/dev/null && printf '%s' "${ID:-}" ) || id=""
  case $id in
    ubuntu|debian|rhel|rocky|almalinux|centos) ok "Isletim sistemi: ${pretty:-$id}" ;;
    *) warn "Isletim sistemi: ${pretty:-bilinmiyor}. RUNBOOK 1.1 Ubuntu 22.04/24.04 ya da Debian 12 onerir; digerleri denenmedi." ;;
  esac
  case $(uname -m) in
    x86_64|amd64) ok "Mimari: x86_64" ;;
    *) fail "Mimari $(uname -m): imajlar yalniz linux/amd64 araclari indirir (Dockerfile.orchestrator/worker). x86_64 makine gerekli." ;;
  esac
  if grep -qi microsoft /proc/version 2>/dev/null; then
    warn "WSL algilandi: deneme icin uygun; uretim icin RUNBOOK 1.1 Linux sunucu ister (bilgisayar kapaninca panel durur)."
    case $ROOT in
      /mnt/*) fail "Repo Windows diskinde ($ROOT). WSL'in kendi diskine klonlayin (ornek: ~/stackguard): /mnt altinda dosya sahipligi (chown) calismaz." ;;
    esac
  fi
  mem_mb=$(awk '/^MemTotal:/ { print int($2 / 1024) }' /proc/meminfo 2>/dev/null || echo 0)
  if [ "$mem_mb" -lt 5500 ]; then fail "RAM ${mem_mb} MB: en az 6 GB gerekli (oneri 8 GB, RUNBOOK 1.1)."
  elif [ "$mem_mb" -lt 7500 ]; then warn "RAM ${mem_mb} MB: oneri 8 GB (tarama sirasinda 4-6 GB kullanilir)."
  else ok "RAM ${mem_mb} MB"; fi
  cpus=$(nproc 2>/dev/null || echo 1)
  if [ "$cpus" -lt 2 ]; then fail "CPU $cpus: en az 2, oneri 4 vCPU."
  elif [ "$cpus" -lt 4 ]; then warn "CPU $cpus: oneri 4 vCPU (taramalar uzar)."
  else ok "CPU $cpus vCPU"; fi
  if command -v timedatectl >/dev/null 2>&1; then
    case $(timedatectl show -p NTPSynchronized --value 2>/dev/null || true) in
      yes) ok "Saat NTP ile esitli" ;;
      no) warn "Saat NTP ile esitli degil: zamanlanmis isler ve TLS dogrulamasi sasar (sudo timedatectl set-ntp true)." ;;
    esac
  fi
  local missing="" c
  for c in git openssl curl awk sed grep cmp stat; do
    command -v "$c" >/dev/null 2>&1 || missing="$missing $c"
  done
  if [ -n "$missing" ]; then fail "Eksik komut:$missing (Ubuntu/Debian: sudo apt-get install -y git openssl curl diffutils)"
  else ok "Gerekli komutlar var (git, openssl, curl ...)"; fi
  if git -C "$ROOT" rev-parse --git-dir >/dev/null 2>&1; then
    local branch
    branch=$(git -C "$ROOT" rev-parse --abbrev-ref HEAD 2>/dev/null || echo "?")
    ok "Kod surumu: $(git -C "$ROOT" log -1 --format='%h %s (%cs)' 2>/dev/null) [dal: $branch]"
    if [ "$branch" != main ]; then warn "Dal '$branch'; uretim icin main onerilir (git checkout main && git pull --ff-only)."; fi
    if ! git -C "$ROOT" diff --quiet HEAD -- 2>/dev/null; then warn "Repoda commit edilmemis degisiklik var (git status)."; fi
  else
    warn "Git deposu okunamadi: kurulan surum not edilemiyor (git clone ile kurun, RUNBOOK 1.3)."
  fi
}

# --- 2. docker ---------------------------------------------------------------------------------
check_docker() {
  step "2/8 Docker"
  if ! command -v docker >/dev/null 2>&1; then
    fail "docker yok. Docker Engine + compose eklentisini kurun: https://docs.docker.com/engine/install/ (Docker Desktop degil)."
    return 0
  fi
  local dinfo
  if ! dinfo=$(docker info 2>&1); then
    if printf '%s' "$dinfo" | grep -qi "permission denied"; then
      fail "Kullanici $(id -un) docker grubunda degil: sudo usermod -aG docker $(id -un); sonra oturumu kapatip acin (ya da: newgrp docker). Docker grubu root yetkisine esdegerdir; sirket kuralina gore BT onayi gerekebilir."
    else
      fail "Docker servisine baglanilamiyor: sudo systemctl enable --now docker"
    fi
    return 0
  fi
  local cv os droot avail_gb use_pct cfgs other n_all n_ours
  ok "Docker Engine $(docker version --format '{{.Server.Version}}' 2>/dev/null || echo '?')"
  os=$(docker info --format '{{.OperatingSystem}}' 2>/dev/null || true)
  case $os in *"Docker Desktop"*) warn "Docker Desktop algilandi: RUNBOOK 1.1 Docker Engine ister (Desktop kapaninca panel durur)." ;; esac
  if ! cv=$(docker compose version --short 2>/dev/null); then
    fail "'docker compose' (v2 eklentisi) yok: sudo apt-get install -y docker-compose-plugin (RHEL: sudo dnf install -y docker-compose-plugin)"
    return 0
  fi
  cv=${cv#v}
  case $cv in 1.*) fail "docker compose $cv cok eski; v2 gerekli."; return 0 ;; esac
  ok "docker compose $cv"
  DOCKER_OK=true
  DAEMON_PROXY=$(docker info --format '{{.HTTPSProxy}}' 2>/dev/null || true)
  # Ayni proje adiyla baska bir compose kurulumu (paylasimli Docker) varsa up onun konteynerlerini ezer.
  cfgs=$(docker ps -a --filter "label=com.docker.compose.project=$PROJECT" \
           --format '{{.Label "com.docker.compose.project.config_files"}}' 2>/dev/null | sort -u || true)
  other=$(printf '%s\n' "$cfgs" | grep -v '^$' | grep -vF -- "$COMPOSE_FILE" | paste -sd' ' - || true)
  if [ -n "$other" ]; then
    fail "Bu Docker'da '$PROJECT' adli BASKA bir compose kurulumu var ($other). Cakismamasi icin betigi farkli proje adiyla calistirin: COMPOSE_PROJECT_NAME=stackguard bash deploy/setup-server.sh (ad .env'e yazilir)."
    return 0
  fi
  n_all=$(docker ps -q 2>/dev/null | wc -l || echo 0)
  n_ours=$(docker ps -q --filter "label=com.docker.compose.project=$PROJECT" 2>/dev/null | wc -l || echo 0)
  if [ $((n_all - n_ours)) -gt 0 ]; then info "Bu Docker'da $((n_all - n_ours)) baska konteyner calisiyor (paylasimli sunucu): port ve disk cakismalarina dikkat."; fi
  if [ -n "$(dc ps -a -q postgres 2>/dev/null)" ]; then
    STACK_EXISTS=true
    ok "Mevcut kurulum bulundu (proje '$PROJECT'): guncelleme/denetim modunda"
  fi
  if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ] && ! grep -qi microsoft /proc/version 2>/dev/null; then
    if [ "$(systemctl is-enabled docker.service 2>/dev/null || true)" = enabled ]; then ok "docker servisi acilista basliyor"
    else warn "docker servisi acilista baslamiyor: sudo systemctl enable docker (yoksa sunucu yeniden baslayinca panel acilmaz)."; fi
  fi
  droot=$(docker info --format '{{.DockerRootDir}}' 2>/dev/null || echo /var/lib/docker)
  avail_gb=$(df -Pk "$droot" 2>/dev/null | awk 'NR == 2 { print int($4 / 1048576) }' || true)
  if [ -z "$avail_gb" ]; then warn "Docker disk alani olculemedi ($droot)."
  elif $STACK_EXISTS; then
    if [ "$avail_gb" -lt 10 ]; then fail "Bos disk ($droot) ${avail_gb} GB: cok az; diski buyutun (RUNBOOK 1.9)."
    elif [ "$avail_gb" -lt 25 ]; then warn "Bos disk ($droot) ${avail_gb} GB: azaliyor."
    else ok "Bos disk ($droot) ${avail_gb} GB"; fi
  elif [ "$avail_gb" -lt 25 ]; then fail "Bos disk ($droot) ${avail_gb} GB: en az 25 GB gerekli (zafiyet DB'leri ~12 GB + imajlar ~5 GB; oneri 80 GB disk)."
  elif [ "$avail_gb" -lt 50 ]; then warn "Bos disk ($droot) ${avail_gb} GB: sunucu/imaj taramasi acilinca yetmeyebilir (oneri 80 GB disk)."
  else ok "Bos disk ($droot) ${avail_gb} GB"; fi
  use_pct=$(df -P "$droot" 2>/dev/null | awk 'NR == 2 { gsub("%", "", $5); print $5 }' || true)
  if [ -n "$use_pct" ] && [ "$use_pct" -ge 90 ]; then
    warn "Docker diski ($droot) %$use_pct dolu: baska uygulamalarla paylasiliyorsa onlari da etkiler; BT ile disk buyutmeyi konusun."
  fi
  if $STACK_EXISTS; then return 0; fi
  local p
  if ! command -v ss >/dev/null 2>&1; then warn "ss yok: 8080/8081 portlarinin bos oldugu denetlenemedi."; return 0; fi
  for p in 8080 8081; do
    if ss -ltn 2>/dev/null | awk -v p=":$p" '$4 ~ (p "$") { f = 1 } END { exit !f }'; then
      fail "Port $p baska bir program tarafindan kullaniliyor: sudo ss -ltnp 'sport = :$p'"
    else
      ok "Port $p bos"
    fi
  done
}

# --- 3. ag -------------------------------------------------------------------------------------
NET_ERR=""
probe() { # URL -> 0 = HTTP yaniti alindi (durum kodu onemsiz)
  local rc=0
  curl -sS -o /dev/null --connect-timeout 6 --max-time 15 "$1" 2>/dev/null || rc=$?
  case $rc in
    0) return 0 ;;
    5) NET_ERR="proxy cozulemedi" ;;
    6) NET_ERR="DNS cozulemedi" ;;
    7) NET_ERR="baglanti reddedildi" ;;
    28) NET_ERR="zaman asimi (guvenlik duvari?)" ;;
    35|51|58|59|60|77|83|90|91) NET_ERR="TLS dogrulanamadi: proxy bu adrese kendi sertifikasini veriyor; BT'den SSL incelemesi istisnasi isteyin" ;;
    *) NET_ERR="curl hata kodu $rc" ;;
  esac
  return 1
}
check_network() {
  step "3/8 Ag erisimi (en cok ~3 dk)"
  local u h bad_build="" bad_run="" bad_opt="" bad_epss="" assets=false
  if curl -sS -o /dev/null --noproxy '*' --connect-timeout 5 --max-time 10 https://github.com/ 2>/dev/null; then
    ok "Dogrudan dis erisim var"
  elif [ -n "$SHELL_PROXY" ]; then
    NEED_PROXY=true
    ok "Dogrudan dis erisim yok; kurum proxy'si kullanilacak: $(mask_url "$SHELL_PROXY")"
  else
    fail "Dogrudan dis erisim yok ve kabukta proxy tanimli degil (https_proxy). BT'den :443 cikis ya da proxy adresi isteyin (RUNBOOK 1.2)."
  fi
  if $NEED_PROXY && $DOCKER_OK; then
    if [ -n "$DAEMON_PROXY" ]; then ok "Docker servisi imaj cekmede proxy kullaniyor ($(mask_url "$DAEMON_PROXY"))"
    else fail "Docker servisinde proxy tanimli degil: imajlar cekilemez. /etc/docker/daemon.json'a \"proxies\" ekleyip sudo systemctl restart docker (RUNBOOK 1.5)."; fi
  fi
  # Derleme (yalniz kurulum/guncellemede): Docker Hub, Debian apt (http), PostgreSQL apt, PyPI, GitHub release.
  for u in https://registry-1.docker.io/ https://auth.docker.io/ https://production.cloudflare.docker.com/ \
           http://deb.debian.org/ https://apt.postgresql.org/ https://www.postgresql.org/ \
           https://pypi.org/ https://files.pythonhosted.org/ https://github.com/; do
    if ! probe "$u"; then bad_build="$bad_build ${u#*//}($NET_ERR)"; fi
  done
  for u in https://release-assets.githubusercontent.com/ https://objects.githubusercontent.com/; do
    if probe "$u"; then assets=true; fi
  done
  if ! $assets; then bad_build="$bad_build release-assets/objects.githubusercontent.com($NET_ERR)"; fi
  if [ -z "$bad_build" ]; then ok "Derleme icin gereken adresler erisilebilir (Docker Hub, apt, PyPI, GitHub)"
  else fail "Derleme icin erisilemeyen adresler:${bad_build}. BT'den :443 (deb.debian.org icin :80) izni isteyin."; fi
  # Calisma: deploy/proxy/egress-allow/domains.txt (Trivy/Grype adresleri yalniz imaj/sunucu taramasinda gerekir)
  if [ ! -f "$DOMAINS_FILE" ]; then fail "$DOMAINS_FILE yok"; return 0; fi
  while IFS= read -r h; do
    h=${h%%#*}; h=${h%$'\r'}; h=$(printf '%s' "$h" | tr -d '[:space:]')
    [ -n "$h" ] || continue
    if probe "https://$h/"; then continue; fi
    case $h in
      mirror.gcr.io|ghcr.io|pkg-containers.githubusercontent.com|grype.anchore.io) bad_opt="$bad_opt $h($NET_ERR)" ;;
      epss.empiricalsecurity.com) bad_epss=" $h($NET_ERR)" ;;
      *) bad_run="$bad_run $h($NET_ERR)" ;;
    esac
  done < "$DOMAINS_FILE"
  if [ -z "$bad_run" ]; then ok "Calisma icin gereken adresler erisilebilir (GitHub API, OSV, KEV)"
  else fail "Erisilemeyen adresler:${bad_run}. Bunlar olmadan repo taramasi ve DB guncellemesi calismaz (RUNBOOK 1.2)."; fi
  if [ -z "$bad_epss" ]; then ok "EPSS adresi erisilebilir"
  else warn "EPSS erisilemiyor:${bad_epss}. Kurulum calisir ama EPSS guncellenmedikce hicbir bulgu otomatik KAPANMAZ (ADVISORY_MAX_AGE_SECONDS); BT'ye acilmasini isteyin."; fi
  if [ -n "$bad_opt" ]; then warn "Trivy/Grype adresleri erisilemiyor:${bad_opt}. Imaj/sunucu taramasi acilmadan once izin alin (RUNBOOK 1.9 kademe 1c)."
  else ok "Trivy/Grype DB adresleri erisilebilir"; fi
}

# --- 4. sirlar ---------------------------------------------------------------------------------
ensure_fernet() {
  local name="${1}_encryption_key" f key
  f="$SECRETS/${1}_encryption_key"
  if [ -e "$f" ]; then
    if [ ! -r "$f" ]; then warn "$name okunamiyor (izin); icerik denetlenemedi."; return 0; fi
    key=$(tr -d '\r\n' < "$f")
    if [[ $key =~ $FERNET_RE ]]; then ok "$name var (korunuyor)"
    else fail "$name gecerli bir Fernet anahtari degil (44 karakter URL-safe base64). DOKUNULMADI: veri bu anahtarla sifrelendiyse silmeyin."; fi
    return 0
  fi
  if $CHECK_ONLY; then fail "$name yok"; return 0; fi
  openssl rand -base64 32 | tr '+/' '-_' > "$f"
  chmod 0400 "$f"
  NEW_KEYS=true
  ok "$name uretildi (0400)"
}
ensure_exec_pw() {
  # Executor yalniz sunucu taramasinda (HOST_SCAN_ENABLED=true) bu dosyayi okur; repo taramasi icin gerekmez.
  local d size owner fix="sudo chown $EXECUTOR_UID '$EXEC_PW'"
  d=$(dirname "$EXEC_PW")
  if [ ! -d "$d" ]; then
    if $CHECK_ONLY; then warn "$d yok"; return 0; fi
    mkdir -p "$d"
  fi
  if [ -e "$EXEC_PW" ]; then
    size=$(stat -c %s "$EXEC_PW"); owner=$(stat -c %u "$EXEC_PW")
    if [ "$size" -lt 17 ]; then fail "executor DB parolasi cok kisa (en az 16 karakter): $EXEC_PW"; return 0; fi
    if [ "$owner" = "$EXECUTOR_UID" ]; then ok "executor DB parolasi var (korunuyor)"; return 0; fi
    if ! $CHECK_ONLY && can_sudo && as_root chown "$EXECUTOR_UID" "$EXEC_PW" && as_root chmod 0400 "$EXEC_PW"; then
      ok "executor DB parolasi var; sahibi uid $EXECUTOR_UID yapildi"
    else
      warn "executor DB parolasinin sahibi uid $owner (executor uid $EXECUTOR_UID okuyamaz). Repo taramasi icin gerekmez; sunucu taramasi acilmadan once: $fix"
    fi
    return 0
  fi
  if $CHECK_ONLY; then warn "executor DB parolasi yok (yalniz sunucu taramasi icin gerekli; RUNBOOK 1.4)"; return 0; fi
  openssl rand -hex 24 > "$EXEC_PW"
  chmod 0400 "$EXEC_PW"
  if can_sudo && as_root chown "$EXECUTOR_UID" "$EXEC_PW"; then
    ok "executor DB parolasi uretildi (sahibi uid $EXECUTOR_UID, 0400)"
  else
    warn "executor DB parolasi uretildi ama sahibi uid $EXECUTOR_UID yapilamadi (sudo yok). Repo taramasi icin gerekmez; sunucu taramasi acilmadan once: $fix"
  fi
}
setup_secrets() {
  step "4/8 Sirlar (deploy/secrets, deploy/executor-secrets)"
  if [ ! -d "$SECRETS" ]; then
    if $CHECK_ONLY; then fail "$SECRETS yok"; return 0; fi
    mkdir -p "$SECRETS"
  fi
  local k
  for k in backup teams repo_token netbox; do ensure_fernet "$k"; done
  ensure_exec_pw
}

# --- 5. .env -----------------------------------------------------------------------------------
create_env() {
  [ -f "$ENV_EXAMPLE" ] || die "$ENV_EXAMPLE yok."
  TMP_ENV=$(mktemp "$DEPLOY/.env.new.XXXXXX")
  sed 's/\r$//' "$ENV_EXAMPLE" > "$TMP_ENV"
  echo "  deploy/.env olusturuluyor. [Koseli parantez] icindeki deger Enter ile kabul edilir."

  env_set "$TMP_ENV" POSTGRES_PASSWORD "$(openssl rand -hex 24)"
  ok "POSTGRES_PASSWORD uretildi"
  if [ "$PROJECT" != deploy ]; then
    env_set "$TMP_ENV" COMPOSE_PROJECT_NAME "$PROJECT"
    ok "COMPOSE_PROJECT_NAME=$PROJECT yazildi (konteyner/volume adlari $PROJECT-... olur)"
  fi

  local np
  if [ -n "$SHELL_PROXY" ]; then
    if ask_yn "Kurum proxy'si ($(mask_url "$SHELL_PROXY")) imaj derlemesinde ve konteynerlerde kullanilsin mi?$($NEED_PROXY && echo ' (dogrudan cikis yok: GEREKLI)')" "$($NEED_PROXY && echo e || echo h)"; then
      if [[ $SHELL_PROXY =~ $PROXY_RE ]]; then
        env_set "$TMP_ENV" PROXY_URL "$SHELL_PROXY"
        np=$(clean_list "$SHELL_NOPROXY")
        ask_match "Proxy'siz adresler (kurum ici alan adlari; virgullu)" "$np" "$NOPROXY_RE" "Virgullu liste, ornek: localhost,sirket.com,.sirket.com"
        if [ -n "$ANS" ]; then env_set "$TMP_ENV" PROXY_NO_PROXY "$(clean_list "$ANS")"; fi
        ok "Proxy ayarlandi (PROXY_URL, PROXY_NO_PROXY)"
      else
        warn "Proxy adresi beklenen bicimde degil ($(mask_url "$SHELL_PROXY")); deploy/.env PROXY_URL'i elle yazin."
      fi
    fi
  fi

  local url secure=false
  echo "  Panel adresi yalniz e-posta/Teams bildirimlerindeki linktir; sonra panelden de girilir."
  echo "  Ornek: http://$(hostname -f 2>/dev/null || hostname):8081 ya da http://$(hostname -I 2>/dev/null | awk '{print $1}'):8081"
  ask_match "Panel adresi (bilmiyorsaniz bos birakin)" "" "$URL_RE" "Gecersiz adres. Ornek: http://10.0.0.5:8081"
  url=${ANS%/}
  if [ -n "$url" ]; then env_set "$TMP_ENV" PANEL_BASE_URL "$url"; fi
  if [[ $url == https://* ]] && ask_yn "Bu adreste TLS reverse proxy (nginx/Caddy) SU AN calisiyor ve 127.0.0.1:8081'e yonlendiriyor mu?" h; then
    secure=true
  fi
  env_set "$TMP_ENV" SESSION_COOKIE_SECURE "$secure"

  if ask_yn "GitHub App kullanilacak mi? (h = repolar panelden token ile eklenir, RUNBOOK 2b)" h; then
    ask_match "GitHub App ID" "" "$NUM_RE" "Yalniz rakam." zorunlu
    env_set "$TMP_ENV" GITHUB_APP_ID "$ANS"
    ask_match "GitHub App Installation ID" "" "$NUM_RE" "Yalniz rakam." zorunlu
    env_set "$TMP_ENV" GITHUB_APP_INSTALLATION_ID "$ANS"
    ask_file "GitHub'dan indirilen .pem dosyasinin yolu" "PRIVATE KEY"
    install_secret "$ANS" github_app_private_key.pem
    env_set "$TMP_ENV" GITHUB_APP_PRIVATE_KEY_PATH /run/secrets/github_app_private_key.pem
    ask_match "GitHub API adresi (GitHub Enterprise Server: https://<host>/api/v3)" "https://api.github.com" \
      "$URL_RE" "Gecersiz adres." zorunlu
    env_set "$TMP_ENV" GITHUB_API_BASE_URL "${ANS%/}"
  fi

  echo "  E-posta: SMTP sunucusu, gonderen adres ve parola sonra PANELDEN girilir (RUNBOOK 17.2)."
  ask_match "Alici e-postalari icin izinli alan adlari (virgullu, ornek sirket.com.tr; bos = e-posta kapali)" "" \
    "$DOMAINS_RE" "Ornek: sirket.com.tr ya da sirket.com.tr,grup.com.tr"
  if [ -n "$ANS" ]; then
    env_set "$TMP_ENV" SMTP_ALLOWED_RECIPIENT_DOMAINS "$(printf '%s' "$ANS" | tr -d ' ' | tr '[:upper:]' '[:lower:]')"
    if ask_yn "Kurum SMTP sunucusunun sertifikasi kurum ici CA ile mi imzali? (BT'ye sorun; CA dosyasi gerekir)" h; then
      ask_file "Kurum CA dosyasinin (PEM) yolu" "BEGIN CERTIFICATE"
      install_secret "$ANS" smtp_ca.pem
      env_set "$TMP_ENV" SMTP_CA_FILE /run/secrets/smtp_ca.pem
    fi
  fi

  ask_match "Heartbeat adresi (kurum ici izleyici, RUNBOOK 10; bos = kapali)" "" "$URL_RE" "Gecersiz adres."
  if [ -n "$ANS" ]; then env_set "$TMP_ENV" HEARTBEAT_URL "$ANS"; fi

  chmod 0600 "$TMP_ENV"
  mv "$TMP_ENV" "$ENV_FILE"
  TMP_ENV=""
  ok "deploy/.env olusturuldu (0600). Saat dilimi: Europe/Istanbul; sunucu/imaj taramasi KAPALI (varsayilan)."
}
validate_env() {
  [ -f "$ENV_FILE" ] || return 0
  local v url secure app inst key kh k f d
  if grep -q $'\r' "$ENV_FILE"; then fail "deploy/.env Windows satir sonu (CRLF) iceriyor; degerler bozulur: sed -i 's/\\r\$//' deploy/.env"; fi
  v=$(stat -c %a "$ENV_FILE")
  if [ "$v" != 600 ]; then
    if $CHECK_ONLY; then warn "deploy/.env izni $v (oneri: chmod 600 deploy/.env)"
    else chmod 0600 "$ENV_FILE"; ok "deploy/.env izni 600 yapildi"; fi
  fi
  v=$(env_get POSTGRES_PASSWORD)
  if [ -z "$v" ]; then fail "POSTGRES_PASSWORD bos."
  elif [ "$v" = change_me_dev_only ] || [ "$v" = scanner_dev_password ]; then fail "POSTGRES_PASSWORD ornek deger; veritabani ilk kez olusturulmadan once degistirin."
  elif [[ $v == *[@%\$#\"\'\ \\]* ]]; then fail "POSTGRES_PASSWORD su karakterleri icermemeli: @ % \$ # tirnak bosluk ters-bolu (DATABASE_URL'e gomulur)."
  elif [ ${#v} -lt 16 ]; then warn "POSTGRES_PASSWORD kisa (${#v} karakter; oneri 24+)."
  else ok "POSTGRES_PASSWORD ayarli"; fi

  local px npx
  px=$(env_get PROXY_URL); npx=$(env_get PROXY_NO_PROXY)
  if [ -n "$px" ]; then
    if [[ $px =~ $PROXY_RE ]]; then ok "PROXY_URL=$(mask_url "$px")"
    else fail "PROXY_URL bicimi gecersiz: $(mask_url "$px") (ornek http://proxy.sirket.com:8080; parolada \$ # tirnak olmamali)."; fi
    if [ -n "$npx" ] && ! [[ $npx =~ $NOPROXY_RE ]]; then fail "PROXY_NO_PROXY bosluk ya da bos oge icermemeli: $npx"; fi
  elif $NEED_PROXY; then
    fail "Dogrudan dis erisim yok ama deploy/.env'de PROXY_URL bos: derleme ve GitHub/OSV erisimi calismaz. Ekleyin: PROXY_URL=$(mask_url "$SHELL_PROXY")"
  fi
  url=$(env_get PANEL_BASE_URL)
  secure=$(env_get SESSION_COOKIE_SECURE | tr '[:upper:]' '[:lower:]')
  if [ -n "$url" ]; then ok "PANEL_BASE_URL=$url"
  else warn "PANEL_BASE_URL bos: panelde Bildirimler > Gunluk ozet > 'Bildirimlerdeki panel linki' girilene kadar e-postalarda link olmaz."; fi
  if [ "$secure" = true ]; then
    case $url in
      http://*) fail "SESSION_COOKIE_SECURE=true ama PANEL_BASE_URL http://: duz HTTP ile giris donguye girer (RUNBOOK 8). TLS proxy yoksa false yapin." ;;
      *) ok "SESSION_COOKIE_SECURE=true (panel TLS proxy arkasinda olmali)" ;;
    esac
  else
    ok "SESSION_COOKIE_SECURE=false (TLS proxy kurulunca true yapilacak; sonda listelenir)"
  fi

  app=$(env_get GITHUB_APP_ID)
  if [ -n "$app" ]; then
    inst=$(env_get GITHUB_APP_INSTALLATION_ID); key=$(env_get GITHUB_APP_PRIVATE_KEY_PATH); kh=$(host_secret "$key")
    if ! [[ $app =~ $NUM_RE ]]; then fail "GITHUB_APP_ID sayi degil."; fi
    if ! [[ $inst =~ $NUM_RE ]]; then fail "GITHUB_APP_INSTALLATION_ID bos ya da sayi degil."; fi
    if [ -z "$kh" ]; then fail "GITHUB_APP_PRIVATE_KEY_PATH /run/secrets/... olmali (deploy/secrets/README.md)."
    elif [ ! -f "$kh" ]; then fail "GitHub App anahtari yok: $kh"
    else ok "GitHub App ayarli (ID $app)"; fi
  else
    ok "GitHub App yok: repolar panelden token ile eklenecek (RUNBOOK 2b)"
  fi

  d=$(env_get SMTP_ALLOWED_RECIPIENT_DOMAINS)
  if [ -n "$d" ]; then ok "E-posta izinli alan adlari: $d"
  else warn "SMTP_ALLOWED_RECIPIENT_DOMAINS bos: e-posta bildirimleri KAPALI (panelden SMTP girilse de hicbir aliciya gitmez)."; fi
  if [ -n "$(env_get SMTP_HOST)" ] && [ -z "$(env_get SMTP_FROM_ADDRESS)" ]; then warn "SMTP_HOST var ama SMTP_FROM_ADDRESS bos."; fi
  for k in SMTP_PASSWORD_FILE SMTP_CA_FILE; do
    f=$(env_get "$k"); [ -n "$f" ] || continue
    kh=$(host_secret "$f")
    if [ -z "$kh" ] || [ ! -f "$kh" ]; then fail "$k=$f ama dosya yok (deploy/secrets/ altina koyun)."
    else ok "$k dosyasi var"; fi
  done
  for k in SSH_GATE_ALLOW_DIR EGRESS_ALLOW_DIR; do
    d=$(env_get "$k")
    if [ -n "$d" ] && [ ! -d "$d" ]; then fail "$k=$d ama dizin yok."; fi
  done
  if [ "$(env_get HOST_SCAN_ENABLED)" = true ]; then
    warn "HOST_SCAN_ENABLED=true: sunucu taramasi acik. SOC bildirimi ve yazili onay sart (RUNBOOK 1.9, 13)."
    if [ -e "$EXEC_PW" ] && [ "$(stat -c %u "$EXEC_PW")" != "$EXECUTOR_UID" ]; then
      fail "Sunucu taramasi acik ama executor DB parolasini executor okuyamaz: sudo chown $EXECUTOR_UID '$EXEC_PW'"
    fi
  fi
  if [ "$(env_get IMAGE_SCAN_ENABLED)" = true ] && [ -z "$(env_get IMAGE_REGISTRY_ALLOWLIST)" ]; then
    warn "IMAGE_SCAN_ENABLED=true ama IMAGE_REGISTRY_ALLOWLIST bos: hicbir imaj cekilemez (RUNBOOK 12)."
  fi
  if [ "$(env_get RHEL_VALIDATED)" = true ]; then
    warn "RHEL_VALIDATED=true: yalniz RHEL lab dogrulamasi (RUNBOOK 13.6) yapildiysa dogru."
  fi
  if $DOCKER_OK; then
    if v=$(dc config -q 2>&1); then ok "docker-compose.yml + .env gecerli"
    else fail "docker compose config hatasi:"; printf '%s\n' "$v" | indent; fi
  fi
}
setup_env() {
  step "5/8 Ayar dosyasi (deploy/.env)"
  if [ -f "$ENV_FILE" ]; then
    ok "deploy/.env var (korunuyor; yalniz denetlenir)"
  elif $CHECK_ONLY; then
    fail "deploy/.env yok"
  else
    if $DOCKER_OK && docker volume inspect "${PROJECT}_postgres_data" >/dev/null 2>&1; then
      die "deploy/.env yok ama veritabani volume'u (${PROJECT}_postgres_data) var: yeni parola eski veritabaniyla eslesmez. Eski deploy/.env dosyasini geri koyup tekrar calistirin. (Bilerek sifirdan kurmak icin: docker volume rm ${PROJECT}_postgres_data -- TUM VERI SILINIR.)"
    fi
    create_env
  fi
  validate_env
}

# --- 6-7. baslatma ve saglik -------------------------------------------------------------------
fix_gate_perms() {
  # ssh-gate uid 13 ile, yetkisiz calisir: kisitli umask (027/077) ile klonlanan repoda bu dosyalari
  # okuyamaz ve surekli yeniden baslar. Dosyalar sir icermez.
  local d
  d=$(env_get SSH_GATE_ALLOW_DIR)
  chmod o+r "$DEPLOY/proxy/ssh-gate.conf" 2>/dev/null \
    && chmod -R o+rX "$DEPLOY/proxy/ssh-gate-allow" 2>/dev/null \
    || warn "ssh-gate dosyalarina okuma izni verilemedi: chmod -R o+rX '$DEPLOY/proxy'"
  if [ -n "$d" ]; then info "SSH_GATE_ALLOW_DIR=$d: dizin ve dosyalari herkesce okunabilir olmali (ssh-gate uid 13)."; fi
}
start_stack() {
  step "6/8 Derleme ve baslatma"
  fix_gate_perms
  if [ -n "$(dc ps -q postgres 2>/dev/null)" ]; then
    info "Calisan kurulum var: once sifreli yedek aliniyor (RUNBOOK 1.10)..."
    if dc run --rm -T backup < /dev/null; then ok "Guncelleme oncesi yedek alindi"; BACKUP_DONE=true
    else die "Yedek alinamadi; devam edilmedi. Hata yukarida."; fi
  fi
  info "Imajlar derleniyor ve servisler baslatiliyor. Ilk kurulum 10-20 dk surebilir..."
  if dc up -d --build < /dev/null; then ok "Servisler baslatildi"; return 0; fi
  echo "--- migrate son loglar ---" >&2
  dc logs --no-color --tail 40 migrate >&2 || true
  if dc logs --no-color --tail 40 migrate 2>/dev/null | grep -qi "password authentication failed"; then
    info "Veritabani parolasi eslesmiyor: postgres volume'u baska bir .env ile olusturulmus. O .env'i geri koyun."
  fi
  die "Baslatma basarisiz (cikti yukarida). Sorunu giderip betigi tekrar calistirin."
}
wait_healthy() { # SERVIS SURE_SN
  local svc=$1 limit=$2 cid st waited=0
  cid=$(dc ps -q "$svc" 2>/dev/null | head -n 1)
  if [ -z "$cid" ]; then fail "$svc calismiyor"; dc logs --no-color --tail 25 "$svc" 2>&1 | indent; return 0; fi
  while :; do
    st=$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$cid" 2>/dev/null || echo "?")
    if [ "$st" = healthy ]; then ok "$svc: healthy"; return 0; fi
    if [ "$waited" -ge "$limit" ]; then break; fi
    sleep 5; waited=$((waited + 5))
  done
  fail "$svc: $st (${limit} sn beklendi). Son loglar:"
  dc logs --no-color --tail 25 "$svc" 2>&1 | indent
}
check_running() {
  local svc=$1 cid st rc
  cid=$(dc ps -a -q "$svc" 2>/dev/null | head -n 1)
  if [ -z "$cid" ]; then fail "$svc konteyneri yok"; return 0; fi
  st=$(docker inspect -f '{{.State.Status}}' "$cid"); rc=$(docker inspect -f '{{.RestartCount}}' "$cid")
  if [ "$st" != running ]; then fail "$svc: $st. Son loglar:"; dc logs --no-color --tail 25 "$svc" 2>&1 | indent
  elif [ "$rc" -gt 2 ]; then warn "$svc calisiyor ama $rc kez yeniden basladi (docker compose -f deploy/docker-compose.yml logs $svc)."
  else ok "$svc: calisiyor"; fi
}
check_http() {
  local body
  if body=$(curl -fsS --noproxy '*' --max-time 5 "http://127.0.0.1:$1/healthz" 2>&1) && printf '%s' "$body" | grep -q '"ok"'; then
    ok "$2 /healthz (port $1): ok"
  else
    fail "$2 /healthz (port $1) yanit vermiyor: $body"
  fi
}
verify_stack() {
  step "7/8 Saglik kontrolu"
  local cid st s
  cid=$(dc ps -a -q migrate 2>/dev/null | head -n 1)
  if [ -z "$cid" ]; then fail "migrate konteyneri yok"
  else
    st=$(docker inspect -f '{{.State.Status}} {{.State.ExitCode}}' "$cid")
    if [ "$st" = "exited 0" ]; then ok "migrate: veritabani semasi guncel (exit 0)"
    else fail "migrate: $st"; dc logs --no-color --tail 30 migrate 2>&1 | indent; fi
    if dc logs --no-color --tail 3 migrate 2>/dev/null | grep -q NOLOGIN; then
      warn "executor DB rolu NOLOGIN (parola dosyasi okunamadi): sunucu taramasi icin gerekli (RUNBOOK 1.4)."
    fi
  fi
  wait_healthy postgres 120
  wait_healthy orchestrator 300
  wait_healthy app 180
  for s in worker watchdog executor ssh-gate; do check_running "$s"; done
  check_http 8081 "panel (app)"
  check_http 8080 orchestrator
  for s in postgres orchestrator app; do
    cid=$(dc ps -q "$s" 2>/dev/null | head -n 1)
    [ -n "$cid" ] || continue
    st=$(docker inspect -f '{{.HostConfig.RestartPolicy.Name}}' "$cid")
    if [ "$st" = no ] || [ -z "$st" ]; then
      warn "$s icin yeniden baslama politikasi yok: sunucu yeniden baslayinca acilmaz (guncel docker-compose.yml ile 'up -d' calistirin)."
    fi
  done
}

# --- 8. admin ve yedek -------------------------------------------------------------------------
ensure_admin() {
  local n u
  n=$(dc exec -T postgres sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -tAc "SELECT count(*) FROM users"' < /dev/null 2>/dev/null | tr -d '[:space:]') || n=""
  if ! [[ $n =~ $NUM_RE ]]; then warn "Kullanici sayisi okunamadi; ilk admini elle olusturun (RUNBOOK 3)."; return 0; fi
  if [ "$n" -gt 0 ]; then ok "Panelde $n kullanici var"; return 0; fi
  local cmd="docker compose -f deploy/docker-compose.yml exec app python tools/create_admin.py --username <ad> --role admin"
  if $CHECK_ONLY; then fail "Panelde hic kullanici yok: $cmd"; return 0; fi
  if [ ! -t 0 ]; then warn "Panelde hic kullanici yok; terminalde olusturun: $cmd"; return 0; fi
  ask_match "Ilk admin kullanici adi" "admin" "$USER_RE" "Harf, rakam, . _ @ - (2-64 karakter)." zorunlu
  u=$ANS
  echo "  Parola istenecek (terminalde gorunmez; parola kurallarina uymalidir)."
  if dc exec app python tools/create_admin.py --username "$u" --role admin; then ok "Admin olusturuldu: $u"
  else fail "Admin olusturulamadi; tekrar deneyin: $cmd"; fi
}
setup_backup() {
  if [ -f "$CRON_FILE" ]; then
    if grep -qF -- "$COMPOSE_FILE" "$CRON_FILE"; then ok "Gunluk yedek cron'u var ($CRON_FILE)"
    else warn "$CRON_FILE baska bir kurulum yolunu gosteriyor; kontrol edin."; fi
  elif $CHECK_ONLY; then
    warn "Gunluk yedek cron'u yok ($CRON_FILE; RUNBOOK 1.8)."
  elif [ ! -d /etc/cron.d ]; then
    warn "cron yok (/etc/cron.d): gunluk yedegi elle zamanlayin: docker compose -f $COMPOSE_FILE run --rm backup"
  elif [[ $ROOT == *[\'\"%\\]* ]]; then
    warn "Repo yolu ozel karakter iceriyor; cron'u elle kurun (RUNBOOK 1.8)."
  elif ask_yn "Her gece 03:00'te (sunucu saatiyle) sifreli yedek alan cron kurulsun mu?" e; then
    local line="0 3 * * * root docker compose -f '$COMPOSE_FILE' run --rm backup >> /var/log/secscan-backup.log 2>&1"
    if can_sudo && printf '%s\n' \
         "# StackGuard gunluk sifreli yedek (deploy/setup-server.sh, docs/RUNBOOK.md 1.8)" \
         "SHELL=/bin/sh" \
         "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
         "$line" | as_root tee "$CRON_FILE" > /dev/null && as_root chmod 0644 "$CRON_FILE"; then
      ok "Yedek cron'u kuruldu ($CRON_FILE; log: /var/log/secscan-backup.log)"
    else
      warn "Yedek cron'u kurulamadi (sudo yok). BT'den $CRON_FILE dosyasina su satiri yazmasini isteyin: $line"
    fi
  else
    warn "Yedek cron'u kurulmadi (RUNBOOK 1.8)."
  fi
  if [ -f "$CRON_FILE" ] && command -v pgrep > /dev/null 2>&1 && ! pgrep -x cron > /dev/null && ! pgrep -x crond > /dev/null; then
    warn "cron servisi calismiyor: yedek alinmaz (sudo systemctl enable --now cron)."
  fi
  if ! $CHECK_ONLY && ! $BACKUP_DONE; then
    info "Yedek zinciri deneniyor (sifreli yedek, deploy_backups volume'u)..."
    if dc run --rm -T backup < /dev/null; then ok "Deneme yedegi alindi"; else fail "Yedek alinamadi (cikti yukarida); backup_encryption_key'i kontrol edin."; fi
  fi
}

# --- sonuc -------------------------------------------------------------------------------------
report() {
  local url
  url=$(env_get PANEL_BASE_URL)
  step "Sonuc: TAMAM $OK_N, UYARI $WARN_N, HATA $FAIL_N"
  if git -C "$ROOT" rev-parse --git-dir >/dev/null 2>&1; then
    info "Kurulan surum: $(git -C "$ROOT" log -1 --format='%h %s' 2>/dev/null) (not edin; geri donus icin RUNBOOK 1.10)"
  fi
  if [ "$FAIL_N" -gt 0 ]; then
    printf '\n  %sHATA satirlarini giderip tekrar calistirin:%s bash deploy/setup-server.sh%s\n' "$R" "$N" "$($CHECK_ONLY && echo ' --check')"
  fi
  cat <<EOF

  ELLE YAPILACAKLAR (sirayla; komutlar repo kokunden: cd $ROOT):
  [ ] 1. Dort anahtari parola yoneticisine kaydedin; ozellikle backup_encryption_key (kaybolursa yedekler ACILAMAZ):
         for k in backup teams repo_token netbox; do echo "\$k: \$(cat deploy/secrets/\${k}_encryption_key)"; done
  [ ] 2. Panele girin: ${url:-http://$(hostname -f 2>/dev/null || hostname):8081}  ->  Repolar > GitHub baglantisi ekle (token, RUNBOOK 2b)
         ya da GitHub App ile "Sistem sagligi" yesil ve repo listesi doluyor mu bakin.
  [ ] 3. Bildirim ayarlari (RUNBOOK 1.7b): kapsam, CVSS esikleri, panel adresi, Ayarlar > SLA;
         Bildirimler > E-posta > Kanal ayarlari: SMTP sunucusu, gonderen, parola; Teams webhook (istege bagli).
  [ ] 4. Deneme gonderimi:
         docker compose -f deploy/docker-compose.yml exec orchestrator python tools/send_test_email.py --to <ad@alan>
         docker compose -f deploy/docker-compose.yml exec orchestrator python tools/send_daily_digest.py --send
  [ ] 5. Guvenlik duvari (DOCKER-USER, RUNBOOK 1.7): 8080'i (orchestrator) disariya kapatin. Panel http://IP:8081
         ile kullaniliyorsa 8081'i yalniz ofis agina acik birakin; TLS proxy kurulunca 8081'i de kapatin.
  [ ] 6. TLS reverse proxy (nginx/Caddy) -> https://... ; sonra deploy/.env: SESSION_COOKIE_SECURE=true ve
         PANEL_BASE_URL=https://... ; docker compose -f deploy/docker-compose.yml up -d app orchestrator
  [ ] 7. Yedekleri sunucu disina kopyalayin; ilk hafta bir kez restore testi (RUNBOOK 1.8, 6).
  [ ] 8. Bir hafta izleyin (gunluk ozet geliyor, Sistem sagligi yesil). Sunucu/imaj taramasi yazili onay
         olmadan ACILMAZ (RUNBOOK 1.9).
  Yeniden denetim: bash deploy/setup-server.sh --check
EOF
  if $NEW_KEYS; then printf '\n  %sYENI ANAHTAR URETILDI: madde 1 bugun yapilmali.%s\n' "$Y" "$N"; fi
}

main() {
  if [ -z "${COMPOSE_PROJECT_NAME:-}" ] && [ -f "$ENV_FILE" ] && [ -n "$(env_get COMPOSE_PROJECT_NAME)" ]; then
    PROJECT=$(env_get COMPOSE_PROJECT_NAME)
  fi
  printf '%sStackGuard kurulum betigi%s  (%s; repo: %s)\n' "$B" "$N" "$($CHECK_ONLY && echo denetim || echo kurulum)" "$ROOT"
  check_system
  check_docker
  check_network
  if ! $CHECK_ONLY && [ "$FAIL_N" -gt 0 ]; then
    report
    die "On kosullarda $FAIL_N hata var; hicbir sey degistirilmedi."
  fi
  setup_secrets
  setup_env
  if $CHECK_ONLY; then
    if $DOCKER_OK && $STACK_EXISTS; then
      verify_stack
      step "8/8 Admin ve yedek"
      ensure_admin
      setup_backup
    else
      info "Servisler henuz baslatilmamis (kurulum icin: bash deploy/setup-server.sh)."
    fi
    report
    [ "$FAIL_N" -eq 0 ]
    return
  fi
  if [ "$FAIL_N" -gt 0 ]; then
    report
    die "$FAIL_N hata var; derleme/baslatma yapilmadi."
  fi
  if ! ask_yn "Simdi imajlar derlenip servisler baslatilsin mi?" e; then
    info "Baslatma atlandi; hazir olunca betigi tekrar calistirin."
    report
    return 0
  fi
  start_stack
  verify_stack
  step "8/8 Admin ve yedek"
  ensure_admin
  setup_backup
  report
  [ "$FAIL_N" -eq 0 ]
}

main
