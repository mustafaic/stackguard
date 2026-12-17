#!/bin/sh
# Günlük özeti .eml, .html ve .xlsx olarak alır. Mail göndermez.
# Kullanım: sh tools/ozet_mail_al.sh [çıktı-klasörü]
set -eu

posix_path() { if command -v cygpath >/dev/null 2>&1; then cygpath -au "$1"; else printf '%s\n' "$1"; fi; }
root="$(cd -- "$(dirname -- "$(posix_path "$0")")/.." && pwd -P)"
out="${1:-$root/mailler}"
out="$(posix_path "$out")"
compose="$root/deploy/docker-compose.yml"
# Git Bash must pass container paths untouched and Docker needs native host paths.
export MSYS2_ARG_CONV_EXCL='orchestrator:;/tmp/'
native_path() { if command -v cygpath >/dev/null 2>&1; then cygpath -aw "$1"; else printf '%s\n' "$1"; fi; }
compose="$(native_path "$compose")"
dc() { docker compose -f "$compose" "$@"; }
fail() { printf 'HATA: %s\n' "$1" >&2; exit 1; }
sha() { if command -v sha256sum >/dev/null 2>&1; then sha256sum; else shasum -a 256; fi; }
file_hash() { sum="$(sha < "$1")" || return; printf '%s\n' "${sum%% *}"; }
output_name() {
    case "$1" in
        gunluk-ozet.eml|gunluk-ozet.html|stackguard-guvenlik-ozeti-[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9].xlsx) return 0 ;;
        *) return 1 ;;
    esac
}

if [ ! -d "$out" ]; then
    if [ -d "$(dirname -- "$out")" ]; then mkdir -- "$out"; else mkdir -p -- "$out"; fi
fi
out="$(cd -- "$out" && pwd -P)"
stage="$out/.stackguard-mail-work"
manifest="$out/.stackguard-mail-files"
mkdir -- "$stage" || fail "Çalışma klasörü oluşturulamadı: $stage"
remote=
cleanup() {
    if [ -n "$remote" ]; then
        dc exec -T orchestrator rm -r "$remote" >&2 || :
    fi
    find "$stage" -maxdepth 1 -type f -exec rm -f -- {} +
    rmdir -- "$stage"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

# The list is shared with the PowerShell wrapper. Only matching files are ours.
if [ -e "$manifest" ] || [ -L "$manifest" ]; then
    [ -f "$manifest" ] && [ ! -L "$manifest" ] || fail "Çıktı kaydı okunamadı: $manifest"
    while read -r hash name; do
        name="$(printf '%s' "$name" | tr -d '\r')"
        output_name "$name" || fail "Geçersiz çıktı kaydı: $manifest"
        file="$out/$name"
        if [ -f "$file" ] && [ ! -L "$file" ] && [ "$(file_hash "$file")" = "$hash" ]; then
            rm -- "$file"
        fi
    done < "$manifest"
    rm -- "$manifest"
fi
for file in "$out/gunluk-ozet.eml" "$out/gunluk-ozet.html" "$out"/stackguard-guvenlik-ozeti-*.xlsx; do
    if output_name "${file##*/}" && { [ -e "$file" ] || [ -L "$file" ]; }; then
        fail "Sahipliği doğrulanamayan çıktı var: $file. Dosyayı taşıyın veya başka çıktı klasörü seçin."
    fi
done

theirs="$(dc exec -T orchestrator python tools/export_daily_digest.py --code-hash)" ||
    fail "Konteynerdeki mail kodu doğrulanamadı. Orchestrator'ü kontrol edin ve güncel imajı oluşturun."
[ -n "$theirs" ] || fail "Konteynerdeki mail kodu okunamadı. Güncel imajı oluşturun."
command -v perl >/dev/null 2>&1 || fail "Kod karşılaştırması için Perl gerekli."
ours="$(
    cd -- "$root"
    source_list="$(sed -n 's/^# digest-source //p' tools/export_daily_digest.py | tr -d '\r')"
    [ -n "$source_list" ] || exit 1
    for file in $source_list; do
        # Remove CR only at a CRLF boundary. Preserve every other byte.
        perl -pe 'BEGIN { binmode STDIN; binmode STDOUT } s/\r\n/\n/g' < "$file" > "$stage/code" || exit 1
        sum="$(file_hash "$stage/code")" || exit 1
        printf '%s  %s\n' "$sum" "$file"
    done
    sed -n 's/^# digest-renderer //p' tools/export_daily_digest.py | tr -d '\r' |
    while read -r name fallback; do
        pin="$(perl -ne 'BEGIN { $name = shift @ARGV } print "$1\n" if /^\s*\Q$name\E\s*==\s*([^\s#;]+)\s*(?:#.*)?$/' "$name" requirements.txt)" ||
            exit 1
        pin="${pin:-$fallback}"
        [ -n "$pin" ] || exit 1
        sum="$(printf '%s' "$pin" | sha)" || exit 1
        printf '%s  renderer/%s\n' "${sum%% *}" "$name"
    done
)" || fail "Bu klasördeki mail kodu okunamadı."
theirs="$(printf '%s\n' "$theirs" | tr -d '\r' | LC_ALL=C sort)"
ours="$(printf '%s\n' "$ours" | LC_ALL=C sort)"
if [ "$ours" != "$theirs" ]; then
    printf 'Farklı dosyalar:\n' >&2
    printf '%s\n' "$ours" "$theirs" | LC_ALL=C sort | uniq -u | cut -c 67- | LC_ALL=C sort -u >&2
    fail "Konteynerdeki mail kodu bu klasördekiyle veya beklenen bileşen sürümleriyle aynı değil. Özeti almadan önce imajı yeniden oluşturun."
fi

remote_path="$(dc exec -T orchestrator mktemp -d /tmp/stackguard-mail.XXXXXXXXXX)" ||
    fail "Konteynerde geçici klasör oluşturulamadı."
remote_path="$(printf '%s' "$remote_path" | tr -d '\r')"
case "$remote_path" in
    /tmp/stackguard-mail.*)
        case "${remote_path#/tmp/stackguard-mail.}" in ''|*[!a-zA-Z0-9]*) fail "Geçersiz geçici klasör." ;; esac ;;
    *) fail "Geçersiz geçici klasör." ;;
esac
remote="$remote_path"
names="$(dc exec -T orchestrator python tools/export_daily_digest.py --out "$remote" --artifact-names)" ||
    fail "Özet üretilemedi."
names="$(printf '%s' "$names" | tr -d '\r')"
set -f
set -- $names
set +f
[ "$#" -eq 2 ] || [ "$#" -eq 3 ] || fail "Geçersiz çıktı listesi."
[ "$1" = gunluk-ozet.eml ] && [ "$2" = gunluk-ozet.html ] || fail "Geçersiz çıktı listesi."
if [ "$#" -eq 3 ]; then
    output_name "$3" && [ "${3%.xlsx}" != "$3" ] || fail "Geçersiz Excel eki adı."
fi
dc cp "orchestrator:$remote/." "$(native_path "$stage")" || fail "Çıktılar konteynerden kopyalanamadı."

for name do
    file="$stage/$name"
    [ -s "$file" ] && [ -f "$file" ] && [ ! -L "$file" ] ||
        fail "Eksik veya geçersiz çıktı: $name"
    hash="$(file_hash "$file")"
    printf '%s %s\n' "$hash" "$name" >> "$stage/files"
done
# Record ownership first so a failed publish can be cleared on the next run.
mv -n -- "$stage/files" "$manifest"
[ ! -e "$stage/files" ] || fail "Çıktı kaydı zaten var: $manifest"
published=
for name do
    file="$stage/$name"
    if ! mv -n -- "$file" "$out/$name" || [ -e "$file" ]; then
        for previous in $published; do rm -- "$out/$previous"; done
        fail "Çıktı kaydedilemedi: $out/$name"
    fi
    published="$published $name"
done
printf 'Hazır: %s\n' "$(native_path "$out")"
for name in $published; do printf '  %s\n' "$(native_path "$out/$name")"; done
