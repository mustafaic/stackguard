<#
 Günlük özeti .eml, .html ve .xlsx olarak alır. Mail göndermez.
 powershell -ExecutionPolicy Bypass -File tools\ozet_mail_al.ps1 [-Out "D:\çıktı klasörü"]
#>
param([string]$Out = '')
$ErrorActionPreference = 'Stop'
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch { }  # paths with Turkish letters print intact
$root = Split-Path -Parent $PSScriptRoot
$compose = Join-Path $root 'deploy\docker-compose.yml'
if (-not $Out) { $Out = Join-Path $root 'mailler' }

function Invoke-Compose { & docker compose -f $compose @args }
function File-Hash([string]$Path) {
    (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}
function Is-RegularFile($Item) {
    $Item -and -not $Item.PSIsContainer -and -not ($Item.Attributes -band [IO.FileAttributes]::ReparsePoint)
}

$outputName = '^(gunluk-ozet\.(eml|html)|stackguard-guvenlik-ozeti-[0-9]{4}-[0-9]{2}-[0-9]{2}\.xlsx)$'
$Out = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Out)
[IO.Directory]::CreateDirectory($Out) | Out-Null
$stage = Join-Path $Out '.stackguard-mail-work'
$manifest = Join-Path $Out '.stackguard-mail-files'
New-Item -ItemType Directory -Path $stage | Out-Null
$remote = ''
try {
    # The list is shared with the shell wrapper. Only matching files are ours.
    $record = Get-Item -LiteralPath $manifest -Force -ErrorAction SilentlyContinue
    if ($record) {
        if (-not (Is-RegularFile $record)) { throw "Çıktı kaydı okunamadı: $manifest" }
        foreach ($line in Get-Content -LiteralPath $manifest -Encoding ASCII) {
            $hash, $name = $line -split ' ', 2
            if ($name -cnotmatch $outputName) { throw "Geçersiz çıktı kaydı: $manifest" }
            $file = Get-Item -LiteralPath (Join-Path $Out $name) -Force -ErrorAction SilentlyContinue
            if ((Is-RegularFile $file) -and (File-Hash $file.FullName) -ceq $hash) {
                Remove-Item -LiteralPath $file.FullName -Force
            }
        }
        Remove-Item -LiteralPath $manifest -Force
    }
    foreach ($file in Get-ChildItem -LiteralPath $Out -Force) {
        if ($file.Name -match $outputName) {
            throw "Sahipliği doğrulanamayan çıktı var: $($file.FullName). Dosyayı taşıyın veya başka çıktı klasörü seçin."
        }
    }

    $theirs = @(Invoke-Compose exec -T orchestrator python tools/export_daily_digest.py --code-hash)
    if ($LASTEXITCODE -or -not $theirs) {
        throw "Konteynerdeki mail kodu doğrulanamadı. Orchestrator'ü kontrol edin ve güncel imajı oluşturun."
    }
    $directives = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'export_daily_digest.py') -Encoding UTF8
    $code = @($directives | Where-Object { $_ -cmatch '^# digest-source ' } |
        ForEach-Object { $_.Substring('# digest-source '.Length) })
    if (-not $code) { throw 'Bu klasördeki mail kodu okunamadı.' }
    $renderers = $directives | Where-Object { $_ -cmatch '^# digest-renderer ' } |
        ForEach-Object { $_.Substring('# digest-renderer '.Length) }
    $requirements = Get-Content -LiteralPath (Join-Path $root 'requirements.txt') -Encoding UTF8
    $latin = [Text.Encoding]::GetEncoding(28591)
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $ours = foreach ($name in $code) {
            $bytes = [IO.File]::ReadAllBytes((Join-Path $root $name))
            $bytes = $latin.GetBytes($latin.GetString($bytes).Replace("`r`n", "`n"))
            $hash = ([BitConverter]::ToString($sha.ComputeHash($bytes)) -replace '-', '').ToLowerInvariant()
            "$hash  $name"
        }
        $ours += foreach ($renderer in $renderers) {
            $name, $fallback = $renderer -split ' ', 2
            $pinPattern = '^\s*' + [regex]::Escape($name) + '\s*==\s*([^\s#;]+)\s*(?:#.*)?$'
            $pin = $requirements | Select-String -Pattern $pinPattern -CaseSensitive |
                ForEach-Object { $_.Matches[0].Groups[1].Value }
            if (-not $pin) { $pin = $fallback }
            if ($pin -isnot [string] -or -not $pin) { throw "Bileşen sürümü okunamadı: $name" }
            $bytes = [Text.Encoding]::ASCII.GetBytes($pin)
            $hash = ([BitConverter]::ToString($sha.ComputeHash($bytes)) -replace '-', '').ToLowerInvariant()
            "$hash  renderer/$name"
        }
    } finally {
        $sha.Dispose()
    }
    $diff = @(Compare-Object $ours $theirs -CaseSensitive)
    if ($diff.Count) {
        $files = $diff | ForEach-Object { ($_.InputObject -split '  ', 2)[-1] } | Sort-Object -Unique
        Write-Host "Farklı dosyalar: $($files -join ', ')"
        throw 'Konteynerdeki mail kodu bu klasördekiyle veya beklenen bileşen sürümleriyle aynı değil. Özeti almadan önce imajı yeniden oluşturun.'
    }

    $remotePath = Invoke-Compose exec -T orchestrator mktemp -d /tmp/stackguard-mail.XXXXXXXXXX
    if ($LASTEXITCODE -or $remotePath -isnot [string] -or $remotePath -cnotmatch '^/tmp/stackguard-mail\.[A-Za-z0-9]+$') {
        throw 'Konteynerde geçici klasör oluşturulamadı.'
    }
    $remote = $remotePath
    $names = @(Invoke-Compose exec -T orchestrator python tools/export_daily_digest.py --out $remote --artifact-names)
    if ($LASTEXITCODE) { throw 'Özet üretilemedi.' }
    if ($names.Count -lt 2 -or $names.Count -gt 3 -or
        $names[0] -cne 'gunluk-ozet.eml' -or $names[1] -cne 'gunluk-ozet.html') {
        throw 'Geçersiz çıktı listesi.'
    }
    if ($names.Count -eq 3 -and ($names[2] -cnotmatch $outputName -or -not $names[2].EndsWith('.xlsx'))) {
        throw 'Geçersiz Excel eki adı.'
    }
    Invoke-Compose cp "orchestrator:$remote/." $stage
    if ($LASTEXITCODE) { throw 'Çıktılar konteynerden kopyalanamadı.' }

    $recordLines = foreach ($name in $names) {
        $file = Get-Item -LiteralPath (Join-Path $stage $name) -Force -ErrorAction SilentlyContinue
        if (-not (Is-RegularFile $file) -or -not $file.Length) { throw "Eksik veya geçersiz çıktı: $name" }
        "$(File-Hash $file.FullName) $name"
    }
    $stagedManifest = Join-Path $stage 'files'
    Set-Content -LiteralPath $stagedManifest -Encoding ASCII -Value $recordLines
    # Record ownership first so a failed publish can be cleared on the next run.
    [IO.File]::Move($stagedManifest, $manifest)
    $published = @()
    try {
        foreach ($name in $names) {
            $destination = Join-Path $Out $name
            [IO.File]::Move((Join-Path $stage $name), $destination)
            $published += $destination
        }
    } catch {
        foreach ($file in $published) { Remove-Item -LiteralPath $file -Force }
        throw
    }
    Write-Host "Hazır: $Out"
    foreach ($file in $published) { Write-Host "  $file" }
} finally {
    if ($remote) { Invoke-Compose exec -T orchestrator rm -r $remote }
    Get-ChildItem -LiteralPath $stage -File -Force | Remove-Item -Force
    [IO.Directory]::Delete($stage)
}
