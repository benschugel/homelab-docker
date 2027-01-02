# Nightly Paperless-ngx export. Mirrors every document plus the database manifest into .\export
# (next to this script), then mirrors that folder to a second drive and an encrypted offsite copy
# in Google Drive (see the offsite section at the bottom).
#
# Sensitive manifest fields (such as a mail account password) are encrypted with a passphrase that is
# stored DPAPI-protected in export-passphrase.dpapi.xml next to this script. Create it once with:
#   Read-Host -AsSecureString 'Export passphrase' | Export-Clixml .\export-passphrase.dpapi.xml
# DPAPI ties the file to the Windows account that created it, so schedule this script as that account.
#
# Restore with: docker compose exec -T webserver document_importer ../export --passphrase <passphrase>
#
# All paths are relative to this script's folder, so the stack can live anywhere.

$stack  = $PSScriptRoot
$log    = Join-Path $stack 'backup.log'
$oldLog = Join-Path $stack 'backup.old.log'
$ppFile = Join-Path $stack 'export-passphrase.dpapi.xml'
$src    = Join-Path $stack 'export'
$dst    = 'D:\paperless backups\export'   # second-drive mirror
$docker = 'C:\Program Files\Docker\Docker\resources\bin\docker.exe'

function Stamp { Get-Date -Format 'yyyy-MM-dd HH:mm:ss' }

if ((Test-Path $log) -and ((Get-Item $log).Length -gt 2MB)) { Move-Item $log $oldLog -Force }
Add-Content $log "[$(Stamp)] export starting"

if (-not (Test-Path $ppFile)) { Add-Content $log "[$(Stamp)] ABORTED: passphrase file missing, nothing exported"; exit 1 }
$sec  = Import-Clixml $ppFile
$bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
$pp   = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
[Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)

# The export normally takes under a minute. It runs as a job with a timeout because on 2026-12-06 it hung
# silently until Task Scheduler killed the whole task, leaving no trace in this log.
$exportTimeoutMin = 30
$compose = @('compose', '-f', (Join-Path $stack 'docker-compose.yml'), '--project-directory', $stack)
$job = Start-Job -ArgumentList $docker, $compose, $pp -ScriptBlock {
    param($docker, $compose, $pp)
    & $docker @compose exec -T webserver document_exporter ../export -d --no-progress-bar --passphrase $pp 2>&1 | ForEach-Object { "$_" }
    "EXITCODE=$LASTEXITCODE"
}
if (Wait-Job $job -Timeout ($exportTimeoutMin * 60)) {
    $out = @(Receive-Job $job); Remove-Job $job
    $last = $out | Select-Object -Last 1
    $exportCode = if ($last -match '^EXITCODE=(-?\d+)$') { [int]$Matches[1] } else { 99 }
    $out | Where-Object { $_ -notmatch '^EXITCODE=' } | Out-File -Append -Encoding utf8 $log
    Add-Content $log "[$(Stamp)] export finished, exit code $exportCode"
} else {
    Stop-Job $job; Remove-Job $job -Force
    # Stop the orphaned docker client (matched by command line, never logged: it holds the passphrase)
    # and the exporter inside the container (the image has no pkill, hence python).
    Get-CimInstance Win32_Process -Filter "Name='docker.exe'" | Where-Object { $_.CommandLine -like '*document_exporter*' } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    $py = @'
import os, signal
me, n = os.getpid(), 0
for p in filter(str.isdigit, os.listdir('/proc')):
    try:
        if int(p) != me and b'document_exporter' in open('/proc/%s/cmdline' % p, 'rb').read():
            os.kill(int(p), signal.SIGTERM); n += 1
    except OSError:
        pass
print('stopped %d exporter process(es) in the container' % n)
'@
    $killed = (& $docker @compose exec -T webserver python3 -c $py 2>&1) | Select-Object -Last 1
    Add-Content $log "[$(Stamp)] export TIMED OUT after $exportTimeoutMin min ($killed); copies skipped, previous ones kept"
    exit 5
}
if ($exportCode -ne 0) { Add-Content $log "[$(Stamp)] copy to D skipped because the export failed (previous copy kept)"; exit $exportCode }

$exitCode = 0
if (-not (Test-Path (Split-Path $dst -Qualifier))) {
    Add-Content $log "[$(Stamp)] copy skipped: $(Split-Path $dst -Qualifier) not available"; $exitCode = 2
} else {
    New-Item -ItemType Directory -Force -Path $dst | Out-Null
    & robocopy $src $dst /MIR /R:2 /W:5 /NP /NFL /NDL /NJH /NJS | Out-Null
    $rc = $LASTEXITCODE
    $count = (Get-ChildItem $dst -Recurse -File | Measure-Object).Count
    if ($rc -lt 8) { Add-Content $log "[$(Stamp)] copy to $dst ok (robocopy code $rc, $count files)" } else { Add-Content $log "[$(Stamp)] copy to $dst FAILED (robocopy code $rc)"; $exitCode = $rc }
}

# --- Offsite: rclone crypt into a local staging folder, then rclone uploads it through the Drive API. ---
# Not via the Google Drive for desktop G: mount: rclone's read-back hashes never match there, and it
# rejects names over 255 bytes, which the encrypted names of long document titles exceed.
# Remote 'gdrive' is in %APPDATA%\rclone\rclone.conf (scope drive.file: only sees files rclone created).
# Re-authorize if it ever expires: rclone config reconnect gdrive:
# Keys: rclone-crypt.dpapi.xml next to this script (DPAPI, same account), copy in 1Password
# ("Paperless offsite backup encryption (rclone crypt)", which also has restore steps).
# current\ mirrors .\export. Files changed or deleted since the last run move to archive\<yyyy-MM-dd>\,
# and archive folders older than $keepDays are purged.
$cryptFile = Join-Path $stack 'rclone-crypt.dpapi.xml'
$staging   = 'D:\paperless backups\offsite-crypt'
$cloud     = 'gdrive:paperless-hx-101-offsite'
$keepDays  = 90
$rclone    = Get-ChildItem "$env:LOCALAPPDATA\Microsoft\WinGet\Packages\Rclone.Rclone_*\*\rclone.exe" -ErrorAction SilentlyContinue |
             Sort-Object LastWriteTime | Select-Object -Last 1 -ExpandProperty FullName
if (-not $rclone)                                    { Add-Content $log "[$(Stamp)] offsite skipped: rclone.exe not found"; exit 3 }
if (-not (Test-Path $cryptFile))                     { Add-Content $log "[$(Stamp)] offsite skipped: rclone-crypt.dpapi.xml missing"; exit 3 }
if (-not (Test-Path (Split-Path $staging -Qualifier))) { Add-Content $log "[$(Stamp)] offsite skipped: staging drive $(Split-Path $staging -Qualifier) not available"; exit 3 }
function Unprotect([securestring]$s) {
    $b = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($s)
    try { [Runtime.InteropServices.Marshal]::PtrToStringBSTR($b) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b) }
}
$keys = Import-Clixml $cryptFile
$env:RCLONE_CRYPT_REMOTE    = $staging
# The key goes to 'rclone obscure' as an argument, not through a pipe: Windows PowerShell 5.1 can prepend
# an invisible BOM when piping to a native exe (depending on the console code page), which silently
# encrypted runs with "BOM+key". An argument is exactly what a manual restore uses (rclone obscure KEY).
# stderr is dropped and only the last stdout line kept, then the value must reveal back to the key.
function Set-CryptKey([string]$name, [securestring]$secret) {
    $plain = Unprotect $secret
    for ($i = 1; $i -le 3; $i++) {
        $o = (& $rclone obscure -- $plain 2>$null) | Select-Object -Last 1
        if ($o -and ((& $rclone reveal -- $o 2>$null) | Select-Object -Last 1) -ceq $plain) { Set-Item "Env:$name" $o; return $true }
    }
    return $false
}
if (-not ((Set-CryptKey 'RCLONE_CRYPT_PASSWORD' $keys.Password) -and (Set-CryptKey 'RCLONE_CRYPT_PASSWORD2' $keys.Salt))) {
    Remove-Item Env:RCLONE_CRYPT_* -ErrorAction SilentlyContinue
    Add-Content $log "[$(Stamp)] offsite ABORTED: crypt key did not round-trip through rclone obscure"; exit 4
}
$env:RCLONE_CRYPT_FILENAME_ENCODING = 'base32768'   # base32 names of long document titles exceed 255 chars
try {
    Add-Content $log "[$(Stamp)] offsite sync starting"
    & $rclone sync $src ':crypt:current' --backup-dir ":crypt:archive/$(Get-Date -Format 'yyyy-MM-dd')" --log-file $log --log-level NOTICE
    $rc = $LASTEXITCODE
    if ($rc -eq 0) {
        $cutoff = (Get-Date).AddDays(-$keepDays)
        foreach ($d in (& $rclone lsf ':crypt:archive' --dirs-only 2>$null)) {
            $name = $d.TrimEnd('/'); $when = [datetime]::MinValue
            if ([datetime]::TryParseExact($name, 'yyyy-MM-dd', $null, 'None', [ref]$when) -and $when -lt $cutoff) {
                & $rclone purge ":crypt:archive/$name" --log-file $log --log-level NOTICE
                Add-Content $log "[$(Stamp)] offsite archive $name purged (older than $keepDays days)"
            }
        }
        Add-Content $log "[$(Stamp)] offsite encrypt to $staging ok"
        & $rclone sync $staging $cloud --log-file $log --log-level NOTICE
        $rc = $LASTEXITCODE
        if ($rc -eq 0) { Add-Content $log "[$(Stamp)] offsite upload to $cloud ok" }
        else { Add-Content $log "[$(Stamp)] offsite upload to $cloud FAILED (rclone code $rc)"; $exitCode = 20 + $rc }
    } else {
        Add-Content $log "[$(Stamp)] offsite encrypt to $staging FAILED (rclone code $rc)"; $exitCode = 10 + $rc
    }
} finally {
    Remove-Item Env:RCLONE_CRYPT_REMOTE, Env:RCLONE_CRYPT_PASSWORD, Env:RCLONE_CRYPT_PASSWORD2, Env:RCLONE_CRYPT_FILENAME_ENCODING -ErrorAction SilentlyContinue
}
exit $exitCode
