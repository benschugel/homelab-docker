# Creates a read-only Wazuh indexer user for the MCP server, so neither MCP container
# connects to the indexer as admin. Makes a role that can only read the alert and state
# indices, and an internal user that holds that role.
#
# Before running:
#   1. In .env set WAZUH_INDEXER_USER to the new account (for example mcp-indexer-ro) and
#      WAZUH_INDEXER_PASS to a new password of its own (letters, digits and . - _ only, so
#      Compose does not interpolate it).
#   2. Set WAZUH_INDEXER_ADMIN_PASSWORD in this shell (INDEXER_PASSWORD in ..\wazuh\.env).
# Run from C:\Users\schug\src\docker\wazuh-mcp while the Wazuh stack is up:  .\create-mcp-indexer-user.ps1
#
# Safe to re-run: the role and the user are replaced and the user's password is synced to .env.
# Run it again after anything that reloads the indexer security config from its files
# (securityadmin.sh, Wazuh's password-change procedure); that drops roles and users made
# through the API.
$ErrorActionPreference = "Stop"
$idx     = "https://localhost:9200"
$admin   = "admin"
$adminPw = $env:WAZUH_INDEXER_ADMIN_PASSWORD
if (-not $adminPw) { throw "Set WAZUH_INDEXER_ADMIN_PASSWORD in this shell before running (INDEXER_PASSWORD in ..\wazuh\.env)." }
$role    = "mcp_readonly"
$envFile = Join-Path $PSScriptRoot ".env"

function Get-EnvValue([string]$name) {
    $line = Get-Content $envFile | Where-Object { $_ -like "$name=*" } | Select-Object -First 1
    if ($line) { $line -replace "^$name=", "" } else { "" }
}
$newUser = Get-EnvValue "WAZUH_INDEXER_USER"
$newPw   = Get-EnvValue "WAZUH_INDEXER_PASS"
if (-not $newUser -or -not $newPw) { throw "WAZUH_INDEXER_USER and WAZUH_INDEXER_PASS must both be set in $envFile." }
if ($newUser -eq $admin) { throw "WAZUH_INDEXER_USER in .env is still '$admin'. Set it to the new read-only user (for example mcp-indexer-ro) with its own password first." }
if ($newPw -eq $adminPw) { throw "WAZUH_INDEXER_PASS in .env is the admin password. Give the read-only user its own password." }

# One indexer call. Returns the HTTP status and the response text. Request bodies go through a
# temp file so PowerShell 5.1 does not mangle the JSON quotes; both temp files are removed.
function Invoke-Idx([string]$method, [string]$path, [string]$user, [string]$pw, $body = $null) {
    $out = Join-Path $env:TEMP ("idx-out-" + [guid]::NewGuid().ToString("N") + ".json")
    $in  = $null
    $a   = @("-sk", "-u", "${user}:${pw}", "-X", $method, "$idx$path", "-o", $out, "-w", "%{http_code}")
    try {
        if ($null -ne $body) {
            $in = Join-Path $env:TEMP ("idx-in-" + [guid]::NewGuid().ToString("N") + ".json")
            $body | ConvertTo-Json -Depth 6 -Compress | Set-Content -Path $in -Encoding ASCII -NoNewline
            $a += @("-H", "Content-Type: application/json", "-d", "@$in")
        }
        $code = [string](curl.exe @a)
        $text = if (Test-Path $out) { [string](Get-Content $out -Raw) } else { "" }
        [pscustomobject]@{ Code = $code.Trim(); Text = $text }
    } finally {
        if ($in) { Remove-Item $in -ErrorAction SilentlyContinue }
        Remove-Item $out -ErrorAction SilentlyContinue
    }
}

# --- 1. Admin login check ---
$r = Invoke-Idx "GET" "/_plugins/_security/api/roles/$role" $admin $adminPw
if ($r.Code -notin @("200", "404")) { throw "Could not reach the indexer security API as $admin (HTTP $($r.Code)): $($r.Text)" }

# --- 2. Role: read-only on the alert and state indices ---
# The MCP server only calls _search and _field_caps on these patterns, plus _cluster/health.
# wazuh-states-* holds vulnerabilities, inventory, SCA and FIM state; without it those tools fail.
$r = Invoke-Idx "PUT" "/_plugins/_security/api/roles/$role" $admin $adminPw @{
    cluster_permissions = @("cluster_composite_ops_ro", "cluster:monitor/health")
    index_permissions   = @(@{ index_patterns = @("wazuh-alerts-*", "wazuh-states-*"); allowed_actions = @("read") })
}
if ($r.Code -notin @("200", "201")) { throw "Create role failed (HTTP $($r.Code)): $($r.Text)" }
Write-Host "Role $role in place (HTTP $($r.Code))"

# --- 3. User holding only that role; password synced to .env ---
$r = Invoke-Idx "PUT" "/_plugins/_security/api/internalusers/$newUser" $admin $adminPw @{
    password                  = $newPw
    opendistro_security_roles = @($role)
    backend_roles             = @()
    description               = "Read-only user for the Wazuh MCP server"
}
if ($r.Code -notin @("200", "201")) { throw "Create user failed (HTTP $($r.Code)): $($r.Text)" }
Write-Host "User $newUser in place (HTTP $($r.Code))"

# --- 4. Prove what the new user can and cannot do ---
$checks = @(
    @{ What = "read alerts";             Method = "GET";  Path = "/wazuh-alerts-*/_search?size=0";                Want = "200"; Must = $true;  Body = $null }
    @{ What = "read vulnerability state"; Method = "GET";  Path = "/wazuh-states-vulnerabilities-*/_search?size=0"; Want = "200"; Must = $false; Body = $null }
    @{ What = "cluster health";          Method = "GET";  Path = "/_cluster/health";                              Want = "200"; Must = $false; Body = $null }
    # Matches no documents, so it deletes nothing even if it were allowed.
    @{ What = "write to alerts denied";  Method = "POST"; Path = "/wazuh-alerts-*/_delete_by_query";               Want = "403"; Must = $true;  Body = @{ query = @{ match_none = @{} } } }
    @{ What = "security API denied";     Method = "GET";  Path = "/_plugins/_security/api/internalusers";          Want = "403"; Must = $true;  Body = $null }
)
$failed = @()
Write-Host "Checks as ${newUser}:"
foreach ($c in $checks) {
    $r  = Invoke-Idx $c.Method $c.Path $newUser $newPw $c.Body
    $ok = $r.Code -eq $c.Want
    if (-not $ok -and $c.Must) { $failed += "$($c.What): wanted HTTP $($c.Want), got $($r.Code)" }
    $result = if ($ok) { "ok" } elseif ($c.Must) { "FAILED" } else { "look at this" }
    Write-Host ("  {0,-26} wanted {1}  got {2}  {3}" -f $c.What, $c.Want, $r.Code, $result)
}
if ($failed) { throw "The read-only user does not behave as expected: $($failed -join '; ')" }
Write-Host "Done. Recreate the MCP containers so they pick up .env:  docker compose up -d --force-recreate"
