<#PSScriptInfo
.VERSION 1.0.0
.GUID 53f78fd2-ec76-421f-b6f0-30ec44939adc
.AUTHOR git-mng
.COPYRIGHT (c) Hicham_maaroufi. MIT License.
.TAGS ActiveDirectory AD Groups Nesting Security Audit Report
.LICENSEURI https://github.com/git-mng/ad-nesting-map/blob/main/LICENSE
.PROJECTURI https://github.com/git-mng/ad-nesting-map
.RELEASENOTES First release / Prima versione.
#>
<#
.SYNOPSIS
    IT: Esporta gruppi AD e annidamenti in un unico report HTML navigabile (offline).
    EN: Exports AD groups and nesting to a single, browsable, offline HTML report.

.DESCRIPTION
    IT: All'avvio chiede lingua, dominio e OU (se non passati come parametri).
        Legge gruppi e membri, unisce gli attributi member e memberOf, riconosce
        i gruppi amministrativi di sistema dal SID e genera una pagina HTML con
        ricerca, albero, "dove è annidato", mappa, account privilegiati, problemi
        ed esportazione CSV.
    EN: At start-up it asks for language, domain and OU (unless passed as parameters).
        It reads groups and members, merges member and memberOf, detects built-in
        administrative groups by SID and generates an HTML page with search, tree,
        "where it is nested", map, privileged accounts, issues and CSV export.

.PARAMETER Language
    it | en. Se omesso viene chiesto. / Asked if omitted.
.PARAMETER Domain
    Nome DNS del dominio (es. contoso.local). Se omesso viene chiesto.
    Domain DNS name (e.g. contoso.local). Asked if omitted.
.PARAMETER SearchBase
    OU da cui leggere i gruppi. Vuoto = tutto il dominio.
    OU to read groups from. Empty = whole domain.
.PARAMETER Group
    Analizza un solo gruppo (nome, sAMAccountName o DN): solo i gruppi sopra e i membri sotto.
    Analyze a single group (name, sAMAccountName or DN): only the groups above and members below.
.PARAMETER Credential
    Credenziali alternative (es. per un altro dominio). / Alternate credentials.
.PARAMETER NoMembers
    Solo gruppi, senza utenti/computer. / Groups only, no users/computers.
.PARAMETER OutFile
    Cartella o file HTML in cui salvare il report. Se omesso viene chiesto
    (default: AD-Nesting_<dominio>_<data-ora>.html nella cartella corrente).
    Folder or HTML file for the report. Asked if omitted
    (default: AD-Nesting_<domain>_<date-time>.html in the current folder).

.EXAMPLE
    .\Export-ADNesting.ps1
.EXAMPLE
    .\Export-ADNesting.ps1 -Language en -Domain contoso.local -SearchBase "OU=Groups,DC=contoso,DC=local"
.EXAMPLE
    .\Export-ADNesting.ps1 -Language it -Domain contoso.local -Group "GG_IT_Helpdesk"
#>
[CmdletBinding()]
param(
    [ValidateSet('it', 'en')][string]$Language,
    [string]$Domain,
    [string]$SearchBase,
    [string]$Group,
    [pscredential]$Credential,
    [switch]$NoMembers,
    [string]$OutFile
)

$ErrorActionPreference = 'Stop'

# --- lingua / language ---------------------------------------------------------
if (-not $Language) {
    Write-Host ''
    Write-Host 'Lingua / Language:   1 = Italiano   2 = English'
    do { $r = (Read-Host 'Scelta / Choice [1]').Trim() } until ($r -in '', '1', '2')
    $Language = if ($r -eq '2') { 'en' } else { 'it' }
}
$Txt = @{
    it = @{
        askDomain = 'Dominio da analizzare [{0}]'; askDomainNoDef = 'Dominio da analizzare (es. contoso.local)'
        askOU = 'OU da analizzare (Invio = tutto il dominio)'; noDomain = 'Nessun dominio indicato.'
        domainErr = 'Dominio non raggiungibile: {0}' ; ouErr = 'OU non trovata: {0}'
        connected = 'Dominio: {0}   DC: {1}'; readGroups = 'Lettura gruppi...'; nGroups = '  {0} gruppi'
        readPriv = 'Ricerca gruppi amministrativi (per SID)...'; nPriv = '  {0} gruppi amministrativi'
        readMembers = 'Lettura membri (utenti/computer/contatti)...'; nObjects = '  {0} oggetti'
        building = 'Costruzione relazioni...'; nRel = '  {0} relazioni'; done = 'Creato: {0}'
        wholeDomain = 'intero dominio'
        askOut = 'Dove salvare il report? Cartella o file (Invio = {0})'; askOpen = 'Aprire il report adesso? (S/n)'
        outErr = 'Impossibile creare la cartella: {0}'
        askMode = 'Cosa analizzare?   1 = tutto il dominio o una OU   2 = un solo gruppo'; choice = 'Scelta [1]'
        askGroup = 'Gruppo da analizzare (nome, sAMAccountName o DN)'; groupErr = 'Gruppo non trovato: {0}'
        groupMany = 'Ci sono più gruppi con questo nome, indica il sAMAccountName o il DN: {0}'; groupFound = 'Gruppo: {0}'
        readChain = 'Lettura del gruppo, dei gruppi sopra e dei membri annidati...'
        nChain = '  {0} gruppi sopra, {1} gruppi sotto, {2} utenti/computer/contatti'
    }
    en = @{
        askDomain = 'Domain to analyze [{0}]'; askDomainNoDef = 'Domain to analyze (e.g. contoso.local)'
        askOU = 'OU to analyze (Enter = whole domain)'; noDomain = 'No domain specified.'
        domainErr = 'Domain not reachable: {0}'; ouErr = 'OU not found: {0}'
        connected = 'Domain: {0}   DC: {1}'; readGroups = 'Reading groups...'; nGroups = '  {0} groups'
        readPriv = 'Looking for administrative groups (by SID)...'; nPriv = '  {0} administrative groups'
        readMembers = 'Reading members (users/computers/contacts)...'; nObjects = '  {0} objects'
        building = 'Building relationships...'; nRel = '  {0} relationships'; done = 'Created: {0}'
        wholeDomain = 'whole domain'
        askOut = 'Where to save the report? Folder or file (Enter = {0})'; askOpen = 'Open the report now? (Y/n)'
        outErr = 'Cannot create the folder: {0}'
        askMode = 'What to analyze?   1 = whole domain or an OU   2 = a single group'; choice = 'Choice [1]'
        askGroup = 'Group to analyze (name, sAMAccountName or DN)'; groupErr = 'Group not found: {0}'
        groupMany = 'More than one group has this name, enter the sAMAccountName or DN: {0}'; groupFound = 'Group: {0}'
        readChain = 'Reading the group, the groups above and the nested members...'
        nChain = '  {0} groups above, {1} groups below, {2} users/computers/contacts'
    }
}[$Language]

Import-Module ActiveDirectory

# --- dominio e OU / domain and OU ---------------------------------------------------
$interactive = -not $PSBoundParameters.ContainsKey('Domain')
if (-not $Domain) {
    $def = $null
    try { $def = (Get-ADDomain).DNSRoot } catch { $def = $env:USERDNSDOMAIN }
    $prompt = if ($def) { $Txt.askDomain -f $def } else { $Txt.askDomainNoDef }
    $r = (Read-Host $prompt).Trim()
    $Domain = if ($r) { $r } else { $def }
    if (-not $Domain) { throw $Txt.noDomain }
}
$common = @{ Server = $Domain }
if ($Credential) { $common.Credential = $Credential }
try { $dom = Get-ADDomain @common } catch { throw ($Txt.domainErr -f "$Domain - $($_.Exception.Message)") }
$dc = $Domain
try { $dc = (Get-ADDomainController -DomainName $dom.DNSRoot -Discover).HostName } catch { }
Write-Host ($Txt.connected -f $dom.DNSRoot, "$dc")

$gProps = 'member', 'memberOf', 'description', 'adminCount'
function Resolve-Group([string]$name) {
    try { return (Get-ADGroup -Identity $name -Properties $gProps @common) } catch { }
    $f = @(Get-ADGroup -Filter ("Name -eq '{0}'" -f ($name -replace "'", "''")) -Properties $gProps @common)
    if ($f.Count -eq 1) { return $f[0] }
    if ($f.Count -gt 1) { throw ($Txt.groupMany -f (($f | ForEach-Object { $_.DistinguishedName }) -join ' ; ')) }
    throw ($Txt.groupErr -f $name)
}
function ConvertTo-LdapValue([string]$v) {
    return $v.Replace('\', '\5c').Replace('*', '\2a').Replace('(', '\28').Replace(')', '\29').Replace([string][char]0, '\00')
}

# --- modalità: dominio/OU oppure un solo gruppo / mode: domain/OU or single group -----
$groupMode = [bool]$Group
if ($interactive -and -not $Group -and -not $PSBoundParameters.ContainsKey('SearchBase')) {
    Write-Host $Txt.askMode
    do { $r = (Read-Host $Txt.choice).Trim() } until ($r -in '', '1', '2')
    if ($r -eq '2') {
        $groupMode = $true
        do { $Group = (Read-Host $Txt.askGroup).Trim() } until ($Group)
    } else {
        $SearchBase = (Read-Host $Txt.askOU).Trim()
    }
}
$target = $null
if ($groupMode) {
    $SearchBase = $null
    do {
        try { $target = Resolve-Group $Group }
        catch {
            if (-not $interactive) { throw }
            Write-Host $_.Exception.Message -ForegroundColor Yellow
            do { $Group = (Read-Host $Txt.askGroup).Trim() } until ($Group)
        }
    } until ($target)
    Write-Host ($Txt.groupFound -f $target.DistinguishedName)
}
if ($SearchBase) {
    try { [void](Get-ADObject -Identity $SearchBase @common) } catch { throw ($Txt.ouErr -f $SearchBase) }
}

# --- file di output / output file ----------------------------------------------------
$stamp = Get-Date -Format 'yyyyMMdd-HHmm'
$defName = if ($groupMode) { 'AD-Nesting_{0}_{1}_{2}.html' -f $dom.DNSRoot, ($target.Name -replace '[\\/:*?"<>|\s]+', '_'), $stamp }
           else { 'AD-Nesting_{0}_{1}.html' -f $dom.DNSRoot, $stamp }
$defPath = Join-Path (Get-Location).ProviderPath $defName
if (-not $OutFile) {
    if ($interactive) {
        $r = (Read-Host ($Txt.askOut -f $defPath)).Trim().Trim('"')
        $OutFile = if ($r) { $r } else { $defPath }
    } else { $OutFile = $defPath }
}
$path = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutFile)
# cartella esistente, finale \ o / oppure nessuna estensione = cartella / folder
if ((Test-Path -LiteralPath $path -PathType Container) -or ($OutFile -match '[\\/]$') -or -not [System.IO.Path]::GetExtension($path)) {
    $path = Join-Path $path $defName
}
if ([System.IO.Path]::GetExtension($path) -notin '.html', '.htm') { $path += '.html' }
$outDir = Split-Path -Parent $path
if (-not (Test-Path -LiteralPath $outDir)) {
    try { [void](New-Item -ItemType Directory -Path $outDir -Force) } catch { throw ($Txt.outErr -f $outDir) }
}

# --- strutture dati / data structures ----------------------------------------------
$idx      = @{}
$nodes    = New-Object 'System.Collections.Generic.List[object]'
$edgeSet  = New-Object 'System.Collections.Generic.HashSet[string]'
$edgeList = New-Object 'System.Collections.Generic.List[int]'
$have     = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
$descSet  = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
$groups   = New-Object 'System.Collections.Generic.List[object]'
$members  = @()
$mProps   = 'memberOf', 'sAMAccountName', 'userAccountControl', 'displayName', 'adminCount'

function Get-CN([string]$dn) {
    if ($dn -match '^CN=((?:\\.|[^,\\])+)') { return ($Matches[1] -replace '\\(.)', '$1') }
    return $dn
}
function Add-Node([string]$dn, $props) {
    if ($idx.ContainsKey($dn)) { return $idx[$dn] }
    $id = $nodes.Count
    $idx[$dn] = $id
    $props['dn'] = $dn
    $nodes.Add($props)
    return $id
}
function Add-Edge([int]$parent, [int]$child) {
    if ($edgeSet.Add("$parent|$child")) { $edgeList.Add($parent); $edgeList.Add($child) }
}

# --- gruppi amministrativi: SID noti / administrative groups: well-known SIDs ----------
$ds = $dom.DomainSID.Value
$privSidSet = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
foreach ($sid in @("$ds-512", "$ds-518", "$ds-519", "$ds-520", "$ds-526", "$ds-527",
        'S-1-5-32-544', 'S-1-5-32-548', 'S-1-5-32-549', 'S-1-5-32-550', 'S-1-5-32-551')) { [void]$privSidSet.Add($sid) }
function Test-Priv($g) { return ($privSidSet.Contains("$($g.SID.Value)") -or $g.Name -eq 'DnsAdmins') }
function Add-Group($g) { if ($g -and $have.Add($g.DistinguishedName)) { $groups.Add($g) } }

if ($groupMode) {
    # --- un solo gruppo: catena sopra e sotto (LDAP_MATCHING_RULE_IN_CHAIN) -------------
    Write-Host $Txt.readChain
    $esc = ConvertTo-LdapValue $target.DistinguishedName
    $up    = @(Get-ADGroup  -LDAPFilter "(member:1.2.840.113556.1.4.1941:=$esc)"   -Properties $gProps @common)
    $downG = @(Get-ADGroup  -LDAPFilter "(memberOf:1.2.840.113556.1.4.1941:=$esc)" -Properties $gProps @common)
    Add-Group $target
    foreach ($g in $up)    { Add-Group $g }
    foreach ($g in $downG) { Add-Group $g }
    [void]$descSet.Add($target.DistinguishedName)
    foreach ($g in $downG) { [void]$descSet.Add($g.DistinguishedName) }
    if (-not $NoMembers) {
        $members = @(Get-ADObject -LDAPFilter "(&(memberOf:1.2.840.113556.1.4.1941:=$esc)(!(objectClass=group)))" -Properties $mProps @common)
    }
    Write-Host ($Txt.nChain -f $up.Count, $downG.Count, $members.Count)
}
else {
    # --- 1. gruppi / groups -------------------------------------------------------------
    $gParams = @{ Filter = '*'; Properties = $gProps } + $common
    if ($SearchBase) { $gParams.SearchBase = $SearchBase }
    Write-Host $Txt.readGroups
    foreach ($g in @(Get-ADGroup @gParams)) { Add-Group $g }
    Write-Host ($Txt.nGroups -f $groups.Count)

    # --- 2. gruppi amministrativi sempre inclusi / admin groups always included -----------
    Write-Host $Txt.readPriv
    foreach ($sid in $privSidSet) { try { Add-Group (Get-ADGroup -Identity $sid -Properties $gProps @common) } catch { } }
    try { foreach ($g in @(Get-ADGroup -Filter "Name -eq 'DnsAdmins'" -Properties $gProps @common)) { Add-Group $g } } catch { }
    Write-Host ($Txt.nPriv -f @($groups | Where-Object { Test-Priv $_ }).Count)

    # --- 3. membri non-gruppo / non-group members ---------------------------------------
    if (-not $NoMembers) {
        Write-Host $Txt.readMembers
        $members = @(Get-ADObject -LDAPFilter '(&(memberOf=*)(!(objectClass=group)))' -Properties $mProps @common)
        Write-Host ($Txt.nObjects -f $members.Count)
    }
}

# --- nodi / nodes ---------------------------------------------------------------------
foreach ($g in $groups) {
    $p = [ordered]@{ n = $g.Name; t = 'g'; a = $g.SamAccountName; s = "$($g.GroupScope)"; c = "$($g.GroupCategory)" }
    if ($g.Description) { $p['d'] = [string]$g.Description }
    if (Test-Priv $g) { $p['pv'] = 1 }
    if ($g.adminCount -eq 1) { $p['ac'] = 1 }
    [void](Add-Node $g.DistinguishedName $p)
}
foreach ($o in $members) {
    $t = switch ($o.ObjectClass) { 'user' { 'u' } 'inetOrgPerson' { 'u' } 'computer' { 'c' } 'contact' { 'k' } default { 'x' } }
    $p = [ordered]@{ n = $o.Name; t = $t }
    if ($o.sAMAccountName) { $p['a'] = [string]$o.sAMAccountName }
    if ($o.displayName -and $o.displayName -ne $o.Name) { $p['d'] = [string]$o.displayName }
    if ($o.userAccountControl -and ($o.userAccountControl -band 2)) { $p['x'] = 1 }
    if ($o.adminCount -eq 1) { $p['ac'] = 1 }
    [void](Add-Node $o.DistinguishedName $p)
}

# --- 4. relazioni (member + memberOf) / relationships --------------------------------
Write-Host $Txt.building
foreach ($g in $groups) {
    $gid = $idx[$g.DistinguishedName]
    foreach ($memberDN in $g.member) {
        if ($idx.ContainsKey($memberDN)) { Add-Edge $gid $idx[$memberDN] }
        elseif (-not $NoMembers -and (-not $groupMode -or $descSet.Contains($g.DistinguishedName))) {
            Add-Edge $gid (Add-Node $memberDN ([ordered]@{ n = (Get-CN $memberDN); t = 'x' }))
        }
    }
    foreach ($par in $g.memberOf) { if ($idx.ContainsKey($par)) { Add-Edge $idx[$par] $gid } }
}
foreach ($o in $members) {
    $oid = $idx[$o.DistinguishedName]
    foreach ($par in $o.memberOf) { if ($idx.ContainsKey($par)) { Add-Edge $idx[$par] $oid } }
}
Write-Host ($Txt.nRel -f ($edgeList.Count / 2))

# --- 5. HTML ------------------------------------------------------------------------
$data = [ordered]@{
    lang      = $Language
    domain    = $dom.DNSRoot
    scope     = $(if ($SearchBase) { $SearchBase } else { '' })
    focus     = $(if ($groupMode) { $target.DistinguishedName } else { '' })
    generated = (Get-Date).ToString('yyyy-MM-dd HH:mm')
    members   = -not $NoMembers
    nodes     = $nodes
    edges     = $edgeList
}
$json = ($data | ConvertTo-Json -Depth 5 -Compress).Replace('</', '<\/')

$template = @'
<!DOCTYPE html>
<html lang="it"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>AD nesting</title>
<script>(function(){var t;try{t=localStorage.getItem('adnm-theme')}catch(e){}if(t!=='light'&&t!=='dark')t=(window.matchMedia&&matchMedia('(prefers-color-scheme: dark)').matches)?'dark':'light';document.documentElement.setAttribute('data-theme',t)})();</script>
<style>
:root{color-scheme:light;
 --page:#eef1f5;--card:#fff;--side:#fbfcfd;--fg:#1d2733;--mut:#647081;--bd:#dce1e8;--bd2:#e9edf2;--chip:#f1f4f8;
 --hl:#e7efff;--ac:#2f6fed;--wa:#c2338a;--rd:#d1242f;--rdbg:#fdf1f1;--dot:#d5dce5;
 --hdr:#1f2d45;--hdr2:#2a3f63;--sh:0 1px 2px rgba(20,32,55,.05),0 3px 10px rgba(20,32,55,.06)}
[data-theme=dark]{color-scheme:dark;
 --page:#0d1117;--card:#161b22;--side:#11161d;--fg:#e6edf3;--mut:#8d96a0;--bd:#30363d;--bd2:#262c34;--chip:#21262d;
 --hl:#1c2a40;--ac:#4493f8;--wa:#f778ba;--rd:#ff7b72;--rdbg:#2a1416;--dot:#232a33;
 --hdr:#161b22;--hdr2:#161b22;--sh:none}
*{box-sizing:border-box}
body{margin:0;font:14px/1.5 "Segoe UI",system-ui,-apple-system,sans-serif;background:var(--page);color:var(--fg);height:100vh;display:flex;flex-direction:column}
/* intestazione */
header{padding:11px 18px;background:linear-gradient(90deg,var(--hdr),var(--hdr2));color:#fff;display:flex;gap:16px;align-items:center;flex-wrap:wrap;border-bottom:1px solid var(--bd)}
header h1{font-size:16px;margin:0;font-weight:600;letter-spacing:.2px}header h1::before{content:"🗂 ";}
header .m{color:rgba(255,255,255,.72);font-size:12px}
.hdr-r{margin-left:auto;display:flex;gap:8px;align-items:center}
header button{border:1px solid rgba(255,255,255,.35);background:rgba(255,255,255,.06);color:#fff;cursor:pointer;font-size:12.5px;padding:4px 10px;line-height:18px}
header button:hover{background:rgba(255,255,255,.16)}
#themeBtn{border-radius:7px;padding:3px 8px;font-size:14px}
.lang{display:flex}.lang button:first-child{border-radius:7px 0 0 7px}.lang button:last-child{border-radius:0 7px 7px 0;border-left:0}
.lang button.on{background:#fff;color:#1f2d45;font-weight:700;border-color:#fff}
#guideBtn{border-radius:7px;font-weight:600}
/* layout */
main{flex:1;display:grid;grid-template-columns:330px 1fr;min-height:0}
aside{border-right:1px solid var(--bd);background:var(--side);display:flex;flex-direction:column;min-height:0}
aside .f{padding:12px;border-bottom:1px solid var(--bd2)}
#q{width:100%;padding:8px 11px;border:1px solid var(--bd);border-radius:8px;background:var(--card);color:var(--fg);font-size:14px;outline:none;transition:border-color .15s,box-shadow .15s}
#q:focus{border-color:var(--ac);box-shadow:0 0 0 3px color-mix(in srgb,var(--ac) 18%,transparent)}
.chk{display:flex;flex-wrap:wrap;gap:4px 12px;margin-top:9px;font-size:12.5px;color:var(--mut);align-items:center}
.chk input{accent-color:var(--ac)}
#res{overflow:auto;flex:1;padding:4px 6px;margin:0;list-style:none}
#res li{padding:4px 10px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;border-radius:6px;border-left:3px solid transparent}
#res li:hover{background:var(--chip)}
#res li.sel{background:var(--hl);border-left-color:var(--ac)}
#rc{font-size:12px;color:var(--mut);padding:6px 14px 2px}
section{overflow:auto;padding:18px 22px;min-height:0;background:var(--page)}
/* link e simboli */
a.nd{color:var(--ac);text-decoration:none}a.nd:hover{text-decoration:underline}a.dis{opacity:.55;text-decoration:line-through}
a.pvs{color:var(--rd);font-weight:700}.pvb{font-size:11px;margin-left:3px;text-decoration:none;display:inline-block}
/* scheda oggetto */
.info{background:var(--card);border:1px solid var(--bd2);border-radius:12px;padding:16px 18px;box-shadow:var(--sh)}
.info h2{margin:0 0 4px;font-size:19px;font-weight:650}.info .dn{font:12px ui-monospace,Consolas,monospace;color:var(--mut);word-break:break-all}
.info .kv{margin-top:8px;font-size:13px;color:var(--mut);line-height:1.9}.info .kv b{color:var(--fg);font-weight:600}
.alert{margin-top:12px;border:1px solid color-mix(in srgb,var(--rd) 35%,transparent);border-left:4px solid var(--rd);background:var(--rdbg);border-radius:8px;padding:9px 13px;font-size:13.5px}
.alert b.t{color:var(--rd)}
/* schede */
.tabs{display:inline-flex;flex-wrap:wrap;gap:2px;margin:16px 0 14px;padding:4px;background:var(--card);border:1px solid var(--bd2);border-radius:10px;box-shadow:var(--sh)}
.tabs button{border:0;background:none;color:var(--mut);padding:6px 14px;cursor:pointer;font-size:13.5px;border-radius:7px;font-weight:500}
.tabs button:hover{background:var(--chip);color:var(--fg)}
.tabs button.on{background:var(--ac);color:#fff;font-weight:600}
/* barre e pulsanti */
.bar{display:flex;gap:12px;align-items:center;flex-wrap:wrap;margin-bottom:10px;font-size:13px}
.bar input{accent-color:var(--ac)}
.bar button,.btn{padding:5px 12px;border:1px solid var(--bd);border-radius:7px;background:var(--card);color:var(--fg);cursor:pointer;font-size:13px;box-shadow:0 1px 1px rgba(0,0,0,.03)}
.bar button:hover,.btn:hover{border-color:var(--ac);color:var(--ac)}
.bar select{padding:4px 7px;border:1px solid var(--bd);border-radius:7px;background:var(--card);color:var(--fg)}
/* riquadri */
.box{background:var(--card);border:1px solid var(--bd2);border-radius:12px;padding:14px 16px;margin-bottom:14px;box-shadow:var(--sh)}
.box.red{border-left:4px solid var(--rd)}
.box h3{margin:0 0 8px;font-size:14.5px;font-weight:650}.mut{color:var(--mut);font-size:12px}
.cols{columns:3 260px;column-gap:20px}.cols div{break-inside:avoid;padding:2px 0}
table{border-collapse:collapse;font-size:13px;width:auto}
th{color:var(--mut);font-weight:600;font-size:11.5px;text-transform:uppercase;letter-spacing:.3px;border-bottom:1px solid var(--bd)}
td,th{padding:6px 14px 6px 0;text-align:left;vertical-align:top}
tr+tr td{border-top:1px solid var(--bd2)}td.num{text-align:right;font-variant-numeric:tabular-nums}
.empty{color:var(--mut);padding:40px 6px;line-height:1.8}
/* albero e percorsi */
ul.tree,ul.tree ul{list-style:none;margin:0;padding-left:20px}ul.tree{padding-left:0}
ul.tree ul{border-left:1px dashed var(--bd);margin-left:7px}
.row{padding:2px 0;white-space:nowrap}.tg{display:inline-block;width:16px;color:var(--mut);user-select:none}
.cnt{color:var(--mut);font-size:12px}.warn{color:var(--wa);font-size:12px;font-weight:600}.more{color:var(--mut);font-size:12px;padding-left:16px}
.path{padding:6px 0;border-bottom:1px solid var(--bd2)}.path:last-child{border-bottom:0}.arrow{color:var(--mut);margin:0 6px}
/* mappa */
svg.map{width:100%;height:72vh;border:1px solid var(--bd2);border-radius:12px;background-color:var(--card);background-image:radial-gradient(var(--dot) 1px,transparent 1px);background-size:18px 18px;cursor:grab;touch-action:none;display:block;margin-top:10px;box-shadow:var(--sh)}
svg.map.drag{cursor:grabbing}
.map rect{stroke-width:1.5;filter:drop-shadow(0 1px 1.5px rgba(20,32,55,.10))}.map text{font:12px "Segoe UI",system-ui,sans-serif;fill:#1d2733;pointer-events:none}
.map .n-up rect{fill:#e8f1ff;stroke:#7aa7f0}.map .n-dn rect{fill:#e6f6ec;stroke:#6cc58a}
.map .n-lf rect{fill:var(--card);stroke:var(--bd)}.map .n-lf text{fill:var(--fg)}
.map .n-sel rect{fill:var(--ac);stroke:var(--ac)}.map .n-sel text{fill:#fff;font-weight:700}
.map .pvn rect{stroke:#d1242f;stroke-width:2.5}
.map .dis{opacity:.5}.map g.nd{cursor:pointer}.map g.nd:hover rect{stroke-width:3}
.map .e{fill:none;stroke:#8b96a5;stroke-width:1.4}.map .e.bk{stroke:var(--wa);stroke-dasharray:5 4;stroke-width:1.8}
.map .arh{fill:#8b96a5}.map .arb{fill:var(--ac)}.map .arw{fill:var(--wa)}.map .lvl{font-size:11px;fill:var(--mut)}
.map .dim{opacity:.15}.map .e.hl{stroke:var(--ac);stroke-width:2.8}
.mcap{font-size:13.5px;margin:2px 0 0}.mcap .cu{color:#2f6fed;font-weight:700}.mcap .cd{color:#1f8a46;font-weight:700}.mcap .sep{margin:0 10px;color:var(--mut)}
[data-theme=dark] .mcap .cu{color:#58a6ff}[data-theme=dark] .mcap .cd{color:#3fb950}
.mtip{position:fixed;z-index:60;max-width:380px;background:var(--card);color:var(--fg);border:1px solid var(--bd);border-radius:9px;box-shadow:0 8px 24px rgba(20,32,55,.18);padding:9px 12px;font-size:13px;line-height:1.45;pointer-events:none}
.mtip .k{font-size:11.5px;color:var(--mut);margin-top:4px}.mtip .r{color:var(--rd);font-weight:600;margin-top:4px}
/* popup "?" e guida */
.hp{position:relative;display:inline-block;margin-left:6px;vertical-align:middle}
.hp button.hb{width:18px;height:18px;border-radius:50%;border:1px solid var(--ac);background:var(--card);color:var(--ac);font:700 11px/16px system-ui,sans-serif;cursor:pointer;padding:0;text-align:center;box-shadow:none}
.hp button.hb:hover,.hp button.hb.on{background:var(--ac);color:#fff}
.pop{position:absolute;top:24px;z-index:50;width:360px;max-width:80vw;background:var(--card);color:var(--fg);border:1px solid var(--bd);border-radius:10px;box-shadow:0 10px 28px rgba(20,32,55,.18);padding:11px 13px;font-size:13px;font-weight:400;line-height:1.5;white-space:normal;text-align:left;text-transform:none;letter-spacing:0}
.pop p{margin:0 0 6px}.pop p:last-child{margin:0}
.ovl{position:fixed;inset:0;background:rgba(15,23,42,.45);display:flex;align-items:center;justify-content:center;z-index:100}.ovl[hidden]{display:none}
.dlg{background:var(--card);color:var(--fg);border:1px solid var(--bd);border-radius:14px;max-width:680px;width:92vw;max-height:86vh;overflow:auto;padding:20px 24px;box-shadow:0 16px 48px rgba(15,23,42,.3)}
.dlg h2{margin:0 0 10px;font-size:18px}.dlg h3{margin:16px 0 6px;font-size:14px}.dlg p,.dlg li{font-size:13.5px;margin:4px 0}.dlg ul{padding-left:20px;margin:4px 0}
.dlg code{background:var(--chip);padding:1px 5px;border-radius:4px}.dlg .x{float:right;border:0;background:none;color:var(--mut);font-size:20px;cursor:pointer}
</style></head><body>
<header><h1 id="ttl"></h1><span class="m" id="meta"></span>
 <div class="hdr-r"><button id="themeBtn" type="button"></button><div class="lang"><button type="button" data-l="it">IT</button><button type="button" data-l="en">EN</button></div><button id="guideBtn" type="button"></button></div></header>
<main>
<aside>
 <div class="f"><input id="q" autocomplete="off"><div class="chk" id="types"></div></div>
 <div id="rc"></div><ul id="res"></ul>
</aside>
<section id="main"></section>
</main>
<div class="ovl" id="guide" hidden><div class="dlg"><button class="x" id="gClose" type="button">✕</button><div id="gBody"></div></div></div>
<script>
const D=__DATA__;
const N=D.nodes,E=D.edges,n=N.length;
let LANG=D.lang==='en'?'en':'it';

// =====================================================================
// TESTI / STRINGS
// =====================================================================
const I={
it:{
 title:'Annidamento gruppi AD',groupW:'solo il gruppo',guide:'❓ Guida',scope:'ambito',whole:'intero dominio',generated:'generato',rel:'relazioni',onlyGroups:'(solo gruppi)',
 type:{g:'Gruppo',u:'Utente',c:'Computer',k:'Contatto',x:'Esterno / fuori ambito'},
 typePl:{g:'gruppi',u:'utenti',c:'computer',k:'contatti',x:'esterni'},
 searchPh:'Cerca nome, sAMAccountName o descrizione…',
 results:(k,l)=>l?`${k} risultati (mostrati ${l}, affina la ricerca)`:`${k} risultati`,
 home1:'Cerca e seleziona un gruppo, un utente o un computer a sinistra.',home2:'Oppure apri ',home3:' o ',home4:' per la panoramica.',
 home5:'Prima volta qui? Clicca «❓ Guida» in alto a destra oppure i pulsanti ? accanto a ogni sezione.',
 kType:'Tipo',kDis:' (disabilitato)',kScope:'Ambito',kCat:'Categoria',kDesc:'Descrizione',kDirect:'Membri diretti',kMemberOf:'Membro diretto di',
 nGroups:k=>k===1?'1 gruppo':`${k} gruppi`,
 tabDown:'Contenuto (cosa c\'è dentro)',tabUp:'Dove è annidato',tabMap:'Mappa',tabPriv:'Privilegiati 🛡',tabIssues:'Problemi',
 ttDown:'Cosa c\'è dentro questo gruppo, livello per livello',ttUp:'Di quali gruppi fa parte, anche indirettamente, e per quali strade',
 ttMap:'Disegno: sopra dove è annidato, sotto i suoi membri',ttPriv:'Chi ha privilegi amministrativi, anche tramite annidamento',ttIssues:'Panoramica: cicli, profondità, gruppi radice e vuoti',
 privSource:'🛡 Gruppo amministrativo di sistema.',privWarn:'⚠ Privilegi amministrativi:',privWarn2:' è membro, anche indirettamente, di ',
 adminCount:'adminCount=1: oggetto protetto da AdminSDHolder (è, o è stato, membro di un gruppo privilegiato).',
 privMark:l=>'Privilegi amministrativi tramite: '+l,
 notGroup:'Non è un gruppo: non contiene membri. Guarda la scheda «Dove è annidato».',
 effTitle:'Membri effettivi (annidamento risolto)',
 effLine:(u,d,c,x,g,s)=>`${u} utenti${d?` (${d} disabilitati)`:''}, ${c} computer, ${x} altri, attraverso ${g} gruppi annidati`+(s?' — ATTENZIONE: il gruppo contiene sé stesso (ciclo)':''),
 listEff:'Elenca membri effettivi',none:'Nessuno',more:k=>`… altri ${k}`,
 showLeaves:'mostra utenti/computer nell\'albero',expandAll:'Espandi tutto',collapse:'Comprimi',expandStop:'Espansione fermata a ~3000 nodi: espandi i rami a mano.',
 direct:(k,g)=>`  ${k} membri diretti`+(g?`, di cui ${g} gruppi`:''),cycTree:'  ⟲ CICLO: questo gruppo è già un suo antenato',moreMem:k=>`… altri ${k} membri non mostrati`,
 noParents:'Non risulta membro di nessun gruppo nei dati esportati (il gruppo primario, es. Domain Users, non compare negli attributi member/memberOf).',
 upAll:(t,d)=>`Fa parte di ${t} gruppi in totale (${d} diretti, ${t-d} ereditati per annidamento)`,indirect:' (indiretto)',
 paths:(k,tr)=>`Percorsi di annidamento (${k}${tr?'+, troncati':''})`,pathsHint:'Si legge da sinistra: il primo gruppo contiene il secondo, che contiene il terzo… fino all\'oggetto selezionato.',
 cycWith:'⟲ ciclo con ',levels:k=>k===1?'1 livello':`${k} livelli`,
 lvUp:'Livelli sopra',lvDown:'Livelli sotto',all:'tutti',showLeavesMap:'mostra utenti/computer',fit:'Adatta alla finestra',
 capUpL:'⬆ Sopra:',capUp1:' gruppi in cui ',capUp2:' è annidato',capDownL:'⬇ Sotto:',capDown1:' membri di ',
 tooMany:(k,m)=>`La mappa avrebbe ${k} nodi (massimo ${m}): riduci i livelli o togli utenti/computer.`,nothing:'Nessun collegamento da disegnare con i livelli scelti.',
 selected:'selezionato',tipSelG:'Gruppo selezionato.',tipSelO:'Oggetto selezionato.',tipSel2:'⬆ sopra: dove è annidato · ⬇ sotto: i suoi membri.',
 isMemberOfThis:' è membro di questo gruppo.',isNestedVia:' è annidato in questo gruppo, attraverso:',isMemberOf:' è membro di ',through:' attraverso:',
 tipDis:'Account disabilitato',tipClick:'Clic: centra la mappa su questo',tipPriv:'🛡 Ha privilegi amministrativi',
 edge:(a,b,c)=>`${a} contiene ${b}`+(c?' (fa parte di un ciclo)':''),
 cycTitle:k=>`Cicli di annidamento: ${k}`,noCycles:'Nessun ciclo trovato.',cycGroups:k=>`⟲ ${k} gruppi: `,
 depthTitle:'Distribuzione profondità (livelli di gruppi sopra il gruppo)',thLevel:'Livello',thGroups:'Gruppi',notNested:'0 (non annidato)',
 deepTitle:(s,t)=>`Gruppi annidati più in profondità (primi ${s} di ${t})`,deepHint:'Clicca un gruppo e apri «Dove è annidato» per vedere la catena.',
 rootsTitle:k=>`Gruppi radice (contengono gruppi ma non sono dentro nessun gruppo): ${k}`,subgroups:k=>` ${k} sottogruppi`,
 emptyTitle:k=>`Gruppi vuoti: ${k}`,emptyNoMem:'Export senza utenti: qui «vuoto» significa senza sottogruppi.',
 privNone:'Nessun gruppo amministrativo trovato nell\'export.',privTitle:'Gruppi amministrativi di sistema',
 thGroup:'Gruppo',thDirect:'Membri diretti',thEff:'Account effettivi',thEnabled:'abilitati',thNested:'solo tramite annidamento',
 hiddenTitle:k=>`Account amministrativi SOLO tramite annidamento: ${k}`,hiddenNone:'Nessuno: tutti gli account privilegiati sono membri diretti dei gruppi amministrativi.',
 thAccount:'Account',thVia:'Privilegiato tramite',thPath:'Percorso più breve',
 csv:'⬇ Esporta CSV',fEff:'membri-effettivi',fUp:'gruppi-di-appartenenza',fPriv:'account-privilegiati',yes:'Sì',no:'No',
 colsEff:['Nome','sAMAccountName','Tipo','Disabilitato','Diretto','Livelli','Percorso','Privilegi amministrativi','DN'],
 colsUp:['Gruppo','sAMAccountName','Diretto','Livelli','Percorso','Gruppo amministrativo','DN'],
 colsPriv:['Gruppo amministrativo','Account','sAMAccountName','Tipo','Disabilitato','Diretto','Livelli','Percorso','DN'],
 helpTitle:'Cosa significa?',close:'Chiudi (Esc)',toLight:'Passa al tema chiaro',toDark:'Passa al tema scuro',
 h:{
  search:'Cerca per nome, sAMAccountName o descrizione (basta una parte del testo).\nLe caselle filtrano il tipo di oggetto. «Esterno / fuori ambito» = membro non letto: altro dominio, ForeignSecurityPrincipal o fuori dalla OU scelta.\n🛡 accanto a un nome = ha privilegi amministrativi.',
  tipo:'Che tipo di oggetto AD è. Un account disabilitato resta membro dei gruppi ma non può accedere.',
  scope:'Ambito del gruppo, decide cosa può contenere e dove può essere usato:\nGlobal: contiene utenti/gruppi dello STESSO dominio; si usa per raggruppare persone (es. «Helpdesk»).\nDomainLocal: può contenere membri di qualsiasi dominio; si usa per assegnare permessi su una risorsa (cartella, server).\nUniversal: per foreste con più domini.\nRegola consigliata Microsoft (AGDLP): Utenti → gruppo Global → gruppo DomainLocal → permesso sulla risorsa.',
  cat:'Security: può ricevere permessi (cartelle, GPO, accesso RDP…).\nDistribution: serve solo come lista email, non dà permessi.',
  dir:'Membri diretti: oggetti aggiunti direttamente in questo gruppo (scheda «Membri» di AD). Non include chi sta nei sottogruppi.',
  mof:'Gruppi in cui questo oggetto è stato aggiunto direttamente (scheda «Membro di» in AD). Quelli ereditati per annidamento sono in «Dove è annidato».',
  eff:'Membri effettivi = tutti gli utenti e computer che ricevono DAVVERO i permessi di questo gruppo, anche se sono dentro sottogruppi a più livelli.\nUn gruppo con 2 membri diretti può avere 500 membri effettivi.\nCorrisponde a: Get-ADGroupMember "nome" -Recursive',
  tree:'Albero dall\'alto verso il basso: ogni riga rientrata è membro della riga sopra.\nClic su ▸ per aprire un ramo, ▾ per chiuderlo.\n«⟲ CICLO» = quel gruppo è già comparso più in alto nello stesso ramo: l\'albero si ferma lì.',
  upAll:'Tutti i gruppi di cui l\'oggetto fa parte, direttamente o attraverso altri gruppi. Riceve i permessi di CIASCUNO.\n«(indiretto)» = non lo vedi nella scheda «Membro di» di AD, ma conta esattamente come un gruppo diretto.',
  paths:'Ogni riga è una catena completa, dal gruppo più esterno fino all\'oggetto selezionato. La freccia si legge «contiene».\nSe ci sono più righe, all\'oggetto si arriva da più strade: per togliergli un permesso devi interrompere TUTTE le strade.',
  map:'⬆ SOPRA (azzurro): i gruppi in cui il gruppo selezionato è annidato, cioè i gruppi di cui fa parte.\n⬇ SOTTO (verde): i membri del gruppo selezionato.\nBordo rosso = gruppo amministrativo di sistema.\nLa freccia va dal gruppo al suo membro: A → B = B è membro di A.\nPassa il mouse su un riquadro per sapere che rapporto ha con il gruppo selezionato.',
  levels:'Quanti livelli disegnare sopra e sotto il gruppo selezionato. Con «tutti» vedi l\'intera catena; riduci se la mappa è troppo affollata (massimo 400 riquadri).',
  cyc:'Ciclo = A contiene B e B contiene (direttamente o tramite altri) A.\nAD lo permette, ma è un errore di progettazione: tutti i gruppi del ciclo finiscono per avere gli stessi membri effettivi.\nSi risolve togliendo uno dei collegamenti.',
  depth:'Livello = quanti gruppi ci sono sopra il gruppo nella catena più lunga. 0 = non è dentro nessun gruppo.\nFino a 2–3 livelli è normale (es. AGDLP). Oltre, diventa difficile capire chi ha quali permessi.',
  deep:'I gruppi con la catena di annidamento più lunga sopra di loro: è dove è più facile ereditare permessi senza accorgersene.',
  roots:'Gruppi in cima alle catene: contengono altri gruppi ma non sono membri di nessuno.\nSpesso sono quelli a cui sono assegnati i permessi sulle risorse.',
  empty:'Gruppi senza alcun membro: candidati alla pulizia.\nAttenzione: gli utenti con questo gruppo come «gruppo primario» non compaiono, verifica prima di cancellare.',
  priv:'Gruppi amministrativi riconosciuti dal SID (funziona anche con AD in italiano): Domain Admins, Enterprise Admins, Schema Admins, Administrators, Account/Server/Print/Backup Operators, Group Policy Creator Owners, Key Admins, DnsAdmins.\nAccount effettivi = utenti/computer che hanno quei privilegi, anche tramite annidamento.',
  hidden:'Account che sono amministratori SENZA essere membri diretti di un gruppo amministrativo: ci arrivano attraverso uno o più gruppi annidati.\nSono i più pericolosi perché non si vedono guardando i membri di Domain Admins in AD. Verifica che ogni catena sia voluta.',
  csv:'Scarica un file CSV apribile con Excel: una riga per ogni oggetto, con percorso di annidamento e DN.'
 },
 guideHtml:`<h2>Come si legge questa pagina</h2>
<h3>Il concetto chiave: l'annidamento</h3>
<p>In Active Directory un gruppo può essere membro di un altro gruppo. Se <b>A contiene B</b>, tutti i membri di B ricevono anche i permessi dati ad A.</p>
<p><b>I permessi scendono</b>: un permesso dato a un gruppo vale per tutto ciò che c'è dentro, a qualunque profondità. Per questo un utente può avere accessi (anche da amministratore) che non vedi guardando solo i suoi gruppi diretti.</p>
<h3>Le schede</h3><ul>
<li><b>Contenuto</b>: cosa c'è dentro il gruppo selezionato e quanti utenti ricevono davvero i suoi permessi.</li>
<li><b>Dove è annidato</b>: di quali gruppi fa parte l'oggetto selezionato, anche indirettamente, e le catene complete.</li>
<li><b>Mappa</b>: lo stesso, disegnato: sopra dove è annidato, sotto i suoi membri.</li>
<li><b>Privilegiati 🛡</b>: chi è amministratore, e chi lo è solo tramite annidamento.</li>
<li><b>Problemi</b>: cicli, gruppi troppo annidati, gruppi radice, gruppi vuoti.</li></ul>
<h3>Simboli</h3><ul>
<li>👥 gruppo · 👤 utente · 💻 computer · 📇 contatto · ❔ esterno / fuori ambito</li>
<li><s>nome barrato</s> = account disabilitato · 🛡 = ha privilegi amministrativi · <b style="color:var(--rd)">nome rosso</b> = gruppo amministrativo di sistema</li>
<li>⟲ / tratteggio rosa = ciclo di annidamento</li>
<li>Il pulsante <b style="color:var(--ac)">?</b> accanto a ogni sezione spiega cosa stai guardando · «⬇ Esporta CSV» scarica i dati per Excel.</li></ul>
<h3>Limiti</h3><ul>
<li>È una <b>fotografia</b> al momento dell'export (data in alto): rilancia lo script dopo le modifiche.</li>
<li>Il <b>gruppo primario</b> (di solito Domain Users) non compare: AD non lo registra in <code>member</code>/<code>memberOf</code>.</li>
<li>Membri di altri domini o fuori dalla OU scelta compaiono come ❔ esterni e non vengono espansi.</li></ul>
<p class="mut">Clic su un nome per selezionarlo · tasto Indietro del browser per tornare · Esc chiude questa finestra.</p>`
},
en:{
 title:'AD group nesting',groupW:'single group',guide:'❓ Guide',scope:'scope',whole:'whole domain',generated:'generated',rel:'relationships',onlyGroups:'(groups only)',
 type:{g:'Group',u:'User',c:'Computer',k:'Contact',x:'External / out of scope'},
 typePl:{g:'groups',u:'users',c:'computers',k:'contacts',x:'external'},
 searchPh:'Search name, sAMAccountName or description…',
 results:(k,l)=>l?`${k} results (showing ${l}, refine your search)`:`${k} results`,
 home1:'Search and select a group, user or computer on the left.',home2:'Or open ',home3:' or ',home4:' for an overview.',
 home5:'First time here? Click «❓ Guide» at the top right, or the ? buttons next to each section.',
 kType:'Type',kDis:' (disabled)',kScope:'Scope',kCat:'Category',kDesc:'Description',kDirect:'Direct members',kMemberOf:'Direct member of',
 nGroups:k=>k===1?'1 group':`${k} groups`,
 tabDown:'Contents (what\'s inside)',tabUp:'Where it is nested',tabMap:'Map',tabPriv:'Privileged 🛡',tabIssues:'Issues',
 ttDown:'What is inside this group, level by level',ttUp:'Which groups it belongs to, also indirectly, and through which paths',
 ttMap:'Drawing: above where it is nested, below its members',ttPriv:'Who has administrative privileges, also through nesting',ttIssues:'Overview: cycles, depth, root and empty groups',
 privSource:'🛡 Built-in administrative group.',privWarn:'⚠ Administrative privileges:',privWarn2:' is a member, also indirectly, of ',
 adminCount:'adminCount=1: object protected by AdminSDHolder (it is, or was, a member of a privileged group).',
 privMark:l=>'Administrative privileges via: '+l,
 notGroup:'Not a group: it has no members. See the «Where it is nested» tab.',
 effTitle:'Effective members (nesting resolved)',
 effLine:(u,d,c,x,g,s)=>`${u} users${d?` (${d} disabled)`:''}, ${c} computers, ${x} other, through ${g} nested groups`+(s?' — WARNING: the group contains itself (cycle)':''),
 listEff:'List effective members',none:'None',more:k=>`… ${k} more`,
 showLeaves:'show users/computers in the tree',expandAll:'Expand all',collapse:'Collapse',expandStop:'Expansion stopped at ~3000 nodes: expand branches manually.',
 direct:(k,g)=>`  ${k} direct members`+(g?`, ${g} of them groups`:''),cycTree:'  ⟲ CYCLE: this group is already one of its ancestors',moreMem:k=>`… ${k} more members not shown`,
 noParents:'Not a member of any group in the exported data (the primary group, e.g. Domain Users, is not stored in member/memberOf).',
 upAll:(t,d)=>`Member of ${t} groups in total (${d} direct, ${t-d} inherited through nesting)`,indirect:' (indirect)',
 paths:(k,tr)=>`Nesting paths (${k}${tr?'+, truncated':''})`,pathsHint:'Read from the left: the first group contains the second, which contains the third… down to the selected object.',
 cycWith:'⟲ cycle with ',levels:k=>k===1?'1 level':`${k} levels`,
 lvUp:'Levels above',lvDown:'Levels below',all:'all',showLeavesMap:'show users/computers',fit:'Fit to window',
 capUpL:'⬆ Above:',capUp1:' groups in which ',capUp2:' is nested',capDownL:'⬇ Below:',capDown1:' members of ',
 tooMany:(k,m)=>`The map would have ${k} nodes (max ${m}): reduce the levels or hide users/computers.`,nothing:'No links to draw with the selected levels.',
 selected:'selected',tipSelG:'Selected group.',tipSelO:'Selected object.',tipSel2:'⬆ above: where it is nested · ⬇ below: its members.',
 isMemberOfThis:' is a member of this group.',isNestedVia:' is nested in this group, through:',isMemberOf:' is a member of ',through:' through:',
 tipDis:'Disabled account',tipClick:'Click: center the map on this',tipPriv:'🛡 Has administrative privileges',
 edge:(a,b,c)=>`${a} contains ${b}`+(c?' (part of a cycle)':''),
 cycTitle:k=>`Nesting cycles: ${k}`,noCycles:'No cycles found.',cycGroups:k=>`⟲ ${k} groups: `,
 depthTitle:'Depth distribution (levels of groups above the group)',thLevel:'Level',thGroups:'Groups',notNested:'0 (not nested)',
 deepTitle:(s,t)=>`Most deeply nested groups (top ${s} of ${t})`,deepHint:'Click a group and open «Where it is nested» to see the chain.',
 rootsTitle:k=>`Root groups (contain groups but are not inside any group): ${k}`,subgroups:k=>` ${k} subgroups`,
 emptyTitle:k=>`Empty groups: ${k}`,emptyNoMem:'Export without users: «empty» here means without subgroups.',
 privNone:'No administrative groups found in the export.',privTitle:'Built-in administrative groups',
 thGroup:'Group',thDirect:'Direct members',thEff:'Effective accounts',thEnabled:'enabled',thNested:'only through nesting',
 hiddenTitle:k=>`Accounts that are admins ONLY through nesting: ${k}`,hiddenNone:'None: all privileged accounts are direct members of the administrative groups.',
 thAccount:'Account',thVia:'Privileged via',thPath:'Shortest path',
 csv:'⬇ Export CSV',fEff:'effective-members',fUp:'group-membership',fPriv:'privileged-accounts',yes:'Yes',no:'No',
 colsEff:['Name','sAMAccountName','Type','Disabled','Direct','Levels','Path','Administrative privileges','DN'],
 colsUp:['Group','sAMAccountName','Direct','Levels','Path','Administrative group','DN'],
 colsPriv:['Administrative group','Account','sAMAccountName','Type','Disabled','Direct','Levels','Path','DN'],
 helpTitle:'What does this mean?',close:'Close (Esc)',toLight:'Switch to light theme',toDark:'Switch to dark theme',
 h:{
  search:'Search by name, sAMAccountName or description (any part of the text).\nThe checkboxes filter the object type. «External / out of scope» = member that was not read: another domain, ForeignSecurityPrincipal or outside the selected OU.\n🛡 next to a name = has administrative privileges.',
  tipo:'The AD object type. A disabled account stays in its groups but cannot sign in.',
  scope:'Group scope: decides what it can contain and where it can be used:\nGlobal: contains users/groups from the SAME domain; used to group people (e.g. «Helpdesk»).\nDomainLocal: can contain members from any domain; used to grant permissions on a resource (folder, server).\nUniversal: for multi-domain forests.\nMicrosoft recommended rule (AGDLP): Users → Global group → DomainLocal group → permission on the resource.',
  cat:'Security: can be granted permissions (folders, GPOs, RDP access…).\nDistribution: email list only, grants no permissions.',
  dir:'Direct members: objects added directly to this group (the «Members» tab in AD). Does not include members of subgroups.',
  mof:'Groups this object was added to directly (the «Member Of» tab in AD). Groups inherited through nesting are in «Where it is nested».',
  eff:'Effective members = all users and computers that REALLY receive this group\'s permissions, even if they are inside subgroups several levels down.\nA group with 2 direct members can have 500 effective members.\nSame as: Get-ADGroupMember "name" -Recursive',
  tree:'Top-down tree: each indented row is a member of the row above.\nClick ▸ to open a branch, ▾ to close it.\n«⟲ CYCLE» = that group already appeared higher up in the same branch: the tree stops there.',
  upAll:'All groups the object belongs to, directly or through other groups. It receives the permissions of EACH of them.\n«(indirect)» = you won\'t see it in the AD «Member Of» tab, but it counts exactly like a direct group.',
  paths:'Each row is a complete chain, from the outermost group down to the selected object. Read the arrow as «contains».\nIf there are several rows, the object is reached through several paths: to remove a permission you must break ALL of them.',
  map:'⬆ ABOVE (light blue): the groups in which the selected group is nested, i.e. the groups it belongs to.\n⬇ BELOW (green): the members of the selected group.\nRed border = built-in administrative group.\nThe arrow goes from a group to its member: A → B = B is a member of A.\nHover a box to see how it relates to the selected group.',
  levels:'How many levels to draw above and below the selected group. «all» shows the whole chain; reduce it if the map is too crowded (max 400 boxes).',
  cyc:'Cycle = A contains B and B contains (directly or through others) A.\nAD allows it, but it is a design mistake: all groups in the cycle end up with the same effective members.\nFix it by removing one of the links.',
  depth:'Level = how many groups sit above the group in the longest chain. 0 = not inside any group.\nUp to 2–3 levels is normal (e.g. AGDLP). Beyond that, it gets hard to tell who has which permissions.',
  deep:'Groups with the longest nesting chain above them: where permissions are most easily inherited without anyone noticing.',
  roots:'Groups at the top of the chains: they contain other groups but are not members of any.\nOften these are the ones granted permissions on resources.',
  empty:'Groups with no members: cleanup candidates.\nNote: users with this group as their «primary group» are not shown, so check before deleting.',
  priv:'Administrative groups detected by SID (works with localized AD too): Domain Admins, Enterprise Admins, Schema Admins, Administrators, Account/Server/Print/Backup Operators, Group Policy Creator Owners, Key Admins, DnsAdmins.\nEffective accounts = users/computers holding those privileges, also through nesting.',
  hidden:'Accounts that are administrators WITHOUT being direct members of an administrative group: they get there through one or more nested groups.\nThese are the most dangerous because you cannot see them by looking at the members of Domain Admins in AD. Check that every chain is intended.',
  csv:'Downloads a CSV file you can open in Excel: one row per object, with nesting path and DN.'
 },
 guideHtml:`<h2>How to read this page</h2>
<h3>The key concept: nesting</h3>
<p>In Active Directory a group can be a member of another group. If <b>A contains B</b>, all members of B also receive the permissions granted to A.</p>
<p><b>Permissions flow down</b>: a permission granted to a group applies to everything inside it, at any depth. That is why a user can have access (even admin rights) you don't see by looking only at their direct groups.</p>
<h3>Tabs</h3><ul>
<li><b>Contents</b>: what is inside the selected group and how many users really receive its permissions.</li>
<li><b>Where it is nested</b>: which groups the selected object belongs to, also indirectly, and the full chains.</li>
<li><b>Map</b>: the same, drawn: above where it is nested, below its members.</li>
<li><b>Privileged 🛡</b>: who is an administrator, and who is one only through nesting.</li>
<li><b>Issues</b>: cycles, overly nested groups, root groups, empty groups.</li></ul>
<h3>Symbols</h3><ul>
<li>👥 group · 👤 user · 💻 computer · 📇 contact · ❔ external / out of scope</li>
<li><s>struck-through name</s> = disabled account · 🛡 = has administrative privileges · <b style="color:var(--rd)">red name</b> = built-in administrative group</li>
<li>⟲ / pink dashes = nesting cycle</li>
<li>The <b style="color:var(--ac)">?</b> button next to each section explains what you are looking at · «⬇ Export CSV» downloads the data for Excel.</li></ul>
<h3>Limits</h3><ul>
<li>It is a <b>snapshot</b> taken at export time (date at the top): run the script again after changes.</li>
<li>The <b>primary group</b> (usually Domain Users) is not shown: AD does not store it in <code>member</code>/<code>memberOf</code>.</li>
<li>Members from other domains or outside the selected OU appear as ❔ external and are not expanded.</li></ul>
<p class="mut">Click a name to select it · browser Back button to go back · Esc closes this window.</p>`
}};
function t(k,...a){let v=I[LANG][k];if(v===undefined)v=I.it[k];if(v===undefined)return k;return typeof v==='function'?v(...a):v;}
const TL=x=>t('type')[x];

// =====================================================================
// DATI / DATA
// =====================================================================
const kids=Array.from({length:n},()=>[]),pars=Array.from({length:n},()=>[]);
for(let k=0;k<E.length;k+=2){kids[E[k]].push(E[k+1]);pars[E[k+1]].push(E[k]);}
const ORD={g:0,u:1,c:2,k:3,x:4};
const cmp=(a,b)=>(ORD[N[a].t]-ORD[N[b].t])||N[a].n.localeCompare(N[b].n);
kids.forEach(a=>a.sort(cmp));pars.forEach(a=>a.sort(cmp));
const IC={g:'👥',u:'👤',c:'💻',k:'📇',x:'❔'};
const isG=i=>N[i].t==='g';
const $=s=>document.querySelector(s);
function el(tg,c,txt){const e=document.createElement(tg);if(c)e.className=c;if(txt!=null)e.textContent=txt;return e;}
function closure(i,adj){const seen=new Set([i]),st=[i];while(st.length){const x=st.pop();for(const y of adj[x])if(!seen.has(y)){seen.add(y);st.push(y);}}seen.delete(i);return seen;}
function bfsTree(s,adj){const prev=new Map([[s,-1]]),q=[s];for(let h=0;h<q.length;h++){const x=q[h];for(const y of adj[x])if(!prev.has(y)){prev.set(y,x);q.push(y);}}return prev;}
function chain(prev,x){const p=[];for(let y=x;y!==-1&&y!==undefined;y=prev.get(y))p.push(y);return p;}
// privilegi: gruppo amministrativo sorgente -> tutto ciò che contiene
const PSRC=[];for(let i=0;i<n;i++)if(N[i].pv)PSRC.push(i);PSRC.sort(cmp);
const PV=new Map();
PSRC.forEach(s=>{[s,...closure(s,kids)].forEach(x=>{if(!PV.has(x))PV.set(x,[]);PV.get(x).push(s);});});
const privOf=i=>(PV.get(i)||[]).filter(s=>s!==i);

function link(i,bold){
 const o=N[i];const a=el('a','nd'+(o.x?' dis':'')+(o.pv?' pvs':''),IC[o.t]+' '+o.n);a.href='#n'+i;a.title=o.dn+(o.x?t('kDis'):'');if(bold)a.style.fontWeight='700';
 const pv=privOf(i);if(pv.length&&!o.pv){const s=el('span','pvb','🛡');s.title=t('privMark',pv.map(x=>N[x].n).join(', '));a.append(s);}
 return a;}

// ---------- popup "?" ----------
let openPop=null;
function closePop(){if(openPop){openPop.p.hidden=true;openPop.b.classList.remove('on');openPop=null;}}
function help(key){const w=el('span','hp');const b=el('button','hb','?');b.type='button';b.title=t('helpTitle');
 const p=el('div','pop');t('h')[key].split('\n').forEach(x=>p.append(el('p',null,x)));p.hidden=true;
 b.onclick=e=>{e.stopPropagation();e.preventDefault();const was=openPop&&openPop.p===p;closePop();if(was)return;
  p.hidden=false;b.classList.add('on');openPop={p,b};p.style.left='0';p.style.right='auto';
  const r=p.getBoundingClientRect();if(r.right>innerWidth-8){p.style.left='auto';p.style.right='0';}};
 p.onclick=e=>e.stopPropagation();w.append(b,p);return w;}
function hh(text,key){const h=el('h3',null,text);h.append(help(key));return h;}
document.addEventListener('click',closePop);

// ---------- CSV ----------
const safe=s=>s.replace(/[\\/:*?"<>|]+/g,'_');
function csvDownload(name,head,rows){
 const sep=LANG==='it'?';':',';
 const q=v=>{v=v==null?'':String(v);if(/^[=+\-@\t\r]/.test(v))v="'"+v;return /[";,\n\r]/.test(v)?'"'+v.replace(/"/g,'""')+'"':v;};
 const txt='﻿'+[head,...rows].map(r=>r.map(q).join(sep)).join('\r\n');
 const a=el('a');a.href=URL.createObjectURL(new Blob([txt],{type:'text/csv;charset=utf-8'}));a.download=safe(name)+'.csv';
 document.body.append(a);a.click();setTimeout(()=>{URL.revokeObjectURL(a.href);a.remove();},1500);}
function csvBtn(fn){const w=el('span');const b=el('button','btn',t('csv'));b.type='button';b.onclick=fn;w.append(b,help('csv'));w.className='csv';w.style.float='right';return w;}
const yn=v=>v?t('yes'):t('no');
const names=p=>p.map(x=>N[x].n).join(' > ');

// ---------- guida, lingua, intestazione ----------
const guide=$('#guide');
function closeGuide(){guide.hidden=true;}
$('#guideBtn').onclick=()=>{closePop();guide.hidden=false;};
$('#gClose').onclick=closeGuide;guide.onclick=e=>{if(e.target===guide)closeGuide();};
document.addEventListener('keydown',e=>{if(e.key==='Escape'){closePop();closeGuide();}});
document.querySelectorAll('.lang button').forEach(b=>b.onclick=()=>{LANG=b.dataset.l;applyLang();});
function applyTheme(){const th=document.documentElement.getAttribute('data-theme')==='dark'?'dark':'light';const b=$('#themeBtn');b.textContent=th==='dark'?'☀️':'🌙';b.title=t(th==='dark'?'toLight':'toDark');}
$('#themeBtn').onclick=()=>{const th=document.documentElement.getAttribute('data-theme')==='dark'?'light':'dark';document.documentElement.setAttribute('data-theme',th);try{localStorage.setItem('adnm-theme',th);}catch(e){}applyTheme();};
const cnt={};N.forEach(o=>cnt[o.t]=(cnt[o.t]||0)+1);
let typeSel=new Set(['g','u']);
function buildTypes(){const w=$('#types');w.replaceChildren();
 Object.keys(ORD).filter(x=>cnt[x]).forEach(x=>{const l=el('label');const c=el('input');c.type='checkbox';c.value=x;c.className='ft';c.checked=typeSel.has(x);
  c.onchange=()=>{c.checked?typeSel.add(x):typeSel.delete(x);doSearch();};l.append(c,' '+TL(x));w.append(l);});
 w.append(help('search'));}
function applyLang(){
 document.documentElement.lang=LANG;document.title=t('title')+' – '+D.domain;
 $('#ttl').textContent=t('title');
 const FI=D.focus?N.findIndex(o=>o.dn===D.focus):-1;
 $('#meta').textContent=`${D.domain} · ${t('scope')}: ${FI>=0?t('groupW')+' '+N[FI].n:(D.scope||t('whole'))} · ${t('generated')} ${D.generated} · `+
  Object.keys(ORD).filter(x=>cnt[x]).map(x=>`${cnt[x]} ${t('typePl')[x]}`).join(', ')+` · ${E.length/2} ${t('rel')}`+(D.members?'':' '+t('onlyGroups'));
 $('#guideBtn').textContent=t('guide');$('#gClose').title=t('close');$('#gBody').innerHTML=t('guideHtml');
 $('#q').placeholder=t('searchPh');
 document.querySelectorAll('.lang button').forEach(b=>b.classList.toggle('on',b.dataset.l===LANG));
 buildTypes();doSearch();closePop();applyTheme();
 if(cur>=0||tab==='issues'||tab==='priv')render();else renderHome();
}

// ---------- ricerca ----------
let cur=-1,tab='down';
function doSearch(){
 const q=$('#q').value.trim().toLowerCase();const res=[];
 for(let i=0;i<n;i++){const o=N[i];if(!typeSel.has(o.t))continue;
  if(q&&!(o.n.toLowerCase().includes(q)||(o.a&&o.a.toLowerCase().includes(q))||(o.d&&o.d.toLowerCase().includes(q))))continue;res.push(i);}
 res.sort(cmp);const LIM=400;
 $('#rc').textContent=t('results',res.length,res.length>LIM?LIM:0);
 const ul=$('#res');ul.replaceChildren();
 res.slice(0,LIM).forEach(i=>{const li=el('li');if(i===cur)li.className='sel';li.append(link(i));ul.append(li);});
}
let tmr;$('#q').oninput=()=>{clearTimeout(tmr);tmr=setTimeout(doSearch,120);};

// ---------- navigazione ----------
function route(){const h=location.hash;const m=h.match(/^#n(\d+)$/);
 if(m&&+m[1]<n){cur=+m[1];if(tab==='issues'||tab==='priv')tab=isG(cur)?'down':'up';render();}
 else if(h==='#problemi'){cur=-1;tab='issues';render();}
 else if(h==='#privilegiati'){cur=-1;tab='priv';render();}
 document.querySelectorAll('#res li').forEach(li=>li.classList.toggle('sel',li.firstChild.getAttribute('href')==='#n'+cur));}
window.onhashchange=route;
function renderHome(){const m=$('#main');m.replaceChildren();const d=el('div','empty');
 const a1=el('a','nd',t('tabPriv'));a1.href='#privilegiati';const a2=el('a','nd',t('tabIssues'));a2.href='#problemi';
 d.append(t('home1'),el('br'),t('home2'),a1,t('home3'),a2,t('home4'),el('br'),el('br'),t('home5'));m.append(d);}

function render(){
 {const tp=document.querySelector('.mtip');if(tp)tp.hidden=true;}
 const m=$('#main');m.replaceChildren();
 if(cur>=0){const o=N[cur],inf=el('div','info');
  const h2=el('h2',null,IC[o.t]+' '+o.n);if(o.pv)h2.style.color='var(--rd)';inf.append(h2,el('div','dn',o.dn));
  const kv=el('div','kv');const add=(k,v,h)=>{if(v==null||v==='')return;const s=el('span');s.append(k+': ',el('b',null,String(v)));if(h)s.append(help(h));s.append('   ');kv.append(s);};
  add(t('kType'),TL(o.t)+(o.x?t('kDis'):''),'tipo');add('sAMAccountName',o.a);add(t('kScope'),o.s,'scope');add(t('kCat'),o.c,'cat');add(t('kDesc'),o.d);
  if(isG(cur))add(t('kDirect'),kids[cur].length,'dir');add(t('kMemberOf'),t('nGroups',pars[cur].length),'mof');
  inf.append(kv);
  const pv=privOf(cur);
  if(o.pv||pv.length||o.ac){const al=el('div','alert');
   if(o.pv)al.append(el('div',null,t('privSource')));
   if(pv.length){const d=el('div');d.append(el('b','t',t('privWarn')),' ',o.n,t('privWarn2'));pv.forEach((x,k)=>{if(k)d.append(', ');d.append(link(x));});al.append(d);}
   if(o.ac)al.append(el('div','mut',t('adminCount')));inf.append(al);}
  m.append(inf);}
 const tabs=el('div','tabs');
 const TT={down:'ttDown',up:'ttUp',map:'ttMap',priv:'ttPriv',issues:'ttIssues'},TN={down:'tabDown',up:'tabUp',map:'tabMap',priv:'tabPriv',issues:'tabIssues'};
 (cur>=0?['down','up','map','priv','issues']:['priv','issues']).forEach(k=>{const b=el('button',k===tab?'on':null,t(TN[k]));b.title=t(TT[k]);b.onclick=()=>{tab=k;render();};tabs.append(b);});
 m.append(tabs);
 const body=el('div');m.append(body);
 ({issues:renderIssues,priv:renderPriv,up:renderUp,map:renderMap,down:renderDown})[tab](body);
}

// ---------- CONTENUTO ----------
let showLeaves=true,budget=0;
function treeNode(i,path,auto){
 const li=el('li'),row=el('div','row');
 const kf=kids[i].filter(c=>showLeaves||isG(c));const cyc=path.has(i);
 const tg=el('span','tg',(kf.length&&!cyc)?'▸':'·');
 row.append(tg,link(i,path.size===0));
 if(isG(i))row.append(el('span','cnt',t('direct',kids[i].length,kids[i].filter(isG).length)));
 if(cyc)row.append(el('span','warn',t('cycTree')));
 li.append(row);
 if(kf.length&&!cyc){let open=false,ul=null;tg.style.cursor='pointer';
  const toggle=a=>{open=!open;tg.textContent=open?'▾':'▸';
   if(open&&!ul){ul=el('ul');const np=new Set(path);np.add(i);const LIM=500;
    kf.slice(0,LIM).forEach(c=>{budget--;ul.append(treeNode(c,np,budget>0?a:0));});
    if(kf.length>LIM)ul.append(el('li','more',t('moreMem',kf.length-LIM)));li.append(ul);}
   if(ul)ul.hidden=!open;};
  tg.onclick=()=>toggle(0);if(auto>0)toggle(auto-1);}
 return li;}
function renderDown(b){
 if(!isG(cur)){b.append(el('div','empty',t('notGroup')));return;}
 const all=closure(cur,kids);let u=0,c=0,g=0,x=0,dis=0;all.forEach(i=>{const k=N[i].t;if(k==='g')g++;else if(k==='u'){u++;if(N[i].x)dis++;}else if(k==='c')c++;else x++;});
 const box=el('div','box');
 box.append(csvBtn(()=>{const prev=bfsTree(cur,kids);const rows=[...all].filter(i=>!isG(i)).sort(cmp).map(i=>{const p=chain(prev,i).reverse();
   return[N[i].n,N[i].a,TL(N[i].t),yn(N[i].x),yn(p.length===2),p.length-1,names(p),privOf(i).map(s=>N[s].n).join(', '),N[i].dn];});
  csvDownload(N[cur].n+'_'+t('fEff'),t('colsEff'),rows);}));
 box.append(hh(t('effTitle'),'eff'),el('div',null,t('effLine',u,dis,c,x,g,all.has(cur))));
 const lb=el('button','btn',t('listEff'));lb.type='button';const lst=el('div','cols');lst.hidden=true;lst.style.marginTop='8px';
 lb.onclick=()=>{if(!lst.childElementCount){const arr=[...all].filter(i=>!isG(i)).sort(cmp);arr.slice(0,3000).forEach(i=>{const d=el('div');d.append(link(i));lst.append(d);});if(arr.length>3000)lst.append(el('div','mut',t('more',arr.length-3000)));if(!arr.length)lst.append(el('div','mut',t('none')));}lst.hidden=!lst.hidden;};
 const lw=el('div');lw.style.marginTop='8px';lw.append(lb);box.append(lw,lst);b.append(box);
 const bar=el('div','bar');const l=el('label');const cb=el('input');cb.type='checkbox';cb.checked=showLeaves;cb.onchange=()=>{showLeaves=cb.checked;render();};l.append(cb,' '+t('showLeaves'));
 const ex=el('button',null,t('expandAll'));ex.onclick=()=>draw(60);const co=el('button',null,t('collapse'));co.onclick=()=>draw(1);
 bar.append(l,ex,co,help('tree'));b.append(bar);
 const holder=el('div','box');b.append(holder);
 function draw(depth){budget=3000;const tr=el('ul','tree');tr.append(treeNode(cur,new Set(),depth));holder.replaceChildren(tr);if(budget<=0)holder.append(el('div','mut',t('expandStop')));}
 draw(1);}

// ---------- DOVE È ANNIDATO ----------
function upPaths(i,LIM){const out=[];const path=[i],on=new Set([i]);let trunc=false;
 (function rec(x){if(out.length>=LIM){trunc=true;return;}
  if(!pars[x].length){if(x!==i)out.push({p:path.slice().reverse(),cyc:-1});return;}
  for(const p of pars[x]){if(out.length>=LIM){trunc=true;return;}
   if(on.has(p)){out.push({p:path.slice().reverse(),cyc:p});continue;}
   path.push(p);on.add(p);rec(p);path.pop();on.delete(p);}})(i);
 return{out,trunc};}
function renderUp(b){
 if(!pars[cur].length){b.append(el('div','empty',t('noParents')));return;}
 const anc=closure(cur,pars);const dir=new Set(pars[cur]);
 const box=el('div','box');
 box.append(csvBtn(()=>{const prev=bfsTree(cur,pars);const rows=[...anc].sort(cmp).map(g=>{const p=chain(prev,g);
   return[N[g].n,N[g].a,yn(dir.has(g)),p.length-1,names(p),yn(N[g].pv),N[g].dn];});
  csvDownload(N[cur].n+'_'+t('fUp'),t('colsUp'),rows);}));
 box.append(hh(t('upAll',anc.size,pars[cur].length),'upAll'));
 const cols=el('div','cols');[...anc].sort(cmp).forEach(i=>{const d=el('div');d.append(link(i));if(!dir.has(i))d.append(el('span','cnt',t('indirect')));cols.append(d);});
 box.append(cols);b.append(box);
 const {out,trunc}=upPaths(cur,1000);
 const pb=el('div','box');pb.append(hh(t('paths',out.length,trunc),'paths'),el('div','mut',t('pathsHint')));
 out.sort((a,c)=>a.p.length-c.p.length).forEach(r=>{const d=el('div','path');
  if(r.cyc>=0)d.append(el('span','warn',t('cycWith')),link(r.cyc),el('span','arrow','→'));
  r.p.forEach((x,k)=>{if(k)d.append(el('span','arrow','→'));d.append(link(x,x===cur));});
  d.append(el('span','cnt','  ('+t('levels',r.p.length-1)+')'));pb.append(d);});
 b.append(pb);}

// ---------- MAPPA ----------
let mapUp=99,mapDown=1,mapLeaves=false;
function bfs(s,adj,maxD,ok){const d=new Map([[s,0]]);let fr=[s];for(let k=1;k<=maxD&&fr.length;k++){const nx=[];for(const x of fr)for(const y of adj[x]){if(d.has(y)||!ok(y))continue;d.set(y,k);nx.push(y);}fr=nx;}return d;}
function renderMap(b){
 const bar=el('div','bar');
 const pick=(lbl,val,set)=>{const l=el('label',null,lbl+' ');const s=el('select');[[0,'0'],[1,'1'],[2,'2'],[3,'3'],[5,'5'],[99,t('all')]].forEach(([v,x])=>{const o=el('option',null,x);o.value=v;if(v===val)o.selected=true;s.append(o);});s.onchange=()=>{set(+s.value);render();};l.append(s);return l;};
 const lv=el('label');const cb=el('input');cb.type='checkbox';cb.checked=mapLeaves;cb.onchange=()=>{mapLeaves=cb.checked;render();};lv.append(cb,' '+t('showLeavesMap'));
 const fit=el('button',null,t('fit'));
 const lp=pick(t('lvDown'),mapDown,v=>mapDown=v);lp.append(help('levels'));
 bar.append(pick(t('lvUp'),mapUp,v=>mapUp=v),lp,lv,fit);
 const lg=el('div','mcap');const nmB=()=>el('b',null,N[cur].n);
 lg.append(el('span','cu',t('capUpL')),t('capUp1'),nmB(),t('capUp2'),el('span','sep','·'),el('span','cd',t('capDownL')),t('capDown1'),nmB(),help('map'));
 b.append(bar,lg);
 const up=bfs(cur,pars,mapUp,()=>true),dn=bfs(cur,kids,mapDown,y=>mapLeaves||isG(y));
 const L=new Map();
 const m1=new Map(),o1=new Set();
 function dU(x){if(x===cur)return 0;if(m1.has(x))return m1.get(x);o1.add(x);let mm=-1;for(const c of kids[x])if(up.has(c)&&!o1.has(c)){const v=dU(c);if(v>=0)mm=Math.max(mm,v+1);}o1.delete(x);if(mm<0)mm=up.get(x);m1.set(x,mm);return mm;}
 up.forEach((_,x)=>L.set(x,-dU(x)));
 const m2=new Map(),o2=new Set();
 function dD(y){if(y===cur)return 0;if(m2.has(y))return m2.get(y);o2.add(y);let mm=-1;for(const p of pars[y])if(dn.has(p)&&!o2.has(p)){const v=dD(p);if(v>=0)mm=Math.max(mm,v+1);}o2.delete(y);if(mm<0)mm=dn.get(y);m2.set(y,mm);return mm;}
 dn.forEach((_,y)=>{if(!L.has(y))L.set(y,dD(y));});
 const MAX=400;
 if(L.size>MAX){b.append(el('div','empty',t('tooMany',L.size,MAX)));return;}
 if(L.size===1){b.append(el('div','empty',t('nothing')));return;}
 const ed=[];L.forEach((_,p)=>{for(const c of kids[p])if(L.has(c)&&((up.has(p)&&up.has(c))||(dn.has(p)&&dn.has(c))))ed.push([p,c]);});
 const LV=new Map(L);let dId=-1;const chains=[];const isD=i=>i<0;
 ed.forEach(([p,c])=>{const ch=[p];const lp_=L.get(p),lc=L.get(c);for(let l=lp_+1;l<lc;l++){LV.set(dId,l);ch.push(dId--);}ch.push(c);chains.push(ch);});
 const lvls=[...new Set(LV.values())].sort((a,c)=>a-c);
 const layers=new Map(lvls.map(l=>[l,[]]));LV.forEach((l,i)=>layers.get(l).push(i));
 layers.forEach(a=>a.sort((x,y)=>(isD(x)-isD(y))||(isD(x)?0:cmp(x,y))));
 const nb=new Map([...LV.keys()].map(i=>[i,[]]));chains.forEach(ch=>{for(let k=1;k<ch.length;k++){nb.get(ch[k-1]).push(ch[k]);nb.get(ch[k]).push(ch[k-1]);}});
 const pos=new Map();const setPos=a=>a.forEach((i,k)=>pos.set(i,(k+.5)/a.length));layers.forEach(setPos);
 for(let it=0;it<8;it++){const seq=it%2?[...lvls].reverse():lvls;for(const l of seq){const a=layers.get(l),ref=l+(it%2?1:-1);
  const bc=new Map(a.map(i=>{const ns=nb.get(i).filter(j=>LV.get(j)===ref);return[i,ns.length?ns.reduce((s,j)=>s+pos.get(j),0)/ns.length:pos.get(i)];}));
  a.sort((x,y)=>bc.get(x)-bc.get(y));setPos(a);}}
 const H=34,GAP=22,VG=95;
 const lab=i=>{const s=N[i].n;return IC[N[i].t]+' '+(s.length>30?s.slice(0,29)+'…':s);};
 const W=i=>isD(i)?8:Math.min(250,Math.max(90,lab(i).length*7+30));
 const X=new Map(),Y=new Map();
 layers.forEach((a,l)=>{const tot=a.reduce((s,i)=>s+W(i),0)+GAP*(a.length-1);let x=-tot/2;a.forEach(i=>{X.set(i,x+W(i)/2);Y.set(i,l*VG);x+=W(i)+GAP;});});
 let x0=Infinity,x1=-Infinity;LV.forEach((_,i)=>{x0=Math.min(x0,X.get(i)-W(i)/2);x1=Math.max(x1,X.get(i)+W(i)/2);});
 const y0=lvls[0]*VG-H/2,y1=lvls[lvls.length-1]*VG+H/2;
 const NS='http://www.w3.org/2000/svg';const sv=(tg,a)=>{const e=document.createElementNS(NS,tg);for(const k in a)e.setAttribute(k,a[k]);return e;};
 const svg=sv('svg',{class:'map'});
 const defs=sv('defs',{});[['ar','arh'],['aw','arw'],['ab','arb']].forEach(([id,c])=>{const mk=sv('marker',{id,viewBox:'0 0 10 10',refX:'10',refY:'5',markerWidth:'7',markerHeight:'7',orient:'auto'});mk.append(sv('path',{d:'M0,0L10,5L0,10z',class:c}));defs.append(mk);});
 svg.append(defs);
 const gE=sv('g',{}),gN=sv('g',{});svg.append(gE,gN);
 lvls.forEach(l=>{const tx=sv('text',{x:x0-12,y:l*VG+4,'text-anchor':'end',class:'lvl'});tx.textContent=l===0?t('selected'):(l<0?`${-l}↑`:`${l}↓`);gE.append(tx);});
 const edgeEls=[],nodeEls=new Map();
 IS=IS||computeIssues();const scc=new Map();IS.cyc.forEach((comp,k)=>comp.forEach(i=>scc.set(i,k)));
 chains.forEach(ch=>{const p=ch[0],c=ch[ch.length-1];const back=L.get(c)<=L.get(p);const cy=back||(scc.has(p)&&scc.get(p)===scc.get(c));
  let dPath;
  if(!back){dPath=`M${X.get(p)},${Y.get(p)+H/2}`;
   for(let k=1;k<ch.length;k++){const a=ch[k-1],q=ch[k];const ya=Y.get(a)+(isD(a)?0:H/2),yb=Y.get(q)-(isD(q)?0:H/2),mid=(ya+yb)/2;
    dPath+=` C${X.get(a)},${mid} ${X.get(q)},${mid} ${X.get(q)},${yb}`;}}
  else{const xa=X.get(p),xb=X.get(c);let ya,yb,ca,cb2,off=0;
   if(L.get(c)<L.get(p)){ya=Y.get(p)-H/2;yb=Y.get(c)+H/2;ca=ya-45;cb2=yb+45;off=70;}
   else{ya=Y.get(p)+H/2;yb=Y.get(c)+H/2;ca=ya+45;cb2=yb+45;}
   dPath=`M${xa},${ya} C${xa+off},${ca} ${xb+off},${cb2} ${xb},${yb}`;}
  const pa=sv('path',{d:dPath,class:'e'+(cy?' bk':''),'marker-end':`url(#${cy?'aw':'ar'})`});edgeEls.push({el:pa,p,c,mk:pa.getAttribute('marker-end')});
  const tt=sv('title',{});tt.textContent=t('edge',N[p].n,N[c].n,cy);pa.append(tt);gE.append(pa);});
 function between(i){if(i===cur)return null;let S;
  if(L.get(i)<0)S=new Set([...closure(i,kids)].filter(x=>up.has(x)));else S=new Set([...closure(i,pars)].filter(x=>dn.has(x)));
  S.add(i);S.add(cur);return S;}
 let tip=document.querySelector('.mtip');if(!tip){tip=el('div','mtip');document.body.append(tip);}tip.hidden=true;
 function via(i){const up_=L.get(i)<0,adj=up_?pars:kids,inS=up_?up:dn,prev=new Map([[cur,-1]]),q=[cur];
  while(q.length){const x=q.shift();if(x===i)break;for(const y of adj[x])if(inS.has(y)&&!prev.has(y)){prev.set(y,x);q.push(y);}}
  if(!prev.has(i))return[];const path=[];for(let x=i;x!==-1;x=prev.get(x))path.push(x);return up_?path:path.reverse();}
 function showTip(i,e){
  const B=x=>el('b',null,x),nm=N[cur].n;tip.replaceChildren();const d=el('div');
  if(i===cur){d.append(isG(i)?t('tipSelG'):t('tipSelO'));if(isG(i))d.append(el('br'),t('tipSel2'));}
  else if(L.get(i)<0){
   if(pars[cur].includes(i))d.append('⬆ ',B(nm),t('isMemberOfThis'));
   else{d.append('⬆ ',B(nm),t('isNestedVia'),el('br'),via(i).map(x=>N[x].n).join('  →  '));}
  }else{
   if(kids[cur].includes(i))d.append('⬇ ',B(N[i].n),t('isMemberOf'),B(nm),'.');
   else{d.append('⬇ ',B(N[i].n),t('isMemberOf'),B(nm),t('through'),el('br'),via(i).map(x=>N[x].n).join('  →  '));}
  }
  tip.append(d);
  if(N[i].pv)tip.append(el('div','r',t('privSource')));else if(privOf(i).length)tip.append(el('div','r',t('tipPriv')));
  if(N[i].x)tip.append(el('div','k',t('tipDis')));if(i!==cur)tip.append(el('div','k',t('tipClick')));
  tip.hidden=false;const r=tip.getBoundingClientRect();let x=e.clientX+14,y=e.clientY+14;
  if(x+r.width>innerWidth-8)x=e.clientX-r.width-14;if(y+r.height>innerHeight-8)y=e.clientY-r.height-14;
  tip.style.left=x+'px';tip.style.top=y+'px';}
 let moved=false;
 L.forEach((l,i)=>{const w=W(i);const cls=i===cur?'n-sel':!isG(i)?'n-lf':l<0?'n-up':'n-dn';
  const g=sv('g',{class:'nd '+cls+(N[i].x?' dis':'')+(N[i].pv?' pvn':''),transform:`translate(${X.get(i)-w/2},${Y.get(i)-H/2})`});
  g.append(sv('rect',{width:w,height:H,rx:6}));const tx=sv('text',{x:w/2,y:H/2+4,'text-anchor':'middle'});tx.textContent=lab(i);g.append(tx);
  nodeEls.set(i,g);
  g.addEventListener('mousemove',e=>showTip(i,e));
  g.addEventListener('mouseenter',e=>{showTip(i,e);const S=between(i);if(!S)return;nodeEls.forEach((ge,k)=>ge.classList.toggle('dim',!S.has(k)));edgeEls.forEach(o=>{const on=S.has(o.p)&&S.has(o.c);o.el.classList.toggle('hl',on);o.el.classList.toggle('dim',!on);if(on)o.el.setAttribute('marker-end','url(#ab)');});});
  g.addEventListener('mouseleave',()=>{tip.hidden=true;nodeEls.forEach(ge=>ge.classList.remove('dim'));edgeEls.forEach(o=>{o.el.classList.remove('hl','dim');o.el.setAttribute('marker-end',o.mk);});});
  g.addEventListener('click',()=>{if(!moved)location.hash='n'+i;});gN.append(g);});
 const pad=40;let vb;const setVB=()=>svg.setAttribute('viewBox',`${vb.x} ${vb.y} ${vb.w} ${vb.h}`);
 const doFit=()=>{vb={x:x0-pad-70,y:y0-pad,w:(x1-x0)+2*pad+70,h:(y1-y0)+2*pad};setVB();};doFit();fit.onclick=doFit;
 const scale=()=>{const r=svg.getBoundingClientRect();return Math.max(vb.w/r.width,vb.h/r.height);};
 let drag=null;
 svg.addEventListener('pointerdown',e=>{drag={x:e.clientX,y:e.clientY};moved=false;});
 svg.addEventListener('pointermove',e=>{if(!drag)return;const dx=e.clientX-drag.x,dy=e.clientY-drag.y;if(!moved&&Math.abs(dx)+Math.abs(dy)<4)return;if(!moved){moved=true;svg.setPointerCapture(e.pointerId);svg.classList.add('drag');}const s=scale();vb.x-=dx*s;vb.y-=dy*s;drag={x:e.clientX,y:e.clientY};setVB();});
 const end=()=>{drag=null;svg.classList.remove('drag');};svg.addEventListener('pointerup',end);svg.addEventListener('pointercancel',end);
 svg.addEventListener('wheel',e=>{e.preventDefault();const r=svg.getBoundingClientRect(),s=scale();
  const cx=vb.x+(e.clientX-r.left-(r.width-vb.w/s)/2)*s,cy=vb.y+(e.clientY-r.top-(r.height-vb.h/s)/2)*s;
  const f=e.deltaY>0?1.15:1/1.15;vb.x=cx-(cx-vb.x)*f;vb.y=cy-(cy-vb.y)*f;vb.w*=f;vb.h*=f;setVB();},{passive:false});
 b.append(svg);}

// ---------- PRIVILEGIATI ----------
function renderPriv(b){
 if(!PSRC.length){b.append(el('div','empty',t('privNone')));return;}
 const box=el('div','box red');
 box.append(csvBtn(()=>{const rows=[];PSRC.forEach(s=>{const prev=bfsTree(s,kids);[...closure(s,kids)].filter(i=>!isG(i)).sort(cmp).forEach(i=>{const p=chain(prev,i).reverse();
   rows.push([N[s].n,N[i].n,N[i].a,TL(N[i].t),yn(N[i].x),yn(p.length===2),p.length-1,names(p),N[i].dn]);});});
  csvDownload(D.domain+'_'+t('fPriv'),t('colsPriv'),rows);}));
 box.append(hh(t('privTitle'),'priv'));
 const tb=el('table');const hr=el('tr');[t('thGroup'),t('thDirect'),t('thEff'),t('thEnabled'),t('thNested')].forEach(x=>hr.append(el('th',null,x)));tb.append(hr);
 PSRC.forEach(s=>{const eff=[...closure(s,kids)].filter(i=>!isG(i));const en=eff.filter(i=>!N[i].x).length;const nested=eff.filter(i=>!kids[s].includes(i)).length;
  const r=el('tr');const c0=el('td');c0.append(link(s));r.append(c0,el('td','num',String(kids[s].length)),el('td','num',String(eff.length)),el('td','num',String(en)),el('td','num',String(nested)));tb.append(r);});
 box.append(tb);b.append(box);
 // account privilegiati solo tramite annidamento
 const hidden=[];PV.forEach((srcs,i)=>{if(isG(i))return;if(srcs.some(s=>kids[s].includes(i)))return;hidden.push(i);});hidden.sort(cmp);
 const hb=el('div','box red');hb.append(hh(t('hiddenTitle',hidden.length),'hidden'));
 if(!hidden.length)hb.append(el('div','mut',t('hiddenNone')));
 else{const tb2=el('table');const h2=el('tr');[t('thAccount'),t('thVia'),t('thPath')].forEach(x=>h2.append(el('th',null,x)));tb2.append(h2);
  hidden.slice(0,1000).forEach(i=>{const srcs=PV.get(i);let best=null;srcs.forEach(s=>{const p=chain(bfsTree(s,kids),i).reverse();if(!best||p.length<best.length)best=p;});
   const r=el('tr');const c0=el('td');c0.append(link(i));const c1=el('td');srcs.forEach((s,k)=>{if(k)c1.append(', ');c1.append(link(s));});
   const c2=el('td');best.forEach((x,k)=>{if(k)c2.append(el('span','arrow','→'));c2.append(link(x,x===i));});r.append(c0,c1,c2);tb2.append(r);});
  hb.append(tb2);if(hidden.length>1000)hb.append(el('div','mut',t('more',hidden.length-1000)));}
 b.append(hb);}

// ---------- PROBLEMI ----------
let IS=null;
function computeIssues(){
 const index=new Array(n).fill(-1),low=new Array(n).fill(0),on=new Array(n).fill(false),st=[],cyc=[];let ix=0;
 for(let s=0;s<n;s++){if(!isG(s)||index[s]>=0)continue;
  const work=[[s,0]];index[s]=low[s]=ix++;st.push(s);on[s]=true;
  while(work.length){const top=work[work.length-1],v=top[0],ch=kids[v];
   if(top[1]<ch.length){const w=ch[top[1]++];if(!isG(w))continue;
    if(index[w]<0){index[w]=low[w]=ix++;st.push(w);on[w]=true;work.push([w,0]);}else if(on[w])low[v]=Math.min(low[v],index[w]);}
   else{work.pop();if(work.length){const u=work[work.length-1][0];low[u]=Math.min(low[u],low[v]);}
    if(low[v]===index[v]){const comp=[];let w;do{w=st.pop();on[w]=false;comp.push(w);}while(w!==v);
     if(comp.length>1||kids[v].includes(v))cyc.push(comp.sort(cmp));}}}}
 const dep=new Array(n).fill(-1),state=new Array(n).fill(0);
 for(let s=0;s<n;s++){if(!isG(s)||dep[s]>=0)continue;const work=[[s,0]];state[s]=1;
  while(work.length){const top=work[work.length-1],v=top[0],ps=pars[v];
   if(top[1]<ps.length){const p=ps[top[1]++];if(isG(p)&&dep[p]<0&&state[p]===0){state[p]=1;work.push([p,0]);}}
   else{let mm=0;for(const p of ps)if(isG(p)&&dep[p]>=0)mm=Math.max(mm,dep[p]+1);dep[v]=mm;state[v]=2;work.pop();}}}
 const groups=[];for(let i=0;i<n;i++)if(isG(i))groups.push(i);
 const deep=groups.filter(i=>dep[i]>0).sort((a,c)=>dep[c]-dep[a]||cmp(a,c));
 const hist={};groups.forEach(i=>hist[dep[i]]=(hist[dep[i]]||0)+1);
 const empty=groups.filter(i=>!kids[i].length).sort(cmp);
 const roots=groups.filter(i=>!pars[i].some(isG)&&kids[i].some(isG)).sort(cmp);
 return{cyc,deep,dep,hist,empty,roots};}
function renderIssues(b){
 IS=IS||computeIssues();
 const c=el('div','box');c.append(hh(t('cycTitle',IS.cyc.length),'cyc'));
 if(!IS.cyc.length)c.append(el('div','mut',t('noCycles')));
 IS.cyc.forEach(comp=>{const d=el('div','path');d.append(el('span','warn',t('cycGroups',comp.length)));comp.forEach((x,k)=>{if(k)d.append(el('span','arrow','·'));d.append(link(x));});c.append(d);});
 b.append(c);
 const h=el('div','box');h.append(hh(t('depthTitle'),'depth'));
 const tb=el('table');const hr=el('tr');hr.append(el('th',null,t('thLevel')),el('th',null,t('thGroups')));tb.append(hr);
 Object.keys(IS.hist).sort((a,c)=>a-c).forEach(k=>{const r=el('tr');r.append(el('td',null,k==='0'?t('notNested'):k),el('td','num',String(IS.hist[k])));tb.append(r);});
 h.append(tb);b.append(h);
 const d=el('div','box');d.append(hh(t('deepTitle',Math.min(30,IS.deep.length),IS.deep.length),'deep'),el('div','mut',t('deepHint')));
 const t2=el('table');IS.deep.slice(0,30).forEach(i=>{const r=el('tr');const a=el('td');a.append(link(i));r.append(el('td',null,t('levels',IS.dep[i])),a);t2.append(r);});d.append(t2);b.append(d);
 const r=el('div','box');r.append(hh(t('rootsTitle',IS.roots.length),'roots'));
 const rc=el('div','cols');IS.roots.slice(0,500).forEach(i=>{const x=el('div');x.append(link(i),el('span','cnt',t('subgroups',kids[i].filter(isG).length)));rc.append(x);});r.append(rc);b.append(r);
 const e=el('div','box');e.append(hh(t('emptyTitle',IS.empty.length),'empty'));
 if(!D.members)e.append(el('div','mut',t('emptyNoMem')));
 const ec=el('div','cols');IS.empty.slice(0,1000).forEach(i=>{const x=el('div');x.append(link(i));ec.append(x);});if(IS.empty.length>1000)ec.append(el('div','mut',t('more',IS.empty.length-1000)));e.append(ec);b.append(e);}

applyLang();
if(location.hash)route();
else if(D.focus){const fi=N.findIndex(o=>o.dn===D.focus);if(fi>=0)location.hash='n'+fi;}
</script></body></html>
'@

$html = $template.Replace('__DATA__', $json)
[System.IO.File]::WriteAllText($path, $html, (New-Object System.Text.UTF8Encoding $false))
Write-Host ($Txt.done -f $path)
if ($interactive) {
    $r = (Read-Host $Txt.askOpen).Trim()
    if ($r -notmatch '^(n|no)$') { Invoke-Item -LiteralPath $path }
}
