<#PSScriptInfo
.VERSION 1.0.0
.AUTHOR git-mng
.COPYRIGHT (c) Hicham_maaroufi. MIT License.
.PROJECTURI https://github.com/git-mng/ad-nesting-map
#>
<#
.SYNOPSIS
    IT: Crea (o rimuove) una struttura di gruppi annidati di TEST intorno a un gruppo esistente,
        per provare Export-ADNesting.ps1.
    EN: Creates (or removes) a TEST nested-group structure around an existing group,
        to try Export-ADNesting.ps1.

.DESCRIPTION
    IT: Tutti gli oggetti creati hanno prefisso "tst-nest-" (gruppi) o "tst.nest." (utenti),
        descrizione "TEST nesting" e stanno nella OU indicata con -Path.
        Il gruppo di destinazione NON viene creato ne' cancellato: deve esistere.
        Usare solo in ambienti di test.
    EN: All created objects use the "tst-nest-" (groups) or "tst.nest." (users) prefix,
        description "TEST nesting", and live in the OU given with -Path.
        The target group is NOT created or deleted: it must already exist.
        Use in test environments only.

    Struttura / Structure  (A -> B = A contiene B / A contains B):

      tst-nest-L3-root -> tst-nest-L2-all -> tst-nest-L1-rdp -> <TargetGroup>
      tst-nest-DL-policy -> <TargetGroup>
      <TargetGroup> -> tst-nest-sub-helpdesk -> tst-nest-sub-helpdesk-L2 -> tst.nest.user1
      <TargetGroup> -> tst-nest-sub-helpdesk -> tst.nest.user2
      <TargetGroup> -> tst.nest.user3

      -IncludeCycle:
      tst-nest-cycle-a -> <TargetGroup>
      tst-nest-cycle-a -> tst-nest-cycle-b -> tst-nest-cycle-a

    Gruppi sopra = DomainLocal, gruppi sotto = Global: compatibili con qualunque ambito del gruppo.
    Groups above = DomainLocal, groups below = Global: compatible with any target group scope.
    Utenti creati DISABILITATI e senza password. / Users are created DISABLED, without password.

.PARAMETER TargetGroup
    Gruppo esistente (nome, sAMAccountName o DN). / Existing group (name, sAMAccountName or DN).
.PARAMETER Path
    DN della OU in cui creare (o da cui rimuovere) gli oggetti di test.
    DN of the OU where test objects are created (or removed from).
.PARAMETER IncludeCycle
    Crea anche un ciclo di annidamento. / Also creates a nesting cycle.
.PARAMETER Cleanup
    Rimuove tutti gli oggetti di test dalla OU. / Removes all test objects from the OU.
.PARAMETER Language
    it | en (default it).
.PARAMETER Server
    Dominio o domain controller (opzionale). / Domain or domain controller (optional).

.EXAMPLE
    .\New-TestNesting.ps1 -TargetGroup "GG_Test" -Path "OU=Test,DC=contoso,DC=local" -IncludeCycle
.EXAMPLE
    .\New-TestNesting.ps1 -Cleanup -Path "OU=Test,DC=contoso,DC=local" -Language en
#>
[CmdletBinding(DefaultParameterSetName = 'Create')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Create')][string]$TargetGroup,
    [Parameter(Mandatory)][string]$Path,
    [Parameter(ParameterSetName = 'Create')][switch]$IncludeCycle,
    [Parameter(Mandatory, ParameterSetName = 'Cleanup')][switch]$Cleanup,
    [ValidateSet('it', 'en')][string]$Language = 'it',
    [string]$Server
)

$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory

$Txt = @{
    it = @{
        target = 'Destinazione: {0} (ambito {1})'; notFound = 'Gruppo di destinazione non trovato: {0}'
        ouNotFound = 'OU non trovata: {0}'; above = 'Gruppi sopra...'; below = 'Gruppi sotto...'; users = 'Utenti...'
        links = 'Annidamenti...'; cycle = 'Ciclo...'; gExists = '  = gruppo esiste: {0}'; gNew = '  + gruppo creato: {0} ({1})'
        uExists = '  = utente esiste: {0}'; uNew = '  + utente creato: {0} (disabilitato)'
        mExists = '  = gia'' membro: {0} in {1}'; mNew = '  + {0}  contiene  {1}'
        done = 'Fatto. Ora genera il report, ad esempio:'; toRemove = 'Da rimuovere: {0} gruppi, {1} utenti'
        confirm = 'Confermi la rimozione? (s/n)'; cancelled = 'Annullato.'; removed = 'Fatto. Il gruppo di destinazione non e'' stato toccato.'
        yes = '^(s|si|y|yes)$'
    }
    en = @{
        target = 'Target: {0} (scope {1})'; notFound = 'Target group not found: {0}'
        ouNotFound = 'OU not found: {0}'; above = 'Groups above...'; below = 'Groups below...'; users = 'Users...'
        links = 'Nesting...'; cycle = 'Cycle...'; gExists = '  = group exists: {0}'; gNew = '  + group created: {0} ({1})'
        uExists = '  = user exists: {0}'; uNew = '  + user created: {0} (disabled)'
        mExists = '  = already a member: {0} in {1}'; mNew = '  + {0}  contains  {1}'
        done = 'Done. Now generate the report, for example:'; toRemove = 'To remove: {0} groups, {1} users'
        confirm = 'Confirm removal? (y/n)'; cancelled = 'Cancelled.'; removed = 'Done. The target group was not touched.'
        yes = '^(y|yes|s|si)$'
    }
}[$Language]

$common = @{}
if ($Server) { $common.Server = $Server }
$Desc = 'TEST nesting'

try { [void](Get-ADObject -Identity $Path @common) } catch { throw ($Txt.ouNotFound -f $Path) }

# --- pulizia / cleanup -------------------------------------------------------------------
if ($Cleanup) {
    $g = @(Get-ADGroup -Filter "Name -like 'tst-nest-*'" -SearchBase $Path -SearchScope OneLevel @common)
    $u = @(Get-ADUser  -Filter "SamAccountName -like 'tst.nest.*'" -SearchBase $Path -SearchScope OneLevel @common)
    Write-Host ($Txt.toRemove -f $g.Count, $u.Count)
    $g + $u | ForEach-Object { Write-Host "  - $($_.DistinguishedName)" }
    if (($g.Count + $u.Count) -eq 0) { return }
    if ((Read-Host $Txt.confirm).Trim() -notmatch $Txt.yes) { Write-Host $Txt.cancelled; return }
    $g | Remove-ADGroup -Confirm:$false @common
    $u | Remove-ADUser  -Confirm:$false @common
    Write-Host $Txt.removed
    return
}

# --- destinazione / target ------------------------------------------------------------------
$target = $null
try { $target = Get-ADGroup -Identity $TargetGroup @common } catch {
    $f = @(Get-ADGroup -Filter ("Name -eq '{0}'" -f ($TargetGroup -replace "'", "''")) @common)
    if ($f.Count -eq 1) { $target = $f[0] }
}
if (-not $target) { throw ($Txt.notFound -f $TargetGroup) }
$TargetDN = $target.DistinguishedName
Write-Host ($Txt.target -f $target.Name, $target.GroupScope)

# --- funzioni / functions -------------------------------------------------------------------
function Set-TestGroup([string]$Name, [string]$Scope) {
    $g = Get-ADGroup -Filter "Name -eq '$Name'" -SearchBase $Path -SearchScope OneLevel @common
    if ($g) { Write-Host ($Txt.gExists -f $Name); return $g.DistinguishedName }
    New-ADGroup -Name $Name -SamAccountName $Name -GroupScope $Scope -GroupCategory Security -Path $Path -Description $Desc @common
    Write-Host ($Txt.gNew -f $Name, $Scope)
    return "CN=$Name,$Path"
}
function Set-TestUser([string]$Sam) {
    $u = Get-ADUser -Filter "SamAccountName -eq '$Sam'" @common
    if ($u) { Write-Host ($Txt.uExists -f $Sam); return $u.DistinguishedName }
    New-ADUser -Name $Sam -SamAccountName $Sam -Path $Path -Enabled $false -Description $Desc @common
    Write-Host ($Txt.uNew -f $Sam)
    return "CN=$Sam,$Path"
}
function Add-TestMember([string]$ParentDN, [string]$ChildDN) {
    $current = (Get-ADGroup -Identity $ParentDN -Properties member @common).member
    $pn = ($ParentDN -split ',')[0]; $cn = ($ChildDN -split ',')[0]
    if ($current -contains $ChildDN) { Write-Host ($Txt.mExists -f $cn, $pn); return }
    Add-ADGroupMember -Identity $ParentDN -Members $ChildDN @common
    Write-Host ($Txt.mNew -f $pn, $cn)
}

# --- creazione / creation ---------------------------------------------------------------------
Write-Host $Txt.above
$L3 = Set-TestGroup 'tst-nest-L3-root'   'DomainLocal'
$L2 = Set-TestGroup 'tst-nest-L2-all'    'DomainLocal'
$L1 = Set-TestGroup 'tst-nest-L1-rdp'    'DomainLocal'
$DL = Set-TestGroup 'tst-nest-DL-policy' 'DomainLocal'

Write-Host $Txt.below
$S1 = Set-TestGroup 'tst-nest-sub-helpdesk'    'Global'
$S2 = Set-TestGroup 'tst-nest-sub-helpdesk-L2' 'Global'

Write-Host $Txt.users
$U1 = Set-TestUser 'tst.nest.user1'
$U2 = Set-TestUser 'tst.nest.user2'
$U3 = Set-TestUser 'tst.nest.user3'

Write-Host $Txt.links
Add-TestMember $L3 $L2
Add-TestMember $L2 $L1
Add-TestMember $L1 $TargetDN
Add-TestMember $DL $TargetDN
Add-TestMember $TargetDN $S1
Add-TestMember $S1 $S2
Add-TestMember $S2 $U1
Add-TestMember $S1 $U2
Add-TestMember $TargetDN $U3

if ($IncludeCycle) {
    Write-Host $Txt.cycle
    $CA = Set-TestGroup 'tst-nest-cycle-a' 'DomainLocal'
    $CB = Set-TestGroup 'tst-nest-cycle-b' 'DomainLocal'
    Add-TestMember $CA $TargetDN
    Add-TestMember $CA $CB
    Add-TestMember $CB $CA
}

Write-Host ''
Write-Host $Txt.done
Write-Host "  .\Export-ADNesting.ps1 -Language $Language -Group `"$($target.Name)`""
