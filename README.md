# AD Nesting Map

[![Lint](https://github.com/git-mng/ad-nesting-map/actions/workflows/lint.yml/badge.svg)](https://github.com/git-mng/ad-nesting-map/actions/workflows/lint.yml)
![PowerShell 5.1 | 7](https://img.shields.io/badge/PowerShell-5.1%20%7C%207-5391FE)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

**English** · [Italiano](#italiano)

A PowerShell script that reads Active Directory groups and turns their **nesting** into a single, self-contained, offline **HTML report**: who is inside a group, where a group is nested, a visual map, and — above all — **who is an administrator only through nesting**.

![Map](docs/images/map.png)

👉 Try it without AD: download [`examples/AD-Nesting_demo-contoso.html`](examples/AD-Nesting_demo-contoso.html) and open it in a browser (fictitious data).

## Why

In AD a group can be a member of another group, and permissions flow down the chain. A user can end up with access — even Domain Admin rights — that you never see by looking at their direct groups. This tool makes those chains visible.

## Features

- **Contents** – what is inside a group, level by level, and its *effective* members (nesting resolved).
- **Where it is nested** – every group an object belongs to, directly or indirectly, with the full chains.
- **Map** – layered graph: groups above (where it is nested) and members below; hover a box to highlight its path.
- **Privileged 🛡** – built-in administrative groups detected **by SID** (works with localized AD), and the list of accounts that are admins **only through nesting**.
- **Issues** – nesting cycles, depth distribution, deepest groups, root groups, empty groups.
- **CSV export** – effective members, group membership, privileged accounts (Excel-ready).
- **Single-group mode** – analyze just one group and its chain (fast, uses `LDAP_MATCHING_RULE_IN_CHAIN`).
- Italian / English interface, light / dark theme, `?` help popups and a built-in guide.
- One HTML file, no external libraries, no internet connection required.

| Where it is nested | Privileged accounts |
|---|---|
| ![Where it is nested](docs/images/where-nested.png) | ![Privileged](docs/images/privileged.png) |

| Issues | Contents (dark theme) |
|---|---|
| ![Issues](docs/images/issues.png) | ![Contents](docs/images/contents-dark.png) |

## Requirements

- Windows PowerShell 5.1 or PowerShell 7+
- **ActiveDirectory** module (RSAT) on a domain-joined machine
- Read access to AD (a standard domain user is enough)
- A modern browser to open the report (Edge, Chrome, Firefox)

## Usage

```powershell
# files downloaded from the internet are blocked by Windows: unblock them once
Get-ChildItem -Recurse *.ps1 | Unblock-File

# interactive: asks language, domain, what to analyze and where to save
.\Export-ADNesting.ps1
```

```
Lingua / Language:   1 = Italiano   2 = English
Domain to analyze [contoso.local]:
What to analyze?   1 = whole domain or an OU   2 = a single group
Where to save the report? Folder or file (Enter = ...\AD-Nesting_contoso.local_20261201-1000.html):
```

**Usage examples:** (e.g. scheduled task):

```powershell
# whole domain
.\Export-ADNesting.ps1 -Language en -Domain contoso.local -OutFile C:\Reports

# one OU, groups only
.\Export-ADNesting.ps1 -Language en -Domain contoso.local -SearchBase "OU=Groups,DC=contoso,DC=local" -NoMembers

# a single group
.\Export-ADNesting.ps1 -Language en -Domain contoso.local -Group "GG_IT_Helpdesk" -OutFile C:\Reports
```

| Parameter | Description |
|---|---|
| `-Language` | `it` or `en` (asked if omitted) |
| `-Domain` | Domain DNS name (asked if omitted; when passed, no questions are asked) |
| `-SearchBase` | OU to read groups from (default: whole domain) |
| `-Group` | Analyze a single group (name, sAMAccountName or DN) |
| `-OutFile` | Folder or `.html` file (default: `AD-Nesting_<domain>[_<group>]_<date-time>.html`) |
| `-Credential` | Alternate credentials |
| `-NoMembers` | Groups only, no users/computers (smaller, faster) |

### Test structure

`tools/New-TestNesting.ps1` creates a small nested structure (with an optional cycle) around an existing group, to see how the report looks. **Test environments only.**

```powershell
.\tools\New-TestNesting.ps1 -TargetGroup "GG_Test" -Path "OU=Test,DC=contoso,DC=local" -IncludeCycle -Language en
.\Export-ADNesting.ps1 -Language en -Domain contoso.local -Group "GG_Test"
.\tools\New-TestNesting.ps1 -Cleanup -Path "OU=Test,DC=contoso,DC=local" -Language en
```

## Limits

- The report is a **snapshot** taken at export time.
- The **primary group** (usually Domain Users) is not shown: AD does not store it in `member` / `memberOf`.
- Members from other domains/forests appear as *external* and are not expanded.
- The report contains names and DNs from your directory: **treat it as confidential** and do not publish it.

## License

[MIT](LICENSE)

---

<a id="italiano"></a>

# AD Nesting Map (Italiano)

Uno script PowerShell che legge i gruppi di Active Directory e trasforma il loro **annidamento** in un unico **report HTML** autonomo e offline: cosa c'è dentro un gruppo, dove è annidato, una mappa visiva e soprattutto **chi è amministratore solo tramite annidamento**.

👉 Provalo senza AD: scarica [`examples/AD-Nesting_demo-contoso.html`](examples/AD-Nesting_demo-contoso.html) e aprilo nel browser (dati inventati; pulsante IT/EN in alto).

## Perché

In AD un gruppo può essere membro di un altro gruppo e i permessi scendono lungo la catena. Un utente può ritrovarsi con accessi — anche da Domain Admin — che non vedi guardando solo i suoi gruppi diretti. Questo strumento rende visibili quelle catene.

## Funzioni

- **Contenuto** – cosa c'è dentro un gruppo, livello per livello, e i membri *effettivi* (annidamento risolto).
- **Dove è annidato** – tutti i gruppi di cui un oggetto fa parte, anche indirettamente, con le catene complete.
- **Mappa** – grafo a livelli: sopra i gruppi in cui è annidato, sotto i suoi membri; passando il mouse si evidenzia la strada.
- **Privilegiati 🛡** – gruppi amministrativi di sistema riconosciuti **dal SID** (funziona anche con AD in italiano) e gli account amministratori **solo tramite annidamento**.
- **Problemi** – cicli, profondità, gruppi più annidati, gruppi radice, gruppi vuoti.
- **Esporta CSV** – membri effettivi, gruppi di appartenenza, account privilegiati (pronti per Excel).
- **Un solo gruppo** – analizza solo un gruppo e la sua catena (veloce, usa `LDAP_MATCHING_RULE_IN_CHAIN`).
- Interfaccia italiano / inglese, tema chiaro / scuro, popup di aiuto `?` e guida integrata.
- Un solo file HTML, nessuna libreria esterna, nessuna connessione a internet.

## Requisiti

- Windows PowerShell 5.1 oppure PowerShell 7+
- Modulo **ActiveDirectory** (RSAT) su un PC nel dominio
- Accesso in lettura ad AD (basta un utente di dominio normale)
- Un browser moderno per aprire il report (Edge, Chrome, Firefox)

## Uso

```powershell
# i file scaricati da internet sono bloccati da Windows: sbloccali una volta
Get-ChildItem -Recurse *.ps1 | Unblock-File

# interattivo: chiede lingua, dominio, cosa analizzare e dove salvare
.\Export-ADNesting.ps1
```

**Esempi di utilizzo:** (es. attività pianificata):

```powershell
.\Export-ADNesting.ps1 -Language it -Domain contoso.local -OutFile C:\Report
.\Export-ADNesting.ps1 -Language it -Domain contoso.local -SearchBase "OU=Gruppi,DC=contoso,DC=local"
.\Export-ADNesting.ps1 -Language it -Domain contoso.local -Group "GG_IT_Helpdesk" -OutFile C:\Report
```

I parametri sono descritti nella tabella della sezione inglese e con `Get-Help .\Export-ADNesting.ps1 -Full`.

### Struttura di test

`tools/New-TestNesting.ps1` crea una piccola struttura annidata (con ciclo opzionale) intorno a un gruppo esistente, per vedere come appare il report. **Solo in ambienti di test.**

```powershell
.\tools\New-TestNesting.ps1 -TargetGroup "GG_Test" -Path "OU=Test,DC=contoso,DC=local" -IncludeCycle
.\Export-ADNesting.ps1 -Language it -Domain contoso.local -Group "GG_Test"
.\tools\New-TestNesting.ps1 -Cleanup -Path "OU=Test,DC=contoso,DC=local"
```

## Limiti

- Il report è una **fotografia** al momento dell'esportazione.
- Il **gruppo primario** (di solito Domain Users) non compare: AD non lo registra in `member` / `memberOf`.
- I membri di altri domini/foreste compaiono come *esterni* e non vengono espansi.
- Il report contiene nomi e DN della tua directory: **trattalo come riservato** e non pubblicarlo.

## Licenza

[MIT](LICENSE)
