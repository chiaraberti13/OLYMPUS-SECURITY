# Inventario degli engine esterni

Roadmap: **TOOLS-4**. Le tabelle qui sotto sono **generate**: derivano dai manifest
`src/olympus/engines/<nome>/engine.toml` (pin, upstream, distribuzione), dal registry
`olympus.integrations.scanners` (categoria, licenza, presenza nell'immagine) e dal ledger
`olympus.integrations.maturity` (stato). Non modificarle a mano: `tests/unit/test_engine_inventory_doc.py`
fallisce quando il file diverge, e `python scripts/generate_engine_inventory.py --write` le riscrive.

Nessun engine è `production-ready`. Nessuna riga del ledger è stata promossa da questo lavoro.

## Come leggere le tabelle

- **Stato**: scala di `docs/scanner-maturity.md`. L'asse è la maturità *del progetto*, non la presenza su questa macchina.
- **Mandatory**: l'engine fa parte della baseline d'infrastruttura (`nmap`, `nuclei`, `httpx`): i default di
  `recommended_scanner`, dello Smart Scan e del profilo Athena `deep`. Un test blocca l'insieme: allargarlo è una
  decisione da rivedere, non un effetto collaterale. Gli altri engine con adapter useranno `required_for_commands`
  (Fase 3, con la mappa dei comandi); l'engine nominato esplicitamente da un comando è sempre richiesto.
- **Upstream verificato**: `sì` quando `olympus engines check-updates` ha trovato all'upstream la versione pinnata
  (e, per gli engine git, lo stesso commit). Verificato il 2026-12-27 per tutti gli engine installabili e per i
  template. I cinque prodotti esterni non hanno un pin da cercare.
- **Pin**: versione/tag esatto; per gli engine git anche il commit (7 caratteri) che il probe dovrà verificare con
  `git rev-parse HEAD`. Nessun `latest`, `main` o `master`.
- **Evidenza (esito pin)**: versione su cui è stata catturata l'evidenza di maturità
  (`docs/themis-execution-evidence.md`) e confronto col pin. `match`: identiche. `compatible`: l'evidenza registra
  solo la linea maggiore (`2.x`). **`RECONFIRM`: l'evidenza è su una versione diversa dal pin, quindi lo stato va
  ri-provato sul pin prima di fidarsene** (Fase 2 per nuclei, Fase 3 per gli altri). Un engine `live-tested` senza
  `evidence_version` fa fallire i test.
- **In immagine**: se `docker/Dockerfile.scanners` lo installa davvero. Un test confronta ogni pin dei manifest con
  il Dockerfile e, in senso inverso, ogni pin del Dockerfile con un manifest.

- **Livelli**: `L1` presenza (engine giusto, versione e commit), `L2` avvio (risponde come utente del runtime,
  senza rete), `L3` scansione autorizzata reale con evidenza firmata. L1 e L2 sono provati per ogni engine
  dell'immagine a ogni build in CI. L3 è dichiarato nel manifest (`[engine.authorized_scan]`) e un test ne verifica
  la firma e la versione: non si deduce mai dagli altri due. `olympus engines doctor` riporta gli stessi tre
  livelli per la macchina su cui gira.

<!-- GENERATED:engine-inventory START -->

### Engine locali (installabili)

| Engine | Categoria | Stato | Adapter | Mandatory | Upstream | Upstream verificato | Licenza | Linguaggio | Distribuzione | Pin | Evidenza (esito pin) | In immagine | Livelli |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `amass` | dns | adapter-ready | sì (timeout/profilo non rivisti) | - | https://github.com/owasp-amass/amass | sì | Apache-2.0 | Go | go | `v4.2.0` | - (-) | no | - |
| `arjun` | web | live-tested | sì | - | https://github.com/s0md3v/Arjun | sì | AGPL-3.0 | Python | pip | `2.2.7` | 2.x (compatible) | sì | L1 L2 |
| `commix` | web | live-tested | sì | - | https://github.com/commixproject/commix | sì | GPL-3.0 | Python | git | `v4.1` @ `06beb62` | 4.x (compatible) | sì | L1 L2 |
| `crlfuzz` | web | adapter-ready | sì (timeout/profilo non rivisti) | - | https://github.com/dwisiswant0/crlfuzz | sì | MIT | Go | go | `v1.4.1` | - (-) | no | - |
| `dalfox` | web | live-tested | sì | - | https://github.com/hahwul/dalfox | sì | MIT | Go | go | `v2.13.0` | v2.13.0 (match) | sì | L1 L2 |
| `dirsearch` | web | live-tested | sì | - | https://github.com/maurosoria/dirsearch | sì | GPL-2.0 | Python | pip | `0.5.0` | v0.5.0 (match) | sì | L1 L2 |
| `dnsx` | dns | adapter-ready | sì (timeout/profilo non rivisti) | - | https://github.com/projectdiscovery/dnsx | sì | MIT | Go | go | `v1.3.1` | - (-) | no | - |
| `ghauri` | web | adapter-ready | sì (timeout/profilo non rivisti) | - | https://github.com/r0oth3x49/ghauri | sì | MIT | Python | git | `1.4.3` @ `18e3677` | - (-) | no | - |
| `httpx` | web | live-tested | sì | sì | https://github.com/projectdiscovery/httpx | sì | MIT | Go | go | `v1.13.1` | 1.x (compatible) | sì | L1 L2 [L3](../verify/2026-12-27-httpx-nuclei-l3-engagement.md) |
| `katana` | web | live-tested | sì | - | https://github.com/projectdiscovery/katana | sì | MIT | Go | go | `v1.9.0` | 1.x (compatible) | sì | L1 L2 |
| `kiterunner` | web | adapter-ready | sì (timeout/profilo non rivisti) | - | https://github.com/assetnote/kiterunner | sì | AGPL-3.0 | Go | go | `v1.0.2` | - (-) | no | - |
| `naabu` | network | adapter-ready | sì (timeout/profilo non rivisti) | - | https://github.com/projectdiscovery/naabu | sì | MIT | Go | go | `v2.8.0` | - (-) | no | - |
| `nikto` | web | live-tested | sì | - | https://github.com/sullo/nikto | sì | GPL-3.0 (databases not GPL) | Perl | git | `2.6.1` @ `d201dac` | 2.5 (RECONFIRM) | sì | L1 L2 |
| `nmap` | network | live-tested | sì | sì | https://github.com/nmap/nmap | sì | Nmap Public Source License 0.95 (non-OSI) | C/C++ | git | `v7.992` @ `0ee5616` | 7.94SVN (RECONFIRM) | sì | L1 L2 [L3](../verify/2026-11-22-nmap-l3-engagement.md) |
| `nosqlmap` | web | catalog-only | no | - | https://github.com/codingo/NoSQLMap | sì | GPL-3.0 | Python | git | `0.5` @ `898a60b` | - (-) | no | - |
| `nuclei` | web | live-tested | sì | sì | https://github.com/projectdiscovery/nuclei | sì | MIT | Go | go | `v3.11.1` | v3.11.1 (match) | sì | L1 L2 [L3](../verify/2026-12-27-httpx-nuclei-l3-engagement.md) |
| `sqlmap` | web | live-tested | sì | - | https://github.com/sqlmapproject/sqlmap | sì | GPL-2.0 | Python | pip | `1.10.12` | 1.10.8 (RECONFIRM) | sì | L1 L2 |
| `ssrfmap` | web | adapter-ready | sì (timeout/profilo non rivisti) | - | https://github.com/swisskyrepo/SSRFmap | sì | MIT | Python | git | `290e07d75c52d68e021b6d0b4200c2a41ea20365` @ `290e07d` | - (-) | no | - |
| `subfinder` | dns | adapter-ready | sì (timeout/profilo non rivisti) | - | https://github.com/projectdiscovery/subfinder | sì | MIT | Go | go | `v2.17.0` | - (-) | sì | L1 L2 |
| `testssl` | tls | live-tested | sì | - | https://github.com/testssl/testssl.sh | sì | GPL-2.0 | Bash | git | `v3.2.4` @ `97763a4` | 3.x (compatible) | sì | L1 L2 [L3](../verify/2026-12-28-l3-engagement.md) |
| `theharvester` | dns | adapter-ready | sì (timeout/profilo non rivisti) | - | https://github.com/laramies/theHarvester | sì | GPL-2.0 | Python | git | `4.11.1` @ `fd832de` | - (-) | no | - |
| `wafw00f` | web | live-tested | sì | - | https://github.com/EnableSecurity/wafw00f | sì | BSD-3-Clause | Python | pip | `2.4.2` | 2.x (compatible) | sì | L1 L2 |
| `wapiti` | web | live-tested | sì | - | https://github.com/wapiti-scanner/wapiti | sì | GPL-2.0 | Python | pip | `3.3.8` | 3.3.8 (match) | sì | L1 L2 [L3](../verify/2026-12-28-l3-engagement.md) |
| `whatweb` | web | live-tested | sì | - | https://github.com/urbanadventurer/WhatWeb | sì | GPL-2.0 | Ruby | git | `v0.6.4` @ `d279d93` | 0.6.x (compatible) | sì | L1 L2 [L3](../verify/2026-12-28-l3-engagement.md) |
| `wpscan` | web | adapter-ready | sì (timeout/profilo non rivisti) | - | https://github.com/wpscanteam/wpscan | sì | WPScan Public Source (non-OSI) | Ruby | gem | `4.2.1` | - (-) | sì | L1 L2 |
| `xsstrike` | web | live-tested | sì | - | https://github.com/s0md3v/XSStrike | sì | GPL-3.0 | Python | git | `3.1.6` @ `65dd68a` (l'engine stampa `3.1.5`: pin = commit) | 3.1.5 (RECONFIRM) | sì | L1 L2 |

### Engine che richiedono un prodotto esterno (solo manifest, `catalog-only`)

Nessun adapter, nessun pin, `mandatory = false`: Olympus non li ha mai eseguiti. Nessus, Burp e Acunetix richiedono un prodotto commerciale; ZAP e OpenVAS sono open source ma vanno eseguiti come servizio separato.

| Engine | Categoria | Stato | Upstream | Licenza | Prodotto richiesto | Variabili d'ambiente (solo nomi) |
| --- | --- | --- | --- | --- | --- | --- |
| `acunetix` | web | catalog-only | https://www.acunetix.com | Commercial (Invicti) | Invicti Acunetix (commercial licence) | `THEMIS_ACUNETIX_URL`, `THEMIS_ACUNETIX_API_KEY` |
| `burp` | web | catalog-only | https://portswigger.net/burp | Commercial (PortSwigger) | PortSwigger Burp Suite Professional (commercial licence) | `THEMIS_BURP_URL`, `THEMIS_BURP_API_KEY` |
| `nessus` | vuln | catalog-only | https://www.tenable.com/products/nessus | Commercial (Tenable) | Tenable Nessus (commercial licence) | `THEMIS_NESSUS_URL`, `THEMIS_NESSUS_TOKEN` |
| `openvas` | vuln | offline-tested | https://github.com/greenbone/openvas-scanner | GPL-2.0 | Greenbone GVM stack (open source, heavy multi-service deployment) | `THEMIS_OPENVAS_URL`, `THEMIS_OPENVAS_API_KEY` |
| `zap` | web | live-tested | https://github.com/zaproxy/zaproxy | Apache-2.0 | OWASP ZAP daemon (open source, runs as a separate service) | `THEMIS_ZAP_URL`, `THEMIS_ZAP_API_KEY` |

### Dipendenze dati (pinnate come gli engine)

Non sono codice ma decidono cosa trova l'engine: un insieme di template mobile cambierebbe i risultati senza che Olympus cambi.

| Dipendenza | Usata da | Upstream | Verificato | Licenza | Pin |
| --- | --- | --- | --- | --- | --- |
| `nuclei-templates` | `nuclei` | https://github.com/projectdiscovery/nuclei-templates | sì | MIT | `v10.5.1` @ `79fb682` |

<!-- GENERATED:engine-inventory END -->

## Criterio di promozione a `production-ready`

Un engine passa a `production-ready` solo se **tutte** queste condizioni sono vere, ciascuna con evidenza committata:

1. **Manifest completo**: `engine.toml` valido, con pin esatto, `evidence_version` uguale al pin, e `upstream_verified = true`.
2. **SBOM**: l'engine compare nell'SBOM CycloneDX di Olympus con versione e digest/commit.
3. **Test offline verdi**: parser esercitato su output reale registrato (`test_<engine>_parser*`) e test di contratto.
4. **Test live opzionale documentato**: eseguito end-to-end in un lab autorizzato sul **pin** (non su un'altra versione),
   con la procedura e l'esito in `docs/themis-execution-evidence.md`.
5. **Presence probe funzionante**: `probe()` riconosce l'engine giusto (non uno omonimo), verifica il commit per gli
   engine git, e l'assenza produce il fail-closed atteso (exit 8 se `mandatory`).
6. **Evidence manifest**: ogni run produce un manifest che referenzia engine, versione, comando redatto, scope applicato
   e hash degli output grezzi.

`verify_declarations()` continua a rifiutare `production-ready` finché esiste un blocker aperto.

## Livello L3 per engine (scansione autorizzata reale, evidenza committata)

Il livello L3 (*scansione autorizzata reale* end-to-end sul bersaglio di lab, con
evidenza firmata) non si deduce mai da L1/L2 e vale solo con evidenza **committata**.

- **`nmap` — L3 committato (2026-11-22, engagement-signed).** Scansione `nmap`
  reale eseguita **live** nel container indurito, autorizzata da un **manifest di
  engagement firmato** (chiave Ed25519 dell'approver, non una lab-policy usa-e-getta)
  ed evidenza firmata **pin-verificabile** da terzi. Record committato e procedura di
  verifica in [`docs/verify/2026-11-22-nmap-l3-engagement.md`](../verify/2026-11-22-nmap-l3-engagement.md)
  (`olympus.engine-run-evidence` 1.0.0, `state=live`, exit 0, pin `v7.992` @ `0ee5616`,
  autorizzazione via manifest firmato con `lab_policy_sha256 = null`). Runner:
  [`labs/l3/run_engagement.sh`](../../labs/l3/run_engagement.sh).
- **`httpx`, `nuclei` — L3 committato (2026-12-27, engagement-signed).** Stesso percorso di
  `nmap`, su un URL dell'host autorizzato. Evidenze e limiti in
  [`docs/verify/2026-12-27-httpx-nuclei-l3-engagement.md`](../verify/2026-12-27-httpx-nuclei-l3-engagement.md):
  l'immagine usata aveva Ubuntu 24.04 come base, non quella Debian fissata.

- **`whatweb`, `wapiti`, `testssl` — L3 committato (2026-12-28, engagement-signed).** Stesso
  percorso, contro il bersaglio volutamente vulnerabile `labs/l3/target/app.py`, con l'harness
  `labs/l3/run_all.sh`. Evidenze, firme e chiave pubblica in
  [`docs/verify/2026-12-28-l3-engagement.md`](../verify/2026-12-28-l3-engagement.md)
  (whatweb 5 finding, wapiti XSS riflesso, testssl catena self-signed CRITICAL). Come sopra,
  l'immagine aveva base Ubuntu perché il mirror Debian fissato non era raggiungibile.

## Supply chain: cosa è stato trovato e deciso

| Tema | Fatto verificato | Decisione |
| --- | --- | --- |
| `pip install commix` | Il pacchetto PyPI `commix` 0.1 è di un autore terzo (*Bhai4You*), non di `commixproject/commix`. Era nell'immagine. | Installato da git (`v4.1`, commit pinnato). Lo schema rifiuta un manifest `pip` che nomini `commix` o `theHarvester`. |
| `theHarvester` | PyPI `theHarvester` 0.0.1 è una release obsoleta; la 4.11.1 si installa da git. | Fuori dall'immagine: non ha un adapter, quindi nessun comando potrebbe eseguirlo, e porterebbe con sé un driver di browser e un server Web. |
| `nikto` | Non è più installabile da apt; la 2.6.1 da git richiede il modulo Perl `XML::Writer`. | Nell'immagine, da git, con i due moduli Perl. `engines doctor` nomina il modulo che manca. |
| `nosqlmap` | La versione pinnata (0.5) è codice Python 2: su Python 3 non si compila. | Fuori dall'immagine. Python 2 non riceve correzioni di sicurezza dal 2020. |
| Toolchain Go | I `go.mod` dei pin richiedono fino a Go 1.27; nessun `golang-go` Debian è così recente (la base è trixie, 1.24). Il vecchio `\|\| true` mascherava il fallimento. | `GOTOOLCHAIN=go1.27.5` pinnato. Il compilatore resta in uno stage di build e non arriva nell'immagine finale. |
| apt | Debian rimuove le versioni vecchie e `snapshot.debian.org` non era raggiungibile. | Nessun engine via apt. `nmap` è compilato dal commit pinnato (il tarball firmato su nmap.org non era raggiungibile). |
| Licenze | `nmap` è sotto Nmap Public Source License 0.95 (non OSI), non GPL-2.0; `whatweb` è GPL-2.0, non GPL-3.0; `arjun` è AGPL-3.0 (corretto nel registry; i metadati PyPI dicono GPL-3). | Registry corretto. La NPSL e l'AGPL hanno implicazioni sulla ridistribuzione dell'immagine: da far valutare prima di pubblicarla. `nikto` ha una licenza propria (codice GPL-3.0, database non GPL, distribuibili solo con nikto): non modificata, da rivedere. |
| `wapiti3` | `3.3.x` richiede Python >= 3.12. | Immagine portata a Python 3.12, pin a `3.3.8`. |
| Dipendenze transitive | Gli engine Python e Ruby fissavano solo il pacchetto principale. Il primo audit dei lock ha trovato `cryptography` 47.0.0, vulnerabile, richiesta da dirsearch. | Un lock con hash per engine in `docker/locks/`; `cryptography` spostata a una versione corretta; `pip-audit` sui lock Python in CI. |
| Immagine scanner | Il primo build CI reale ha trovato, uno alla volta: `wapiti3` 3.3.x richiede Python 3.12; `wapiti3` 3.2.3 e `dirsearch` 0.5.0 chiedono `beautifulsoup4` incompatibili; `nmap` da git tenta di rigenerare `configure` (`autoconf` assente); `testssl.sh` richiede `ps`; `git` rifiuta i checkout di root come utente dell'immagine. | Un virtualenv per engine Python, `touch configure`, `procps`, `safe.directory` nel doctor e nello smoke test, `wapiti3` fermo a 3.2.3. |
| Memoria del sandbox | nuclei con i 14.104 template pinnati è in OOM sotto il limite di default (`RLIMIT_AS` 2 GiB; Go riserva molto più di quanto usa) e dura ~420 s, oltre il timeout di default di 300 s. | Misurato nel sandbox reale: 4 GiB bastano. `min_memory_bytes = 4 GiB` e `timeout_seconds = 1200` nel manifest (`reviewed = true`); l'immagine imposta `THEMIS_SANDBOX_MEMORY_BYTES`. Il resolver condiviso applica il timeout a CLI/API/Web/worker e rifiuta il minimo di memoria sopra il tetto. Dettagli in [RESOURCES.md](RESOURCES.md). |
| `xsstrike` | Il tag `3.1.6` punta a un commit il cui script stampa `v3.1.5`. | Il pin è il **commit**; la stringa di versione dell'engine non è usata come prova. |
| Installazioni non pinnate | Le dipendenze transitive di pip e gem restano libere. | Residuo noto: ambiente con hash per engine (Fase 4). |
| Template di nuclei | `nuclei-templates` è una dipendenza dati che decide cosa trova nuclei. | Manifest separato `_data/nuclei-templates.toml`, pin al commit (`v10.5.1`), referenziato da `requires_data` nel manifest di nuclei; nell'immagine in `/opt/nuclei-templates` con `THEMIS_NUCLEI_TEMPLATES`. |
| nuclei e stdin | nuclei legge target anche da stdin quando non è un terminale e resta appeso. | Il runner Themis chiude stdin (`DEVNULL`): nessun appeso e nessun target fuori scope da quella via. |

## Stato delle fasi

| Fase | Contenuto | Stato |
| --- | --- | --- |
| 0 | Inventario | fatta |
| 1 | Schema `engine.toml`, 24 manifest, `ExitCode.ENGINE_MISSING` (8), `probe()`/`partial` in `ScannerAdapter`, Dockerfile fail-closed, test di coerenza e di drift | fatta (vedi i TODO del Dockerfile) |
| 2 | Pilota nuclei: allow-list argv da manifest, `partial` (schema 1.3.0 additivo), pin dei template, evidence manifest firmato, SBOM con engine e template, `engines list/doctor`, test live opzionale, valori misurati | fatta; job CI `scanner-image` verde (run 9) |
| 3 | Preflight fail-closed (exit 8 + audit prima di toccare la rete), `--allow-missing-engines`, mappa dei comandi per `required_for_commands`, `doctor --strict` nel Dockerfile. (`engines list/doctor` esistono già dalla Fase 2; il testo di installazione deriva dal manifest dal 2026-11-03.) | in corso |
| 4 | `engines check-updates` / `update`, SBOM esteso agli engine, osv-scanner in CI | in corso (`docs/engines/UPDATES.md`: fatta 2026-11-03, procedura manuale) |
| 5 | Adapter per `nosqlmap`, `subfinder`, `theharvester`; replica del pattern | da fare |
| 6 | Aggiornamento README e tabella di maturità, solo per gli engine che rispettano il criterio sopra | da fare |
