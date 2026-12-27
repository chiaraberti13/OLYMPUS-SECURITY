<p align="center">
  <img src="assets/banner.svg" alt="Olympus-security" width="100%">
</p>

<p align="center"><a href="README.md">🇬🇧 English</a> · <a href="README.it.md">🇮🇹 Italiano</a></p>

<p align="center">
  <img src="https://img.shields.io/badge/status-active-F2C94C?style=flat-square" alt="Project status: active">
  <img src="https://img.shields.io/badge/category-CYBERSECURITY-22D3EE?style=flat-square" alt="CYBERSECURITY">
  <img src="https://img.shields.io/badge/stack-Python%203.11%2B-8B949E?style=flat-square" alt="Python 3.11+">
  <img src="https://img.shields.io/badge/languages-EN%20%7C%20IT-8B5CF6?style=flat-square" alt="English and Italian">
  <img src="https://img.shields.io/badge/licence-GPL--3.0-2EA043?style=flat-square" alt="GPL-3.0 + third-party licences">
</p>

> Un’unica CLI con controllo dello scope per assessment, rilevamento, raccolta delle evidenze e reporting di sicurezza.

<p align="center"><a href="https://olympus-security-phi.vercel.app/it"><strong>Demo live</strong></a> · <a href="SECURITY.md">Sicurezza</a> · <a href="LICENSE">Licenza principale</a> · <a href="THIRD_PARTY_NOTICES.md">Licenze di terze parti</a></p>

---

## Navigazione rapida

- [Diagramma dell’architettura](#-diagramma-dellarchitettura)
- **[Cos'è Olympus?](#cosè-olympus)** — cosa fa, e a chi si rivolge.
- **[Moduli](#-moduli)** — ogni tool, cosa fa e il suo punto d'ingresso.
- **[Installazione](#-installazione)** — un solo comando, Python 3.11+.
- **[Avvio rapido](#-avvio-rapido)** — un percorso verificato recon → assessment → report.
- **[Configurazione](#-configurazione)** — file di scope, config e segreti.
- **[Struttura del progetto](#-struttura-del-progetto)** — com'è organizzato il repository.
- **[Sviluppo](#-sviluppo)** — i gate di qualità `make check` e lo stato della CI.
- **[Modello di sicurezza](#-modello-di-sicurezza)** — scope, autorizzazione, SSRF, audit.
- **[Migrazione](#-migrazione--motori-specialistici)** — Argus nativo, Themis e motori specialistici.
- **[Licenze](#-ambito-delle-licenze)** — codice Olympus GPL-3.0 e licenze delle dipendenze preservate.
- **[Uso legale ed etico](#-uso-legale-ed-etico)** — solo autorizzato, in pratica.

---

## Cos'è Olympus?

Olympus è una piattaforma di sicurezza offensiva-e-difensiva pilotata da un
unico binario. Invece di un cassetto di script scollegati, ogni capacità è un
sotto-comando di una sola CLI e parla lo **stesso contratto dati** — lo stesso
`Asset`, `Finding`, `Event`, `Evidence`, `Alert` e `Incident` prodotto da un
modulo può essere consumato da qualsiasi altro senza conversioni.

Due regole di progettazione attraversano l'intero progetto:

- **Offline-first, I/O iniettato.** La logica di dominio non parla mai
  direttamente con la rete; dipende da piccole porte tipizzate (client HTTP,
  resolver DNS, tool runner) così i test sono deterministici e offline, mentre
  in produzione si inietta il trasporto reale.
- **Sicuro-per-scope per costruzione.** Ogni comando che tocca un bersaglio
  reale lo verifica prima contro uno scope autorizzato esplicito, blocca i
  bersagli fuori scope e scrive un record di audit — mai uno scarto silenzioso.

```console
$ olympus --help
$ olympus argus dns --domain example.com --scope scope.json
$ olympus athena run plan.json --storage ./.athena
```

## 🗺️ Diagramma dell’architettura

```mermaid
flowchart TD
    accTitle: Architettura di OLYMPUS-SECURITY
    accDescr: La TUI richiama la CLI Python. I moduli espongono funzioni distinte per la gestione delle valutazioni, il rilevamento e i report. Themis offre anche una console web e conserva lo stato dei lavori in SQLite.
    tui["Interfaccia da tastiera · olympus ui"] --> cli["CLI Olympus"]
    cli --> athena["Athena · gestione delle valutazioni"]
    cli --> modules["Moduli specialistici"]
    cli --> themis["Themis · gestione dei lavori"]
    modules --> detect["Apollo · rilevamento"]
    modules --> evidence["Minerva · custodia delle prove"]
    modules --> reports["Vulcan · analisi e report"]
    web["Console web Themis"] --> api["API Themis"]
    api --> db["Database dei lavori Themis · SQLite"]
    themis --> db

    classDef core fill:#23313a,stroke:#7193a7,color:#f4f7f8;
    classDef output fill:#2b3035,stroke:#8b959e,color:#f4f7f8;
    class athena,modules,themis,api core;
    class detect,evidence,reports,db output;
```

La TUI richiama la CLI Python. I moduli espongono funzioni distinte per la gestione delle valutazioni, il rilevamento e i report. Themis offre anche una console web e conserva lo stato dei lavori in SQLite.

## 🧰 Moduli

| Modulo | Punto d'ingresso | Cosa fa |
| --- | --- | --- |
| **Argus** | `olympus argus` | OSINT & recon passivo: DNS, WHOIS/RDAP, header web, IP, telefono, email, MAC, account, CDN fronting, grafi di investigazione, diff della superficie d'attacco (hostname + IP). |
| **Athena** | `olympus athena` | **Orchestrazione e ciclo di vita** dell'assessment: piani validati, esecuzione job limitata, storage SQLite durevole, audit trail, reporting. |
| **Helios** | `olympus helios` | Scansione della superficie in scope ed export dei finding. |
| **Artemis** | `olympus artemis` | Probing di applicazioni web (fingerprint, contenuti, XSS) in scope. |
| **Proteus** | `olympus proteus` | Modellazione di campagne di social engineering (autorizzate, simulate). |
| **Hermes** | `olympus hermes` | Scansione di segreti e dati sensibili con output SARIF. |
| **Apollo** | `olympus apollo` | Motore di regole di detection (red/blue) su eventi normalizzati. |
| **Minerva** | `olympus minerva` | Triage degli incidenti e catena di custodia. |
| **Vulcan** | `olympus vulcan` | Aggregazione, deduplica, ranking, confronto tra run (nuovi/risolti/persistenti), trend di severità e rendering dei report. |
| **Metis** | `olympus metis` | Routing deterministico delle competenze, piani d'ingaggio, casi CTI, correlazione IOC e report operativi. |
| **Nemesis** | `olympus nemesis` | Verifica offline di credenziali deboli, predefinite e riutilizzate; i segreti restano mascherati e la rete non viene usata. |
| **Engagements** | `olympus engagement` | Registro degli ingaggi, manifest di autorizzazione firmati e revoche. |
| **Engines** | `olympus engines` | Versioni fissate dei motori esterni, presenza, preflight e verifica delle evidenze firmate. |
| **core** | `olympus core` | Utility del contratto dati condiviso (es. `export-schemas`). |
| **Themis** | `olympus themis` | Orchestrazione scanner con scope, stato capacità, job SQLite persistenti, cancellazione, audit e stati di esecuzione espliciti. Nativo per 16 dei 24 motori catalogati; API, Web, migrazioni e worker non richiedono alcun albero vendor. |
| **TUI unificata** | `olympus ui` | Interfaccia da tastiera su tutti i comandi reali Olympus, con form tipizzati guidati (validati localmente prima del run), output in streaming e cancellazione del processo. |

La custodia Minerva 3.x vincola ogni nuova acquisizione al digest dell'evidenza,
alla versione del tool, ai digest di policy/scope, al template del comando
redatto e allo stato di copertura; vedi la [guida alla custodia](docs/minerva.md).
Le evidenze sensibili possono essere conservate in un pacchetto cifrato e
autenticato con `olympus minerva protect` e ripristinate con `olympus minerva
restore`; la chiave runtime arriva da `OLYMPUS_EVIDENCE_ENCRYPTION_KEY`, mai da
argv.

> [!TIP]
> Esegui qualsiasi modulo con `--help` per vederne i comandi, oppure
> `olympus <modulo> <comando> --help` per le opzioni di un comando.

## 🚀 Installazione

Olympus richiede **Python 3.11+**.

```bash
git clone https://github.com/chiaraberti13/olympus-security
cd olympus-security
python -m pip install -e ".[dev]"      # oppure: make install
olympus --version
olympus ui
```

## 🎯 Avvio rapido

Ogni comando attivo in rete richiede un file di scope che nomina i domini che
sei autorizzato a toccare:

```bash
olympus scope init argus --allow example.com --output scope.json
olympus scope validate scope.json
```

Recon passivo con Argus (scrive un bundle `core.Asset`/`core.Finding`):

```bash
olympus argus dns   --domain example.com --scope scope.json
olympus argus whois --domain example.com --scope scope.json
olympus argus web   --url https://example.com --scope scope.json --output web.json
```

Orchestra un intero assessment con Athena, poi leggi i risultati:

```bash
olympus athena plan validate examples/input/athena-plan.json
olympus athena run examples/input/athena-plan.json --storage ./.athena --report
olympus athena status <ASSESSMENT_ID> --storage ./.athena
```

Oppure parti da un profilo nominato — `light` (passivo) o `deep` (aggiunge la
scansione attiva) — che genera un piano validato per un target autorizzato
(vedi [`docs/professional-platform.md`](docs/professional-platform.md)):

```bash
olympus athena profiles
olympus athena plan from-profile light \
  --engagement ENG-1 --approval APPROVAL-REF \
  --target domain:example.com --allowed-domain example.com --confirm \
  --output plan.json
```

Athena usa gli stessi codici di uscita canonici di ogni altro modulo, quindi si
integra bene in CI e negli script:

| Codice | Significato |
| --- | --- |
| `0` | Pulito: copertura completa, nulla da segnalare. |
| `1` | Sono presenti finding su cui intervenire. |
| `2` | Errore d'uso o di input (opzione errata, file illeggibile o non valido, scope malformato). |
| `3` | Bloccato: il bersaglio è fuori dallo scope autorizzato e il tentativo è stato registrato. |
| `4` | Rifiutato: mancava un'autorizzazione o un consenso obbligatorio. |
| `5` | Parziale: la copertura è incompleta, quindi gli eventuali finding **non** sono esaustivi. |
| `6` | Fallito: nulla è stato completato, quindi il risultato non contiene informazioni. |
| `7` | Annullato su richiesta prima della fine. |
| `8` | Motore mancante: un motore esterno obbligatorio è assente e nulla è partito. |

Un'esecuzione parziale non viene mai riportata come pulita; vedi
[stato e copertura delle esecuzioni](docs/run-status.md).

## ⚙️ Configurazione

- **File di scope** (JSON) autorizzano i bersagli per ingaggio:
  `{"engagement": "...", "allowed_domains": [...], "excluded_domains": [...]}`.
  Ogni modulo ha chiavi proprie: `olympus scope list` le mostra con un esempio
  funzionante, `olympus scope init` scrive il file e `olympus scope validate` lo
  controlla. Un'esclusione prevale sempre su un permesso.
- **`olympus.toml`** (opzionale) imposta i default HTTP condivisi e
  l'osservabilità con redazione preventiva (`none`, Prometheus autenticato o
  OTLP); l'ordine di
  risoluzione è `OLYMPUS_CONFIG` → `./olympus.toml` → `~/.olympus.toml`.
- **I segreti** sono letti solo da variabili d'ambiente (es.
  `OLYMPUS_NUMVERIFY_KEY`) e **non** vengono mai loggati, esportati o inseriti
  nei report.

Vedi [`docs/configuration.it.md`](docs/configuration.it.md) per precedenza e validazione
e [`docs/observability.md`](docs/observability.md) per metriche limitate, scraping
autenticato e correlazione delle trace.

## 🗂️ Struttura del progetto

```text
src/olympus/
├── cli.py            # punto d'ingresso unificato `olympus`
├── tui/              # interfaccia terminale unificata da tastiera
├── core/             # contratto dati condiviso: modelli, enum, http, config, ids
├── argus/            # OSINT & recon passivo (incl. integrazione Argus)
├── athena/           # orchestrazione degli assessment (integrazione VAP)
│   ├── domain/       # piani, job, macchine a stati, audit immutabili
│   ├── application/  # coordinator, registry, use case di planning
│   ├── adapters/     # sqlite, audit, reporting e adapter dei tool
│   └── cli.py
├── helios/ artemis/ proteus/ hermes/ apollo/ minerva/ vulcan/
docs/                 # architettura (ADR), manifest di parità, reference
examples/             # file di scope, piani, input/output di esempio
tests/                # test unitari e di contratto, offline e deterministici
```

Vedi la [guida dell'interfaccia terminale](docs/tui.it.md) per navigazione,
esecuzione e comportamento di sicurezza.

## 🧪 Sviluppo

Ruff, type checking strict, pytest portabile, i test della sandbox POSIX e il
floor di branch coverage first-party sono i gate di qualità bloccanti, concatenati
da `make check`. La prontezza funzionale richiede inoltre prove di esecuzione
reali: gate verdi, da soli, non vengono definiti parità.

> **Continuous integration.** `.github/workflows/ci.yml` e `codeql.yml` partono a ogni
> push su `main`. Nell'attuale fase di sviluppo `main` non ha protezioni di branch,
> quindi i controlli segnalano ma non bloccano: leggi il
> [run del commit esatto](https://github.com/chiaraberti13/OLYMPUS-SECURITY/actions/workflows/ci.yml?query=branch%3Amain)
> prima di farvi affidamento. Esegui anche `make check` in locale; `make audit` e
> `make secrets-scan` sono gate supply-chain separati.

```bash
make lint      # Ruff
make test      # pytest sull'host corrente
make test-coverage # pytest + gate di branch coverage
make type      # gate mypy strict sul codice first-party
make check     # esegue l'intera suite locale (il gate autorevole)
```

Vedi [`docs/architecture/`](docs/architecture) per le decisioni di progetto
accettate, [`docs/contracts.md`](docs/contracts.md) per le regole di compatibilità
dei contratti versionati, [`docs/execution-policy.md`](docs/execution-policy.md) per autorizzazione
e limiti di esecuzione condivisi, [`docs/observability.md`](docs/observability.md)
per metriche redatte e correlazione delle trace, [`docs/parity/`](docs/parity) per i manifest di capacità upstream e
[`docs/professional-platform.md`](docs/professional-platform.md) per la migrazione del control plane professionale.

## 🔐 Modello di sicurezza

- **Enforcement dello scope** prima di ogni lookup reale; i bersagli bloccati
  vengono registrati in audit.
- **Autorizzazione esplicita** (`--i-am-authorized`) per l'OSINT sensibile alla
  privacy (es. enrichment di telefono/email su una persona reale).
- **Guardia SSRF**: gli adapter di Athena rifiutano i bersagli che risolvono a
  IP non globali e ri-validano lo scope prima di ogni richiesta.
- **Esecuzione limitata**: timeout/retry/rate limit HTTP condivisi, e in Athena
  concorrenza, timeout per-job e deadline complessive con massimi sicuri.
- **Audit trail con redazione**: eventi append-only con soli metadati in
  allowlist — mai credenziali, corpi di risposta o finding grezzi.

## 🔁 Migrazione & motori specialistici

La migrazione di **Argus** standalone è completa. L'implementazione mantenuta è
`src/olympus/argus/`, esposta soltanto come `olympus argus`; il sorgente
duplicato `vendor/argus` e il passthrough `argus-native` sono stati rimossi.

Themis esegue ora API, Web UI (`serve`/`web`), migrazioni e worker continui dalla
wheel nativa. Scope, autorizzazione, adapter, job SQLite, cancellazione e audit
redatto condividono una sola implementazione, senza Redis/Celery né import
runtime da `vendor/`. Il sorgente VAP è stato rimosso fisicamente dopo aver
registrato una decisione verificata per ogni route e confine dati (`SEC-A`);
lo storico terminale revisionato mantiene un percorso di import non eseguibile. I processi API/Web che condividono lo stesso
database applicano ora un unico limite di concorrenza recuperabile dopo crash;
anche i worker applicano un limite atomico ai job in esecuzione. Le milestone Web
avanzate restano in roadmap.
Configurazione e rollback sono nella
[guida al runtime nativo](docs/themis-runtime.md), bilingue IT/EN.

**Quanta parte del catalogo viene davvero eseguita.** Il registro dei 24 scanner è un
catalogo, non una dichiarazione di implementazione. Oggi:

| Maturità | Numero | Significato |
| --- | --- | --- |
| `catalog-only` | 8 | Solo voce di registro; non esegue nulla. |
| `adapter-ready` | 1 | Adapter registrato, parser non ancora provato (`wpscan`). |
| `offline-tested` | 3 | Parser provato su output registrato (`testssl`, `whatweb`, `wapiti`). |
| `live-tested` | 12 | Eseguito dall'inizio alla fine con il motore reale (`nmap`, `nikto`, `sqlmap`, `wafw00f`, `httpx`, `nuclei`, `katana`, `dalfox`, `dirsearch`, `commix`, `arjun`, `xsstrike`). |
| **`production-ready`** | **0** | Eseguito dal vivo **e** con l'intera Definition of Done soddisfatta. |

Nessun adapter è ancora `production-ready`. `olympus themis capabilities` riporta lo
stato di ogni motore; vedi [maturità degli scanner](docs/scanner-maturity.md).

> [!IMPORTANT]
> Gli scope di Themis usano un contratto proprio, quindi lo `scope.json` di Argus
> dell'avvio rapido qui viene rifiutato. Creane uno con gli host che sei autorizzato
> a scansionare:
>
> ```bash
> olympus scope init themis --allow example.com --output themis-scope.json
> olympus themis run nmap --target example.com --scope themis-scope.json --simulate
> ```

I motori di scansione specialistici sono **integrati e governati, non copiati**.
Olympus ne rileva versioni e configurazione, li esegue entro lo scope autorizzato,
normalizza l'output e registra le evidenze; licenze e canali d'installazione dei
motori restano quelli ufficiali.

```bash
olympus argus --help                       # superficie OSINT/recon nativa
olympus argus doctor                       # readiness dipendenze/configurazione

olympus themis capabilities                 # stati configured/available/ready
olympus themis jobs init                    # archivio job locale persistente
olympus themis jobs submit nmap --target example.com --scope themis-scope.json \
  --signed-manifest signed-manifest.json --manifest-public-key approver-public.pem \
  --engagement-storage .olympus/engagements --i-am-authorized
olympus themis jobs work                    # elabora un job in coda
OLYMPUS_THEMIS_API_KEY='<32+ caratteri casuali>' olympus themis api --scope-directory .olympus/scopes
olympus themis scanners                     # catalogo motori specialistici
olympus themis migrate                       # migrazioni del database job nativo
olympus themis workers                       # worker nativo continuo
```

Il submit CLI richiede sempre un manifest di autorizzazione firmato, la chiave
dell'approvatore fissata e il registro revoche condiviso. Per applicare lo
stesso gate a ogni submit API o Web, fissa la chiave lato server e usa quel
registro condiviso: `olympus themis api --engagement-storage
.olympus/engagements --manifest-public-key approver-ed25519-public.pem` oppure
sostituisci `api` con `web`.

### Avviare il control plane nativo

```bash
pip install -e ".[themis]"
olympus themis migrate --database .olympus/themis-jobs.sqlite3
# Configurare prima credenziali/registro identità e scope autorizzati:
# La chiave condivisa concede solo capabilities:read per default.
olympus themis api --scope-directory .olympus/scopes
olympus themis serve --scope-directory .olympus/scopes \
  --ssl-certfile cert.pem --ssl-keyfile key.pem \
  --engagement-storage .olympus/engagements \
  --manifest-public-key approver-ed25519-public.pem \
  --findings-directory .olympus/findings --findings-storage .olympus/finding-transitions.sqlite3
olympus themis workers --database .olympus/themis-jobs.sqlite3 --max-concurrent-jobs 1
```

Ogni worker live richiede lo stesso archivio revoche e la chiave pubblica
fissata usati dal control plane: aggiungere `--engagement-storage
.olympus/engagements --manifest-public-key approver-ed25519-public.pem`. Un job
senza manifest legato viene rifiutato prima dell'applicazione scanner; un digest
legato viene ricaricato e rivalidato immediatamente prima dell'esecuzione.

`serve` e `web` sono identici. Le sessioni browser usano HTTPS. Ogni job in
coda richiede autorizzazione esplicita e scope; le scansioni live sono
normalmente disabilitate. `workers --once` mantiene gli exit code canonici;
il worker continuo prosegue dopo singoli fallimenti e gestisce SIGINT/SIGTERM.
Tutti i processi worker che condividono il database applicano atomicamente lo
stesso limite di job `running`. Il default sicuro è uno; per il parallelismo
esplicito impostare lo stesso `--max-concurrent-jobs` (1–4096) su ogni replica.

Il control plane via browser copre anche la **fase di analisi** del ciclo: con
`--findings-directory` elenca, filtra e ordina i finding per rischio e con
`--findings-storage` un operatore può gestirne il ciclo di vita (confermare,
accettare-con-motivazione, chiudere, riaprire) dal browser, con un audit trail
append-only — lo stesso workflow, vista ed evidence browser della CLI
(`olympus vulcan findings`). La vista filtrata esporta anche un report Vulcan
(Markdown/HTML/JSON) con un clic, riusando lo stesso renderer della CLI
(`WEB-I` slice 1), e una pagina **Scan diff** (più `olympus vulcan diff`)
confronta un run di baseline con i finding correnti — nuovi / risolti /
persistenti — per dar prova delle remediation (`WEB-I` slice 2), e
`olympus vulcan trend` traccia l'andamento della severità dei finding su una
serie di run (`WEB-I` slice 3a). Il browser espone anche il workbench di
detection **Apollo** (`--apollo-rules`); un workbench di verifica della catena
di custodia **Minerva** (`/minerva`): si incolla un ledger `olympus.custody` e la
sua catena di hash viene verificata offline dallo stesso motore di
`olympus minerva verify`, con l'API tipizzata su
`POST /api/v1/minerva/verify-ledger`; il workbench CTI **Metis** (`/metis`,
`POST /api/v1/metis/extract`) che normalizza gli IOC da testo libero, bundle
STIX 2.1 o eventi MISP offline; il pianificatore di assessment **Athena**
(`/athena`, `POST /api/v1/athena/plan`) che costruisce un piano firmabile
`olympus.athena.plan` da un profilo di scansione con lo stesso motore di
`olympus athena plan from-profile` — deterministico e offline, produce un
documento di piano, non esegue mai una scansione; il workbench Certificate
Transparency **Argus** (`/argus`, `POST /api/v1/argus/ct-subdomains`) che estrae i
sottodomini in-dominio da un export crt.sh JSON incollato, offline; e il workbench
di fingerprint **Artemis** (`/artemis`, `POST /api/v1/artemis/fingerprint`) che
confronta passivamente una risposta HTTP acquisita con le signature tecnologiche.
Vedi la [guida all'interfaccia Web](docs/web-guide.it.md) e il [riferimento tecnico](docs/web.md).

Le interfacce Web e da terminale sono in italiano e inglese: usa il pulsante
nell'intestazione Web, oppure `olympus ui --language it`.

Per i deployment multiutente l'API accetta anche bearer OIDC verificati offline
con issuer, audience e JWKS locale fissati (`--oidc-issuer`,
`--oidc-audience`, `--oidc-jwks`). Il subject verificato usa comunque il
registro locale per scope, scadenza, rate limit e revoca immediata; non vengono
eseguiti discovery o download remoto delle chiavi.

Dopo aver preparato scope, identità e TLS secondo la
[`guida al runtime`](docs/themis-runtime.md):

```bash
docker compose up --build
docker compose -f docker-compose.yml -f docker-compose.scanners.yml up --build
docker compose down
```

| Aspetto | Deployment nativo |
| --- | --- |
| Servizi | `themis-migrate`, `themis-api`, `themis-app`, `themis-worker`; SQLite senza broker |
| Porte | API `https://localhost:8443`, Web `https://localhost:8600`; pubblicate solo su loopback host |
| Archivio | `themis-data`; dati VAP separati, la migrazione nativa rifiuta database estranei |
| Sicurezza | Identità/TLS obbligatori, non-root, rootfs read-only, capability rimosse, live disabilitato |
| Scanner | Immagine opzionale soltanto sul worker; dipendenze assenti producono coverage parziale esplicita |
| Verifiche | Smoke della wheel e suite container eseguibile (`make test-container`), su loopback senza scansioni live |

**Scansioni reali, mai inventate:** `olympus themis run <scanner> --target <t>
--scope s.json --i-am-authorized --signed-manifest engagement.signed.json
--manifest-public-key approver.pub.pem --engagement-storage .olympus/engagements`
esegue uno scanner reale solo dopo aver verificato l'autorizzazione firmata e
legato il digest al risultato e all'audit. Gli stati restano distinti — `live` /
`unavailable` / `failed` / `disabled` / `simulation`. La simulazione è prodotta
**solo** con `--simulate`; un binario mancante dà `unavailable`, mai un finding
falso. Vedi [`docs/scanner-matrix.md`](docs/scanner-matrix.md) e
[`docs/themis-execution-evidence.md`](docs/themis-execution-evidence.md).

Un laboratorio instradato sotto controllo diretto può invece usare un
`--lab-policy` esplicito. Questo percorso più stretto richiede record di
attivazione HMAC firmato e CIDR ammissibili esatti; ogni indirizzo risolto deve
appartenere sia allo scope Themis sia alla allowlist lab. È mutuamente esclusivo
con il manifest e non è accettato da API, Web, job in coda o worker. Vedi
[`docs/policy.md`](docs/policy.md).

I **binari** degli scanner esterni si installano separatamente o tramite
l'immagine opzionale del worker nativo. Il runtime mantenuto non usa l'installer
VAP archiviato o il relativo stack Redis/Celery.

Olympus offre implementazioni **native**: `olympus argus …` (OSINT scope-first),
`olympus themis …` (controllo motori specialistici) e `olympus athena …`
(orchestrazione degli assessment). I loro
contratti di capacità e la provenienza sono in [`docs/parity/`](docs/parity) e
[`docs/provenance.md`](docs/provenance.md); l'architettura di Athena è
[ADR-002](docs/architecture/adr-002-athena-target-architecture.md). Le procedure
esaustive sono in [`docs/reference.md`](docs/reference.md).

## 📄 Ambito delle licenze

Il codice nativo Olympus, inclusi Argus e Themis nativi, è distribuito con licenza **GNU GPL-3.0** — vedi
[LICENSE](LICENSE). Le dipendenze di terze parti mantengono le rispettive licenze applicabili; la
licenza root non sovrascrive i loro termini. Vedi [note di terze parti](THIRD_PARTY_NOTICES.md)
e [provenienza](docs/provenance.md).

## ⚠️ Uso legale ed etico

Olympus è **per uso didattico e test di sicurezza autorizzati**. I moduli passivi
interrogano solo informazioni pubblicamente disponibili; i moduli attivi si
connettono solo a bersagli dentro uno scope dichiarato. Usalo esclusivamente
dove hai **permesso documentato** (i tuoi sistemi, un ingaggio firmato o un lab
che controlli). Le attività che richiedono autorizzazione restano gated dal
modello di autorizzazione (il flag `--i-am-authorized`, uno scope registrato e,
per le operazioni attive, un manifest firmato); un disclaimer non sostituisce il
permesso. L'uso improprio è responsabilità esclusivamente tua.

Le sequenze audit di Athena sono assegnate da SQLite in transazione anche dopo riavvii della CLI e con scrittori concorrenti. I duplicati espliciti sono rifiutati senza sovrascrivere lo storico. [ADR-008](docs/architecture/adr-008-durable-athena-audit.md) descrive aggiornamento e limite residuo di atomicità tra stato e audit.

## Comunità e collaborazione

- [Come contribuire](CONTRIBUTING.md)
- [Codice di condotta](CODE_OF_CONDUCT.md)
- [Segnalazioni di sicurezza](SECURITY.md)
- [Accessibilità](ACCESSIBILITY.md)
- [Licenza](LICENSE)
