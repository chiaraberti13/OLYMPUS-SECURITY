# 🏛️ OLYMPUS-SECURITY — Roadmap (canonica)

> Questo documento **sostituisce integralmente** la roadmap precedente. La
> versione storica resta disponibile nella cronologia Git (`git log -- ROADMAP.md`)
> come fonte conoscitiva, non vincolante. Progettata dal team multidisciplinare il
> 2026-11-01, è l'**unico documento di pianificazione canonico** del progetto.

**Legenda stato:** `[x]` implementato e verificato (test/CI nello scope indicato —
non è un claim di produzione/lab live); `[~]` parziale o in corso; `[ ]` da fare.
Gli ID sono stabili.

**Livelli di verifica** (vocabolario delle note di stato; ogni dichiarazione indica il
livello raggiunto, mai uno superiore): `implementato` (il codice esiste) → `verificato
offline` (test/fixture automatici) → `verificato in CI` (check verdi sullo SHA indicato)
→ `validato in lab` (esecuzione reale in laboratorio autorizzato, evidenza committata) →
`operativo` (in uso in un deployment con i controlli attivi). `[x]` non supera
«verificato in CI», salvo criteri espliciti della voce. I **sotto-ID** (`TOOLS-4.1`,
`SEC-4.2`…) scompongono una voce esistente: l'ID padre resta stabile. **Priorità:** `P0`
sicurezza e integrità · `P1` consolidamento operativo · `P2` evoluzione funzionale · `P3`
esperienza d'uso · `P4` evoluzioni differite (mappa in §21.2).

---

## Come leggere questa roadmap

Organizzazione per cicli sul modello AEGIS-NEXUS. Gli identificativi numerici delle sezioni originarie sono mantenuti nei sottotitoli per rendere risolvibili tutti i riferimenti `§`; gli ID dei task, le priorità e gli stati originali non cambiano. Le note datate sono evidenze storiche, non una nuova verifica del repository. In caso di divergenze temporali tra note, non si deduce automaticamente una promozione di stato. I cicli sono raggruppamenti tematici, non un nuovo ordine vincolante: prevalgono le dipendenze e le priorità riportate in chiusura.

## 1. Visione e obiettivi


OLYMPUS-SECURITY è una **piattaforma integrata Red/Blue/Purple Team**, realmente
funzionante, modulare, sicura, aggiornata, scalabile, usabile da **Web UI
completa** e, in alternativa, da **CLI** per scripting. Documentata IT/EN, con
strumenti concreti e una **demo professionale su Vercel**.

Obiettivi irrinunciabili: tool operativi (non simulazioni), Web UI per tutti i
tool, CLI come alternativa, demo navigabile su Vercel, architettura scelta su
basi tecniche, sicurezza/qualità/tracciabilità/documentazione, sviluppo concreto
pubblicato su `main`.

**Direzione (revisione 2026-11-03).** Da ecosistema di strumenti a piattaforma integrata
di conoscenza, correlazione e verifica continua della sicurezza: scoprire e comprendere gli
asset; identificare vulnerabilità ed esposizioni; contestualizzarle; correlare informazioni
offensive, difensive e di threat intelligence; distinguere fatti osservati da ipotesi;
conservare evidenze verificabili; valutare l'efficacia dei controlli; misurare l'evoluzione
della sicurezza nel tempo; supportare remediation e verifica successiva; offrire workflow
completi via Web UI e CLI. L'obiettivo non è moltiplicare i moduli ma farli collaborare in
modo coerente, affidabile e verificabile; il consolidamento dell'esecuzione reale (P0/P1)
precede le evoluzioni (P2–P4). Dettaglio in §21.

## 18. Criteri oggettivi di completamento


Una voce è `[x]` solo con: criteri funzionali soddisfatti, test automatici verdi
pertinenti, documentazione IT/EN aggiornata, nessun segreto nel diff, commit su
`main` e stato remoto verificato. «Realmente verificato» esclude mock spacciati
per esecuzioni e promozioni senza evidenza.

**Definition of Done per le implementazioni future.** Ogni voce introdotta o estesa dalla revisione
2026-11-03 elenca i criteri di accettazione pertinenti; quando applicabili, includono: implementazione
coerente con l'architettura e riuso di ciò che esiste; assenza di regressioni funzionali; contratti dati
e compatibilità verificati (golden/schema catalog, lettura delle versioni precedenti); controlli di
autorizzazione, scope e audit rispettati; test unitari, di integrazione e di contratto; validazione delle
condizioni di errore; test di sicurezza; verifica reale in laboratorio autorizzato con evidenze
riproducibili; CI/CD superata **sul commit corretto** (SHA riletto da remoto, non dedotto); documentazione
IT/EN aggiornata; tracciabilità delle modifiche; migrazioni e rollback dove servono. I requisiti non
pertinenti a una voce non si applicano. Una voce i cui criteri richiedono validazione operativa **non** è
`[x]` perché il codice è presente o i test offline sono verdi: resta `[~]` finché il livello richiesto
(«validato in lab» / «operativo») non è raggiunto e documentato.

## 0. Governance e principi (vincolante)


Le decisioni tecniche e operative — moduli, architettura, stack, framework,
integrazioni, interfacce, priorità, infrastrutture — appartengono al **team**.
Non esistono vincoli autoimposti che vietino nuovi moduli, riscritture,
sostituzioni di stack o riprogettazioni: ogni scelta nasce da una valutazione
tecnica (sicurezza, costi, prestazioni, manutenibilità, scalabilità).

Restano **irrinunciabili** solo i requisiti di qualità, integrità e sicurezza:

- **Riuso quando conviene**, nuovi moduli quando sono la scelta migliore.
- **Priorità motivata**: prima i problemi critici (sicurezza/integrità/P0).
- **Documentazione IT/EN** coerente con ciò che è realmente implementato.
- **Test, coverage e quality gate** mantenuti, mai disabilitati per nascondere errori.
- **Distinzione netta** tra dichiarato, implementato e realmente verificato.
- **Cronologia Git protetta**: niente force-push distruttivi o riscrittura di `main`; rispetto del lavoro concorrente.
- **Logging, audit, tracciabilità e isolamento** integri.
- **Stati ed esiti veritieri**: `partial`/`failed` mai spacciato per pulito.

**Disclaimer d'uso (tutti i tool):** «Strumento destinato a finalità didattiche,
formative e di ricerca nell'ambito della cybersecurity. L'utilizzo è consentito
esclusivamente su sistemi propri o esplicitamente autorizzati, nel rispetto delle
normative applicabili.» Il disclaimer non giustifica funzionalità incomplete e non
sostituisce l'autorizzazione: le attività attive restano gated da autorizzazione
(engagement manifest firmato, scope registrato, `--i-am-authorized`).

---

### Requisiti trasversali (continui, non milestone)

- [ ] Preservare scope, autorizzazione, isolamento, audit e fail-closed.
- [ ] Mantenere test, coverage, quality gate e documentazione IT/EN.
- [ ] Distinguere osservazioni, risultati deterministici, correlazioni e ipotesi; non sovrastimare maturità o validazione.
- [ ] Proteggere segreti, privacy, cronologia Git e integrità delle evidenze.
- [ ] Applicare la Definition of Done e verificare lo SHA effettivo.

Questa checklist sintetizza i vincoli originari e resta aperta perché continua.

## Fondamenta e stato verificato

### 2. Stato verificato dei componenti


Verificato = coperto da test automatici verdi in CI (unit/integration/contract),
non necessariamente provato in lab live.

| Area | Componente | Stato | Nota |
|---|---|---|---|
| Core | `core.models`/contratti versionati, migrazioni, redaction, crypto, signing | [x] | contratti golden + schema catalog |
| Recon | **Argus** (DNS/WHOIS/CT/OSINT, SSRF-safe) | [x] | nativo, test offline; workbench Web `/argus` (sottodomini CT) + API `/api/v1/argus/ct-subdomains` |
| Orchestrazione | **Athena** (piani firmabili, job, profili Light/Deep) | [x] | `athena profiles`, `plan from-profile`; pianificatore Web `/athena` + API `/api/v1/athena/plan` |
| Scanner plane | **Themis** (registry 24 engine, maturity ladder, sandbox, job SQLite, API, Web) | [~] | adapter a maturità diversa; ledger: 12/24 live-tested, 3 offline-tested, 1 adapter-ready, 8 catalog-only, 0 production-ready (`docs/scanner-maturity.md`) |
| Web attiva | **Artemis** (fingerprint/header/XSS checks) | [x] | offline-tested; workbench Web `/artemis` (fingerprint passivo) + API `/api/v1/artemis/fingerprint` |
| Blue Team | **Apollo** (ingest access-log/Zeek, detection, ATT&CK, coverage) | [~] | manca ingest Windows/Sysmon |
| CTI | **Metis** (IOC, STIX/MISP import, case) | [~] | estrazione IOC su API+Web (`/metis`, `/api/v1/metis/extract`); manca CTI live (TAXII/MISP/OpenCTI) |
| Evidenze | **Minerva** (timeline firmata Ed25519) | [x] | verify offline |
| Reporting | **Vulcan** (aggregazione, JSON/MD/HTML/PDF, SARIF, enrichment KEV/EPSS, sezioni da manifest) | [x] | test completi |
| Altri | Helios, Hermes, Proteus | [~] | superfici parziali |
| Interfacce | CLI (Typer), TUI (Textual), API (FastAPI tipizzata), Web (Jinja2+SSE) | [~] | Web copre un sottoinsieme dei tool |
| Catalogo | `olympus catalog` (coverage present/simulated/missing, derivata e onesta) | [x] | gate anti-sovrastima |
| Distribuzione | anteprima statica + demo a fixture su Vercel (`public/`, `vercel.json`) | [x] | deploy live = import owner |
| Qualità | CI: 14 check `ci` + CodeQL + `scanner-image` = 16 check su `783f2bb`; ~3110 test raccolti (esclusi container/live_lab) | [x] | verde su `main` @ `783f2bb` (verifica 2026-11-03; i check sono partiti dopo il merge, non lo hanno condizionato) |
| Engine esterni | Governance engine: `engine.toml` ×24, `engines list/doctor`, evidenza firmata per run, SBOM engine, immagine scanner | [~] | vedi `TOOLS-4`: preflight ed evidenze condivise operativi; resta la promozione completa degli engine e il `doctor --strict` in build |

#### Verifica dello stato reale — 2026-11-03

Riferimento: `main` @ `783f2bb` (merge della PR #118), letto da remoto all'inizio della
revisione. Lo SHA è un'istantanea: va riletto prima di usare questa sezione come base di
lavoro. Ogni riga dichiara cosa è stato verificato e cosa no.

| Verifica | Esito | Livello / limite |
|---|---|---|
| PR #118 | Unita in `main` (merge commit `783f2bb`) dall'owner alle 10:20:08Z, 11 s dopo l'apertura; stesso schema per #116 e #117 | verificato via API |
| Check su `783f2bb` | 16/16 `success`: `ruff · format · mypy`, `pytest` 3.11/3.12/3.13/3.14, `first-party branch coverage`, `security-boundary mutation`, `POSIX sandbox`, `CLI smoke` macOS e Windows, `wheel · clean-install`, `native THEMIS container`, `pip-audit`, `gitleaks`, `CodeQL`, `scanner-image` | verificato in CI; i check sono partiti **dopo** il merge (10:20:11Z) |
| `scanner-image` | `build · engine smoke test` verde su `main` (run 11) e sul branch (run 9: build 7 min 35 s, smoke 9 s); aveva fallito 8 volte prima dei fix, ognuna per un problema reale | verificato in CI: l'immagine builda e ogni engine distribuito risponde al probe e al commit pinnato. **Non** dimostra scansioni reali nel container |
| Pilota nuclei | Adapter, argv da allow-list, `partial` (`olympus.themis-result` 1.3.0 additivo), evidenza firmata, SBOM con template, `engines doctor`, dati pinnati, test offline su output reale: implementati e verificati in CI. Test `live_lab` (3) e scansione con 14.104 template eseguiti **una volta, in locale, dall'autore** su loopback | validato in lab solo in senso debole: nessuna evidenza committata in `docs/themis-execution-evidence.md`, `live_lab` non gira in CI. Misure in `docs/themis-sandbox.md` e `docs/engines/INVENTORY.md` |
| Manifest e adapter | 24 `engine.toml`, 3 `mandatory`, 0/24 `upstream_verified`, 1/24 adapter `reviewed` (nuclei), 0 manifest con `required_for_commands`; hint `install` degli adapter derivati dal pin del manifest (nessun `@latest`, nessun pacchetto errato) | verificato offline (test di coerenza, di drift e `test_engine_install_hints`) |
| Preflight | Assente. `ExitCode.ENGINE_MISSING` (8) è prodotto solo da `engines doctor`; nessun comando che esegue scansioni lo controlla; `--allow-missing-engines` non esiste | verificato per ispezione del codice |
| Evidenze firmate | Istantanea storica: solo `themis run --evidence`; lo stato corrente è aggiornato in `TOOLS-4.5` | verificato per ispezione del codice al 2026-11-03; superato dall'implementazione successiva |
| Protezioni di `main` | Nessun ruleset applicabile (`rulesets=[]`, `rules/branches/main=[]`). Protezione classica **non verificabile** (HTTP 403: l'integrazione non ha il permesso). Check obbligatori: **non determinabili**. Repo: auto-merge off; merge, squash e rebase consentiti; `delete_branch_on_merge` off | verificato dove indicato; non si concludono né presenza né assenza della protezione classica. Nessun controllo GitHub è stato modificato |
| Non verificabile | Permessi e ambienti Actions (negati dal proxy), deploy Vercel (HTTP 403, già in §19), ogni validazione in lab non committata | dichiarato, nessuna conclusione |

Differenze rilevate tra roadmap, implementazione e CI: il conteggio test (~2663) e «CI 14
job» erano obsoleti (ora ~3110 test; 16 check includendo `scanner-image`, il cui workflow
`docker-build.yml` non era censito in `CICD-1`); `TOOLS-4` elencava come «da fare» il pilota
nuclei ed `engines doctor` (esistono, nei limiti sopra); `SEC-4` presentava la protezione del
branch come sola azione owner, senza distinguere workflow presente / eseguito / obbligatorio
(ora `SEC-4.1–4.4`). Le voci `WEB-5`/`WEB-6` restano `[ ]`: esistono pagine di anteprima
(`/assessments/new`, `/assessments/smart`) ma non l'esecuzione guidata end-to-end.

---

## Ciclo A — Integrità, sicurezza e governance degli engine

**Obiettivo:** Garantire autorizzazione, integrità degli esiti, supply chain e maturità verificabile.

**Priorità di riferimento:** P0/P1.

### 13. Sicurezza e affidabilità del prodotto


<a id="sec-1"></a>

- [x] **SEC-1** — Scope/authorization gate, execution policy (tetti non alzabili), sandbox processi, redaction, audit firmato. I tetti sono il limite massimo dei profili di risorse di `TOOLS-4.3`.
<a id="sec-2"></a>

- [x] **SEC-2** — Manifest d'ingaggio firmati (Ed25519), gate di rischio, input non fidato trattato come ostile (anti terminal-injection, escaping export).
<a id="sec-3"></a>

- [~] **SEC-3** — Egress scanner/DNS vincolato allo scope a livello kernel/container — richiede validazione lab.
  - **Prova 2026-12-28 (closed-lab, firmata).** `labs/l3/egress_probe.sh` esegue, sulla rete `--internal` vincolata allo scope, un contenitore con lo stesso indurimento dello scanner live e registra tre connessioni TCP più la postura di rotta: target in-scope `:80` raggiunto, `1.1.1.1:443` e un privato off-scope non raggiunti, nessuna rotta di default. Record firmato Ed25519 (`olympus.core.signing`) committato con la chiave pubblica in [docs/verify/2026-12-28-l3-egress.md](verify/2026-12-28-l3-egress.md); `tests/unit/test_sandbox_egress.py` fissa evidenza e parser. `olympus themis doctor` espone la postura come check `sandbox:egress` (advisory: un engagement esterno autorizzato esce legittimamente via rotta di default). **Generatore allowlist fatto (offline, 29 dicembre 2026):** `olympus.themis.sandbox.build_egress_allowlist` compila lo scope validato (IP/CIDR in-scope + porte TCP autorizzate + resolver DNS) in un ruleset **nftables fail-closed** (`EgressAllowlist.to_nftables`): catena `output` con `policy drop`, solo loopback + traffico di ritorno (`ct state established,related`), DNS unicamente ai resolver autorizzati (udp/tcp 53) e destinazioni in-scope solo sulle porte autorizzate; tutto il resto negato dal kernel. Funzione pura e deterministica (ordinata, de-dup, bound su destinazioni/porte), rifiuta hostname (un filtro di egress abbina indirizzi, non nomi) e valori malformati; scope vuoto ⇒ nessun egress permesso (mai fail-open). Esposto come `olympus themis egress-allowlist --scope … --port … [--resolver …] [--output …]`, che legge il file di scope validato, usa i suoi IP/CIDR in-scope come destinazioni (i nomi non vengono emessi) e stampa o scrive (0600) il ruleset. Test `tests/unit/test_sandbox_egress.py`. **Residuo:** applicazione del ruleset all'interfaccia di un engagement esterno vivo e relativa prova firmata in laboratorio autorizzato (fuori sessione).
<a id="sec-4"></a>

- [x] **SEC-4** — (P0) Release signing/SLSA/Cosign e branch protection come gate bloccanti (azione owner su GitHub). **Chiuso (2026-11-23):** tutte le sotto-voci complete — `SEC-4.1`/`4.2`/`4.3` (ruleset `main`, 16 check vincolati allo SHA, verifica post-merge+rollback), `SEC-4.5` (firma release SLSA/Cosign verificata end-to-end) e ora `SEC-4.4` (gate di pubblicazione immagini: nessun digest non validato pubblicabile). **Stato rilevato 2026-11-03:** nessun ruleset applicabile a `main`; protezione classica non verificabile (HTTP 403); #116, #117 e #118 unite entro ~8–11 s dall'apertura con i check ancora in corso (la #118 dall'owner); i 16 check di `783f2bb` sono verdi ma partiti dopo il merge. **Un workflow presente non è un workflow eseguito sul commit giusto né un workflow obbligatorio**: per `main` nessuno dei tre livelli è oggi dimostrato. Scomposta in:
<a id="sec-4.1"></a>

  - **SEC-4.1** [x] (P0) Ruleset su `main` (o strumento equivalente): pull request obbligatoria; blocco di force-push e cancellazione; politica di approvazione e di merge (`DEC-1`); permessi di bypass minimi, nominati e tracciati; eccezioni documentate con scadenza. *Accettazione:* l'API restituisce le regole attive per `main`; un push diretto è rifiutato; un merge con un check richiesto mancante o rosso è rifiutato (provato su una PR di prova, esito annotato). *Azione owner su GitHub.*
    - **Verifica 2026-11-06.** Il [ruleset attivo `main protection`](https://github.com/chiaraberti13/OLYMPUS-SECURITY/settings/rules/26647563) copre il branch predefinito e richiede PR, risoluzione delle conversazioni, branch aggiornato e check obbligatori. Blocca cancellazione e force-push; lista bypass vuota, zero approvazioni obbligatorie. L’API ha respinto con HTTP 422 un aggiornamento diretto fast-forward da `c770cb1` a un commit con lo stesso albero, specificando che le modifiche devono passare da una PR. Ha inoltre respinto con HTTP 405 il merge della [PR di integrazione #142](https://github.com/chiaraberti13/OLYMPUS-SECURITY/pull/142) al commit `24181966` mentre attendeva 15 check obbligatori. La stessa PR è stata integrata dopo il passaggio dei check (`230ffb7`).
<a id="sec-4.2"></a>

  - **SEC-4.2** [x] (P0) Check obbligatori vincolati allo SHA corretto: `ruff · format · mypy`, `pytest` (matrice 3.11–3.14), `first-party branch coverage`, `security-boundary mutation`, `POSIX sandbox`, `wheel · clean-install`, `native THEMIS container`, `pip-audit`, `gitleaks`, `CodeQL` e, quando cambiano i percorsi interessati, `scanner-image` (strategia per i check con filtro di percorso, che altrimenti restano non eseguiti: `DEC-1`). Una tabella **presente / eseguito su questo SHA / obbligatorio** per ogni check, mantenuta in docs e verificata da script. *Accettazione:* una PR con SHA obsoleto o con un check non eseguito non è unibile; la tabella è generata e confrontata con i workflow e con le regole attive.
    - **Verifica 2026-11-07.** Il ruleset `main protection` richiede tutti i 16 contesti, incluso `scanner-image gate`, con sorgente GitHub Actions e branch freshness rigorosa. Il gate dello scanner gira sempre sulle PR e accetta soltanto `build=success` quando i percorsi richiedono l'immagine oppure `build=skipped` quando non la richiedono. `scripts/audit_required_checks.py` deriva nomi e matrix dai workflow, confronta ruleset e check-run sullo stesso SHA e fallisce chiuso su drift, SHA/App errati o paginazione incompleta; regressioni in `tests/unit/test_required_checks_audit.py`. La [tabella 16/16](verify/2026-11-07-required-checks.md) è `PASS`. Il merge anticipato della PR #160 è stato respinto con HTTP 405 perché tutti i 16 check erano ancora attesi.
<a id="sec-4.3"></a>

  - **SEC-4.3** [x] (P0) Verifica post-merge e rollback: lettura dei run su `main` dopo ogni merge (verde sullo stesso SHA), procedura di revert documentata e provata, registro degli SHA noti-buoni, tag e release tracciabili (con `CICD-3`). *Accettazione:* runbook + un revert di prova su branch; segnalazione se un run su `main` fallisce.
    - **Verifica aggiornata 2026-11-12.** Il workflow `post-merge-verification` introdotto dalla [PR #161](https://github.com/chiaraberti13/OLYMPUS-SECURITY/pull/161) continua a confrontare workflow, ruleset e check-run sullo SHA esatto di `main`, in sola lettura. Sul merge più recente `0aef49b4a3c1fd262352cede3b15a1f708d0645c` (PR #187), `ci`, CodeQL e `scanner-image gate` sono tutti verdi e il [run post-merge 43226142363](https://github.com/chiaraberti13/OLYMPUS-SECURITY/actions/runs/43226142363) ha certificato 16/16 check conservando l'artefatto `post-merge-0aef49b4a3c1fd262352cede3b15a1f708d0645c`. Il registro `docs/verify/known-good.json` contiene questo SHA. La [prova di rollback](verify/2026-11-07-post-merge.md) ha ottenuto lo stesso tree Git prima e dopo il revert (`419e0bd1…`). `tag` e `release` restano `null` finché `CICD-3` non produce riferimenti firmati e immutabili.
<a id="sec-4.4"></a>

  - **SEC-4.4** [x] (P0) Nessuna pubblicazione di immagini non validate. Oggi nessun workflow pubblica immagini (verificato per ispezione dei workflow); il gate va stabilito **prima** che esista una pubblicazione: build + smoke + `doctor --strict` (`TOOLS-4.2`) verdi sullo stesso digest, riferimento per digest, ambiente protetto con approvazione, revisione di ridistribuzione completata (`TOOLS-4.6`). *Accettazione:* test su un workflow di pubblicazione di prova che rifiuta un digest non validato. **Fatto (2026-11-23):** gate di pubblicazione `.github/workflows/publish-scanner-image.yml` — **passivo di default** (solo tag `v*.*.*` o dispatch manuale; mai PR/branch), job `validate` (build immagine + `scripts/smoke_scanner_image.py` + `olympus engines doctor --strict` sulla **stessa** immagine) e job `publish` che **dipende** da `validate` (`needs`), quindi un'immagine non validata non può raggiungere il registry; la pubblicazione richiede **in più** la variabile owner `PUBLISH_SCANNER_IMAGE == "true"` **e** l'approvazione dell'environment protetto `publish-scanner-image`, pubblica per **digest** su GHCR ed è **keyless** (solo `GITHUB_TOKEN` effimero, nessun segreto di registry nel repo). Proprietà verificate offline in `tests/unit/test_publish_workflow.py` (trigger, permessi minimi, `needs`/switch/environment, build+smoke+doctor, assenza di segreti). Pubblicazione reale spenta finché l'owner non attiva switch+environment.
<a id="sec-4.5"></a>

  - **SEC-4.5** [x] (P2) Release signing, SLSA/Cosign, provenance degli artefatti (contenuto originale di `SEC-4`). Dipende da `SEC-4.1–4.4` e `CICD-3`. **Fatto (2026-11-16):** pipeline `.github/workflows/release.yml` **keyless** — build wheel+sdist (Hatchling) + SBOM CycloneDX riproducibile, **provenance SLSA** (generator OIDC) e **firma Cosign keyless** (bundle Sigstore) allegate alla GitHub Release su tag `vX.Y.Z`. Nessun segreto nel repo (OIDC per firma e pubblicazione). Proprietà di sicurezza verificate offline da `tests/unit/test_release_workflow.py` (trigger solo su tag, mai PR; permessi minimi; publish gated). **Verifica end-to-end (2026-11-22).** Prima release firmata (tag `v0.2.0_on_publish` a `eec75be`, run `release` #45039818935 success): wheel, sdist, SBOM e provenance SLSA allegati; `cosign verify-blob` sul wheel e sulla sdist e `cosign verify-blob-attestation --type slsaprovenance` sul wheel danno tutti **Verified OK** contro l'identità OIDC del workflow e il generator SLSA, con sha256 del wheel = subject firmato. Evidenza in [docs/verify/2026-11-22-release-signing.md](verify/2026-11-22-release-signing.md). Pubblicazione PyPI resta spenta; le immagini container restano gate di `SEC-4.4`.
<a id="sec-5"></a>

- [x] **SEC-5** — SAST CodeQL in CI; dependency-audit + secret-scan.

### 6. Inventario dei tool e capacità


Fonte unica e onesta: **`olympus catalog`** (stato derivato dal codice). Sintesi
capability-prodotto: *present* website scanner, SSL scanner, port scanner,
subdomain finder, domain finder, password auditor, CMS scanner; *missing*
network-vuln scanner. La maturità per-engine è in
[`scanner-maturity.md`](scanner-maturity.md).

<a id="tools-1"></a>

- [x] **TOOLS-1** — Catalogo capability allineato e verificabile.
<a id="tools-2"></a>

- [~] **TOOLS-2** — Colmare le capability *missing*/*simulated* con adapter/moduli reali (vedi RED/BLUE). **Fatto:** `password-auditor` (nativo Nemesis, `RED-3`) e `cms-scanner` promosso da *simulated* a *present* — nuovo `olympus.artemis.cms`: **assessment CMS versione→advisory offline** che riusa il fingerprint Artemis (CMS + versione da un'unica risposta autorizzata) e confronta la versione con un **feed di advisory fornito dall'operatore** (nessuna vulnerabilità inventata/hardcoded, nessun traffico live), emettendo finding **etichettati come inferenza version-based** (`Confidence.MEDIUM`, mai exploitation confermata). Opzione `--advisories` su `artemis fingerprint`; enumerazione plugin/temi (wpscan) resta catalogata. Istogramma catalogo: *present* 7, *missing* 1. **Resta:** `network-scanner` (nessus/openvas, richiede engine di rete adattati) e le promozioni *live-tested* (`TOOLS-3`).
<a id="tools-3"></a>

- [~] **TOOLS-3** — Promuovere adapter a *live-tested* in lab autorizzato (con evidenze committate). **28 dicembre 2026:** `whatweb`, `wapiti` e `testssl` eseguiti dal vivo nel container indurito contro `labs/l3/target/app.py`, autorizzati da manifest d'ingaggio firmato, con evidenza firmata committata in `docs/verify/2026-12-28-l3-engagement/` (15/16 adapter live-tested; resta `wpscan`).
<a id="tools-4"></a>

- [~] **TOOLS-4** — (P0/P1) Governance supply-chain degli engine esterni: `engine.toml` per engine (pin esatto, commit/checksum/digest, `mandatory`/`required_for_commands`), preflight fail-closed con `ExitCode.ENGINE_MISSING` (8), `olympus engines list|doctor|check-updates|update`, SBOM ed evidence manifest per run, immagine scanner riproducibile e verificata da `engines doctor`. Dettaglio e stato per-engine in `docs/engines/INVENTORY.md`.
  - **Stato (2026-11-03, `main` @ `783f2bb`).** *Implementato e verificato in CI:* schema `engine.toml` + 24 manifest (3 `mandatory`: nmap, nuclei, httpx; 5 engine API/commerciali solo manifest), dipendenza dati `_data/nuclei-templates.toml`, `ExitCode.ENGINE_MISSING`=8 (prodotto **solo** da `engines doctor`), `probe()`/`recognises()`/`coverage_loss()`/`failure_hint()` in `ScannerAdapter`, `partial` in `olympus.themis-result` 1.3.0 (additivo: i risultati non parziali restano 1.2.0), `engines list|doctor`, argv da allow-list del manifest (solo nuclei), evidenza firmata `olympus.engine-run-evidence` 1.0.0 (solo `themis run --evidence`), `core sbom --engines`, Dockerfile fail-closed e job `scanner-image`. *Validato in lab:* nulla di committato (il pilota nuclei è stato eseguito una volta in locale, v. §2). *Non esistono:* invocazione **automatica** del preflight nei percorsi di esecuzione (il servizio condiviso `olympus.engines.preflight` e il comando `engines preflight` esistono — v. *Fatto* — ma run/preview/API/Web/worker non li chiamano ancora), popolamento di `required_for_commands` (0 manifest; il meccanismo è ora validato al load e cablato nel preflight — v. `TOOLS-4.1`), `--allow-missing-engines`, `check-updates`/`update`, `upstream_verified` (0/24), `reviewed` (1/24), `doctor --strict` nel Dockerfile, evidenze nei percorsi job/API/Web/worker, scansioni reali nel container, osv-scanner per gli engine, adapter per nosqlmap/subfinder/theharvester (→ `RED-1`/`RED-2`). **Fatto (2026-11-03):** `docs/engines/UPDATES.md` (procedura di aggiornamento **manuale** e criterio di policy patch/minor/major; l'automazione `check-updates`/`update` resta pianificata); le stringhe `install` degli adapter **e del catalogo** `integrations.scanners` sono ora derivate dal pin del manifest (`ScannerAdapter.install` e `ScannerSpec.install` → `engines.loader.install_hint`), eliminando i riferimenti `@latest` (dalfox/httpx/katana/nuclei) e i suggerimenti al pacchetto PyPI errato per `commix`/`theHarvester`; guardia di regressione `tests/unit/test_engine_install_hints.py`.
<a id="tools-4.1"></a>

  - **TOOLS-4.1** [x] (P0) Preflight fail-closed condiviso (CLI, API, Web, worker, step Athena).
    - *Output versionato* (2026-11-06): `engines preflight --format json` emette ora il contratto versionato **`olympus.engine-preflight` 1.0.0** (`EnginePreflightReport`: `required`, `blocking` con name/state/detail/install_command, `ready`, `exit_code`), pubblicato nel catalogo (27 contratti, direzione `output`), così un gate CI/automazione può pinnare nome/versione e rifiutare un verdetto incompatibile. Regressioni in `tests/unit/test_engine_preflight.py`.
    - *Stato (2026-11-03):* consegnato il **nucleo** della decisione (`DEC-2`: servizio puro condiviso `olympus.engines.preflight`, I/O iniettato, offline) e il comando operatore/CI `olympus engines preflight` (richiede mandatory + `--engine` nominati; exit 8 con install pinnato, 0 se pronto; api non bloccano mai; fail-closed senza avviare processi). Coperto da `tests/unit/test_engine_preflight.py`. **Primo cablaggio (2026-11-04):** `themis preview` riporta la prontezza dell'engine (solo PATH, nessuna esecuzione) in output umano e JSON e offre il flag opt-in `--require-engine` → exit 8 se l'engine governato manca (`tests/unit/test_themis_preview_cli.py`). **Cablaggio automatico in `themis run` (2026-11-15):** sul percorso di esecuzione diretta live (`live_enabled and not --simulate`), dopo l'autorizzazione (manifest firmato o lab-policy) e **prima di qualsiasi risoluzione o attività di rete sul target**, il comando invoca ora automaticamente il servizio condiviso `preflight_for_scanner` (mandatory `nmap`/`nuclei`/`httpx` + lo scanner nominato quando governato): un engine mancante/inutilizzabile → audit record redatto (`themis.engine-preflight`, `outcome=refused`, con install pinnato) ed exit 8 `ENGINE_MISSING`, con il service mai raggiunto. `--simulate` non avvia engine e non attiva il preflight. Verificato offline con lab-policy sintetica e un service doppio che fallisce-se-invocato (`tests/unit/test_themis_execution.py`). **Cablaggio automatico nel worker dei job persistenti (2026-11-16):** `ThemisWorker.run_next`, sul ramo di esecuzione live (`execute_live`) e **dopo** la ri-autorizzazione del manifest firmato, invoca ora lo stesso preflight condiviso tramite una porta iniettabile `engine_preflight` (default: host reale via `preflight_for_scanner`): un engine richiesto mancante/inutilizzabile → audit record redatto (`themis.engine-preflight`, `outcome=refused`) e job in stato **`failed`** (fail-closed, mai `succeeded`/`partial`), con il service di scansione **mai raggiunto** (zero I/O sul target). Verificato offline con un service doppio che fallisce-se-invocato e un verdetto bloccante iniettato (`tests/unit/test_themis_jobs.py`). **Endpoint di prontezza nell'API (2026-11-16):** `GET /api/v1/engines/preflight[?scanner=<nome>]` (scope `capabilities:read`) espone il contratto versionato `olympus.engine-preflight` tramite lo stesso core condiviso — un client controlla la prontezza (mandatory + scanner governato nominato) **prima** di accodare un job, con `ready`/`exit_code=8`/`blocking` leggibili, senza eseguire alcuna scansione né I/O sul target. Decisione architetturale (Tech Lead/AppSec): l'API **accoda** e il worker **esegue**, quindi il preflight bloccante vive nel worker (fatto sopra), non al submit sul nodo API — che in deployment split potrebbe non avere gli engine; l'endpoint read-only riflette il nodo che risponde ed è il modo corretto di esporre `ENGINE_MISSING` via HTTP senza falso-blocco. Golden OpenAPI, manifesto di parità e `api-reference.md` aggiornati; test di contratto/scope in `tests/unit/test_themis_api.py`. **Prontezza engine nella Web (2026-11-16):** la pagina di preview del lancio guidato (`/assessments/preview`, «Olympus is about to run») mostra ora un blocco **Engine readiness** derivato dallo stesso preflight governato condiviso (`preflight_for_scanner`) per lo scanner risolto — distinto dalla prontezza *adapter* del catalogo: un engine governato assente/al pin sbagliato è segnalato con il comando di installazione **pinnato**, prima di accodare. È **advisory** (il worker resta l'autorità fail-closed e rifiuta il job se un engine manca), read-only e offline; badge accessibile (colore come codifica secondaria, stato sempre in testo). Verificato in `tests/unit/test_themis_web.py` (engine mancante → avviso con install pinnato; preflight ok → «All required engines are installed and pinned»). **Mappa `required_for_commands` comando→engine (2026-11-20):** il campo del manifest ora è **fail-closed e cablato**, non più dichiarativo-inerte. Vocabolario chiuso dei comandi che lanciano engine in `olympus.engines.commands` (`COMMAND_IDS`, oggi `themis.run`), **verificato contro la CLI reale** (`tests/unit/test_engine_commands.py` fallisce se un id non è un comando registrato); lo schema **rifiuta al load** un `required_for_commands` che nomina un comando sconosciuto (un typo non può più lasciare l'engine «richiesto per nulla» e silenziosamente non controllato — era fail-*open* su un percorso di governance); il preflight condiviso onora ora la mappa (`required_engines(..., commands=…)`, `preflight(..., commands=…)`, `preflight_for_command`) e `preflight_for_scanner` passa `themis.run`, così un engine marcato `required_for_commands=["themis.run"]` è preteso automaticamente su **tutti** i percorsi di scansione (CLI, worker, API, Web) senza che il chiamante lo nomini; nuovo gate operatore/CI `olympus engines preflight --command <id>` (id sconosciuto → exit 2). Nessun manifest popola ancora la mappa (nessuna dipendenza implicita reale oggi): il meccanismo è pronto e sicuro per quando esisterà. **`--allow-missing-engines` fatto (2026-11-23):** `preflight(..., allow_missing=True)` e il flag CLI `olympus engines preflight --allow-missing-engines` — un engine **opzionale** mancante è tollerato come **`degraded`** (exit 5) invece di bloccare, mentre un **mandatory** (nmap/nuclei/httpx) blocca sempre (exit 8), mai waivato; il verdetto porta ora `degraded` e il contratto pubblicato `olympus.engine-preflight` passa a **1.1.0** (additivo: campo `degraded`, golden/catalogo/OpenAPI/CLI-reference rigenerati). Verificato in `tests/unit/test_engine_preflight.py` (opzionale→degraded exit 5; mandatory→blocca anche con l'opt-in). **Parità API fatta (2026-11-23):** `GET /api/v1/engines/preflight?allow_missing=true` propaga l'opt-in (`preflight_for_scanner(..., allow_missing=...)`) e il report ritorna `degraded`; verificato in `tests/unit/test_themis_api.py` (nikto opzionale→`degraded`, mandatory→`blocking`, exit 8). OpenAPI golden + `api-reference.md` rigenerati. **Parità Web/TUI fatta (2026-11-24):** `/tools` espone lo stesso preflight offline e il contratto `degraded`/exit 5 con opt-in esplicito; la TUI include ora il gruppo `engines`, deriva il flag dalla CLI e apre una conferma dedicata prima di accettare copertura parziale. Mandatory e engine nominati restano bloccanti in ogni superficie. **Chiuso (2026-11-27):** accettazione completa a livello «verificato in CI». Per ogni interfaccia che avvia scansioni, i test con resolver/transport iniettati (fixture `forbid_preflight_network`) dimostrano **zero traffico** quando un engine obbligatorio manca, è l'omonimo sbagliato, o ha versione/commit/dati fuori dal pin: CLI (`test_themis_execution`), worker con i sei stati di blocco e il job degradato con risultato parziale persistente (`test_themis_jobs`), API readiness (`test_themis_api`), Web `/tools` e preview (`test_themis_web`), TUI con conferma esplicita della copertura parziale (`test_tui`), step Athena (`test_athena_themis_scan`). La **parità tra superfici** e il **vocabolario di uscita chiuso `{0,5,8}`** sono reificati in `test_engine_preflight.test_every_surface_reads_one_verdict_and_the_exit_vocabulary_is_closed` (ogni superficie legge l'unico `PreflightVerdict`; report versionato e audit coerenti). `--allow-missing-engines` degrada solo gli opzionali (exit 5) e blocca sempre i mandatory (exit 8). La clausola **lab** dell'accettazione è coperta dall'evidenza **L3 committata** del 2026-11-21/22 (immagine privata indurita dei tre mandatory ai pin esatti, pipeline live eseguita *attraverso* il preflight, evidenza firmata Ed25519 — v. `TOOLS-4.2` e [`docs/verify/2026-11-22-nmap-l3-engagement.md`](verify/2026-11-22-nmap-l3-engagement.md)): in laboratorio il preflight consente gli engine obbligatori presenti sul percorso reale, mentre la direzione bloccante (engine mancante → rifiuto) è provata offline su ogni interfaccia. Il livello dichiarato resta «verificato in CI» (più la fetta lab positiva committata); non è un claim di esecuzione operativa continua.
    - *Requisiti:* un unico servizio applicativo, invocato **prima di qualsiasi attività di rete sul target** (risoluzione DNS inclusa), da tutte le interfacce che avviano scansioni; mappa esplicita comando/funzionalità → engine tramite `required_for_commands` (identificatori da definire con test che fallisce se un comando referenziato non esiste); l'engine nominato esplicitamente è sempre richiesto e i `mandatory` sono sempre controllati; distinzione obbligatori/opzionali; stati di rifiuto distinti per `missing`, `unusable`, `wrong-tool`, `version-mismatch`, `commit-mismatch`, `data-problem` e per versioni non verificate (`version_check=unknown`) con politica dichiarata per ciascuno; `ENGINE_MISSING` (8) con audit record (engine mancanti, comando di installazione derivato dal manifest, nessun dato sensibile); `--allow-missing-engines` **limitato alle dipendenze opzionali**, con conferma interattiva in TUI, audit con motivazione, run marcato `degraded=true` ed esito parziale (exit 5), mai per un `mandatory` (decisione 2026-11-03: restringe l'ipotesi iniziale che ammetteva l'override anche sui mandatory); funzionalità non disponibili e copertura parziale rappresentate fedelmente nei risultati; **un assessment eseguito senza una dipendenza obbligatoria non può essere classificato completo né pulito**; sostituzione delle stringhe `install` degli adapter con il testo del manifest.
    - *Dipende da:* `TOOLS-4` (manifest), `TOOLS-4.4` (stati), `API-3` (worker), decisione `DEC-2`.
    - *Accettazione:* per ogni interfaccia, test con resolver/transport iniettati che **falliscono se invocati** dimostrano zero traffico quando un engine obbligatorio manca, è l'engine sbagliato (httpx omonimo), ha versione o commit diversi dal pin o ha i template al commit sbagliato; audit record verificato; exit/HTTP/stato job coerenti tra interfacce (test di parità); `--allow-missing-engines` rifiutato per i mandatory e, per gli opzionali, produce `degraded=true` + exit 5; test di contratto sul vocabolario di exit 0–8; CI verde sullo SHA; verifica in lab su un'immagine privata di un engine obbligatorio.
<a id="tools-4.2"></a>

  - **TOOLS-4.2** [x] (P1) Diagnostica rigorosa: `olympus engines doctor --strict`.
    - *Stato:* `engines list|doctor` verificati in CI e su binari reali locali (nuclei, httpx, nmap): presenza, probe nel runner sandbox, engine omonimo, versione/commit, dati pinnati, nota sul limite memoria del sandbox, exit 8. **Prerequisiti runtime di comando** (2026-11-06): nuovo campo manifest `requires_commands` (solo nomi di comando, mai path o command line); `inspect_engine` verifica che ogni comando ausiliario dichiarato sia su `PATH` dopo i check di presenza/versione/commit/dati, e segnala lo stato `prerequisite-missing` (non-ok → bloccante sotto `--strict`), così un engine presente ma inutilizzabile non si legge come pronto. Popolato `testssl` con `hexdump` (primo caso reale). Regressioni in `tests/unit/test_engine_doctor.py`. `--strict` esiste ma non è ancora nel Dockerfile né in CI.
    - **Output strutturato con schema versionato** (2026-11-06): `engines doctor --format json` emette ora il contratto versionato **`olympus.engine-doctor` 1.0.0** (modello Pydantic `EngineDoctorReport` con `schema_name`/`schema_version`), pubblicato nel catalogo degli schemi (26 contratti) e utilizzabile nei controlli CI/CD — un consumatore può pinnare nome/versione e rifiutare un report incompatibile invece di indovinare. Regressioni in `tests/unit/test_engine_doctor.py` e gate `export_schema_catalog.py --check`.
    - *Da fare:* integrità dei manifest (validazione + coerenza con registry, inventario, Dockerfile); altri prerequisiti runtime (`XML::Writer` per nikto, HOME e directory di lavoro scrivibili, permessi — richiedono controlli oltre `which`); template e dati; compatibilità dell'ambiente (OS, architettura, runtime Python/Go/Ruby/Perl); variabili d'ambiente indispensabili (solo nomi, mai valori); capacità del sandbox di soddisfare i requisiti dichiarati (memoria, processi, file, timeout: `TOOLS-4.3`); corrispondenza tra engine distribuiti e inventario (`in_scanner_image`); output strutturato con schema versionato, utilizzabile nei controlli CI/CD. **Tre livelli riportati separatamente per engine:** *L1 presenza* (binario, versione, commit), *L2 avvio* (probe eseguito nell'utente e nell'ambiente del runtime reale), *L3 scansione autorizzata reale* (run end-to-end su bersaglio di laboratorio in scope con evidenza firmata). L3 non si deduce mai da L1/L2 e il livello raggiunto da ciascun engine è dichiarato in `INVENTORY.md`. Inserimento come ultimo passo del Dockerfile e come step CI dopo lo smoke test; decisione su assorbimento o coesistenza di `scripts/smoke_scanner_image.py` (`DEC-11`).
    - **Lab L1+L2 eseguito offline (2026-11-21).** Provisioning riproducibile `scripts/lab/provision_lab.sh` (+ `docs/engines/LAB.md`, drift test `tests/unit/test_lab_provision.py` che aggancia i pin ai manifest) e ambiente cloud protetto `olympus-lab` (rete limitata a `github.com`): compila i 3 mandatory ai pin esatti (nmap 7.992 da sorgente, nuclei v3.11.1, httpx v1.11.0 — non l'omonimo Python), i template al commit pinnato, un bersaglio host-local in range di documentazione. Risultato reale: `olympus engines doctor` → **exit 0** (L1 presenza/versione/commit **+** L2 probe nel sandbox di runtime) per nmap/nuclei/httpx, e `nuclei` trova esposizioni reali (`laravel-env`/`codeigniter-env` high, `git-config` medium). **L3 confermato gated, per design, sul container indurito:** esercitando il pipeline live `themis run` i gate scattano in ordine (scope → `THEMIS_ENABLE_LIVE_SCANS` → lab-policy, che rifiuta loopback/pubblico e accetta solo range privati/doc dichiarati propri → `--i-am-authorized` → chiave evidenza Ed25519 → **`require_scanner_isolation()`**: OCI marker, attestazione immagine pinnata, root read-only, capability vuote, no-new-privs, seccomp). L'ultimo gate è soddisfatto solo dentro `docker/Dockerfile.scanners` + overlay compose: **l'L3 richiede un host container (`DEPLOY-2`), non solo gli engine installati** — l'ambiente `olympus-lab` dà L1/L2, non L3. Nessun bypass dell'attestazione.
    - **Runner L3 riproducibile committato (2026-11-21).** `labs/l3/run.sh` esegue un engine mandatory **live** dentro il container indurito (immagine `docker/Dockerfile.scanners`) contro un bersaglio privato autorizzato, producendo **evidenza firmata** owner-only. Lo script applica esattamente i flag che `require_scanner_isolation()` verifica (`--read-only`, `--cap-drop ALL`, `--security-opt no-new-privileges`, `--tmpfs`, utente non-root) e non contiene segreti: la chiave HMAC di engagement arriva da `OLYMPUS_POLICY_LAB_KEY`, la chiave Ed25519 dell'evidenza è generata al volo. Guardia anti-regressione in `tests/unit/test_l3_lab.py` (sintassi + presenza di ogni flag d'isolamento + scope/lab-policy/evidenza + assenza di chiavi committate). **Dimostrato end-to-end su lab Docker ARM (2026-11-21):** il container indurito **passa** `require_scanner_isolation()` e **tutti e tre i mandatory** girano live contro un bersaglio autorizzato su rete privata — `nmap` (`state=live`, porta 80/nginx), `httpx` (3 finding: 200 / nginx 1.31.9 / tecnologia), `nuclei` (15 finding: WAF, Nginx default page, versione, header di sicurezza mancanti) — ciascuno con `real_execution=true` ed **evidenza firmata Ed25519 owner-only** (`{nmap,httpx,nuclei}-evidence.json` + `.sig`). I tre risultati sono poi aggregati in un **report Vulcan consolidato** (ciclo completo scan → evidenza firmata → report). **Runner engagement-signed riproducibile (2026-11-22).** `labs/l3/run_engagement.sh` esegue `nmap` **live** nel container indurito autorizzato da un **manifest di engagement firmato** (chiave Ed25519 dell'approver) invece che da una lab-policy usa-e-getta, e **firma l'evidenza** — la provenance *manifest-bound* che la promozione formale richiede. Chiave approver e chiave evidenza generate a run time (mai committate; si committano solo l'evidenza firmata e la chiave pubblica). Catena firma→autorizzazione validata offline (`authorize_and_save_manifest`), guardia `tests/unit/test_l3_engagement_lab.py`. (httpx/nuclei scansionano URL, non coperti dallo scope host del manifest: restano sulla via lab-policy già dimostrata.) **Promozione L3 formale di `nmap` committata (2026-11-22).** Il runner è stato eseguito su un bersaglio autorizzato (lab Docker ARM, `172.18.0.2`): scansione `nmap` reale (`state=live`, exit 0, porta 80/nginx), autorizzata dal manifest di engagement firmato (`lab_policy_sha256 = null`), con **evidenza firmata Ed25519 pin-verificabile** committata e verificata (`verify_signed` → firma valida, chiave combaciante): [`docs/verify/2026-11-22-nmap-l3-engagement.md`](verify/2026-11-22-nmap-l3-engagement.md) + artefatti (`nmap-engagement-evidence.json` + `.sig` + `evidence_pub.pem`). Dichiarazione L3 per-engine aggiornata in `docs/engines/INVENTORY.md`. Tre bug di portabilità del runner trovati e corretti eseguendolo su una VM pulita (generazione manifest dentro l'immagine scanner con `--entrypoint python3`; `--scope` versionato richiesto da `themis run`; evidenza resa leggibile/pin-verificabile e exit code *findings* tollerato così il read-back e il banner non vengono saltati). **Resta:** promozione L3 committata anche per `httpx`/`nuclei` (scansionano URL; via lab-policy).
    - **Chiuso (2026-12-27).** Il manifest firmato confronta ora gli URL per host; `httpx` e `nuclei` eseguiti live ed evidenze committate in [`docs/verify/2026-12-27-httpx-nuclei-l3-engagement.md`](verify/2026-12-27-httpx-nuclei-l3-engagement.md), con il limite della base Ubuntu dichiarato.
    - **2026-11-27 — Gate immagine / image gate.** Il Dockerfile esegue il doctor rigoroso come utente runtime, senza rete. La CI lo ripete dopo lo smoke sulla stessa immagine. The build and post-smoke checks both fail on a nonzero strict diagnostic result. La verifica su immagine e i criteri negativi restano da attestare.
    - **2026-11-28 — Diagnostica immagine / image diagnostics.** Sul commit `5b7d4fe` la [build scanner](https://github.com/chiaraberti13/OLYMPUS-SECURITY/actions/runs/46127751689) ha superato build rigorosa, smoke e rifiuti per binario mancante e commit di engine/template alterati. Strict diagnostics also check the declared full-dataset memory minimum. The ordinary diagnostic retains its advisory for smaller datasets. La verifica L3 richiede evidenze committate per ciascuno dei tre mandatory.
    - **2026-11-28 — Coerenza engine distribuiti ↔ inventario (direzione inversa).** Chiuso il criterio «corrispondenza tra engine distribuiti e inventario (`in_scanner_image`)» della lista *Da fare*. Il guard in avanti (`tests/unit/test_engine_dockerfile_pins.py::test_dockerfile_installs_the_manifest_pin`) provava solo che ogni pin governato raggiunge `docker/Dockerfile.scanners`; la direzione inversa era esplicitamente rinviata nel docstring. Ora `olympus.engines.inventory.scanner_image_drift` risolve ogni token di installazione del Dockerfile (`git_pin`/`go install`/`pip_engine`/`gem install`) contro i manifest engine (`in_scanner_image=true`), i manifest dati e i `runtime_packages` dichiarati, e restituisce `(ungoverned, shipped_missing)`: un engine cotto nell'immagine senza manifest, o un flag di catalogo divergente da ciò che l'immagine installa, falliscono ora un controllo offline deterministico in **entrambe** le direzioni. Verificato pulito sul Dockerfile reale (0 install non governati, 16 engine distribuiti tutti presenti) e con due test negativi (install forgiato senza manifest → segnalato; engine distribuito rimosso dal Dockerfile → segnalato) in `test_engine_dockerfile_pins.py`. Resta della lista *Da fare*: prerequisiti runtime oltre `which` (`XML::Writer`/HOME/permessi), compatibilità ambiente (OS/arch/runtime), capacità sandbox (`TOOLS-4.3`), e i tre livelli L1/L2/L3 per-engine.
    - *Dipende da:* `TOOLS-4.1` (controlli condivisi), `TOOLS-4.3`, `PURPLE-2`/`QA-3` (bersaglio L3).
    - *Accettazione:* `doctor --strict` fallisce con exit 8 su immagini a cui manca o è alterato un engine (test negativi: binario rimosso, commit diverso, `ps` assente, template al commit sbagliato, limite memoria insufficiente); JSON validato da schema; build dell'immagine fallisce se `doctor --strict` fallisce; L1/L2 verdi per tutti gli engine distribuiti in CI; L3 eseguito e documentato (evidenza committata) almeno per i 3 mandatory.
<a id="tools-4.3"></a>

  - **TOOLS-4.3** [~] (P1) Risorse, timeout e profili per engine.
    - **Slice condiviso completato (2026-11-21):** `themis.resources.resolve_engine_runtime_budget` è il resolver unico nel servizio applicativo attraversato da CLI, API, Web e worker. Un timeout omesso usa il valore del manifest solo quando revisionato; un override esplicito resta esplicito. Il minimo di memoria revisionato è confrontato con il tetto `THEMIS_SANDBOX_MEMORY_BYTES` prima di qualunque risoluzione/I/O sul target e non alza mai automaticamente il sandbox: richiesta sopra il tetto → rifiuto fail-closed con l'impostazione nominata. Il manifest nuclei contiene ora metadati di misura strutturati (data, OS, architettura, CPU, RAM, pin engine/dati e metodo); lo schema impedisce `reviewed=true` senza tali metadati. [Tabella e metodo](engines/RESOURCES.md). Il runner L3 ha rimosso il timeout hardcoded e usa lo stesso default per-engine. Test unitari coprono valore revisionato vs stimato, override esplicito, memoria insufficiente e propagazione al `ScanRequest`. **Restano:** profili multipli per lo stesso engine (es. set nuclei ridotto/completo), misura degli altri engine, preflight di RSS/cgroup/disco e test di parità negativi completi su API/worker.
    - *Stato:* misure del pilota nuclei v3.11.1 con 14.104 template (Linux x86_64, 4 vCPU, 15 GB RAM, sandbox come utente `nobody`, loopback, 2026-11-03): `RLIMIT_AS` 2 GiB → out of memory in ~5 s (exit 2, riportato `failed`); 4 GiB e 8 GiB → completa (live, non parziale, ~415–422 s sandboxed; 365 s senza sandbox; ~36 s di CPU; ~0,9 GB residenti). **Sono misure di un solo ambiente, non garanzie universali.** `min_memory_bytes`/`timeout_seconds` sono dichiarati e `reviewed` solo per nuclei; `themis run` usa il timeout del manifest solo per gli engine rivisti; job, API, Web, worker e Athena usano i default propri; i valori degli altri 23 manifest sono stime.
    - *Requisiti:* distinguere memoria virtuale (`RLIMIT_AS`), memoria fisica effettiva (RSS/cgroup) e limiti del container, misurando e documentando tutte e tre; profili di risorse configurabili per engine e per profilo operativo (es. set di template completo vs ridotto); **il manifest esprime una richiesta/minimo, la policy di sicurezza il massimo**: un valore del manifest non può mai superare i tetti di `SEC-1`/execution policy e il sandbox non si alza automaticamente (richiesta > tetto → rifiuto fail-closed con messaggio che nomina l'impostazione); valori marcati `measured` vs `estimated` con metadati dell'ambiente di misura (OS, architettura, CPU, RAM, versioni di engine e dati, data, metodo) e rimisurazione quando cambiano pin o ambiente; preflight delle risorse prima dell'esecuzione (estensione di `TOOLS-4.1`); timeout per engine e profilo; propagazione coerente a CLI, API e worker; terminazione sicura (process group, file temporanei, zombie) e cleanup; test di comportamento con risorse insufficienti (limite memoria basso, timeout breve, output oltre il limite, disco pieno) con stato e exit corretti (`failed`/`partial`, mai pulito).
    - *Dipende da:* `SEC-1` (tetti), `TOOLS-4.1`, `TOOLS-4.2`, `API-3`, decisione `DEC-4`.
    - *Accettazione:* tabella dei profili in docs con colonna `measured/estimated` e ambiente; test che dimostrano che un manifest non supera i tetti; test negativi di risorse insufficienti su CLI, API e worker con esiti equivalenti; nessun processo orfano dopo timeout/cancellazione (test POSIX); rimisurazione riproducibile con script versionato.
<a id="tools-4.4"></a>

  - **TOOLS-4.4** [x] (P0) Gestione rigorosa degli output e stati canonici. **Chiuso (2026-11-23):** tutti gli artefatti del requisito presenti — i 3 engine mandatory (nmap/nuclei/httpx) + 10 non-mandatory migrati alla grammatica d'output verificabile (`olympus.themis.outcome`/`base`), con conteggio dei record scartati, gestione dell'output troncato (record troncato → scartato → `partial`), normalizzazione verso gli stati canonici **esistenti** (`RunStatus`/`ExecutionState`/`OutcomeKind`, nessun nuovo vocabolario), corpus di fixture reali + fuzz del classificatore (`tests/unit/test_themis_parser_corpus_fuzz.py`, `test_themis_parser_fuzz.py`), ~39 test "unknown mai `clean`" per-adapter e contract test golden; `dirsearch`/`arjun`/`xsstrike` esclusi con motivazione (nessun marcatore d'errore verificabile → eviterebbe falsi fallimenti). **Tabella unica di corrispondenza** (rumore noto→ignora / errore noto→`failed` / record non riconosciuto/malformato/troncato→`partial` con conteggio / record valido→`clean`/`findings`) consolidata in [`docs/run-status.md`](run-status.md#output-classification-scanner-adapter-grammar-tools-44). Gli invarianti "unknown mai clean" e "innocuo mai falso-fallimento" valgono per costruzione e sono testati.
    - *Stato:* il parser nuclei salta i record JSON malformati e rende il run `partial` (exit 5); **chiuso il gap sulle righe non-JSON su stdout**: `nuclei` gira con `-jsonl -silent`, quindi stdout trasporta solo record JSONL — ogni riga non vuota che non inizia con `{` è ora conteggiata come record scartato (non più ignorata come rumore), così un errore o un diagnostico stampato lì rende il run `partial` (exit 5) e non può mai leggersi come esito pulito; i diagnostici legittimi restano su stderr. Regressione coperta da `test_an_error_line_on_stdout_makes_the_run_partial_not_clean`. **Adapter nmap migrato** (2026-11-05): un XML valido ma non-`<nmaprun>` → `failed`; `<runstats><finished exit="error">` (nmap esce 0 ma dichiara il fallimento) → `failed` con l'`errormsg` di nmap; scansione senza trailer di successo, host `state!=up` o nessun host restituito → `partial` via `coverage_loss`, così «zero porte aperte» non si legge mai come target pulito quando la scansione non è stata completa/raggiunta. Regressioni in `tests/unit/test_nmap_output_grammar.py`. **Adapter httpx migrato** (2026-11-06): httpx gira con `-json -silent -no-color` (solo JSONL su stdout) — ogni riga non-JSON su stdout e ogni record JSONL non-probe (senza `url`) sono ora conteggiati come record scartati (`_skipped_records`) → `partial` via `coverage_loss`, mentre un output senza alcun probe resta `failed` (collisione col binario Python, `_WRONG_TOOL`) e un probe `failed:true` resta un esito legittimo (host non raggiungibile), non uno scarto. Regressioni in `tests/unit/test_themis_adapters_projectdiscovery.py`. **Adapter non-mandatory, batch 1 — katana e dalfox migrati** (2026-11-06): katana (JSONL crawler) conta come record scartati le righe non-JSON su stdout e i record senza `endpoint` → `partial`, mantenendo `failed` per output senza alcun crawl record; dalfox (array JSON) preserva il padding `[{}]` come esito pulito (mai scarto) e conta come scartato ogni altro elemento dell'array privo di `payload` o non-oggetto → `partial`, mantenendo `failed` per output senza array JSON. **Adapter non-mandatory, batch 2 — wapiti, wafw00f, testssl migrati** (2026-11-06): wapiti (report JSON) conta come scartati le categorie il cui valore non è una lista e i finding non-oggetto → `partial`; wafw00f (array JSON) rende `failed` un root non-array e conta come scartati gli elementi non-oggetto, mantenendo `detected:false` come esito legittimo; testssl (array JSON) rende `failed` un root non-array, ignora come rumore atteso le righe informative (`OK`/`INFO`/`DEBUG`) e conta come scartate le righe di errore/sconosciute (es. `FATAL`) → `partial`. Regressioni in `tests/unit/test_themis_output_grammar.py`. **Adapter whatweb migrato** (2026-11-06): il parser leggeva solo la prima riga di fingerprint con `[`, scartando in silenzio le successive — su un redirect (`301`→`200`) il fingerprint della pagina finale andava perso e un target che divulga tecnologie poteva leggersi come «nessuna tecnologia»; ora analizza tutte le righe fingerprint con de-duplicazione delle divulgazioni identiche (mantiene `failed` l'output senza alcuna riga). Regressioni in `tests/unit/test_themis_execution.py`. **Adapter a exit-code, batch 1 — sqlmap e nikto migrati** (2026-11-06): sqlmap distingue il `[CRITICAL]` di connessione/accesso (target mai testato → `failed` se nessun finding, `partial` se con finding) dal `[CRITICAL]` legittimo «all tested parameters do not appear to be injectable» (resta esito pulito, nessun falso fallimento); nikto rende `partial` un run il cui summary riporta `N error(s)` con N>0 o che è stato interrotto (`Scan terminated`, es. `-maxtime`), così «zero finding» non si legge come pulito quando la scansione non è stata completa. Regressioni in `tests/unit/test_themis_execution.py`. **Adapter wpscan migrato** (2026-11-06): WPScan emette un JSON valido con il solo `scan_aborted` (e il banner) quando non ha potuto valutare il sito (target non WordPress, bloccato, rate-limited, errore) — senza contenitori di vulnerabilità, quindi si leggeva come «nessuna vulnerabilità WordPress» su un sito mai valutato; ora `scan_aborted` → `failed` (ParseError) con il motivo di WPScan, mentre un report normale resta invariato. Regressioni in `tests/unit/test_wpscan_adapter.py`. **Adapter commix migrato** (2026-11-06): commix (derivato da sqlmap) logga a `[critical]` sia l'esito pulito «All tested parameters do not appear to be injectable» sia gli errori di connessione/accesso; applicato lo stesso schema dell'adapter sqlmap — un `[critical]` di connessione (`unable to connect`, `connection timed out`, …) significa target mai testato → `failed` se nessun finding, `partial` se con finding, mentre il `[critical]` «not injectable» resta un esito pulito (nessun falso fallimento). Regressioni in `tests/unit/test_themis_adapters_dirsearch_commix.py`. **Migrati: 3/3 mandatory (nmap, nuclei, httpx) + 10 non-mandatory (katana, dalfox, wapiti, wafw00f, testssl, whatweb, sqlmap, nikto, wpscan, commix)**. Non migrati, per **scelta tecnica motivata**: `dirsearch` ha già il guard fail-closed (`output ma nessuna riga di risultato → failed`); `arjun` e `xsstrike` hanno l'esito vuoto come risultato legittimo e **nessun marcatore d'errore release-stable su stdout** (arjun scrive il JSON su file e stampa solo le righe di rilevamento; xsstrike non ha output machine-readable), quindi aggiungere euristiche d'errore introdurrebbe falsi fallimenti — violando «né un output innocuo diventi un falso fallimento». Resteranno così finché non esista un segnale verificabile (es. output catturato reale o un formato di report stabile); `INT-1` (contract test e fuzzing dei parser) è fatta.
    - *Requisiti:* per ogni adapter una grammatica dichiarata e verificabile che distingue messaggi informativi, diagnostici, errori e record di risultato su stdout/stderr; riconoscimento di record malformati o incompleti con conteggio degli scarti; gestione esplicita dell'output troncato (limite di byte o terminazione); registrazione di exit code e record scartati; conservazione sicura delle evidenze diagnostiche e redazione dei segreti nei log; normalizzazione verso gli stati canonici **già esistenti** (`RunStatus`, `ExecutionState`, `OutcomeKind`, `JobState`, `docs/run-status.md`) con una tabella unica di corrispondenza, senza nuovo vocabolario; classificazione per **regole verificabili** (rumore noto → ignora; errore noto → `failed`; non riconosciuto → `partial` con conteggio, soglie documentate) in modo che né un errore sconosciuto diventi un esito pulito né un output innocuo diventi un falso fallimento; fail-closed quando la completezza non è garantibile; test di compatibilità dei contratti (`themis-result` 1.2.0/1.3.0, risultato dei job, Vulcan).
    - *Dipende da:* `INT-1`; ordine di adozione: nmap, nuclei, httpx (mandatory) poi gli altri per maturità.
    - *Accettazione:* corpus di fixture reali per engine con classi «rumore noto / errore noto / sconosciuto» e risultati attesi; fuzzing sul classificatore; nessuna regressione sui contratti golden; per ogni adapter migrato un test dimostra che un output sconosciuto non produce mai `clean`.
<a id="tools-4.5"></a>

  - **TOOLS-4.5** [x] (P0) Evidenze firmate e coerenza tra percorsi di esecuzione.
    - *Stato (2026-11-24):* lo stesso servizio `olympus.engines.evidence` produce `olympus.engine-run-evidence` 1.0.0 firmato Ed25519 per `themis run`, worker persistenti (quindi job accodati da API/Web) e step Themis di Athena. I percorsi live pubblici sono **fail-closed** senza signer; API/Web usano directory canonica + chiave pubblica pinnata, espongono/verificano il manifesto (`GET /api/v1/jobs/{job_id}/evidence`) e segnalano esplicitamente un terminale senza evidenza o alterato. Ogni tentativo worker/Athena ha un nome immutabile distinto (`attempt-N`), così un retry non sovrascrive né duplica il tentativo precedente; manifesto e firma sono create-only. Il verificatore condiviso `olympus engines verify-evidence` è la sola implementazione di verifica e produce `olympus.engine-run-evidence-verification` 1.0.0. `DEC-3` è applicata: un run rifiutato prima dell'esecuzione non produce evidenza; l'audit registra il rifiuto. Copertura offline: parità dei campi, tampering, chiave diversa, binding al job, retry e fail-closed. **Chiuso (2026-11-27):** i due residui nominati sono consegnati. (1) **Catena job → audit → evidenza → report Vulcan**: prova unica committata in `tests/unit/test_themis_api.py::test_job_evidence_endpoint_returns_only_pinned_key_verified_evidence` — un job persistente eseguito dal worker è verificato da `GET /api/v1/jobs/{job_id}/evidence` (`olympus.engine-run-evidence-verification`, `valid=true`), il record di audit è legato (`execution_id == evidence.run_id`, `evidence_sha256` combaciante), e il report Vulcan costruito sullo stesso run porta `authorization_provenance` con lo stesso `job_id`/`manifest_sha256`; un'alterazione dell'evidenza → `409` d'integrità. (2) **Rotazione/revoca della chiave di evidenza**: procedura operativa ora documentata in [`docs/themis-runtime.md`](themis-runtime.md#rotazione-e-revoca-della-chiave-di-evidenza) (rotazione pianificata, revoca per compromissione, verifica storica con chiave pubblica archiviata), con il comportamento di rotazione provato offline in `tests/unit/test_engine_evidence.py::test_key_rotation_preserves_historical_signature` (due coppie Ed25519; l'evidenza storica verifica con la chiave del suo periodo, la chiave diversa è rifiutata). La **clausola lab** dell'accettazione (catena run → evidenza → report Vulcan) è coperta dall'evidenza **L3 committata** del 2026-11-21 (i tre mandatory girano live nel container indurito, evidenza firmata Ed25519 aggregata in un report Vulcan consolidato — v. `TOOLS-4.2`); il link di audit è provato offline. Livello dichiarato: «verificato in CI» più la fetta lab positiva committata; non è un claim di esecuzione operativa continua. La custodia/retention converge nel ledger Minerva (`DATA-3`).
    - *Requisiti:* un unico servizio di evidenza condiviso da CLI, API, Web, job persistenti, worker e attività asincrone, che riusa `core.signing` e converge con la custodia Minerva (precedente: `INT-3`) senza implementazioni parallele; ogni esecuzione collegabile in modo verificabile a identificativo univoco, engagement e autorizzazione, target e scope, engine e versione (e commit), configurazione e parametri effettivi redatti, timestamp, stato finale, evidenze prodotte, manifest e digest, limitazioni e risultati parziali; verifica crittografica con chiave pubblica pinnata; gestione sicura delle chiavi (rotazione, revoca, storage, nessuna chiave nel repository o nei log); compatibilità e versionamento dei contratti; idempotenza (un retry non duplica né sovrascrive); protezione dall'alterazione (collegamento con il log di audit: un run con audit e senza evidenza è un segnale esplicito); decisione sull'evidenza dei run rifiutati (`DEC-3`).
    - *Dipende da:* `TOOLS-4.4`, `DATA-3`, `API-3`, decisione `DEC-3`.
    - *Accettazione:* test di parità: lo stesso run da CLI, API, Web e worker produce evidenze con gli stessi campi, tutte verificabili da un unico verificatore; test di alterazione (campo, firma, chiave diversa) e di idempotenza; prova che un segreto passato come parametro non compare nell'evidenza né nei log; verifica in lab di una catena run → audit → evidenza → report (Vulcan).
<a id="tools-4.6"></a>

  - **TOOLS-4.6** [~] (P1) Supply chain e distribuzione.
    - *Stato:* pin esatti nei 24 manifest, Dockerfile senza `|| true` e senza engine via apt, `core sbom --engines` (engine e template, con `bom-ref` univoci), `pip-audit` sulla chiusura Python di Olympus, `docker/NOTICE`, `redistributable="conditional"` per nmap e nikto. `upstream_verified`=false ovunque (i 21 repo GitHub rispondevano a `git ls-remote` il 2026-11-03, ma non è verifica formale).
    - *Da fare:* `engines check-updates` (risoluzione URL e tag compatibili col pin, `upstream_verified` come esito) ed `engines update <nome> --to <tag>` (manifest + lock + test + diff di audit), con rollback documentato in `docs/engines/UPDATES.md` (creato il 2026-11-03 con la procedura manuale e il rollback; da estendere ai comandi automatici quando esisteranno); eliminazione degli installatori non deterministici (`@latest` negli adapter, `pip install commix`); verifica delle dipendenze transitive di pip/gem/Go per engine (ambienti con hash o lock); SBOM completo (transitive degli engine, SBOM dell'immagine accanto a quello applicativo) pubblicato come artefatto CI; scansione di vulnerabilità di engine, template e immagine (oggi coperta solo la chiusura Python); aggiornamenti controllati con criterio di policy patch/minor/major; provenienza degli artefatti e riproducibilità della build (digest di base, attestazioni → `SEC-4.5`); revisione delle condizioni di ridistribuzione (NPSL di nmap, database non GPL di nikto, AGPL-3.0 di arjun, GPL): **un componente non è redistribuibile solo perché installabile o usabile localmente**.
    - *Dipende da:* `SEC-4.1–4.4`, `TOOLS-4.2`, decisione `DEC-5`.
    - *Accettazione:* `check-updates` segnala un URL errato come fallimento esplicito; un `update` di prova produce un diff riproducibile (manifest + lock + test) e un rollback provato; nessun `latest`/`main`/`master` o tag mobile in manifest, Dockerfile, adapter (test); scansione vulnerabilità bloccante con registro di waiver documentato; due build indipendenti dello stesso commit producono lo stesso insieme di digest dei componenti (o differenze spiegate); parere sulle licenze registrato prima di qualunque pubblicazione dell'immagine.
<a id="tools-5"></a>

- [ ] **TOOLS-5** — Debito tecnico dell'immagine scanner e degli engine (TOOLS-4):
  - **Chiuso il blocker "immagine mai buildata"**: il job CI `scanner-image` (`.github/workflows/docker-build.yml`) ha il primo run verde (run 9, commit `11e246c`: build 7 min 35 s + `scripts/smoke_scanner_image.py`, che verifica probe e commit di ogni engine distribuito). Prima di arrivarci ha trovato sei problemi reali (vedi `docs/engines/INVENTORY.md`). Resta non provato: scansioni vere dentro il container e `engines doctor --strict` come ultimo passo del Dockerfile.
  - **Debito legale**: nmap è sotto Nmap Public Source License 0.95 (non OSI) e nikto ha codice GPL con database non GPL; `redistributable = "conditional"` nel registry e `docker/NOTICE` nell'immagine, ma la decisione di pubblicare l'immagine spetta a chi la pubblica. Valutare anche l'AGPL-3.0 di arjun.
  - **Toolchain Go**: `GOTOOLCHAIN=go1.26.10` richiede un `golang-go` di bootstrap >= 1.21 (il guard del Dockerfile lo verifica); la base `python:3.11-slim@sha256:9534e5a8...` è Debian trixie (dedotto dal log CI: `ruby 1:3.3+b1`), quindi `golang-go` 1.24 e Ruby 3.3 bastano.
  - Base Python 3.12 (theHarvester 4.x e wapiti3 3.3.x, ora fermo a 3.2.3); build verificata di nikto 2.6.1 (richiede `XML::Writer`) e NoSQLMap; ambienti con hash per engine per le dipendenze transitive di pip/gem; `engines doctor --strict` come ultimo step del Dockerfile.
  - **Valori stimati**: `timeout_seconds` e `resource_profile` di ogni adapter sono stime (`reviewed = false` nei manifest) fino alla revisione con evidenza, a partire dal pilota nuclei.

  - **Collegamenti (revisione 2026-11-03, nessun duplicato):** `doctor --strict` nel Dockerfile → `TOOLS-4.2`; ambienti con hash e licenze/redistribuzione → `TOOLS-4.6` e `SEC-4.4`; valori stimati dei manifest → `TOOLS-4.3`. Priorità: P1.

### 7. Piano di integrazione dei tool


<a id="int-1"></a>

- [x] **INT-1** — Contract test per ogni adapter registrato; fuzzing dei parser; esito fail-closed. La classificazione degli output (rumore/errore/record malformato/troncato) e la tabella unica degli stati canonici sono pianificate in `TOOLS-4.4`.
<a id="int-2"></a>

- [x] **INT-2** — Template SDK plugin stabile e documentato per adapter esterni (entry-point discovery). Il motore di discovery esiste già (`olympus.themis.plugins`, default-deny su allowlist, confine d'esecuzione scope-safe non sovrascrivibile, provenienza auditata — `DEV-B`). **Fatto ora:** SDK **documentato** in `docs/plugins.md` (contratto dell'adapter, modello di sicurezza, packaging via entry-point `olympus.scanner_adapters`, abilitazione con `OLYMPUS_SCANNER_PLUGIN_ALLOWLIST`) e **template copy-me** `examples/plugins/example_scanner_adapter.py` (adapter concreto, argv a vettore fisso, `parse` fail-closed, nessun override di `run`/`resolve`). Verifica offline: `tests/unit/test_example_plugin_template.py` fa passare il template nel **motore di discovery reale** (approvato con allowlist, skipped senza, parsing + de-dup, fail-closed su riga corrotta, empty onesto). **Nota:** la *firma crittografica* dei plugin (distinta dall'allowlist per nome) è tracciata a parte con la release-signing (`SEC-4.5`).
<a id="int-3"></a>

- [x] **INT-3** — Ogni tool espone un contratto input/output tipizzato riusabile da CLI, API e Web. Precedente concreto: la verifica custody Minerva usa un unico core I/O-free (`inspect_ledger_text`) condiviso da CLI (`minerva verify`), API (`/api/v1/minerva/verify-ledger`) e Web (`/minerva`). Gli stessi contratti condivisi sostengono correlazione (`CORR-1`) e spiegabilità (`EXPL-1`). **Chiuso (2026-11-27):** il pattern del precedente Minerva è ora esteso a **tutti** i tool dell'ecosistema a livello «verificato in CI». Ogni tool ha un unico core offline consumato dalle tre superfici — CLI, slice API (`API-2`) e pagina Web (`WEB-3`) — senza logica duplicata: Metis (estrazione IOC condivisa), Athena (`ScanProfile.build_plan`), Argus (`parse_crtsh_response`), Artemis (`fingerprint_response`), Helios (`identify_banner`/`service_for`), Hermes (`scan_text`), Proteus (core del campaign builder), Vulcan (`explain_finding`/`correlations_document`, con test di parità CLI/API/report in `EXPL-2`/`CORR-2`), Apollo (valutazione offline condivisa) e Themis. Il contratto di ogni superficie è versionato e pubblicato nel catalogo, con l'invariante byte-identica API↔catalogo del gate di superficie di `ARCH-4` e test di contratto/scope per-tool. La UX trasversale più profonda resta scope di `WEB-4`/`WEB-5`/`WEB-6`/`WEB-8`, non il contratto tipizzato di INT-3.

### 16. Packaging, deployment e CI/CD


<a id="cicd-1"></a>

- [x] **CICD-1** — CI 14 job (gate qualità, test multi-versione, coverage, mutation, sandbox, smoke, container, dependency-audit, secret-scan) + CodeQL + `scanner-image` (`docker-build.yml`: build dell'immagine scanner e smoke test degli engine, con filtro di percorso e `concurrency`). Verificato: 16 check verdi sullo stesso SHA e tutti obbligatori nel ruleset `main protection` (→ `SEC-4.2`). **Velocità (2026-11-19):** aggiunto a `ci.yml` un blocco `concurrency` che annulla i run **superati di una PR** (solo `pull_request`; mai i run su `main`) e la cache dei download pip su ogni `setup-python` — **nessun check obbligatorio viene saltato o reso condizionale** (il merge-gate `scripts/audit_required_checks.py` richiede che ogni check required sia *eseguito e verde*, quindi il path-filtering dei job pesanti è escluso per costruzione): si riducono code e tempi di install, non le garanzie. *Limite dichiarato:* `live_lab` non gira nella CI ordinaria.
<a id="cicd-2"></a>

- [x] **CICD-2** — `docker/Dockerfile` + immagine scanner; wheel/sdist; SBOM CycloneDX. L'SBOM include gli engine e i template (`core sbom --engines`, verificato offline); mancano SBOM dell'immagine, transitive degli engine e pubblicazione come artefatto per l'immagine (→ `TOOLS-4.6`).
<a id="cicd-3"></a>

- [~] **CICD-3** — Pipeline di release firmata e pubblicazione PyPI via Trusted Publishing; GitHub Action riutilizzabile passiva di default. Da collegare a `SEC-4.3` (tracciabilità e rollback) e `SEC-4.4` (nessuna pubblicazione di immagini non validate). **Fatto (2026-11-16):** `.github/workflows/release.yml` **passiva di default** — un tag `vX.Y.Z` builda e firma gli artefatti (SBOM+SLSA+Cosign keyless) ma **non pubblica nulla** finché l'owner non imposta la variabile `PYPI_PUBLISH=true` e non approva l'environment protetto `release`; la pubblicazione PyPI usa **Trusted Publishing (OIDC)**, nessun token. Procedura e checklist owner in [`docs/release.md`](release.md). **Resta:** attivazione owner (environment `release` + trusted publisher PyPI) e un rilascio di prova; collegamento a `SEC-4.4` per le immagini.
<a id="cicd-4"></a>

- [x] **CICD-4** — Backend containerizzato documentato con [procedura Compose](themis-runtime.md#avvio-riproducibile-con-compose), migrazione ripetuta in CI e smoke container nativo. La pubblicazione su un host remoto è separata.

**Completato quando:** I gate, gli stati e le evidenze sono coerenti e verificati secondo i criteri SEC, TOOLS, INT e CICD.

---

## Ciclo B — Architettura, Execution Engine e persistenza

**Obiettivo:** Consolidare il nucleo condiviso, i contratti e l’esecuzione persistente.

**Priorità di riferimento:** P0/P1.

### 3. Architettura di riferimento


**Scelta del team:** *monolite modulare* Python come nucleo di dominio (core +
moduli), con **control plane** tipizzato (`themis.api`, FastAPI) e interfacce
multiple sullo stesso core (CLI/TUI/Web). Per l'operatività Web reale si adotta
un modello **split**: UI su hosting statico/edge (Vercel), **Execution backend**
(API + worker + scanner) su host con processi persistenti e disco. Nessuna logica
di sicurezza nel frontend.

<a id="arch-1"></a>

- [x] **ARCH-1** — Core di dominio I/O-free con contratti versionati.
<a id="arch-2"></a>

- [x] **ARCH-2** — Confini tra i moduli formalizzati per tutto il codice. **Fatto (2026-12-27):** [ADR-013](architecture/adr-013-module-rings.md) assegna ogni file a un anello (`core`, `capability`, `orchestration`, `surface`); gli import vanno solo verso l'interno e solo gli adapter elencati aprono socket, processi o database. Verificato da `tests/unit/test_layer_map.py`; una sola eccezione motivata.
<a id="arch-3"></a>

- [x] **ARCH-3** — Execution Engine esplicito e documentato (job, worker, code, cancellazione) come servizio separabile. **Fatto (2026-11-17):** il motore esistente (store SQLite con coda/lease/heartbeat, worker con preflight `TOOLS-4.1` e stati canonici, recupero lease scaduti, retry/backoff, cancellazione cooperativa) è ora documentato come **servizio esplicito** in [ADR-009](architecture/adr-009-execution-engine.md) ed è **osservabile**: `ThemisJobStore.health()` → `EngineHealth` (conteggi per stato, attivi, job orfani con lease scaduto) e il comando `olympus themis jobs health` (exit 0 sano, 5/partial se degradato); `expired_lease_count()` è il complemento **read-only** di `recover_expired_leases()`. Verificato offline in `tests/unit/test_themis_jobs.py`. **Chiuso (2026-11-27):** l'ultimo residuo specifico di ARCH-3 — **evidenze firmate emesse dal motore** — è consegnato da `TOOLS-4.5`: `ThemisWorker` scrive e firma l'evidenza per ogni tentativo su un path immutabile (`<job>.attempt-N.json`), esattamente come `themis run --evidence`, con la configurazione evidence-dir/signer all-or-nothing. Verificato offline in `tests/unit/test_themis_jobs.py` (`test_worker_passes_signed_evidence_path_per_job`, `test_worker_uses_a_distinct_immutable_evidence_path_for_each_retry`, `test_worker_evidence_configuration_is_all_or_nothing`). Così il deliverable di ARCH-3 — motore **esplicito, documentato, osservabile e separabile**, con sicurezza (preflight `TOOLS-4.1`, evidenze `TOOLS-4.5`) e stati canonici dentro il motore — è completo a livello «verificato in CI». Livello non superiore: nessuna clausola lab. **Fuori scope ARCH-3 (tracciati altrove):** backpressure/checkpoint espliciti e tetti di risorse nel motore restano enhancement del motore sotto `API-3` e `TOOLS-4.3` — non sono il deliverable «esplicito e documentato» di ARCH-3.
<a id="arch-4"></a>

- [x] **ARCH-4** — Contratto UI↔API stabile e versionato per tutti i tool. **Fatto (2026-11-17):** installato l'invariante **«una identità di contratto versionata (`schema_name`@`schema_version`) ⇒ uno schema»** su tutta la superficie API viva e il catalogo pubblicato (`tests/contract/test_ui_api_contract_surface.py`): per ogni `response_model` versionato delle rotte, nessuna identità è servita con due schemi diversi, e ogni identità condivisa col catalogo è **byte-identica** al contratto pubblicato. Il gate ha trovato e corretto una **divergenza reale**: l'endpoint `POST /api/v1/vulcan/explain` proiettava un modello parallelo (`VulcanFindingExplanationResult`) che declassava `epistemic_class`/`confidence` da enum a `str`, mentre il catalogo pubblica `olympus.finding-explanation` 1.0.0 con gli enum vincolati — stessa identità, schema diverso tra superfici. Fix a **riuso** (nessun modello parallelo): l'API ritorna ora il contratto pubblicato `FindingExplanationDocument` costruito dalla stessa proiezione `FindingExplanation.to_dict()` di CLI e report; payload sul filo invariato, schema advertising allineato al catalogo. Golden OpenAPI rigenerato. **Contratti-envelope API pubblicati (2026-11-22):** i 13 envelope per-tool prima solo versionati sono ora **pubblicati nel catalogo JSON Schema** (`schema_catalog.PUBLISHED_CONTRACTS`): `olympus.metis-extraction`, `olympus.apollo-evaluation`, `olympus.apollo-rule-list`, `olympus.argus-ct-subdomains`, `olympus.artemis-fingerprint`, `olympus.helios-service-identification`, `olympus.hermes-secret-scan`, `olympus.proteus-campaign-validation`, `olympus.athena-plan`, `olympus.athena-profile-list`, `olympus.minerva-ledger-verification`, `olympus.themis-engagement-list`, `olympus.themis-job-list` (golden in `schemas/contracts/…` rigenerati, catalogo a 46 contratti). Il gate di superficie `test_ui_api_contract_surface` tiene ogni identità **byte-identica** tra API e catalogo; `docs/contracts.md` aggiornato. **Chiuso (2026-12-27):** descrittore versionato `olympus.api-surface` 1.0.0 in [`api-surface.json`](api-surface.json), costruito dalle rotte vere con lo scope richiesto, e legame esplicito tra ogni pagina Web e la sua operazione API (`WEB_TO_API`), con test di parità dello scope.

### 4. Strategia di evoluzione tecnologica


<a id="tech-1"></a>

- [x] **TECH-1** — Backend Python 3.11+ (Pydantic v2, Typer, FastAPI, Textual) confermato: adeguato e maturo.
<a id="tech-2"></a>

- [x] **TECH-2** — Frontend Web: valutare e selezionare uno stack moderno (SSR/SPA) integrato realmente all'API; decisione del team su basi tecniche (oggi la Web UI è Jinja2+SSE, adeguata ma limitata). **Deciso (2026-11-23, [ADR-010](architecture/adr-010-frontend-stack.md)):** il control plane resta **server-rendered** (FastAPI + Jinja2 + HTMX + SSE, ADR-007) come default — niente build client, CSP-friendly; per il frontend split (servito da Vercel davanti al BFF) quando serve interattività SPA lo stack scelto è **SvelteKit** (output leggero, static/SSR adapter, CSP senza inline), che parla al backend **solo** via le rotte del BFF. Invarianti di sicurezza (CSP almeno pari all'attuale, dipendenze pinnate+SRI, nessun segreto/scanner lato client) vincolanti. Nessuna riscrittura forzata: SvelteKit entra solo su una vista che lo richiede.
<a id="tech-3"></a>

- [~] **TECH-3** — Persistenza: SQLite come default locale; astrazione verso Postgres per deployment multiutente/concorrente. **Fatto (2026-11-16):** porta `JobStore` (Protocol) + factory di selezione backend `resolve_job_store` (vedi `DATA-2`); SQLite resta il default, l'adapter Postgres è pianificato. **Resta:** l'adapter Postgres reale (richiede un server) e l'esposizione del DSN nelle interfacce di servizio.
<a id="tech-4"></a>

- [x] **TECH-4** — Valutazione coda/worker fuori Vercel completata. SQLite e worker Themis su un host container sono la scelta attuale. Postgres o broker dedicato si rivalutano al verificarsi dei criteri documentati nel [runbook Themis](themis-runtime.md#decisione-sulla-coda-dei-job).

### 9. Backend, API e orchestrazione


<a id="api-1"></a>

- [x] **API-1** — API FastAPI tipizzata (auth per-scope, accountability, `/jobs`, `/capabilities`, health/ready/metrics).
<a id="api-2"></a>

- [x] **API-2** — Estendere l'API a **tutti** i tool con contratti versionati (non solo Themis). **Apollo:** `GET /api/v1/apollo/rules` (`olympus.apollo-rule-list` 1.0.0) e `POST /api/v1/apollo/evaluate` (`olympus.apollo-evaluation` 1.0.0), rule pack server-owned e valutazione tipizzata/bounded. **Minerva:** `POST /api/v1/minerva/verify-ledger` (`olympus.minerva-ledger-verification` 1.0.0), verifica della catena di custodia in memoria, firma Ed25519 opzionale (chiave pubblica server-owned), scope `minerva:read`. **Metis:** `POST /api/v1/metis/extract` (`olympus.metis-extraction` 1.0.0), estrazione IOC offline tipizzata/bounded da testo/STIX/MISP condivisa con la Web UI, scope `metis:read`. **Athena:** `GET /api/v1/athena/profiles` (`olympus.athena-profile-list` 1.0.0) e `POST /api/v1/athena/plan` (`olympus.athena-plan` 1.0.0), costruzione offline di un piano firmabile da un profilo con digest piano/scope, scope `athena:read`. **Argus:** `POST /api/v1/argus/ct-subdomains` (`olympus.argus-ct-subdomains` 1.0.0), estrazione offline dei sottodomini in-dominio da un export crt.sh JSON, scope `argus:read`. **Artemis:** `POST /api/v1/artemis/fingerprint` (`olympus.artemis-fingerprint` 1.0.0), fingerprint passivo offline di una risposta HTTP acquisita, scope `artemis:read`. **Vulcan:** `POST /api/v1/vulcan/explain` (spiegabilità `EXPL-2`) e `POST /api/v1/vulcan/correlate` (`olympus.correlations` 1.0.0, correlazione offline findings + lead `ioc-event`, `CORR-2`), scope `findings:read`. **Helios:** `POST /api/v1/helios/identify-service` (`olympus.helios-service-identification` 1.0.0), identificazione **passiva** del servizio da un banner acquisito e/o una porta (banner sanificato e matchato col core dello scanner; la porta è solo fallback, `identified_from` dichiara la fonte; banner sconosciuto riportato onestamente, mai promosso a claim), scope `helios:read`. **Hermes:** `POST /api/v1/hermes/scan-text` (`olympus.hermes-secret-scan` 1.0.0), scansione offline di testo fornito con lo stesso core `scan_text` della CLI; i valori sono **mascherati** prima di lasciare il server (nessun segreto grezzo restituito), con fingerprint per de-dup, scope `hermes:read`. **Proteus:** `POST /api/v1/proteus/validate-campaign` (`olympus.proteus-campaign-validation` 1.0.0), validazione/normalizzazione offline dei metadati non-target della campagna con lo stesso core del campaign builder (igiene header, email mittente normalizzata, landing URL bounded) **prima** di qualunque autorizzazione/scope; nessuna email inviata, input invalido → 422, scope `proteus:read`. **Ogni tool dell'ecosistema ha ora una slice API dedicata** (golden OpenAPI e manifesto di parità route aggiornati; test di contratto/scope per ciascuna). **Chiuso (2026-11-27):** il deliverable «estendere l'API a tutti i tool con contratti versionati» è completo a livello «verificato in CI». Rotte verificate per i dieci tool dell'ecosistema oltre a Themis — `apollo`, `argus`, `artemis`, `athena`, `helios`, `hermes`, `metis`, `minerva`, `proteus`, `vulcan` — ciascuna con contratto versionato pubblicato nel catalogo, test di contratto/scope dedicati (`tests/unit/test_themis_api.py`) e l'invariante byte-identica API↔catalogo del gate di superficie di `ARCH-4` (`tests/contract/test_ui_api_contract_surface.py`). **Fuori scope API-2 (tracciati altrove):** le pagine Web dedicate per tool sono consegnate in `WEB-3` (copertura per-tool completa); la rotazione/federazione multiutente avanzata resta `API-4`.
<a id="api-3"></a>

- [~] **API-3** — Execution Engine: worker persistente, coda, retry idempotenti, backpressure, checkpoint, cancellazione coerente CLI/TUI/API/Web. Preflight (`TOOLS-4.1`), limiti di risorse (`TOOLS-4.3`) ed evidenze firmate (`TOOLS-4.5`) devono vivere in questo motore, non nelle singole interfacce: è la condizione perché CLI, API, Web e worker abbiano comportamento, audit e stati equivalenti (`WEB-5`/`WEB-7`). **Fatto:** il **preflight vive nel motore** (il worker lo applica fail-closed prima di qualsiasi rete — `TOOLS-4.1`, 2026-11-16), il motore è un servizio esplicito/osservabile ([ADR-009](architecture/adr-009-execution-engine.md); `jobs health`, 2026-11-17), e le **evidenze firmate** vivono nello stesso servizio condiviso per CLI, worker, job API/Web e Athena (`TOOLS-4.5`, 2026-11-24), con verifica pinnata e retry immutabili per tentativo. Job persistenti con SQLite, lease, retry/backoff, recupero orfani e cancellazione già presenti. **Resta:** limiti di risorse (`TOOLS-4.3`) nel motore, backpressure/checkpoint espliciti.
<a id="api-4"></a>

- [~] **API-4** — CORS/origin policy verso il dominio Web di deploy; autenticazione multiutente. **Fatto:** policy CORS fail-closed sull'API Themis (`ApiSettings.cors_allowed_origins`, flag ripetibile `--cors-allow-origin`): nessun header `Access-Control-Allow-Origin` viene emesso di default, gli origin sono una allowlist esatta `scheme://host[:port]` (niente path/query/fragment/trailing-slash/userinfo), il wildcard `*` è rifiutato in `validate()` e l'origin non è mai riflesso; le credenziali sono ammesse solo contro l'allowlist esplicita, con metodi/header consentiti ristretti. Multiutente già disponibile via identity register scoped/revocabile (`API-1`). **Resta:** rotazione/federazione multiutente avanzata e policy per-origin per-scope.

### 12. Database, persistenza ed evidenze


<a id="data-1"></a>

- [x] **DATA-1** — SQLite transazionale per job/engagement/finding/audit; export portabile NDJSON/SARIF; backup/restore coordinato.
<a id="data-2"></a>

- [~] **DATA-2** — Astrazione repository/persistenza con **Postgres** opzionale per multiutente/concorrenza. **Fatto (2026-11-16):** nuovo modulo `olympus.themis.persistence` con (a) la **porta** `JobStore` (Protocol `runtime_checkable`) che definisce il contratto dello store dei job che worker e interfacce consumano, soddisfatta oggi dal backend SQLite; (b) la **factory** `resolve_job_store(location)` come **unico punto di selezione del backend** da una location/DSN: un path o un URL `sqlite://`/`file:` → store SQLite locale; un DSN `postgres(ql)://` o uno schema sconosciuto → `UnsupportedBackendError` (fail-closed, è un `ValueError` → exit `USAGE` nei comandi, nessun crash né stub che finge); (c) `describe_backend` che riporta solo lo schema (mai credenziali). I servizi a lunga vita — **worker** (`themis workers`), **API** (`create_app`), **Web** (`create_web_app`) e il setup del DB (`runtime.migrate`) — risolvono ora lo store tramite la factory. Test offline in `tests/unit/test_persistence.py` e regressione CLI in `tests/unit/test_themis_jobs.py` (il worker rifiuta un DSN Postgres con un errore USAGE leggibile). **Cablaggio DSN nei comandi `jobs` one-shot fatto (30 dicembre 2026):** tutti i comandi di manutenzione `themis jobs` (`init`, `submit`, `list`, `status`, `cancel`, `work`, `prune`, `recover`, `backup`; `health` già incluso) risolvono ora lo store tramite un helper condiviso `_open_store` → `resolve_job_store`, invece di costruire direttamente `ThemisJobStore(Path(database))`: un DSN `postgres(ql)://` (o uno schema sconosciuto) **fallisce chiuso** con un errore USAGE leggibile e **non crea un file SQLite spurio** col nome del DSN, esattamente come worker/API/Web. Regressione parametrica in `tests/unit/test_themis_jobs.py` (ogni comando rifiuta il DSN Postgres, exit USAGE, nessun file spurio). **Resta:** l'adapter PostgreSQL concreto (richiede un server, quindi fuori dal perimetro offline — `QA-3`/lab) e il cablaggio del DSN nei settings di API/Web.
<a id="data-3"></a>

- [x] **DATA-3** — Retention/privacy di sistema e storicizzazione evidenze con catena di custodia verificabile. Le evidenze di esecuzione degli engine (`TOOLS-4.5`) e la storia dei finding (`VAL-1`, `EXPL-1`) devono rientrare in questa politica di retention. **Fatto (2026-11-23):** policy di sistema unica ed **eseguibile** in `olympus.minerva.governance` (`SYSTEM_POLICY`) che registra ogni classe di dato sensibile (`engine-evidence`, `finding-history`, `scanner-output`, `job-records`, `audit-trail`) con una regola di retention **limitata** (età/numero/size, mai "tieni tutto"), una **classificazione privacy** (`contains_targets`/`contains_identities`/`redaction_required`) e il modo di enforcement (prune directory / rotate log / store-managed). `apply_retention` riusa il primitivo aud-itato `core.retention.prune_paths` (stesso secure-delete); le classi gestite altrove (store SQLite, log) rifiutano il prune con un puntatore allo strumento giusto (una sola autorità per classe). **Storicizzazione evidenze con catena di custodia verificabile:** la classe `engine-evidence` è *custody-tracked* nel ledger firmato Ed25519 hash-chained di Minerva; `governance.verify_custody` riusa `custody.inspect_ledger` con la chiave dell'ambiente per confermare che la catena è evidence-anchored e, se firmata, valida. CLI `olympus minerva governance-policy|governance-apply|governance-verify-custody`. Policy di record in [`docs/data-governance.md`](data-governance.md); test in `tests/unit/test_governance.py`. **Resta:** finestre per-classe configurabili da settings e l'applicazione al backend Postgres (`DATA-2`, fuori perimetro offline).

**Completato quando:** I contratti e i percorsi di esecuzione soddisfano i criteri ARCH, TECH, API e DATA.

---

## Ciclo C — Capacità Red, Blue e Purple Team

**Obiettivo:** Consolidare i moduli e le integrazioni operative senza confondere fixture e laboratorio.

**Priorità di riferimento:** P1/P2.

### 5. Piano moduli Red / Blue / Purple


<a id="red-1"></a>

- [~] **RED-1** — Recon attiva ProjectDiscovery/OSINT: adapter `subfinder`, `dnsx`,
  `naabu`, `amass`, `theHarvester`. **`subfinder` fatto (offline, 28 dicembre 2026):**
  adapter nativo `olympus.themis.adapters.subfinder` che effettua il parsing dell'output
  passivo di subfinder (righe JSON `-oJ` **e** host semplici del vecchio `-silent`, così
  una differenza di versione/flag non legge mai «nessun sottodominio»). Ogni sottodominio
  scoperto diventa un finding INFO di disclosure (la recon passiva espone superficie, non
  asserisce vulnerabilità), con **scope-gating difensivo**: un host viene tenuto solo se è
  il dominio in scope o un suo vero sottodominio (una sorgente pubblica può restituire un
  look-alike, scartato). Dominio come token argv atomico (mai stringa di shell), de-dup,
  host di lunghezza limitata, guardia di profondità JSON condivisa. Promosso da *catalog-only*
  a **adapter-ready** (`olympus catalog`), provato offline su output fedele al formato
  (`tests/unit/test_subfinder_adapter.py`) e tenuto onesto dal contratto adapter condiviso
  (`tests/contract/test_adapter_contract.py`). Istogramma maturity dopo subfinder:
  *adapter-ready* 2, *catalog-only* 7. **`theHarvester` fatto (offline, 29 dicembre 2026):**
  adapter nativo `olympus.themis.adapters.theharvester` che effettua il parsing del report
  OSINT passivo di theHarvester (sezioni `[*] … found:` dello stdout) estraendo
  host/sottodomini **ed e-mail esposte** (superficie di phishing/OSINT), ciascuno come
  finding INFO. **Scope-gating difensivo** su entrambi: un host è tenuto solo se è il dominio
  in scope o un suo vero sottodominio; un'e-mail solo se il suo dominio è in scope
  (look-alike ed esiti fuori scope scartati). Dominio come token argv atomico, sorgenti
  passive pinnate (`-b`), de-dup, token di lunghezza limitata. Promosso a **adapter-ready**,
  provato offline (`tests/unit/test_theharvester_adapter.py`) e tenuto onesto dal contratto
  adapter condiviso. **`dnsx`/`naabu`/`amass` fatti (offline, 29 dicembre 2026):** aggiunti
  come nuove voci di catalogo (`SCANNER_COUNT` 24→27), manifest `engine.toml` pinnati e
  verificati upstream (`dnsx` v1.3.1, `naabu` v2.8.0, `amass` v4.2.0 — `check-updates` ha
  risolto i tre upstream e confermato i pin) e adapter nativi scope-gated:
  `olympus.themis.adapters.dnsx` (risoluzione DNS A/AAAA/CNAME del target → finding INFO con
  gli indirizzi come evidenza), `olympus.themis.adapters.naabu` (porte TCP aperte → finding
  INFO `host:porta`, porte fuori range 1..65535 scartate) e `olympus.themis.adapters.amass`
  (enumerazione **passiva** di sottodomini, come subfinder). Tutti e tre con doppio parser
  (JSON `-json` **e** testo semplice), scope-gating difensivo (solo host sotto il dominio
  autorizzato), token argv atomici, de-dup, guardia di profondità JSON condivisa e output
  vuoto trattato come risultato zero onesto, mai fallimento. `amass` classificato PASSIVE
  (solo modalità passiva), `dnsx`/`naabu` ACTIVE. `in_scanner_image=false` con riga
  `TODO(TOOLS-4)` nel Dockerfile (fuori immagine fino a revisione pilota del profilo
  risorse). Provati offline su output fedele al formato (`tests/unit/test_dnsx_adapter.py`,
  `tests/unit/test_naabu_adapter.py`, `tests/unit/test_amass_adapter.py`) e tenuti onesti dal
  contratto adapter condiviso. Istogramma maturity dopo i tre: *adapter-ready* 6,
  *catalog-only* 6; nativi 21/27. **Resta (unico residuo, non chiudibile offline):** la
  promozione dei cinque adapter a *live-tested* in dominio/host autorizzato in laboratorio
  isolato, con egress controllato (output reale registrato come evidenza).
<a id="red-2"></a>

- [~] **RED-2** — Adapter web residui. **`wpscan` fatto** (adapter nativo + parser
  JSON `--format json` → `core.Finding`, token API solo da secret d'ambiente,
  registrato, maturity `adapter-ready`, provato offline su report sintetico
  format-fedele): la capability CMS passa da *missing* a *simulated* in
  `olympus catalog`. **Resta:** `nosqlmap`; promozione di `wpscan`/Wapiti a
  *live-tested* in lab WordPress/NoSQL autorizzato (output reale registrato).
<a id="red-3"></a>

- [~] **RED-3** — Password auditor. **Fatto (offline, 2026-11-21):** nuovo tool **Nemesis**
  (`olympus nemesis audit`) — audit **offline** di credenziali per password deboli, di default o
  **riutilizzate**: policy (lunghezza, classi di caratteri, soglia di entropia *stimata* opzionale),
  confronto contro una **wordlist locale** di password note/deboli (percorso iniettato, mai scaricata) e
  rilevamento del riuso tra account. Fail-closed (richiede `--i-am-authorized` + approval reference),
  input e wordlist a dimensione limitata, **segreti sempre mascherati** (mai in output/log; fingerprint
  SHA-256 per il raggruppamento), classi epistemiche esplicite (policy/wordlist/riuso = deterministici,
  entropia = inferenza), nessuna rete. Capability `password-auditor` promossa a **present** in
  `suite_catalog` con evidenza committata (`tests/unit/test_nemesis.py`). **Resta:** test *online* di
  credenziali contro un servizio reale (spray/stuffing autorizzato) — esecuzione live gated, fuori scope
  dell'audit offline.
<a id="blue-1"></a>

- [x] **BLUE-1** — Apollo ingest Sysmon/Windows Event. Parser `windows-json`
  implementato (Sysmon 1/**2**/3/**7**/**8**/**10**/11/13/**17**/**18**/22/**23**
  + Security 4624/4625/**4688**/**4697**/**4698**/**4720**, gating per provider,
  *skip-never-guess*),
  allineato alla tassonomia delle regole (`windows.sysmon`/`windows.security` +
  `event_id`, `process_name` derivato; per gli eventi cross-process e di load
  anche `target_process_name` e `loaded_module_name` come basename, così una
  regola matcha `lsass.exe` o il nome di una DLL per uguaglianza esatta invece
  che su un path fragile), provato **offline** su fixture format-fedele
  (`tests/fixtures/apollo/ingest/windows.jsonl`). CLI `apollo ingest --format
  windows-json`; regole di detection reali in `examples/input/apollo-sysmon`
  (C2 DNS, persistenza Run-key, logon privilegiato fallito, **accesso a LSASS /
  credential dumping T1003.001**, **remote-thread injection T1055**,
  **installazione di servizio T1543.003**, **timestomping T1070.006**,
  **named-pipe C2 T1559**, **scheduled-task persistence T1053.005**) guidate
  end-to-end dall'ingest.
  Validazione su Windows Server 2022 per Sysmon 2/17/18 e Security 4698.
  Il laboratorio verifica i quattro eventi e le tre detection attese.
  [Evidenze BLUE-1](../labs/apollo/BLUE-1-windows.md).
  **Validazione su telemetria reale di terzi (2026-11-21):** il parser è stato
  eseguito su una cattura **reale** pubblica (OTRF *Security-Datasets*, MIT, lab
  `theshire.local`) in layout NXLog/Winlogbeat — `EventID` int/stringa, provider in
  `SourceName`, **EventData appiattita a livello superiore** (nessun oggetto annidato).
  Ingeriti 1899 eventi reali (Sysmon 1/3/7/10/11/13/18/22/23 + Security 4624/4688),
  gli ID non mappati scartati (skip-never-guess); un estratto verbatim di 12 record è
  fixture di regressione (`tests/fixtures/apollo/ingest/windows-real-otrf.jsonl`,
  `tests/integration/test_apollo_ingest_windows_real.py`). Irrobustito il gating di
  provider per includere `SourceName`. Resta solo la cattura in un lab Windows
  **proprio** autorizzato (promozione a live-tested) se/quando servirà.
<a id="blue-2"></a>

- [~] **BLUE-2** — Connettori SIEM/EDR (Splunk HEC, Elastic, Sentinel) via porte iniettate, test offline. **Formatter offline fatti:** export alert in ECS (`--ecs`), OCSF (`--ocsf`), **Splunk HEC** (`--hec`, envelope HEC con documento ECS nel payload `event`) ed **Elasticsearch `_bulk`** (`--elastic-bulk` + `--elastic-index`, nuovo: `alerts_to_elastic_bulk`, action `create` per-alert_id + documento ECS, pronto per l'API `_bulk` senza log shipper) e **Azure Monitor / Microsoft Sentinel** (`--sentinel`, array JSON per Logs Ingestion API; richiede DCR e tabella custom coerenti), su `apollo test`/`apollo run`, file owner-only `0o600`, puri e deterministici (nessuna rete). **Dispatch offline implementato:** `apollo.dispatch.deliver_alerts` via `SiemTransport` iniettato, policy con autorizzazione e approval reference, gate di scope sul destination URL, token `OLYMPUS_SIEM_*`, URL HTTPS e dimensioni bounded, controlli dei successi applicativi HEC/Elastic; adapter HTTPS Elasticsearch con IP/porta fissati, verifica TLS e rifiuto dei redirect. Il [laboratorio Elasticsearch](../labs/apollo/elasticsearch/README.md) verifica le tre detection Windows native tramite invio, rilettura dei documenti e replay dei duplicati. Splunk HEC e Azure Monitor Logs Ingestion dispongono del trasporto HTTPS con IP fissato e verifica TLS del nome host. Il test su loopback controlla i tre alert Windows per entrambi i protocolli.
  - [x] **Splunk HEC, prova live locale (2026-11-20).** Splunk Enterprise `10.6.2.5` e Olympus `1f879d3`. **Accettazione:** HTTP `200`, `code: 0` per il batch originale. **Rilettura:** 3/3 alert nell'indice `olympus_apollo`, una occorrenza per ID, payload ECS identici e orario di indicizzazione coerente con il nuovo invio.
  - [x] **Microsoft Sentinel, test HTTPS locale.** Il ricevitore su loopback ha ricevuto i tre alert e restituito HTTP `204`.
  - [ ] **Microsoft Sentinel, prova live.** Restano da verificare l'accettazione di Azure Monitor Logs Ingestion e, separatamente, la rilettura dei tre alert nella tabella Log Analytics. Sottoscrizione attiva. Prova sospesa finché non è verificata la compatibilità con il limite di spesa di `0 €`.
<a id="blue-3"></a>

- [~] **BLUE-3** — CTI live in Metis (TAXII 2.1, MISP, OpenCTI) con provenance/caching/isolamento. **TAXII 2.1 fatto (slice live):** nuovo `olympus.metis.taxii` + comando `olympus metis taxii poll`. Scarica oggetti STIX da una collection TAXII 2.1 via **egress pinned e guardato** (`core.pinning` + `global_address_policy`: indirizzo risolto una sola volta dentro la socket, SSRF/DNS-rebinding chiusi; un server privato di lab è raggiungibile **solo** se la lab-policy attiva ne dichiara il range, stessa catena del gate di scansione), li impacchetta in un bundle e riusa il parser STIX offline già testato (`bundle_to_indicators`) — così un poll live e un `metis case stix-import` dello stesso bundle danno **gli stessi IOC**. **Provenance** (`taxii://host/collection`), **caching incrementale** via cursore `added_after` (dall'header `X-TAXII-Date-Added-Last`), **paginazione** `more`/`next` **bounded** (byte/pagine/oggetti), **token** del feed via variabile d'ambiente (nome iniettato, mai nel repo; fail-closed se dichiarato e assente). Transport iniettabile (`Protocol`) → test interamente offline. **MISP pull fatto (slice live):** nuovo `olympus.metis.misp_pull` + comando `olympus metis misp pull`. Stessa architettura: pull degli eventi via API REST MISP (`POST /events/restSearch`, **egress pinned e guardato**, letture **bounded**), merge degli attributi in un singolo evento e riuso del parser MISP offline già testato (`event_to_indicators`) — così un pull live e un `metis case misp-import` dell'evento scritto danno **gli stessi IOC**. **Provenance** (`misp://host`), **caching incrementale** via filtro `timestamp`/cursore `next_since`, **paginazione** `page`/`limit` (una pagina corta chiude), **API key** via variabile d'ambiente (header `Authorization` con chiave grezza, mai nel repo; **fail-closed** se assente, MISP richiede sempre auth), filtri `--tag`/`--since`/published-only. Test interamente offline. **OpenCTI fatto (slice live):** nuovo `olympus.metis.opencti` + comando `olympus metis opencti pull`. Stessa architettura: pull degli indicatori via **GraphQL** (`POST /graphql`, **egress pinned e guardato**, letture **bounded**), mappatura di ogni nodo indicatore nel suo `pattern` STIX → bundle, e riuso del parser STIX offline (`bundle_to_indicators`) — così un pull live e un `metis case stix-import` del bundle scritto danno **gli stessi IOC**. **Provenance** (`opencti://host`), **caching incrementale** via filtro `updated_at`/cursore `next_since`, **paginazione** Relay `hasNextPage`/`endCursor` **bounded**, **token** via variabile d'ambiente (header `Authorization: Bearer`, mai nel repo; **fail-closed** se assente); gli indicatori **revoked** sono esclusi (mai importati come attivi). Test interamente offline. **I tre connettori CTI live (TAXII 2.1, MISP, OpenCTI) sono completi a livello di codice.** OpenCTI è raggiungibile **anche** via le sue collezioni **TAXII 2.1 native** con `metis taxii poll` (token Bearer, paginazione, normalizzazione STIX; un poll TAXII parziale conserva il cursore di partenza per non saltare oggetti al tentativo successivo): il client GraphQL dedicato è l'alternativa che non richiede il modulo TAXII di OpenCTI e aggiunge filtro `updated_at` ed esclusione dei revoked. **Import diretto nel case (ultimo miglio):** i tre comandi accettano `--into-case <db> --case-id <id>` per importare gli IOC normalizzati **direttamente** in un case Metis in un passo (provenienza del pull riportata su ogni IOC, `--confidence` configurabile), riusando la stessa conversione degli import da file; case inesistente → fail-closed, nulla importato; test CLI end-to-end offline. **TAXII 2.1 validato live (28 dicembre 2026):** il client ha fatto il poll di un **server TAXII 2.1 reale, processo separato** (`labs/metis/taxii_lab.sh` + `labs/metis/taxii/server.py`) sullo stack HTTPS pinned — 5 oggetti in 3 pagine, provenance `taxii://host/c`, cursore incrementale, e **gli IOC del poll live == quelli dell'import offline** dello stesso bundle; **controllo negativo**: senza lab-policy il poll è rifiutato dal gate di pinning (indirizzo privato non raggiungibile). Test `tests/unit/test_metis_taxii_lab.py`, [evidenza](verify/2026-12-28-blue3-taxii-live.md). **MISP validato live (28 dicembre 2026):** il client ha fatto il pull di un **endpoint MISP `/events/restSearch` reale, processo separato** (`labs/metis/misp_lab.sh` + `labs/metis/misp/server.py`) sullo stack HTTPS pinned — 4 eventi in 3 pagine, provenance `misp://host`, cursore `timestamp` incrementale, **IOC del pull live == import offline** (`metis case misp-import`) dello stesso evento, e **controllo negativo auth fail-closed**: senza la API key (header `Authorization`) il server risponde 401 e il pull esce con codice non-zero. Test `tests/unit/test_metis_misp_lab.py`, [evidenza](verify/2026-12-28-blue3-misp-live.md). **OpenCTI validato live (28 dicembre 2026):** il client ha fatto il pull di un **endpoint GraphQL OpenCTI reale, processo separato** (`labs/metis/opencti_lab.sh` + `labs/metis/opencti/server.py`) sullo stack HTTPS pinned — 5 nodi in 3 pagine Relay, 4 IOC con **l'indicatore revoked escluso** (nodi 5 > IOC 4), provenance `opencti://host`, cursore `updated_at` incrementale (overlap-by-one sul confine), invariante **pull live == import offline** (`metis case stix-import`), e **controllo negativo auth fail-closed** (senza Bearer token → 401 → exit non-zero). Test `tests/unit/test_metis_opencti_lab.py`, [evidenza](verify/2026-12-28-blue3-opencti-live.md). **I tre connettori CTI (TAXII 2.1, MISP, OpenCTI) sono ora validati live sullo stack pinned.** **Resta:** promozione contro deployment CTI di produzione completi in lab autorizzato.
<a id="purple-1"></a>

- [x] **PURPLE-1** — `athena purple`: attacco simulato scope-safe → ingest Apollo → valutazione detection → report gap. È il veicolo delle simulazioni di `VAL-2` e della misura di copertura di `VAL-3` (§21.4): si estende questa voce, non si crea un motore parallelo. **Fatto (replay di detection offline, scope-safe):** core puro `athena.purple.evaluate_detection_exercise` → `PurpleExerciseReport` + CLI `olympus athena purple`: rigioca la telemetria d'attacco attraverso il rule set **tramite la valutazione Apollo** (`ApolloApplicationService.run`, **stesso motore**, nessun parallelo) e classifica ogni tecnica ATT&CK del piano in **detected** (una regola è scattata) o **missed** (gap di detection reale). È il **quarto anello** che mancava a `VAL-3` (ATT&CK↔regola↔telemetria↔**esito**). Onesto e fail-closed: un gap non è mai contato come detection perché una regola esiste «sulla carta»; le detection fuori-piano sono riportate a parte (`unexpected_detections`), non nel punteggio; piano vuoto o id ATT&CK malformato → errore (fail-closed). Deterministico, offline, nessuna rete/exploitation. `--strict` → exit 1 su gap; tabella/json con `limit` epistemico esplicito. Dimostrato **end-to-end sul lab riproducibile `PURPLE-2`** (test d'integrazione `labs/mars`: 7/7 tecniche rilevate, e una tecnica non coperta segnalata come gap). Test unit+CLI+integrazione, copertura branch 100% del nuovo modulo. **Chiuso (29 dicembre 2026, generazione live):** `olympus.athena.purple_live` genera la telemetria da una scansione **nmap reale** sotto l'autorità Themis (scope-gate, sandbox, audit — non un replay), la proietta in eventi `network.scan`, la valuta con lo stesso motore Apollo ed emette **evidenza firmata** Ed25519 (`olympus.purple-exercise-evidence` 1.0.0) il cui digest è un riferimento di retest valido per `VAL-2`. Regola lab `APL-PURPLE-NETWORK-SERVICE-SCAN`. Validato live in `tests/live_lab/test_ai_themis_live.py` (nmap reale → `T1046` rilevato → evidenza verificata; tecnica non coperta = gap onesto). Fixture lab resa deterministica (sonda porta con SO_REUSEADDR, porte in `nmap -F`).
<a id="purple-2"></a>

- [x] **PURPLE-2** — Profilo lab ripetibile (`labs/mars`) con seed/versioni/output atteso. Profilo [Mars v1](../labs/mars/README.md#profilo-riproducibile-mars-v1--reproducible-profile) verificato dal test di integrazione. È anche il bersaglio autorizzato per il livello L3 di `TOOLS-4.2` e per le promozioni di `QA-3`.

**Completato quando:** I moduli raggiungono i livelli di verifica richiesti dalle rispettive voci.

---

## Ciclo D — Correlazione, spiegabilità e validazione continua

**Obiettivo:** Integrare conoscenza, evidenze e verifica continua sui contratti esistenti.

**Priorità di riferimento:** P2.

### 21.3 Correlazione unificata (`CORR`)


*Perché:* i moduli producono dati su contratti condivisi ma nessun componente li collega tra loro. *Cosa
esiste già e va riusato:* `argus.graph` e `argus.correlation` (grafo di indagine, componenti connesse, pivot,
`correlate_by_value`), `vulcan.aggregate` (`finding_fingerprint`, deduplicazione), `vulcan.compare`,
Metis (IOC, STIX/MISP), Apollo (eventi, alert, coverage), Minerva (custodia, provenance), Athena
(piani/risultati), `core.models` (Asset, Finding, Event, Evidence, Observation).

<a id="corr-1"></a>

- [x] **CORR-1** — (P2) Modello di correlazione sui contratti condivisi. **Fatto (primo slice):** motore puro e offline `vulcan.correlate` sui contratti condivisi con quattro relazioni — tre join deterministici (`deterministic_result`): **asset-overlap** (stesso asset riportato da ≥2 tool source distinti, es. Argus+Themis), **shared-cve** (stessa CVE su ≥2 asset distinti) e **shared-evidence** (stesso artefatto di evidenza Minerva, cioè il riferimento `olympus.evidence` in `Finding.evidence`, citato da ≥2 finding distinti — cross-modulo evidenza↔finding); e una relazione cross-modulo non deterministica, **ioc-event** (`suggested_correlation`): un valore di indicatore Metis `olympus.metis-case` osservato in un evento Apollo `olympus.event` — un *lead* di threat intel, mai presentato come fatto né come compromissione (`correlate_indicators_with_events`, CLI `--case`/`--events`). Ogni correlazione è **tracciabile** (`members`, `sources`), **motivata** (`reason`), **graduata** (`confidence`) e con **classe epistemica** (la stessa enum di `EXPL-1`): sono join su identità → `deterministic_result`, **mai** ipotesi né affermazione di compromissione. Contratto versionato `olympus.correlation`/`olympus.correlations` 1.0.0 pubblicato nel **catalogo JSON Schema** (golden) tramite modelli Pydantic canonici; test di round-trip, determinismo e che una correlazione non sia promossa a classe più forte del dovuto. CLI `olympus vulcan correlate` (tabella/`--format json`). **Decisione Knowledge Graph documentata** (`docs/correlation.md`): **no** a un graph DB dedicato ora (join bounded `O(n)`, riuso `argus.graph`/SQLite→Postgres `TECH-3`, vincolo `DEC-6`), da rivalutare su un fabbisogno misurato. **Classe `unverified_hypothesis` aggiunta:** nuovo kind **shared-weakness** — stesso **CWE** (classe di debolezza, non vuln concreta) su ≥2 asset distinti → `unverified_hypothesis`/confidence `low`: un *lead* di debolezza sistemica da verificare, **mai** prova che gli asset condividano la stessa vulnerabilità (lo `shared-cve` deterministico è il compagno forte, emesso in parallelo quando c'è un CVE concreto condiviso) né affermazione di compromissione; chiude la scala epistemica (`deterministic_result`→`suggested_correlation`→`unverified_hypothesis`). Contratto `olympus.correlation`/`olympus.correlations` 1.0.0 (enum `kind` additivo, golden/catalogo rigenerati); test unit (soglia ≥2 asset, non-promozione, coesistenza con shared-cve, round-trip del contratto) e **mutation gate** esteso (`correlate_findings`, 84% kill). **Chiuso (2026-11-27):** l'accettazione della voce è soddisfatta per intero a livello «verificato in CI», senza clausola lab. Contratto versionato `olympus.correlation`/`olympus.correlations` 1.0.0 con JSON Schema nel catalogo; corpus di casi con esito atteso per ogni kind (asset-overlap, shared-cve, shared-evidence, lead `ioc-event`, ipotesi `shared-weakness`); ogni relazione porta `reason`, `sources`, `confidence` ed `epistemic_class`; test di contratto che **impediscono la promozione implicita di un'ipotesi a fatto** (`tests/unit/test_vulcan_correlate.py`: `test_correlations_are_deterministic_facts_never_hypotheses_or_compromise`, `test_shared_weakness_is_the_weakest_class_never_a_fact_or_compromise`, `test_shared_weakness_coexists_with_the_stronger_shared_cve`, round-trip del contratto, determinismo) e **mutation gate** esteso; documento di decisione sul Knowledge Graph in [`docs/correlation.md`](correlation.md) (no a un graph DB dedicato ora, con motivazione). **Fuori scope CORR-1 (tracciato in `CORR-2`):** le superfici profonde API/Web e l'integrazione nel report — già in gran parte consegnate in `CORR-2` (CLI `olympus vulcan correlate`, API `/api/v1/vulcan/correlate` e Web `/correlations` espongono tutti i kind, shared-weakness incluso). La dipendenza «anche da `INT-3`/`ARCH-4`» riguarda quelle superfici profonde, non il modello di correlazione di CORR-1, il cui contratto è già pubblicato e vincolato byte-identico dal gate di superficie di `ARCH-4`.
  - *Requisiti:* analizzare le relazioni tra asset (Argus), servizi e vulnerabilità (Themis), IOC e CTI (Metis), eventi e detection (Apollo), evidenze e catene di custodia (Minerva), risultati e report (Vulcan), assessment e workflow (Athena): sovrapposizioni, dipendenze, duplicazioni, possibili percorsi di esposizione. Ogni correlazione è **tracciabile** (fonti), **motivata** (regola o ragionamento), con **livello di affidabilità** e **classe epistemica** (la stessa di `EXPL-1`). Valutare se serve un **Security Knowledge Graph**, partendo dal fabbisogno (interrogazioni richieste, volumi, multiutente) e confrontandolo con l'estensione di ciò che esiste (`argus.graph`, SQLite/Postgres `TECH-3`); nessun database o framework è imposto (`DEC-6`). **Una correlazione ipotetica non è mai rappresentata come una compromissione dimostrata.**
  - *Dipende da:* `INT-3`, `ARCH-4`, `TOOLS-4.4` (stati), `EXPL-1` (classi epistemiche).
  - *Accettazione:* contratto versionato con JSON Schema nel catalogo; corpus di casi con esito atteso (stesso asset visto da Argus e Themis; IOC Metis ↔ evento Apollo; evidenza Minerva ↔ finding); ogni relazione porta `reason`, `sources`, `confidence`, `epistemic_class`; test di contratto che impediscono la promozione implicita di un'ipotesi a fatto; documento di decisione sul Knowledge Graph (sì/no e perché).
<a id="corr-2"></a>

- [x] **CORR-2** — (P2) Motore di correlazione e superfici. **Fatto:** superficie **API** `POST /api/v1/vulcan/correlate` (scope `findings:read`, `VulcanCorrelateRequest` bounded) che proietta lo stesso documento versionato `olympus.correlations` della CLI tramite l'unico core offline `vulcan.correlate.correlations_document` (join sui finding + lead `ioc-event`); puro e offline, nessuna scansione né rete; manifesto di parità e golden OpenAPI aggiornati; test di contratto/scope. **Integrazione nel report:** `olympus vulcan report --correlations PATH` scrive un companion `olympus.correlations` sulle finding ranked/filtrate del report (come `--explanations` per `EXPL-2`). **Vista Web (fatto):** workbench `/correlations` (`GET` form + `POST`, scope `findings:read`, CSRF) che correla findings incollati tramite lo **stesso core** `correlations_document` di CLI/API — nessuna scansione né rete; ogni correlazione è mostrata **con la sua classe epistemica** (deterministic_result/suggested_correlation/unverified_hypothesis) e un banner chiarisce che è una relazione, non una prova di compromissione (invariante `WEB-8`: nessuna vista presenta un'ipotesi come fatto); input malformato → 422. Test Web (classe epistemica mostrata, shared-weakness/unverified_hypothesis visibili, scope-denied 403, CSRF, input malformato) e manifesto di parità route aggiornato. **Chiuso (2026-11-27):** l'accettazione della voce è soddisfatta a livello «verificato in CI». Risultati identici su fixture a parità di input (determinismo e ordinamento in `tests/unit/test_vulcan_correlate.py`); **nessuna chiamata di rete** provata con un test che avvelena socket INET e `getaddrinfo` (`test_correlation_is_pure_and_makes_no_network_call`); **audit delle interrogazioni** garantito dal middleware di audit dell'API, che registra ogni richiesta — `POST /api/v1/vulcan/correlate` inclusa — con metodo, path, identità ed esito quando `audit_path` è configurato; **budget di prestazioni definito dopo misura** in [`docs/performance.md`](performance.md#correlation-sample-2026-11-27) (2000 finding: mediana 9,0 ms, picco 1,53 MiB; budget diagnostico ≤ 1,0 s / ≤ 32 MiB); **compatibilità dei contratti** col round-trip del golden `olympus.correlations`. **Fuori scope CORR-2 (tracciato in `WEB-8`):** la UX trasversale più ampia (dashboard contestualizzate, linguaggio visivo condiviso) resta la superficie `WEB-8`, non il deliverable del motore e delle superfici di CORR-2.
  - *Requisiti:* libreria I/O-free sui contratti esistenti, in sola lettura, deterministica e riproducibile; deduplicazione cross-tool (riuso di `finding_fingerprint`); percorsi di esposizione con profondità limitata; rispetto di engagement, scope e privacy (non correla dati fuori dall'ingaggio); esposta come CLI e API, e in Web solo con `WEB-8`.
  - *Dipende da:* `CORR-1`, `DATA-1`/`DATA-2`.
  - *Accettazione:* risultati identici su fixture a parità di input; nessuna chiamata di rete (test); budget di prestazioni definito dopo misura; audit delle interrogazioni; compatibilità dei contratti.

### 21.5 Spiegabilità e provenienza dei risultati (`EXPL`)


<a id="expl-1"></a>

- [x] **EXPL-1** — (P2) Modello unificato di spiegabilità dei finding, come **contratto dati condiviso** (non funzione grafica). **Fatto (primo slice):** core condiviso `vulcan.explain.explain_finding` → `FindingExplanation`, derivato **solo** dai campi del finding (nessuna scansione/rete, nulla di inventato), con separazione esplicita **observed / inferred / limits**, razionale del rischio ricostruito dalle **stesse costanti** del punteggio (`SEVERITY_RISK_BASE`, `KEV_RISK_FLOOR`, `CONFIDENCE_RISK_MODIFIER` promosse in `core.models`, single-source col `risk_score`) con un unico fattore `decisive` onesto (una escalation KEV/EPSS è decisiva solo se ha davvero alzato il punteggio), e caveat espliciti; consumato dalla CLI `olympus vulcan explain` (`--format json` emette il contratto). **Contratto versionato** `olympus.finding-explanation` 1.0.0 (`schema_name`/`schema_version` in `to_dict`) con **classe epistemica per claim** tramite l'enum condivisa `core.enums.EpistemicClass` (`observed_evidence` · `deterministic_result` · `inference` · `suggested_correlation` · `unverified_hypothesis`): evidenza allegata/KEV/CVSS/EPSS e identificatori da campo strutturato sono `observed_evidence`, un id CVE/CWE **derivato da testo libero** scende a `inference`, il punteggio di rischio è `deterministic_result` e **mai** un'osservazione. Test di contratto che un valore derivato non sia mai etichettato come osservazione, oltre a parità `explanation.risk_score == Finding.risk_score()`, fattore decisivo, limiti e serializzazione versionata. **ATT&CK integrato:** le tecniche mappate dal CWE via la tabella rivista `vulcan.attack` (CWE→ATT&CK) sono incluse come classe `suggested_correlation` (statement + campo strutturato `attack` con provenienza `automatic`/`reviewed`, confidence e rationale), mai come osservazione, con caveat esplicito; fixture che un singolo finding esercita `observed_evidence` + `deterministic_result` + `inference` + `suggested_correlation`. **JSON Schema nel catalogo contratti:** `olympus.finding-explanation` 1.0.0 e `olympus.finding-explanations` 1.0.0 pubblicati in `schema_catalog` (golden versionati in `schemas/contracts/…`, `catalog.json`/`schemas.json` rigenerati) tramite modelli Pydantic canonici `FindingExplanationDocument`/`FindingExplanationsDocument`; test di round-trip che l'output `to_dict` del core valida e ri-serializza identico contro lo schema pubblicato (nessun drift tra schema e core) e che un campo sconosciuto è rifiutato. **Verifiche necessarie fatte (2026-11-27):** il contratto passa a **1.1.0** (additivo) con il campo `verifications` — i passi concreti per confermare il finding, derivati **solo** dai suoi gap epistemici (ATT&CK suggerito da CWE, CVE/CWE estratti da testo, evidenza custody assente, stato `NEW`, confidenza assente/bassa, floor KEV da confermare localmente). Sono **azioni suggerite, non claim**: come `limits`, non portano classe epistemica (ogni claim resta in `statements` con la sua classe). Reso in CLI (`vulcan explain`), API (`/api/v1/vulcan/explain`) e report companion (`EXPL-2`); golden di catalogo/OpenAPI/CLI e `api-reference.md` rigenerati; test di derivazione (uno step per gap; una finding confermata+evidenziata perde gli step chiusi) e round-trip 1.1.0 in `tests/unit/test_vulcan_explain.py`. La classe `unverified_hypothesis` è stata chiusa in `CORR-1` (ora `[x]`). **Chiuso (2026-12-27):** contratto 1.2.0 con `run` (motore, versione, commit, dati, comando redatto, digest dell'evidenza). `olympus.engines.provenance.engine_run` lo costruisce soltanto da un'evidenza la cui firma è verificata e che riporta lo stesso job, motore e numero di finding; altrimenti `run` è nullo e i limiti lo dichiarano. Test su evidenza reale committata in `tests/unit/test_vulcan_explain.py`.
  - *Requisiti:* per ogni risultato rilevante ricostruire origine, engine e versione (e commit), parametri e contesto di esecuzione (redatti), evidenza tecnica, metodo di rilevamento, livello di affidabilità e limiti, correlazioni, possibile impatto, riferimenti a standard e tassonomie (CWE, CVE, ATT&CK…), verifiche necessarie per confermare, stato della remediation, evoluzione nel tempo. **Classi epistemiche distinte:** evidenza osservata · risultato deterministico · inferenza · correlazione suggerita · ipotesi non verificata. Riuso: `Finding.evidence`, `vulcan.provenance`, `vulcan.evidence_view`, evidenza engine-run (`TOOLS-4.5`), lifecycle, mappa CWE→ATT&CK. Estensione additiva di `olympus.finding` o documento separato: `DEC-7`.
  - *Dipende da:* `TOOLS-4.4`, `TOOLS-4.5`, `ARCH-4`.
  - *Accettazione:* contratto versionato e compatibile con i golden esistenti; ogni campo ha fonte e classe epistemica; test che un'ipotesi non può comparire come osservazione; fixture con almeno un finding per classe.
<a id="expl-2"></a>

- [x] **EXPL-2** — (P2) Integrazione nel backend, in CLI, API, Web e reporting: stesso core per tutte le superfici (precedente: `inspect_ledger_text`), esportazione nei report Vulcan, assenza di logica di spiegazione duplicata nel frontend. *Accettazione:* CLI, API e report mostrano la stessa spiegazione per lo stesso finding (test di parità); la Web UI la visualizza solo tramite `WEB-8`. **Fatto:** CLI `olympus vulcan explain`, API `POST /api/v1/vulcan/explain` (scope `findings:read`, trasformazione pura e offline) **ed export nei report Vulcan** (`olympus vulcan report --explanations PATH` scrive il documento companion versionato `olympus.finding-explanations`, una spiegazione per finding riportato, nell'ordine ranked del report, senza modificare il modello `SecurityReport`) proiettano **lo stesso** contratto `olympus.finding-explanation` tramite l'unico core `vulcan.explain.explain_finding`; **test di parità** che CLI, API, companion del report e core restituiscono la medesima spiegazione per lo stesso finding (nessuna logica duplicata). **Vista Web (fatto):** workbench `/explain` (`GET` form + `POST`, scope `findings:read`, CSRF) che rende la spiegazione di un finding incollato tramite lo **stesso core** `explain_finding` di CLI/API — fattori di rischio, ogni claim con la sua classe epistemica (un'inferenza non è mai mostrata come osservazione) e i limiti; derivata solo dai campi del finding, nulla di recuperato o inventato. Test Web (spiegazione resa, classe epistemica, scope-denied 403, input malformato). **Chiuso (2026-11-27):** l'accettazione della voce è soddisfatta a livello «verificato in CI». Parità provata su tutte le superfici con un unico core (`vulcan.explain.explain_finding`): CLI `olympus vulcan explain`, API `POST /api/v1/vulcan/explain` e companion del report (`olympus.finding-explanations`) restituiscono la stessa spiegazione per lo stesso finding — `tests/unit/test_vulcan_explain.py::test_explanations_document_entries_match_the_shared_core` e `::test_cli_report_writes_an_explanations_companion_matching_the_core`, `tests/unit/test_themis_api.py::test_vulcan_explain_api_matches_the_shared_core_and_cli` — nessuna logica di spiegazione duplicata nel frontend. La vista Web `/explain` rende la stessa spiegazione con la classe epistemica di ogni claim. **Fuori scope EXPL-2 (tracciato in `WEB-8`):** la UX trasversale più ampia (dashboard contestualizzate, linguaggio visivo condiviso) resta la superficie `WEB-8`, non il deliverable di integrazione di EXPL-2.

### 21.4 Validazione continua della sicurezza (`VAL`)


*Cosa esiste già e va riusato:* `argus.diff` (cambi della superficie), `vulcan.compare` e `vulcan.trend`
(nuovi / risolti / persistenti tra run, per identità logica), `core.finding_lifecycle` (sette stati
canonici; riapertura `closed → confirmed` su recidiva), `apollo.coverage` (`covered` / `partial` /
`no-telemetry`), `vulcan.attack` (CWE→ATT&CK, Navigator), Athena (profili e piani), `PURPLE-1/2`, lo
scheduling di §20. **Non si crea un motore parallelo.**

<a id="val-1"></a>

- [x] **VAL-1** — (P2) Confronto tra assessment e monitoraggio ricorrente: asset diff e cambiamenti della superficie d'attacco; finding **nuovi, persistenti, risolti e ricomparsi** (oggi `vulcan.compare` distingue nuovi/risolti/persistenti; «ricomparso» va derivato da storico e lifecycle senza introdurre un nuovo stato canonico, se possibile); pianificazione ricorrente (`DEC-8`, `API-3`); report comparativi Vulcan. *Accettazione:* sequenza di tre assessment sintetici con classificazione attesa per ogni finding e asset; ricorrenza eseguita dallo stesso Execution Engine con preflight ed evidenza; nessuna scansione fuori scope. **Fatto:** motore di lifecycle dei finding su una storia ordinata (`vulcan.lifecycle.classify_lifecycle`, CLI `olympus vulcan lifecycle`): classifica l'ultimo snapshot contro l'intera storia in **nuovi / persistenti / ricomparsi / risolti**, con «ricomparso» derivato dallo storico e dall'identità logica condivisa (nessun nuovo stato canonico sul finding), `absent_for` e delta di severità dal momento dell'ultima comparsa; puro, offline, deterministico, riusa identità/folding/ordinamento del diff/trend; coperto dal test di accettazione a tre assessment. **Asset diff della superficie d'attacco:** `vulcan.compare.diff_assets` → `AssetSurfaceDiff` classifica gli `olympus.asset` tra due snapshot in nuovi/rimossi/persistenti per identità logica (`asset_id`), con `criticality_changed` e `attack_surface_changed` (type/hostname/IP); CLI `olympus vulcan asset-diff` (tabella/json), exit 1 su espansione della superficie; puro/offline/deterministico. **Report comparativo Vulcan:** `vulcan.comparative.build_comparative_report` → `ComparativeReport` combina in un unico documento leggibile il lifecycle dei finding sull'intera storia e l'asset-diff opzionale (baseline→current), **riusando** i due motori senza derivarne uno parallelo; CLI `olympus vulcan comparative-report` (Markdown di default o `--format json`, `--output` con scrittura atomica), regressione → exit 1 quando lo stato peggiora (finding nuovo/ricomparso o superficie cresciuta); il testo controllato dal bersaglio è neutralizzato dallo stesso escaper Markdown del report a run singolo (nessuna struttura/URL forgiabili); JSON versionato `olympus.comparative-report` 1.0.0 che incorpora le proiezioni `lifecycle`/`asset-diff` campo per campo; puro, offline, deterministico; coperto da test unit+CLI (storia a tre assessment, regressione da sola espansione di superficie, parità con le proiezioni condivise, sicurezza dell'escaping, exit code canonici). **Companion scan-diff nel report:** `olympus vulcan report --compare-baseline … --compare-output diff.json` emette, nella stessa invocazione del report, un companion scan-diff (nuovi/risolti/persistenti vs baseline) dallo stesso core `diff_findings`, come i companion `--explanations`/`--correlations`. **Chiuso (2026-12-27):** ricorrenza in `olympus.themis.schedules`, accodata dal worker prima di ogni prelievo. Le esecuzioni sono job ordinari, quindi passano da scope, manifest, preflight ed evidenza firmata senza un secondo percorso. Test: `tests/unit/test_themis_schedules.py` (tre esecuzioni, ritardo, sovrapposizione, coda piena, rifiuto di policy, potatura, backup, CLI/API/Web).
<a id="val-2"></a>

- [x] **VAL-2** — (P2) Validazione delle remediation e simulazioni controllate e autorizzate: retest mirato scope-safe (stessa identità logica); chiusura `in_remediation → closed` solo con l'evidenza del retest; simulazioni soltanto con manifest e autorizzazione, senza persistenza, DoS o evasione, tramite `PURPLE-1`. *Accettazione:* un finding chiuso senza retest è rifiutato dal lifecycle; la simulazione genera evidenza firmata (`TOOLS-4.5`); lab riproducibile (`PURPLE-2`). **Fatto (gate del lifecycle, fail-closed):** chiudere un finding è ora possibile **solo** con l'evidenza di un retest. Il percorso generico (`transition`/`record_transition`) **rifiuta** ogni `→ closed` e rimanda a `close_after_retest(finding, actor, retest_evidence, reason)`, che accetta esclusivamente un **riferimento reale** — custody id `olympus.evidence` (`EVD-YYYY-NNNNN`) o digest SHA-256 — mai testo libero (altrimenti rifiuto, nessun cambiamento). `can_transition` continua a elencare `closed` come strutturalmente raggiungibile (semantica di riapertura su recidiva invariata): il gate di evidenza vive nelle funzioni applicative, condiviso. Il riferimento del retest è un campo additivo e versionato del contratto `olympus.finding-transition` (`retest_evidence`, golden/catalogo aggiornati, validato anche a livello di modello — defense in depth), registrato nel ledger append-only immutabile (un report risponde «chiuso in forza di quale evidenza?»). **Parità CLI/Web:** `olympus vulcan transition --to-status closed` richiede `--retest-evidence`; la pagina di dettaglio Web chiede l'evidenza prima di registrare una chiusura, con colonna dedicata in cronologia. Helper canonico condiviso `core.references.evidence_reference`. Un retest **fallito** non è una chiusura: il finding resta aperto o torna a `confirmed` (nessun gate). Coperto da test unit+CLI+Web (rifiuto senza/da-testo-libero, custody id e SHA-256 normalizzato, stato sorgente illegale, parità, defense-in-depth sul contratto) con copertura branch 100% dei moduli core toccati. **Chiuso (29 dicembre 2026):** il retest che *produce* l'evidenza firmata è realizzato da `olympus.athena.purple_live` (esercizio su scansione reale → documento firmato Ed25519); il suo digest SHA-256 è accettato da `core.references.evidence_reference`, quindi è un riferimento valido per `close_after_retest`. Dimostrato live end-to-end su lab riproducibile (`PURPLE-2`) in `tests/live_lab/test_ai_themis_live.py`.
<a id="val-3"></a>

- [x] **VAL-3** — (P2) Copertura difensiva e gap: collegamento tecnica ATT&CK ↔ regola di detection ↔ telemetria ↔ esito della simulazione; gap di rilevamento; metriche di evoluzione del rischio e di efficacia dei controlli (formule documentate e serie temporali); report e evidenze comparativi. *Accettazione:* matrice di copertura riproducibile su un lab con risultati attesi; ogni metrica ha definizione, fonte e limiti; un gap non è mai nascosto da regole presenti «sulla carta» (principio già in `apollo.coverage`). **Fatto (serie temporale della copertura, offline):** motore `apollo.coverage_trend.build_coverage_trend` → `CoverageTrend` che **riusa** la matrice `apollo.coverage` su una serie ordinata di snapshot di telemetria (rule set fisso, oldest-first) — **nessun motore parallelo** (come richiesto da `PURPLE-1`). Per ogni punto: metriche **auto-descrittive** con definizione (`structural_detection_coverage = covered/total`, `partial_ratio`, `blind_spot_ratio`) e **limite epistemico esplicito** (`METRIC_LIMIT`: copertura *strutturale* — una regola esiste e la sua telemetria è presente — **non** detection provata, che richiede la simulazione `PURPLE-1`), tecniche `newly_covered`/`newly_blind` vs snapshot precedente e delta di copertura. **Un gap non è mai nascosto:** una tecnica che torna cieca (log source perso) è segnalata come `newly_blind` e il trend riporta `regressed` anche quando primo e ultimo snapshot mostrano la stessa copertura; CLI `olympus apollo coverage-trend` (tabella/json, `--strict` → exit 1 su regressione). Puro/offline/deterministico; test unit+CLI con copertura branch 100% del nuovo modulo. **Chiuso (29 dicembre 2026):** il quarto anello ATT&CK↔regola↔telemetria↔**esito** da una simulazione *reale* (non replay) è fornito da `olympus.athena.purple_live` sul lab riproducibile, con evidenza firmata (`TOOLS-4.5`) e invariante di onestà preservata live (tecnica non coperta = gap, mai contata come rilevata). Metriche di rischio/efficacia più ampie restano un'evoluzione post-validazione, tracciata a parte.
- *Dipende da (VAL):* `CORR-1` (relazioni), `TOOLS-4.4` (stati), `TOOLS-4.5` (evidenze), `QA-3`/`PURPLE-2` (lab). Valorizza l'integrazione Red/Blue/Purple.

**Completato quando:** I criteri CORR, EXPL e VAL sono soddisfatti senza promuovere ipotesi a fatti.

---

## Ciclo E — Web UI ed esperienza operativa

**Obiettivo:** Fornire flussi Web completi sul medesimo backend e con i medesimi controlli.

**Priorità di riferimento:** P1/P3.

### 8. Web UI completa (obiettivo portante)


Ogni tool deve essere pienamente utilizzabile da Web: configurazione parametri,
avvio, monitoraggio, risultati/progressi, log, errori, evidenze, filtri/ricerca,
export, storico, documentazione. La CLI resta alternativa, non unico accesso.

<a id="web-1"></a>

- [x] **WEB-1** — Web control plane nativo sopra l'API tipizzata (submit job, SSE, cancel), con security headers/CSP/CSRF/sessioni.
<a id="web-2"></a>

- [x] **WEB-2** — Pagine operative dei tool esistenti (Themis scan, findings, diff, trend, report, engagement).
  - Chiusura 2026-11-28, commit `6b52855`. La pagina autenticata Scan diff riporta conteggi di baseline e snapshot corrente e variazione netta. Il test Web verifica il passaggio da due finding a uno.
<a id="web-3"></a>

- [x] **WEB-3** — Copertura Web di **tutti** i tool dell'ecosistema (Argus, Apollo, Metis, Minerva, Athena, Artemis…) con pagine dedicate operative. **Vulcan:** associazioni CWE→ATT&CK consultabili in `/findings/attack`, con provenienza, finding non mappati ed export Navigator; riuso del motore offline, accesso `findings:read`. **Apollo:** workbench operativo `/apollo` sul rule pack configurato dal server, input `olympus.event` NDJSON limitato, valutazione offline reale, scope `apollo:read`/`apollo:run`, CSRF e audit; ingest Web di access log HTTP, Zeek JSON e Windows/Sysmon JSON tramite parser esistenti, limite di 500 righe fisiche e scarti visibili, verifica offline con fixture e regole Sysmon incluse. **Minerva:** workbench `/minerva` di verifica della catena di custodia — si incolla un ledger `olympus.custody` e la catena di hash è verificata offline dallo stesso motore della CLI (`inspect_ledger_text`), firma Ed25519 verificata quando il server è configurato con la chiave pubblica; scope `minerva:read`, CSRF, nessun input di chiavi/evidenze dal browser. **Metis:** workbench CTI `/metis` che estrae e normalizza IOC da testo libero, bundle STIX 2.1 ed eventi MISP tramite il motore condiviso offline, con elenco degli elementi scartati e motivazione; scope `metis:read`, CSRF, rate limit e bound su input e item. **Athena:** pianificatore `/athena` che elenca i profili di scansione (target-free) e costruisce un piano firmabile `olympus.athena.plan` dallo stesso core della CLI (`ScanProfile.build_plan`) — profilo + target autorizzato + scope + autorizzazione confermata → piano deterministico e offline (nessuna esecuzione); scope `athena:read`, CSRF, rate limit. **Argus:** workbench `/argus` che estrae i sottodomini in-dominio da un export Certificate Transparency (crt.sh JSON) con lo stesso core offline (`parse_crtsh_response`) — nessuna query CT inviata; scope `argus:read`, CSRF. **Artemis:** workbench `/artemis` che effettua il fingerprint passivo di una risposta HTTP acquisita (status/header/body) contro le signature tecnologiche con lo stesso core offline (`fingerprint_response`) — nessuna richiesta inviata; scope `artemis:read`, CSRF. **Helios:** workbench `/helios` che identifica **passivamente** un servizio da un banner acquisito e/o una porta con lo stesso core offline (`sanitize_banner`/`identify_banner`/`service_for`/`is_risky`) — nessun probe inviato; il banner è l'unica evidenza, la porta solo fallback dichiarato, un banner sconosciuto riportato onestamente; scope `helios:read`, CSRF. **Hermes:** workbench `/hermes` che scansiona offline il testo incollato con lo stesso core `scan_text` della CLI; i valori dei finding sono **mascherati** (il segreto grezzo non è mai reso dal server come finding, solo l'eco dell'input dell'operatore come in `/argus`); scope `hermes:read`, CSRF. **Proteus:** workbench `/proteus` che valida e normalizza offline i metadati non-target della campagna con lo stesso core del campaign builder **prima** di autorizzazione/scope — nessuna email inviata; scope `proteus:read`, CSRF. **Copertura per-tool completa:** ogni tool dell'ecosistema (Vulcan, Apollo, Minerva, Metis, Athena, Argus, Artemis, Helios, Hermes, Proteus, Themis) ha ora una pagina Web dedicata **e** una slice API (`API-2`); le funzionalità operative più profonde proseguono in `WEB-4` (dashboard, **fatto**), `WEB-5` (wizard end-to-end) e `WEB-6` (configurazione guidata). **Chiuso (2026-11-27):** il deliverable «copertura Web di tutti i tool con pagine dedicate operative» è completo a livello «verificato in CI». Le nove route workbench (`/apollo`, `/argus`, `/artemis`, `/athena`, `/helios`, `/hermes`, `/metis`, `/minerva`, `/proteus`) più le superfici Vulcan (`/explain`, `/correlations`, `/findings/attack`) e Themis **eseguono realmente il tool offline** dallo stesso core della CLI/API (nessuna scansione né rete), con scope e CSRF, coperte da test Web dedicati per ciascun tool in `tests/unit/test_themis_web.py` e dalla matrice Chromium di `QA-2` sulle pagine GET statiche. **Fuori scope WEB-3 (tracciati altrove):** la dashboard (`WEB-4`, fatto), il wizard guidato end-to-end (`WEB-5`), la configurazione guidata (`WEB-6`) e l'esperienza trasversale con correlazioni/spiegabilità (`WEB-8`) — non la copertura per-tool, che è questa voce.
<a id="web-4"></a>

- [x] **WEB-4** — Dashboard principale (`/`): stato sistema (versione piattaforma, versione mappa ATT&CK, stato per-sottosistema configurato/non configurato), job attivi e istogramma stati, avanzamento assessment, findings per severità/sorgente/asset, prontezza scanner, incidenti per stato e **coverage ATT&CK per tattica** (tecniche distinte per tattica dal motore offline). Tutto deriva dalle sorgenti reali già esposte, gated per scope.
<a id="web-5"></a>

- [x] **WEB-5** — *(Chiusa il 27 dicembre 2026; stato e residui nella [roadmap](ROADMAP.md).)* (P3) Wizard "New Assessment" end-to-end (engagement → scope → profilo → esecuzione → report) = **modalità guidata**. *Base esistente da censire (non conta come completamento):* `/assessments/new` + `/assessments/preview` e `/assessments/smart` (`olympus.integrations.activity`/`smartscan`) classificano il rischio e propongono una pipeline senza eseguirla; manca l'esecuzione guidata con stato, interpretazione dei risultati e report. **Fatto (2026-11-16):** la preview del lancio mostra la **prontezza engine** (`TOOLS-4.1`, già fatto) e la pagina di dettaglio del job raggiunta dal wizard ha ora un blocco **Outcome** che interpreta lo stato terminale in linguaggio guidato dallo stesso vocabolario canonico (`JobState`/`docs/run-status.md`): headline + spiegazione per `succeeded`/`partial`/`failed`/`timed_out`/`cancelled`/`policy_denied`, con la **copertura parziale resa esplicita** (`TOOLS-4.4`: un run `partial` o con zero finding non si legge mai come «pulito», e il motivo `partial_reason`/errore è mostrato) e i prossimi passi (nuovo assessment, elenco job). Badge accessibile (colore come codifica secondaria, stato in testo). Verificato offline in `tests/unit/test_themis_web.py` (partial con motivo → non-clean; failed con errore; nessun blocco mentre il job è attivo). **Resta:** esecuzione guidata multi-step con stato in tempo reale coeso, link a report/evidenze, test E2E in browser reale (`QA-2`), revisione WCAG documentata e docs IT/EN; dipende anche da `API-3`/`ARCH-4`.
  - *Requisiti:* procedure guidate e progressive; selezione consapevole degli obiettivi; controlli preventivi di autorizzazione e scope (stessi di CLI/API); configurazioni comprensibili con spiegazione dei parametri rilevanti; stato dell'esecuzione in tempo reale; interpretazione dei risultati (con `EXPL-1` quando disponibile); indicazione esplicita di limitazioni, copertura parziale e attività non completate (stati di `TOOLS-4.4`); accesso a evidenze e report.
  - *Dipende da:* `API-3`, `ARCH-4`, `TOOLS-4.1`, `TOOLS-4.4`, `TOOLS-4.5`; decisione frontend `TECH-2`/`DEC-9`.
  - *Accettazione:* un assessment completo avviato dal wizard produce gli stessi audit, evidenze e stati dello stesso assessment avviato da CLI (test di parità); il wizard non consente di superare scope, autorizzazione o limiti di risorse; test E2E in browser reale (`QA-2`); revisione di accessibilità WCAG; documentazione IT/EN.
<a id="web-6"></a>

- [~] **WEB-6** — (P3) Configurazione guidata, feedback operazioni, gestione errori/eccezioni uniforme: un solo modello di errore (stesso di CLI/API: `ValidationReport`, exit code canonici) reso comprensibile in Web, con messaggi azionabili per engine mancante (`TOOLS-4.1`), risorse insufficienti (`TOOLS-4.3`) e risultati parziali. **Fatto (2026-11-16):** gestione **uniforme delle eccezioni** nella web app via exception handler condivisi — ogni `HTTPException` e ogni eccezione non gestita rende ora, per un browser, una **pagina HTML coerente** (`error.html`: stato, titolo per categoria, messaggio, ritorno alla dashboard) invece di un corpo JSON grezzo o di un errore generico; un client programmatico (`Accept: application/json`, es. export Navigator) mantiene la forma `{detail}`. **Fail-closed e opaco:** un errore 500 non espone mai `str(exc)` né uno stack trace all'operatore. Verificato offline in `tests/unit/test_themis_web.py` (errore HTML per browser; JSON per client API; 500 generico senza leak del messaggio interno). Le viste di esito del job già rendono **copertura parziale** ed **engine mancante** azionabili (`WEB-5`/`TOOLS-4.1`). **Resta:** mappatura completa del modello `ValidationReport`/exit-code canonici su ogni percorso Web (oggi gli handler dei form usano messaggi statici coerenti ma non ancora derivati dal report tipizzato), messaggi azionabili per risorse insufficienti (`TOOLS-4.3`) e la configurazione guidata.
<a id="web-7"></a>

- [x] **WEB-7** — (P3) **Modalità avanzata** per penetration tester, analyst, Red/Blue Team e operatori esperti, sullo **stesso backend** e con gli **stessi controlli** della modalità guidata. **Fatto (2026-11-16):** pagina `/advanced` (scope `capabilities:read`) che raccoglie in un hub denso gli strumenti esperti già esistenti — analisi (correlazioni, explain, ATT&CK, scan diff), esecuzione (nuovo assessment, job), detection & CTI (Apollo, Metis, Minerva) — ciascuno un link a un endpoint **già gated server-side**. La pagina **non aggiunge logica di sicurezza nel frontend**: legge solo gli scope della sessione per mostrare cosa l'identità può raggiungere e marca gli strumenti non accessibili con lo scope che richiederebbero (seguire comunque il link → 403 dall'endpoint). Verificato offline in `tests/unit/test_themis_web.py` (full-scope: nessun tool bloccato; identità ristretta: tool inerti con lo scope richiesto; `/advanced` richiede una sessione). **Chiuso (2026-12-27):** profili e timeout dei motori entro i tetti, programmi ricorrenti con più strumenti in ordine e confronto (`/schedules`), checkpoint ed evidenze sulla pagina del job, export per programmi esterni. Ogni azione chiama lo stesso servizio di CLI e API; legami in `docs/api-surface.json`.
  - *Requisiti:* configurazione dettagliata degli engine (entro i tetti di policy e l'allow-list del manifest: la modalità avanzata non apre flag arbitrari); gestione avanzata dello scope; controllo dei parametri; orchestrazione di workflow; gestione di job e automazioni (incl. `VAL-1`); monitoraggio dell'esecuzione; accesso a log ed evidenze autorizzate; correlazione e analisi dei risultati (`CORR-2`); export e integrazione con strumenti esterni.
  - *Dipende da:* `API-3`, `ARCH-3`, `ARCH-4`, `TOOLS-4.3`, `TOOLS-4.5`.
  - *Accettazione:* ogni azione avanzata è un'invocazione dello stesso servizio di orchestrazione usato da CLI e modalità guidata (nessuna logica di sicurezza nel frontend); test di autorizzazione per ruolo/scope; stati equivalenti tra modalità; la CLI resta completa e indipendente.
<a id="web-8"></a>

- [x] **WEB-8** — *(Chiusa il 27 dicembre 2026; stato e residui nella [roadmap](ROADMAP.md).)* (P3) Esperienza coerente tra moduli: dashboard contestualizzate, visualizzazione delle correlazioni (`CORR-2`) e della spiegabilità (`EXPL-2`), linguaggio visivo e componenti condivisi, densità informativa adeguata a ciascuna modalità. **Fatto (viste di conoscenza):** workbench Web `/correlations` ed `/explain` sui core offline condivisi (`correlations_document`, `explain_finding`), scope `findings:read`, CSRF; ogni correlazione/claim porta la sua **classe epistemica** e nessuna vista presenta un'ipotesi come fatto dimostrato (invariante di accettazione rispettato e testato: la `shared-weakness` è etichettata `unverified_hypothesis`). Chiudono il "resta Web" di `CORR-2`/`EXPL-2`. **Resta:** dashboard contestualizzate, linguaggio visivo/componenti condivisi e la revisione UX/accessibilità documentata su percorsi reali. *Accettazione:* revisione UX/UI documentata (accessibilità, comprensibilità, coerenza visiva, densità informativa, gestione degli errori, percorsi d'uso) con prove su percorsi reali; nessuna vista mostra una correlazione ipotetica come fatto dimostrato.
- **Requisiti condivisi delle due modalità.** Identici controlli di autorizzazione; medesimi contratti dati (`ARCH-4`); un unico sistema di orchestrazione (`API-3`); gli stessi meccanismi di audit; gestione coerente delle evidenze (`TOOLS-4.5`); stati di esecuzione equivalenti (`TOOLS-4.4`); regole di sicurezza e limiti di risorse condivisi (`TOOLS-4.3`). La Web UI **non** è un frontend che replica l'invocazione dei comandi CLI: è progettata sui workflow operativi reali, mentre la CLI resta interfaccia completa e indipendente. Le scelte di stack e design system restano al team (`TECH-2`, `DEC-9`).

**Completato quando:** Le superfici Web soddisfano i criteri di parità, sicurezza e operatività delle voci WEB.

---

## Ciclo F — Deployment, demo e documentazione

**Obiettivo:** Rendere distribuzione, demo e documentazione coerenti con l’operatività reale.

**Priorità di riferimento:** P1/P2.

### 10. Strategia Vercel e infrastrutture alternative


Vercel esegue statico + funzioni serverless effimere: adatto alla **UI** e alle
demo, non all'esecuzione reale (scanner subprocess, worker persistenti, SSE
long-lived, stato durevole). Modello adottato:

<a id="deploy-1"></a>

- [x] **DEPLOY-1** — UI/anteprima statica pubblicabile su Vercel (`public/`, `vercel.json`).
<a id="deploy-2"></a>

- [ ] **DEPLOY-2** — Architettura split: frontend su Vercel ↔ **Execution backend** su host container (Render/Railway/Fly.io/Cloud Run/VPS; `docker/Dockerfile` presente), un'unica Web UI per l'utente.
<a id="deploy-3"></a>

- [~] **DEPLOY-3** — Funzioni serverless solo come proxy/BFF verso il backend (nessuno scanner su Vercel). **Scaffolding fatto (2026-11-23):** BFF `api/bff.py` (handler Vercel) + `api/_bff.py` (logica) — **forwarder puro** verso l'unico backend configurato: nessun import di `olympus`, nessun `subprocess`, nessuna esecuzione su Vercel (verificato via AST in `tests/unit/test_bff.py`). Modello di sicurezza: backend solo da `OLYMPUS_BACKEND_URL` **https**; **niente SSRF** perché il client non fornisce mai un URL né un path — nomina una **rotta** e il path in uscita è una costante in `ROUTES` (nessun dato di richiesta viene concatenato nell'URL); **allowlist fail-closed** (solo rotte read-only `GET`/`HEAD`; rotta sconosciuta o metodo di scrittura → `403`/`405` senza toccare la rete), timeout, nessun redirect seguito, header hop-by-hop e cookie rimossi; fail-closed `503` finché il backend non è configurato. Routing in `vercel.json` (`/bff/<rotta>` → `/api/bff?p=<rotta>`). Guida [`docs/deploy-split.md`](deploy-split.md). **Resta:** il deploy reale (dipende da `DEPLOY-2`: backend container attivo + `OLYMPUS_BACKEND_URL` impostata su Vercel) e l'estensione dell'allowlist alle rotte effettive del frontend.
<a id="deploy-4"></a>

- [x] **DEPLOY-4** — Documentati segreti, endpoint backend, persistenza e sicurezza delle comunicazioni nel [runbook Themis](themis-runtime.md#inventario-operativo-del-deployment).

### 11. Demo professionale su Vercel


<a id="demo-1"></a>

- [x] **DEMO-1** — Demo statica/fixture navigabile (panoramica, catalogo tool, pagine, report d'esempio nel formato reale) con banner «DEMO — nessuna esecuzione, dati sintetici».
<a id="demo-2"></a>

- [x] **DEMO-2** — Ampliare la demo: dashboard, identità visiva completa, flussi rappresentativi, grafici/visualizzazioni, esempi realistici etichettati. **Fatto:** pagina demo `public/dashboard.html` che riproduce la dashboard operativa (stato sistema con versioni reali, findings per severità e copertura ATT&CK per tattica dai motori reali su dati sintetici etichettati; conteggi job illustrativi). **Grafici/visualizzazioni (fatto):** la dashboard demo ora mostra i conteggi per severità e la copertura ATT&CK per tattica come **grafici a barre SVG inline deterministici** generati da `scripts/build_preview.py`, accanto alle tabelle dati che restano la table-view accessibile; il colore è una codifica **secondaria** (ogni barra porta etichetta e valore come testo; la severità usa la palette status riservata, un conteggio 0 non disegna barra), auto-adattivi al tema chiaro/scuro, senza script e sotto la CSP statica stretta; copertura test (grafici presenti, classi status, determinismo del generatore) e gate anti-drift di `test_committed_preview_is_current`. **Resta:** identità visiva completa e flussi rappresentativi aggiuntivi.
  - Chiusura 2026-11-28, commit `3c472d6`. La dashboard collega due percorsi su fixture etichettate: associazioni ATT&CK e regole Apollo, report e custodia Minerva. Le pagine usano la stessa intestazione e la dashboard affianca ai grafici le tabelle accessibili.
<a id="demo-3"></a>

- [ ] **DEMO-3** — Quando possibile, integrare funzioni realmente eseguibili via backend dedicato (split), senza confondere live e demo.

### 15. Documentazione e localizzazione


<a id="docs-1"></a>

- [x] **DOCS-1** — README IT/EN, docs per modulo, CLI reference generata, disclaimer d'uso.
<a id="docs-2"></a>

- [x] **DOCS-2** — Guide Web UI per ogni tool; documentazione API completa; guida deploy split + Vercel. **Fatto (riferimento API generato, anti-drift):** `docs/api-reference.md` è **generato dallo schema OpenAPI live** dell'app Themis (`olympus.api_reference.render_document`, script `scripts/generate_api_reference.py` con `--check`), unica fonte di verità: ogni operazione elenca metodo+path, lo scopo (dalla docstring) e il **contratto versionato** di request e response (risolto dai costanti `schema_name`/`schema_version`). Puro/offline/deterministico (ordinato per path poi metodo); gate anti-drift come per il CLI reference tramite il test `tests/unit/test_api_reference.py::test_committed_reference_is_current` (la pagina non può divergere dall'API reale). **Guida al deploy split + Vercel fatta (2026-11-23):** [`docs/deploy-split.md`](deploy-split.md) descrive l'architettura split (statico Vercel + BFF serverless → backend container), la configurazione `OLYMPUS_BACKEND_URL`, il modello di sicurezza del BFF e i passi owner per andare live. **Resta:** le guide d'uso Web UI per singolo tool.
  - **Chiusura 2026-11-28.** La [guida dei moduli Web](web.md) copre i percorsi, gli input e l’interpretazione dei risultati in italiano e inglese per tutti gli undici moduli. Il riferimento API e la guida al deploy split sono collegati dalla stessa pagina.
<a id="docs-3"></a>

- [x] **DOCS-3** — Sito doc statico bilingue (Pages/Vercel) dalla stessa fonte `docs/`. **Fatto (2026-11-23):** `scripts/build_docs_site.py` rende ogni `docs/**/*.md` in pagine HTML autoconsistenti sotto `public/docs/` (servite da Vercel, `public/` è la sua output dir; e da GitHub Pages via `.github/workflows/docs-site.yml`). Rendering **server-side, offline, senza dipendenze** (renderer Markdown→HTML dedicato: heading, paragrafi, code fence, blockquote, tabelle GFM, liste annidate, inline code/bold/italic/link/immagini; commenti HTML rimossi; raw HTML escapato) — necessario perché le pagine ereditano la **CSP severa** di `public/` (`default-src 'none'; style-src 'unsafe-inline'`, nessuno script/asset remoto). Chrome e landing **bilingui IT/EN**; i corpi dei doc restano nella lingua in cui sono scritti (nessuna traduzione automatica). I link `*.md` tra doc sono riscritti a `*.html` (navigazione statica funzionante); i link a file fuori da `docs/` (sorgenti, `labs/`, script) sono riscritti a URL GitHub `blob/main` così non si rompono. Gate anti-drift `scripts/build_docs_site.py --check` + test `tests/unit/test_docs_site.py` (drift, completezza/indice, autoconsistenza+CSP, zero link `.md` residui, costrutti del renderer). Deploy Pages **passivo** (`vars.PUBLISH_DOCS_SITE == 'true'` + environment `github-pages`): off finché l'owner non lo attiva. **Resta:** le guide d'uso Web UI per-tool (`DOCS-2`) e l'eventuale traduzione integrale dei singoli documenti.

**Completato quando:** I criteri DEPLOY, DEMO e DOCS sono soddisfatti, con separazione esplicita tra demo e live.

---

## Ciclo G — Quality Assurance e validazione in laboratorio

**Obiettivo:** Mantenere verifiche riproducibili, regressione, accessibilità e qualità.

**Priorità di riferimento:** P0–P3, trasversale.

### 14. Quality Assurance e test


Evidenze del 18 novembre 2026 su `main` al commit `ea509aa`: [run CI con log e artefatti](https://github.com/chiaraberti13/OLYMPUS-SECURITY/actions/runs/44282879093) e [verifica dei controlli obbligatori sullo stesso commit](https://github.com/chiaraberti13/OLYMPUS-SECURITY/actions/runs/44283551692).

<a id="qa-1"></a>

- [x] **QA-1** — Suite unit, contract e integration verdi su Ubuntu con Python 3.11–3.14. Sul job Python 3.11 sono passati rispettivamente 3.120, 224 e 91 test. Verificati anche il gate di branch coverage ≥75% e i mutation test mirati.
<a id="qa-2"></a>

- [x] **QA-2** — *(Chiusa il 27 dicembre 2026; stato e residui nella [roadmap](ROADMAP.md).)* Test end-to-end Web (browser reali), accessibilità WCAG, responsive.
  - [x] Quattro test Chromium verificano gli stati degli archivi e la navigazione da tastiera su mobile e desktop.
  - [x] La matrice Chromium verifica le 23 pagine HTML GET statiche, le tre pagine di dettaglio e due risposte 404. Sono 56 audit a 320 e 1280 px. Un test confronta la matrice con le route HTML GET registrate. Risultati per pagina e viewport nell’artefatto CI `browser-accessibility`.
  - [x] Due percorsi end-to-end verificano il recupero dopo un login rifiutato e il risultato dell’estrazione offline di indicatori in Metis.
  - [x] **Flussi dopo l'invio dei moduli (19 novembre 2026).** Gli stati *risultato* post-submit — che l'audit GET non rende mai — sono ora verificati con axe a 320 e 1280 px: estrazione Metis (tabella indicatori) e scansione Hermes (tabella finding mascherati). L'audit ha scoperto e corretto un difetto reale: **14 tabelle scrollabili** (`.table-wrap`) nelle sezioni risultato non erano raggiungibili da tastiera a 320 px (`scrollable-region-focusable`) — ora `tabindex="0" role="group" aria-label` (regioni scrollabili con nome accessibile). I criteri che richiederebbero valutazione umana sono resi **asserzioni automatiche** (eseguite dal team, nessun giudizio umano): nessuna violazione WCAG A/AA, almeno una regola superata e assenza di reflow su ogni stato risultato.
  - [x] *(Chiuso il 27 dicembre 2026.)* Parità E2E del **wizard guidato** end-to-end (`WEB-5`, dipende da `API-3`) e la documentazione IT/EN della revisione di accessibilità.
<a id="qa-3"></a>

- [~] **QA-3** — Test degli adapter contro output reale in lab autorizzato (promozione live-tested). **Harness riproducibile `labs/l3/run_all.sh`** (bersaglio volutamente vulnerabile `labs/l3/target/app.py`, attese versionate `labs/l3/expected.toml`): fallisce se un motore termina bene ma non trova la debolezza presente. Il 28 dicembre 2026 ha promosso `whatweb`, `wapiti`, `testssl` a live-tested con evidenza firmata. Requisiti aggiunti dalla revisione 2026-11-03: harness **riproducibile** (bersaglio di laboratorio versionato — `PURPLE-2`/`labs/mars` —, versioni di engine e dati pinnate, esito atteso), esecuzione dei test `live_lab` fuori dalla CI ordinaria ma con procedura documentata, ed **evidenza committata** (firmata, `TOOLS-4.5`) per ogni promozione; i risultati ottenuti solo in locale e senza evidenza non promuovono nulla. Fornisce il livello L3 di `TOOLS-4.2`.
  - **Verifica delle evidenze (19 novembre 2026, `a90d650`).** Il [registro storico](themis-execution-evidence.md) comprende prove per i 12 adapter classificati `live-tested`, inclusa una cattura Nuclei v3.11.1. Per il pilota corrente, la [cronologia del workflow](https://github.com/chiaraberti13/OLYMPUS-SECURITY/actions/workflows/nuclei-live-lab.yml) non restituiva esecuzioni e sul commit esaminato mancava un manifesto firmato del pilota. Il controllo JUnit del workflow è distinto dalla verifica della firma. La suite offline verifica anche il rifiuto di una firma assente, vuota o malformata.
  - **Esecuzione live del pilota Nuclei con evidenza firmata verificata (19 novembre 2026).** Eseguita una **nuova scansione live** in laboratorio autorizzato locale (bersaglio HTTP effimero su `127.0.0.1`, scope limitato a `127.0.0.1`): `nuclei` **v3.11.1** (pin) attraverso la sandbox Themis reale, `nuclei-templates` **v10.5.1** @ `79fb682`, stato `live`, **10 finding** (header di sicurezza mancanti), evidenza `olympus.engine-run-evidence` 1.0.0 **prodotta e verificata** con la chiave pubblica del run (`run_id` `themis-3dd6f4e5…`). I tre test `tests/live_lab/test_nuclei_live.py` passano (run reale, pin verificato, scope fuori-ambito rifiutato prima di avviare nuclei). Dettagli, comando e procedura riproducibile nel [registro evidenze](themis-execution-evidence.md#2026-11-19--nuclei-pilot-live-run-with-verified-signed-evidence). **Resta per la promozione a *live-tested*:** il run verde del workflow `nuclei-live-lab.yml` su GitHub Actions (avvio owner) e la registrazione del suo link/SHA — un'esecuzione locale documentata non è un run di CI.
  - **Esecuzione Nuclei su GitHub Actions (PR #142).** Dopo il merge del workflow sul branch predefinito, aprire **Actions → Nuclei live lab → Run workflow** su `main` e selezionare `authorized`. Il runner temporaneo installa Nuclei e il commit dei template dai manifest e il test avvia un bersaglio HTTP sintetico vincolato a `127.0.0.1`. Il percorso è disponibile anche per chi riprende il lavoro senza un laboratorio locale o senza il binario sul proprio PC. Non occorre fornire un target esterno. L'avvio resta esplicito e il job fallisce se i test vengono saltati.
  - **Criterio di chiusura per Nuclei.** Registrare il link al run verde e lo SHA effettivamente testato, con le versioni e l'evidenza firmata prevista da `TOOLS-4.5` prima della promozione a *live-tested*. La disponibilità del workflow non certifica un'esecuzione. Per gli altri adapter e per le integrazioni live restano necessari scenari autorizzati e verifiche dedicate.
<a id="qa-4"></a>

- [x] **QA-4** — Matrice OS/Python e performance/concorrenza sotto carico.
  - [x] Contratti portabili superati in tutti gli otto ambienti macOS e Windows con Python 3.11–3.14.
  - [x] Profilo prestazionale standard completato su Ubuntu. Nelle tre prove con database migrato e otto processi sono stati persistiti 2.000 job su 2.000 per prova. L’artefatto `offline-benchmarks` del run su `ea509aa` contiene tempi e conteggi.
  - [x] Avvio concorrente su database vuoto — **corretto (2026-11-18)**. Con quattro processi la prova su `ea509aa` ha persistito 200/200 job; nella [ripetizione su una modifica esclusivamente documentale](https://github.com/chiaraberti13/OLYMPUS-SECURITY/actions/runs/44285996059/job/134738716686) cinque invii hanno restituito `OperationalError`. Con otto processi una prova separata ha persistito 1.999/2.000 job durante l’inizializzazione del journal SQLite. Il deployment Compose esegue prima la migrazione. **Causa radice:** `ThemisJobStore._connect` eseguiva `PRAGMA journal_mode = WAL` a ogni apertura; il passaggio a WAL richiede un breve lock esclusivo che **non onora `busy_timeout`** ed è impossibile mentre altre connessioni sono aperte, quindi all'avvio a freddo un processo poteva ricevere `SQLITE_BUSY` e perdere la scrittura. **Correzione:** `_connect` passa a WAL tramite `_enter_wal_mode`, che riprova entro un budget limitato con backoff jitterato — il primo processo che trova la finestra converte il file (cambiamento persistente), dopodiché il pragma è un no-op immediato per tutti; solo una contesa sostenuta oltre il budget solleva ancora, mai un journal mode errato. **Verifica ripetibile:** 40/40 prove cold-start (4 e 8 processi × 250 job) e 6/6 dopo-migrazione superate dopo il fix (prima ~2/5 cold-start fallivano, inclusa la CI); test deterministici in `tests/unit/test_themis_concurrency.py`. [Dettagli delle condizioni di prova](testing.md#automated-development-environments).
    - **Diagnostica migliorata (2026-11-18).** `scripts/benchmark_themis_concurrency.py` ora registra per ogni invio fallito l'identificativo sintetico della richiesta, il processo mittente e, quando disponibili, `sqlite_errorcode`/`sqlite_errorname` (così una contesa SQLite — `5`/`SQLITE_BUSY` — è distinguibile da altri errori), mantenendo il conteggio aggregato per classe usato dalla CI. A fine prova riconcilia gli id inviati con quelli presenti nel database e riporta richieste mancanti, duplicate e inattese: il benchmark fallisce (exit 1) su qualsiasi discrepanza e **produce comunque il report JSON**. Verifica deterministica in `tests/unit/test_benchmark_themis_concurrency.py`. La diagnostica ha **individuato il difetto in CI** (`pytest · Python 3.11`: `bench:2:0` → `SQLITE_BUSY`, `missing: ["bench:2:0"]`, 199/200) e localmente (4 processi a freddo: 2 tentativi su 5 con `bench:0:0` → `SQLITE_BUSY`, 999/1000), consentendone la correzione (vedi sopra). Dopo il fix la contesa non si riproduce (40/40 cold-start).

**Completato quando:** I gate QA applicabili sono superati e le evidenze richieste sono registrate.

---

## Ciclo H — Orchestrazione AI-native multi-agente

**Obiettivo:** Evolvere lo strato AI opzionale senza sostituire i controlli deterministici.

**Priorità di riferimento:** P1–P3.

### 21.9 Orchestrazione AI-native multi-agente (`AI`)


*Solo pianificazione — nessuna voce qui è implementata.* Proposta di evoluzione verso una piattaforma
**Red/Blue/Purple Team AI-native** in cui un livello di intelligenza artificiale **coordina** le capacità
deterministiche già esistenti (Argus, Artemis, Helios, Apollo, Minerva, Metis, Athena, Vulcan, Hermes,
Proteus) sui contratti condivisi (`Asset`, `Finding`, `Event`, `Evidence`, `Alert`, `Incident`), **senza
sostituire** i controlli verificabili che li rendono affidabili. Olympus resta la piattaforma centrale,
**Athena** l'orchestratore degli assessment, **Themis** l'autorità di esecuzione; il livello AI è uno
strato **separato, opzionale e sostituibile**. Non è un fork di un motore generale: le capacità specialistiche
esistono già e non vanno duplicate (v. `AI-0`).

*Principi vincolanti (non negoziabili, estendono §0):*

- **AI opzionale, deterministico primario.** Olympus deve funzionare in modo identico **senza** alcun LLM:
  ogni workflow AI poggia su un fallback deterministico e l'assenza di modelli non degrada le capacità core.
- **Nessun bypass di Themis.** Nessun agente esegue comandi shell liberi né aggira scope, autorizzazione o
  sandbox: **ogni** azione operativa attraversa le policy di Olympus (engagement manifest firmato, scope
  registrato, `--i-am-authorized`, preflight, audit). L'autonomia è **graduata** (advisory → passive →
  active, coerente con `OperatingMode`), con **approvazione obbligatoria** per ogni azione attiva o a rischio.
- **Verificabilità ed epistemica onesta.** Ogni conclusione dell'AI cita le fonti (evidenze, custody),
  distingue dato osservato da contenuto generato, porta confidenza e **classe epistemica** (la stessa enum di
  `EXPL-1`/`CORR-1`): un'ipotesi non è **mai** presentata come fatto né come compromissione dimostrata.
- **Privacy ed egress espliciti.** È sempre dichiarato cosa lascia il perimetro verso modelli esterni;
  modelli locali come default, provider esterni solo con opt-in registrato e redazione dei dati sensibili.
- **Gate intatti.** Nessun test, coverage o quality gate è disabilitato per far spazio all'AI; le valutazioni
  degli agenti sono gate aggiuntivi, non sostituti.
- **Distinzione registrato ≠ production-ready preservata.** L'orchestrazione AI non maschera la maturità reale
  di un engine (ledger `docs/scanner-maturity.md`): un motore registrato resta tale.

*Riferimenti esterni da valutare (non adottati):* Sapper-v2 (orchestrazione autonoma di agenti offensivi,
licenza MIT) e la sua base general-purpose Nüwa. Se ne riusano **meccanismi selezionati** (coordinatore/agenti,
memoria condivisa, scheduling parallelo, self-healing, router multi-modello, valutazione dai risultati), non
il framework come motore principale; la compatibilità licenze MIT↔GPL-3.0 va verificata per ogni componente e
dipendenza, con gli obblighi di attribuzione (v. `AI-0`, `DEC-12`).

Priorità: evoluzione **strategica** (P2/P3, `AI-0`/`AI-7` anche P1 per fondamenta ed eval); **non** sottrae
priorità al consolidamento P0/P1 e non precede `CORR-*`/`EXPL-*`/`VAL-*`/`API-3`. Assorbe ed estende `FUT-1`.

<a id="ai-0"></a>

- [x] **AI-0** — (P2) **Audit architetturale, gap analysis e ADR dedicato.** Confronto capacità native Olympus
  ↔ Sapper-v2/Nüwa; per ogni meccanismo decisione *riusa / reimplementa / scarta*; matrice di compatibilità
  licenze MIT↔GPL-3.0 per componente e dipendenza con obblighi di attribuzione. Precede **qualunque** codice AI.
  - *Dipende da:* nessuno (è un documento). *Accettazione:* ADR committato con la decisione per meccanismo e
    la matrice licenze; nessun fork completo avviato senza decisione esplicita del team; gap analysis che
    mappa ogni capacità proposta su un modulo Olympus esistente o la motiva come nuova.
  - **Fatto (2026-11-23, [ADR-011](architecture/adr-011-ai-layer-audit.md)):** decisione per-meccanismo
    (coordinator/agenti → **reimplementa** su Athena+Themis; scheduling parallelo e self-healing → **riusa** il
    motore di esecuzione Themis, ADR-009; memoria/knowledge → **reimplementa** come Fact Graph su
    `argus.graph`/`vulcan.correlate`+custody Minerva; model router → **nuovo**; valutazione dai risultati →
    **riusa** `athena.purple`/Apollo/Vulcan). **Niente fork** di Sapper-v2 come motore. Matrice licenze:
    Olympus **GPL-3.0**, Sapper-v2 **MIT** → **compatibile** (opera combinata GPL-3.0, si conservano gli avvisi
    MIT); ogni dipendenza GPL-incompatibile è scartata. Gap analysis che mappa `AI-1`…`AI-7` su moduli esistenti
    (solo il model router è nuovo). Invarianti: layer AI opzionale e **off di default**, nessuna esecuzione fuori
    da Themis, nessuna ipotesi promossa a fatto, egress gated/redatto.
<a id="ai-1"></a>

- [~] **AI-1** — (P2) **Strato di orchestrazione multi-agente** come servizio separabile e opzionale, agganciato
  ad **Athena** (pianificazione/ciclo di vita) e **Themis** (esecuzione/autorità): Planner, Coordinator,
  Verifier, Memory, Model Router; task-graph con scheduling che rispetta **scope, risorse, priorità e
  dipendenze**, recovery a checkpoint e budget control. Riusa i contratti condivisi; nessun motore di
  assessment parallelo.
  - *Dipende da:* `API-3` (Execution Engine), `ARCH-3` (motore di esecuzione esplicito), `ARCH-4` (contratto
    UI↔API), `TOOLS-4.1/4.4/4.5` (preflight/stati/evidenze). *Accettazione:* feature flag AI **off** → Olympus
    invariato (test); un agente che tenta un'azione fuori scope/senza autorizzazione è **rifiutato** (test
    fail-closed); ogni passo dell'orchestratore è nell'audit con provenienza; nessuna esecuzione che non passi
    per Themis.
  - **Core fatto (2026-11-23):** `olympus.ai.orchestrator.Orchestrator` — task-graph con dipendenze (ordine
    topologico, cicli/dipendenze sconosciute rifiutate) e **matrice di gating DEC-14** (`ActionClass`
    observe/analyze → autonome; active → richiede l'autorizzazione dell'**autorità**; destructive → richiede
    **approvazione umana** + autorità). L'orchestratore **non esegue mai direttamente**: delega a una porta
    `ExecutionAuthority` iniettabile (Themis in produzione) → nessuna esecuzione fuori da Themis. Fail-closed:
    un'azione negata è **rifiutata** e i suoi dipendenti **skippati**; ogni passo è registrato con provenienza
    nel trail; a flag off l'orchestratore è inerte. Porte iniettabili → test interamente offline
    (`tests/unit/test_ai_orchestrator.py`, 8 invarianti). **Budget e recovery fatti (2026-12-29):** `Budget`
    (`max_calls`/`max_tokens`) consultato **prima** della delega all'autorità — un passo oltre budget è
    rifiutato (mai eseguito) e i suoi dipendenti skippati, fail-closed; `OrchestratorCheckpoint` deterministico
    (`to_dict`/`from_dict` round-trip, insiemi ordinati, fail-closed su input malformato) e `resume(actions,
    checkpoint)` che **non riesegue** i soli passi `completed` e **ri-gata** tutti gli altri (refused/skipped/
    failed/mai raggiunti) ricontrollando autorizzazione/approvazione — la ripresa non replica mai un'azione già
    autorizzata né salta il controllo, quindi il recovery non è un bypass dell'autorità; un `execute` che solleva
    è registrato `failed` e ritentato alla ripresa (7 nuove invarianti nel test). **Planner fatto (offline,
    2026-12-29):** `olympus.ai.planner` compila un obiettivo dichiarativo (`PlanRequest`: target + scanner
    richiesti, con i passi opzionali *ingest-findings* read-only e *correlate* di analisi) nel grafo
    `AgentAction` che l'orchestratore già consuma, chiudendo la metà a monte del coordinator (prima il grafo
    andava costruito a mano). Puro/offline/deterministico (nessun modello, stessa richiesta → stesso grafo),
    riusa l'unica classificazione di rischio rivista (`integrations.activity`, incluse le voci RED-1) senza
    riderivarla. **Fail-closed per costruzione:** target vuoto / lista scanner vuota o troppo lunga / scanner
    sconosciuto o duplicato → `PlanError` prima di produrre qualunque azione (nessun grafo parziale); l'`ActionClass`
    di ogni scansione deriva dalla `RiskClass` con mappatura che **non sottostima mai** il rischio (passivo **o**
    attivo → `ACTIVE`, quindi serve l'autorizzazione dell'autorità; intrusivo → `DESTRUCTIVE`, serve anche
    l'approvazione umana; classe proibita → rifiutata, mai schedulata); le scansioni dipendono dal passo read-only
    *ingest*, *correlate* dipende da tutte le scansioni. Costruire un piano non esegue nulla, quindi non è gated
    dal flag (substrato puro come fact-graph/eval-harness); l'orchestratore che lo esegue resta gated. Test
    offline end-to-end Planner→Orchestrator con gating applicato (`tests/unit/test_ai_planner.py`, 12 invarianti).
    **Verifier fatto (offline, 2026-12-29):** `olympus.ai.verifier` è il controllo **indipendente** che il
    coordinator abbia fatto ciò che dichiara — prende il piano (`AgentAction`) e gli esiti registrati e
    ri-deriva da zero se il trail è coerente, così un trail derivato, troncato, gonfiato o manomesso viene
    **colto** invece che creduto. Puro/offline/deterministico (nessuna riesecuzione, nessuna autorità contattata,
    stesso input → stesso report), riusa i contratti e la matrice di gating dell'orchestratore
    (`gate_for`) invece di ricodificarli. **Fail-closed:** qualunque cosa non riconciliabile è una violazione e
    un report con violazioni non è `ok`. Invarianti: *coverage* (ogni azione pianificata ha esattamente un esito,
    nessun esito per azioni non pianificate), *valid-status*, *gate-mismatch* (la decisione registrata combacia
    con DEC-14), *integrità delle dipendenze* (un passo `ran` ha **tutte** le dipendenze `ran`; uno `skipped` ha
    almeno una dipendenza non eseguita → niente skip ingiustificati), *budget* (con budget+checkpoint lo spend
    resta nei limiti) e *coerenza del checkpoint* (gli insiemi completed/refused/skipped/failed combaciano con gli
    esiti). `verify_checkpoint_dict` fa il parsing di un checkpoint non fidato con la `from_dict` fail-closed
    dell'orchestratore. Verificare non esegue nulla → substrato puro, non gated dal flag. Test offline end-to-end
    Planner→Orchestrator→Verifier (`tests/unit/test_ai_verifier.py`, 13 invarianti). **Pipeline fatto (offline,
    2026-12-29):** `olympus.ai.pipeline.run_goal` compone i tre in un unico punto d'ingresso gated — pianifica
    l'obiettivo, lo esegue attraverso l'orchestratore (che delega all'autorità iniettata) e verifica la run,
    restituendo un `PipelineResult` (piano, esiti, checkpoint, verdetto del verifier). Nessuna autorità propria:
    autorità e approvazioni sono porte iniettabili, quindi è il **punto di innesto** dove `API-3` cabla l'autorità
    Themis viva senza toccare gating né verifica. Fail-closed (flag off → rifiuto; obiettivo malformato → `PlanError`
    prima di eseguire; il verdetto del verifier viaggia sempre con gli esiti). Test offline con doppi
    (`tests/unit/test_ai_pipeline.py`, 6 invarianti). **Stato offline AI-1: completo** — Planner, Coordinator
    (orchestratore con budget/checkpoint/gating), Verifier, Memory (`fact_graph`, `AI-3`) e Model Router (`AI-2`)
    sono tutti presenti e testati offline, composti da `run_goal`. **Resta (unico residuo, non chiudibile offline):**
    il cablaggio all'autorità **Themis viva** (`API-3`) e un adapter di **runtime LLM locale reale** (`AI-2`), che
    richiedono esecuzione live.
<a id="ai-2"></a>

- [~] **AI-2** — (P1/P2) **Model Router multi-provider** con modelli **locali di default** e provider esterni
  opt-in; politica di egress/privacy (redazione, confini del perimetro), budget/token control e fallback
  deterministico quando nessun modello è disponibile.
  - *Dipende da:* `AI-0`; `DEC-13`. *Accettazione:* almeno un provider locale funzionante; nessun dato
    sensibile verso un provider esterno senza opt-in registrato (test di redazione/egress); costi/token
    tracciati; disattivazione del router → percorso deterministico.
  - **Fatto (2026-11-23):** `olympus.ai.router.ModelRouter` dietro il feature flag `OLYMPUS_AI_ENABLED`
    (**off di default** → `RouterDisabledError` deterministico; ADR-011). Provider come **porta** iniettabile;
    `DeterministicLocalProvider` offline sempre funzionante = path locale garantito e fallback deterministico.
    Egress esterno **solo** con opt-in `allow_external` **e** `external=True`, altrimenti il provider esterno
    non viene mai toccato (nessun dato esce); quando consentito, il prompt è **redatto** (`redact`: IPv4/email
    + target dell'engagement) prima dell'egress (DEC-13 / policy DATA-3). `Budget` token+chiamate fail-closed.
    Il router non fa I/O di rete (provider iniettabili) → test interamente offline in `tests/unit/test_ai_router.py`.
    **Hardening egress (2026-12-29):** `redact` ora maschera anche gli **IPv6** (forma estesa e compressa `::`),
    oltre a IPv4/email/termini target, così un target IPv6 non trapela oltre il perimetro; il pattern richiede
    gruppi esadecimali reali attorno a ogni `::` e guardie di confine, quindi un `::` isolato o un qualificatore
    non-indirizzo come `std::vector` resta intatto. Doc [`docs/ai.md`](ai.md). **Resta:** l'adapter di un
    **runtime LLM locale reale** (llama.cpp/Ollama) dietro la stessa porta e il cablaggio nell'orchestrazione `AI-1`.
<a id="ai-3"></a>

- [ ] **AI-3** — (P2) **Memoria/knowledge condivisa verificabile (Fact Graph):** ogni asserzione con
  provenienza, confidenza, **classe epistemica** (enum condivisa `EXPL-1`/`CORR-1`) e riferimenti alle
  evidenze (`Evidence`/custody Minerva). Nessuna ipotesi promossa a fatto. Riusa `argus.graph`/`vulcan.correlate`.
  - *Dipende da:* `CORR-1`, `EXPL-1`, `DEC-6`/`DEC-15` (storage del grafo). *Accettazione:* ogni nodo/arco
    cita fonte + confidenza + classe epistemica; test di **non-promozione** ipotesi→fatto; grafo ispezionabile
    e riproducibile a parità di input; nessuna chiamata di rete nel core.
<a id="ai-4"></a>

- [ ] **AI-4** — (P2) **Agenti specializzati Red/Blue/Purple/CTI/QA + Verifier + Remediation** sui motori
  esistenti (Red: Argus/Artemis/Helios; Blue: Apollo/Minerva/Metis; Purple: Athena/Vulcan/correlazione).
  Autonomia graduata con approvazioni obbligatorie per azioni a rischio. Il **ciclo Purple end-to-end** (Red
  propone una verifica controllata → Blue valuta gli eventi e le regole Apollo e i gap di detection → Purple
  correla Red/Blue e mappa ATT&CK e misura la copertura → Verifier valida evidenze, autorizzazioni, falsi
  positivi e riproducibilità → Remediation propone il fix e prepara il retest → Vulcan misura vs baseline) è
  il **veicolo** di `PURPLE-1`, `VAL-2` e `VAL-3`: **non** un motore parallelo.
  - *Dipende da:* `AI-1`, `AI-3`, `CORR-2`, `VAL-2/3`, `PURPLE-1/2`, lab riproducibile (`QA-3`); `DEC-14`
    (gating autonomia). *Accettazione:* lab Purple **autorizzato** e riproducibile con esito atteso per ogni
    agente; ogni azione attiva gated da manifest+scope; evidenza firmata per ogni passo (`TOOLS-4.5`); un fix
    non chiude un finding senza retest (`VAL-2`).
<a id="ai-5"></a>

- [ ] **AI-5** — (P2/P3) **Self-healing / recovery:** ripresa dei task da checkpoint con **ri-verifica** di
  preflight, scope e idempotenza prima della riesecuzione; nessuna riesecuzione di azione attiva senza
  ri-controllo dell'autorizzazione. *Dipende da:* `AI-1`, `API-3`. *Accettazione:* un task interrotto riprende
  senza ripetere effetti attivi già compiuti; riesecuzione fuori autorizzazione rifiutata (test).
<a id="ai-6"></a>

- [x] **AI-6** — (P3) **Console AI e osservabilità dei workflow** (task graph, stato, evidenze, costi) solo via
  `WEB-7/8` e con gli **stessi** controlli delle altre interfacce; nessuna vista presenta un'ipotesi come
  fatto (invariante `WEB-8`). *Dipende da:* `AI-1`, `WEB-7/8`. *Accettazione:* parità di audit/evidenze/stati
  con CLI/API; revisione UX/accessibilità; classe epistemica sempre visibile. **Fatto il 29 dicembre 2026:** read model puro `olympus.ai.console` + pagina read-only `/ai` (`themis.web_views.ai_console`) che legge il contratto `olympus.ai-pipeline-result` e mostra task graph, stato, costi e verdetto del verificatore indipendente; non esegue/recupera/memorizza nulla; scope `athena:read`, CSRF, cap, fail-closed; attendibilità epistemica per passo sempre visibile (`verified`/`recorded-unverified`/stato), gap mai nascosti; i18n IT/EN, surface contract e api-reference rigenerati; test unit (8) + web-parity (6). Revisione WCAG estesa differita alla fase finale.
<a id="ai-7"></a>

- [ ] **AI-7** — (P1/P2) **Benchmark, regression ed eval riproducibile degli agenti:** harness offline e
  deterministico su fixture; il "miglioramento dei workflow" è guidato da valutazioni **riproducibili**, non
  da apprendimento opaco; l'eval è un gate di qualità aggiuntivo. *Dipende da:* `AI-1`; `DEC-16`.
  *Accettazione:* suite di eval deterministica su corpus committato; nessun gate esistente indebolito; i
  risultati dell'eval sono tracciabili e confrontabili tra versioni.

- *Dipende da (AI):* `CORR-1/2`, `EXPL-1/2`, `VAL-1/2/3`, `TOOLS-4.4/4.5`, `API-3`, `ARCH-3/4` e dall'autorità
  di esecuzione Themis; `AI-0` precede ogni codice AI. Assorbe `FUT-1`.
- *Accettazione (famiglia):* nessuna capacità AI è attiva senza che il percorso deterministico equivalente
  esista e passi; ogni azione operativa degli agenti è gated da Themis/scope/manifest e registrata con
  evidenza firmata; nessuna ipotesi è mai presentata come fatto in alcuna superficie.

**Completato quando:** Sono rispettati i criteri AI e i prerequisiti deterministici, autorizzativi e di audit.

---

## Ciclo I — Evoluzioni differite

**Obiettivo:** Rivalutare le opportunità future solo sulla base dei prerequisiti e dei requisiti reali.

**Priorità di riferimento:** P4.

### 20. Evoluzioni future


- Scheduling/monitoraggio ricorrente con diff dei finding.
- Modulo hardening/benchmark CIS (read-only).
- Orchestrazione exploitation controllata (solo post-manifest, no persistenza/DoS/evasione).
- Multi-tenant/RBAC completo e integrazioni SIEM/CTI live.

Collegamenti con la revisione 2026-11-03 (le voci sopra restano invariate): lo scheduling ricorrente con diff
dei finding è pianificato in `VAL-1`; l'orchestrazione di exploitation controllata, se mai affrontata, rientra
nelle simulazioni autorizzate di `VAL-2` con gli stessi vincoli (solo post-manifest, no persistenza/DoS/evasione);
le integrazioni SIEM/CTI live restano `BLUE-2`/`BLUE-3`.

Opportunità da **rivalutare**, non implementazioni immediate (P4; non sottraggono priorità al consolidamento):

<a id="fut-1"></a>

- [ ] **FUT-1** — Livello AI assistivo (interpretazione dei finding, suggerimenti di correlazione, supporto alla redazione dei report). Ingresso solo dopo `CORR-1` ed `EXPL-1`. Vincoli: poggiare su evidenze verificabili; distinguere dati osservati da contenuto generato; citare le fonti delle conclusioni; esplicitare incertezza e limiti; non inventare vulnerabilità o compromissioni; nessuna operazione attiva senza autorizzazione; rispetto di scope, privacy (incluso cosa lascia il perimetro verso modelli esterni), audit e sicurezza. **Assorbito ed esteso dalla famiglia `AI-*` (§21.9):** l'orchestrazione AI-native multi-agente generalizza questo livello assistivo mantenendone invariati i vincoli; `FUT-1` resta come voce storica e si realizza tramite `AI-1`/`AI-3`/`AI-4`.
<a id="fut-2"></a>

- [ ] **FUT-2** — Ulteriori motori di scansione, solo se necessari ai workflow prioritari: criterio d'ingresso è una capability mancante in `olympus catalog` e la Definition of Done di §18, non il numero di engine.
<a id="fut-3"></a>

- [ ] **FUT-3** — Evoluzione verso microservizi, solo con un requisito misurato di scalabilità, isolamento o manutenzione; il monolite modulare (§3) resta l'architettura di riferimento e `ARCH-3` precede qualunque separazione.

**Completato quando:** Ogni opportunità è rivalutata e la decisione documentata secondo i criteri FUT.

---

## Priorità di implementazione e dipendenze

### 17. Priorità, milestone e dipendenze


- **M1 — Fondamenta operative Web (P0/P1):** API per tutti i tool (`API-2`), Execution Engine (`API-3`), split deploy (`DEPLOY-2`).
- **M2 — Web UI completa (P1):** `WEB-3/4/5/6` su tutti i tool con pagine operative reali.
- **M3 — Copertura capability (P1/P2):** RED/BLUE/PURPLE, `TOOLS-2`, promozioni live-tested (`QA-3`) in lab.
- **M4 — Demo & distribuzione (P2):** `DEMO-2/3`, `DOCS-3`, `CICD-3/4`, `SEC-4.5`.

Milestone aggiunte dalla revisione 2026-11-03 (sequenza e criteri in §21.8; M0 precede M1 perché
riguarda sicurezza e integrità):

- **M0 — Integrità e gate (P0):** `SEC-4.1–4.4`, `TOOLS-4.1`, `TOOLS-4.4`, `TOOLS-4.5`.
- **M5 — Consolidamento engine (P1):** `TOOLS-4.2`, `TOOLS-4.3`, `TOOLS-4.6`, `TOOLS-5`, `QA-3` (harness riproducibile).
- **M6 — Conoscenza e verifica continua (P2):** `EXPL-1/2`, `CORR-1/2`, `VAL-1/2/3`, `PURPLE-1/2`.
- **M7 — Esperienza d'uso (P3):** `WEB-5/6/7/8`.
- **M8 — Evoluzioni differite (P4):** `FUT-1/2/3`, da rivalutare solo a M0–M6 consolidate.

Dipendenze principali: `WEB-3` dipende da `API-2`; `DEPLOY-2` abilita `DEMO-3` e
l'operatività Web reale; `QA-3`/`TOOLS-3` richiedono lab autorizzato (gate esterno). Dipendenze
aggiunte dalla revisione (grafo completo in §21.6): `TOOLS-4.1` e `TOOLS-4.5` dipendono da
`TOOLS-4.4` e `API-3`; `TOOLS-4.2` dà il controllo che `SEC-4.4` richiede alle immagini;
`CORR-*`, `VAL-*` ed `EXPL-*` dipendono da stati e evidenze affidabili (`TOOLS-4.4/4.5`); `WEB-7/8`
dipendono da `API-3`, `ARCH-4`, `CORR-2` ed `EXPL-2`.

### 21. Revisione 2026-11-03 — consolidamento e piattaforma di conoscenza


Questa sezione integra la roadmap con la revisione del 2026-11-03. È **solo pianificazione**: nessuna voce
qui è implementata e nessuna scelta tecnologica è anticipata (v. §21.7). Le voci esistenti non sono state
sostituite: dove una capacità era già coperta, la voce originale è stata estesa (`SEC-4`, `TOOLS-4/5`,
`WEB-5/6`, `API-3`, `CICD-1/2/3`, `PURPLE-1/2`, `QA-3`, `DATA-3`, `INT-1/3`) e qui compaiono solo i
riferimenti e le capacità effettivamente assenti (`CORR-*`, `VAL-*`, `EXPL-*`, `WEB-7/8`, `FUT-*`).
Ordine di lavoro: correzioni urgenti → consolidamento → integrazioni trasversali → evoluzioni
strategiche; le evoluzioni (P2–P4) non sottraggono priorità a P0/P1.

### 21.1 Stato di partenza e metodo


Lo stato reale è in §2 («Verifica dello stato reale»). Ogni voce distingue implementato, verificato
offline, verificato in CI, validato in lab e operativo (legenda in testa). Una priorità può essere
riordinata dal team se emergono dipendenze o rischi documentati, senza compromettere sicurezza e
obiettivi complessivi.

### 21.2 Mappa delle priorità


| Priorità | Tipo | Voci | Motivazione |
|---|---|---|---|
| P0 | correzione urgente | `SEC-4.1–4.4`, `TOOLS-4.1`, `TOOLS-4.4`, `TOOLS-4.5` | `main` non ha gate dimostrati; un assessment può partire senza engine obbligatori; stati ed evidenze non sono uniformi tra i percorsi |
| P1 | consolidamento | `TOOLS-4.2`, `TOOLS-4.3`, `TOOLS-4.6`, `TOOLS-5`, `API-3`, `QA-3`, `CICD-1/2/3` | rendono verificabile e ripetibile ciò che già esiste |
| P2 | integrazione trasversale / evoluzione | `EXPL-1/2`, `CORR-1/2`, `VAL-1/2/3`, `PURPLE-1/2`, `SEC-4.5`, `AI-0/1/2/3/4/7` (21.9) | richiedono contratti, stati ed evidenze affidabili (P0/P1) |
| P3 | esperienza d'uso | `WEB-5/6/7/8`, `TECH-2`, `QA-2`, `AI-5/6` (21.9) | stesso backend e stessi controlli delle altre interfacce |
| P4 | differite | `FUT-1/2/3` (`FUT-1` assorbito da `AI-*`, 21.9) | solo se giustificate da requisiti reali |

### 21.6 Grafo delle dipendenze


- `SEC-4.1 → SEC-4.2 → SEC-4.3`; `SEC-4.4` richiede anche `TOOLS-4.2` e la revisione licenze di `TOOLS-4.6`; `SEC-4.5` richiede `SEC-4.1–4.4` e `CICD-3`.
- `TOOLS-4.4` precede `TOOLS-4.1` e `TOOLS-4.5` (gli stati devono essere affidabili prima di bloccare o firmare); `TOOLS-4.1` e `TOOLS-4.5` poggiano su `API-3` per i percorsi job/worker.
- `TOOLS-4.2` condivide i controlli di `TOOLS-4.1`; `TOOLS-4.3` usa le misure di `TOOLS-4.2` e i tetti di `SEC-1`; `TOOLS-4.6` si appoggia a `SEC-4` e `TOOLS-4.2`.
- `EXPL-1` e `CORR-1` dipendono da `TOOLS-4.4/4.5` e si definiscono insieme (classi epistemiche comuni); `CORR-2` da `CORR-1`; `EXPL-2` da `EXPL-1`; `VAL-*` da `CORR-1`, `TOOLS-4.4/4.5` e dal lab (`QA-3`/`PURPLE-2`).
- `WEB-5/6/7` dipendono da `API-3`, `ARCH-4` e dai servizi P0/P1; `WEB-8` da `CORR-2` ed `EXPL-2`.
- `FUT-*` dipendono da `CORR-1` ed `EXPL-1` e da una valutazione del rischio.
- `AI-*` (21.9) dipendono da `CORR-1/2`, `EXPL-1/2`, `VAL-1/2/3`, `TOOLS-4.4/4.5`, `API-3`, `ARCH-3/4` e dall'autorità Themis; `AI-0` (ADR) precede ogni codice AI; `AI-1` aggancia Athena/Themis; `AI-3` da `CORR-1`/`EXPL-1` e `DEC-6`/`DEC-15`; `AI-4` da `PURPLE-1/2`, `VAL-2/3` e dal lab (`QA-3`). La famiglia `AI-*` assorbe ed estende `FUT-1`.

### 21.8 Sequenza proposta di implementazione


Ogni tappa è implementabile separatamente (richiesta e PR distinte) e si chiude solo con i criteri indicati,
verificati sullo SHA corretto. «Fase 3» di `docs/engines/INVENTORY.md` corrisponde a T3 e a parte di T5.

| Tappa | Contenuto | Prerequisiti | Si chiude quando |
|---|---|---|---|
| T1 (P0) | Gate del repository: `SEC-4.1–4.4` | azione owner GitHub; `DEC-1` | regole attive leggibili da API; push diretto e merge con check mancante rifiutati; tabella presente/eseguito/obbligatorio vera; revert provato |
| T2 (P0) | Stati e output: `TOOLS-4.4` (prima nmap, nuclei, httpx) | nessuno | tabella unica degli stati; corpus per classi; nessun output sconosciuto → `clean`; contratti compatibili |
| T3 (P0) | Preflight: `TOOLS-4.1` | T2; `DEC-2`; `API-3` per i worker | parità CLI/API/Web/worker; zero traffico; exit 8 + audit; `--allow-missing-engines` solo opzionali |
| T4 (P0) | Evidenze condivise: `TOOLS-4.5` | T2; `DEC-3` | **implementazione completata**: ogni percorso usa un solo produttore/verificatore e retry immutabili; resta la prova operativa Vulcan e la procedura chiavi prima di chiudere la voce |
| T5 (P1) | Doctor rigoroso e immagine: `TOOLS-4.2` | T3; `DEC-10`, `DEC-11` | `doctor --strict` ultimo passo del Dockerfile e step CI; L1/L2 per tutti gli engine distribuiti; L3 con evidenza committata per i 3 mandatory |
| T6 (P1) | Risorse: `TOOLS-4.3` | T3, T5; `DEC-4` | profili misurati con ambiente; preflight risorse; test a risorse insufficienti con esiti equivalenti |
| T7 (P1) | Supply chain: `TOOLS-4.6`, `TOOLS-5`, `CICD-1/2/3` | T1, T5; `DEC-5` | `upstream_verified`, lock transitive, scansione vulnerabilità bloccante, update/rollback provati, parere licenze registrato |
| T8 (P2) | Contratti di conoscenza: `EXPL-1`, `CORR-1` | T2, T4; `DEC-6`, `DEC-7` | schemi nel catalogo, corpus di casi, test di non-promozione ipotesi→fatto |
| T9 (P2) | Motori e verifica continua: `CORR-2`, `EXPL-2`, `VAL-1/2/3`, `PURPLE-1/2` | T8; lab riproducibile (`QA-3`) | risultati deterministici su fixture; validazione in lab con evidenze; metriche documentate |
| T10 (P3) | Esperienza d'uso: `WEB-5/6/7/8` | `API-3`, `ARCH-4`, T3–T6; T9 per `WEB-8`; `DEC-9` | percorsi equivalenti alla CLI (parità di audit/evidenze/stati); E2E in browser; revisione UX/accessibilità |
| T11 (P4) | Rivalutazione `FUT-1/2/3` | T8–T9 consolidate | decisione documentata di avviare o rimandare ciascuna |
| T12 (P2) | Fondamenta AI (21.9): `AI-0` (ADR+licenze), `AI-2` (router), `AI-3` (fact graph), `AI-7` (eval) | T8; `DEC-12/13/15/16` | ADR e matrice licenze committati; router con modello locale ed egress gated; fact graph con provenienza/classe epistemica e test di non-promozione; Olympus invariato senza LLM; eval deterministico |
| T13 (P2/P3) | Orchestrazione e agenti (21.9): `AI-1`, `AI-4`, `AI-5`, `AI-6` | T9, T12; `API-3`; lab (`QA-3`/`PURPLE-2`); `DEC-14` | ogni azione attiva gated da Themis/scope/manifest; lab Purple riproducibile con evidenze firmate; console solo via `WEB-7/8`; nessun gate indebolito |

T1 e T2 sono indipendenti e possono procedere in parallelo; T7 può cominciare dopo T1 e T5; nessuna tappa
P2–P4 deve essere avviata se una tappa P0 precedente è ancora aperta.

---

## Decisioni architetturali e registri storici

### 21.7 Decisioni architetturali rimandate


Da prendere nelle fasi di implementazione, con valutazione delle alternative disponibili, **senza anticiparne l'esito**:

- `DEC-1` Politica di merge su `main`: approvazioni con un solo owner, permessi di bypass, merge queue o branch aggiornato, cronologia lineare, gestione dei check con filtro di percorso.
- `DEC-2` Collocazione e contratto del preflight (nucleo condiviso vs servizio del piano Themis) e rappresentazione di `ENGINE_MISSING` come stato di job e risposta HTTP. **[deciso in parte 2026-11-03 — v. «Decisioni già prese» sotto]** collocazione risolta (servizio core puro condiviso `olympus.engines.preflight`); rappresentazione come stato di job / HTTP ancora **aperta** (si decide col cablaggio in `API-3`).
- `DEC-3` Servizio di evidenza: uno solo condiviso o convergenza con la custodia Minerva; formato della busta; gestione delle chiavi (file, keyring, KMS); evidenza dei run rifiutati. **[deciso 2026-11-23 — implementato]** evidenza per-run come manifest firmato `olympus.engine-run-evidence` (`olympus.engines.evidence`); storicizzazione/custody verificabile nel ledger Minerva (DATA-3); chiavi via file da env (`OLYMPUS_EVIDENCE_SIGNING_KEY_FILE`, custody HMAC/Ed25519 da env), no KMS per ora; un run senza signer è **rifiutato prima di partire** (nessuna evidenza non firmata).
- `DEC-4` Formato dei profili di risorse, rapporto manifest ↔ policy, metodo di misura (RLIMIT, cgroup, container). **[differito — dipende da `TOOLS-4.3`]**
- `DEC-5` Strumento di scansione vulnerabilità per engine e immagine e strategia di lock delle dipendenze transitive. **[differito — richiede build/scan dell'immagine (container/lab)]**
- `DEC-6` Necessità e storage di un Security Knowledge Graph (dopo `CORR-1`).
- `DEC-7` Rappresentazione della spiegabilità: estensione additiva di `olympus.finding` o documento separato. **[deciso 2026-11-23 — implementato]** documento **separato** versionato `olympus.finding-explanation` (`FindingExplanationDocument`, pubblicato nel catalogo), non un'estensione di `olympus.finding`.
- `DEC-8` Scheduling ricorrente: dentro l'Execution Engine (`API-3`) o scheduler esterno. **[deciso 2026-12-27 — implementato]** dentro l'Execution Engine: il worker accoda le esecuzioni dovute (`VAL-1`).
- `DEC-9` Stack frontend e design system per le due modalità (con `TECH-2`). **[deciso 2026-11-23 — ADR-010]**
- `DEC-10` Fonte di verità per i livelli L1/L2/L3 di maturità degli engine (ledger esistente o estensione). **[deciso 2026-11-23]** `docs/engines/INVENTORY.md` è la fonte di verità (tabella maturità + dichiarazione L1/L2/L3 per-engine), con l'evidenza firmata committata come prova dell'L3 (v. `docs/verify/`).
- `DEC-11` Assorbimento di `scripts/smoke_scanner_image.py` in `engines doctor --strict` o coesistenza. **[deciso 2026-11-23 — coesistenza]** entrambi girano nel gate di pubblicazione `SEC-4.4` (`.github/workflows/publish-scanner-image.yml`): lo smoke verifica presenza/pin, `doctor --strict` la diagnostica completa; ruoli distinti, nessun assorbimento.
- `DEC-12` Riuso selettivo di Sapper-v2/Nüwa **vs** reimplementazione nativa, per meccanismo; matrice di compatibilità licenze MIT↔GPL-3.0 per componente e dipendenza con obblighi di attribuzione (dopo `AI-0`). **[deciso 2026-11-23 — ADR-011]**
- `DEC-13` Provider del Model Router, modelli locali di default e politica di egress/privacy verso modelli esterni (opt-in, redazione, confini del perimetro) (`AI-2`). **[deciso 2026-11-23 — ADR-012]**
- `DEC-14` Livelli di autonomia degli agenti e matrice di gating delle approvazioni per classe di azione (lettura/analisi vs azione attiva/distruttiva); rapporto con `OperatingMode` e manifest firmato (`AI-4`). **[deciso 2026-11-23 — ADR-012]**
- `DEC-15` Storage del Fact Graph / memoria condivisa AI: riuso `argus.graph` / SQLite→Postgres (`TECH-3`) vs engine dedicato — estende `DEC-6` al dominio AI (`AI-3`). **[differito 2026-11-23 — dipende da `CORR-1`/`DEC-6`; v. ADR-012]**
- `DEC-16` Formato e fonte di verità delle valutazioni degli agenti (eval harness) e criterio riproducibile di "miglioramento" senza apprendimento opaco (`AI-7`). **[deciso 2026-11-23 — ADR-012]**

#### Decisioni già prese (2026-11-03)

Decisioni assunte autonomamente dal team e **già implementate e verificate** (suite offline,
Ruff, mypy `--strict`, drift gate verdi). Ogni voce indica dove vive e il test che la
custodisce. Restano aperte solo le parti che richiedono CI/lab, segnalate esplicitamente.

- **`DEC-2` (parziale) — collocazione del preflight.** Il preflight è un **servizio core puro
  e offline** (`olympus.engines.preflight`), I/O iniettato via `doctor.Environment`, nessuna
  rete/target, riusabile da ogni interfaccia; **non** un servizio interno al solo piano
  Themis. Esposto dal comando `olympus engines preflight`. Guardia: `test_engine_preflight`.
  *Aperto:* `ENGINE_MISSING` come stato di job e risposta HTTP (con l'Execution Engine,
  `API-3`), e l'invocazione automatica in preview/run/API/Web/worker.
- **Regole di "engine richiesti" (parte di `TOOLS-4.1`).** Mandatory sempre richiesti; engine
  nominati esplicitamente sempre richiesti; `api`/commerciali mai bloccanti (nessun artefatto
  locale). Un richiesto non usabile → exit 8 con comando d'installazione **pinnato**, mai un
  segreto. `--allow-missing-engines` resterà limitato alle **sole** dipendenze opzionali
  (via `required_for_commands`), mai ai mandatory né agli engine nominati esplicitamente
  (già annotato in `TOOLS-4.1`; cablato in `preflight(..., allow_missing=True)`).
- **Supply chain — sorgente unica degli hint d'installazione (`TOOLS-4`).** Sia
  `ScannerAdapter.install` sia `ScannerSpec.install` derivano dal pin del manifest
  (`engines.loader.install_hint`): niente `@latest`, niente pacchetto PyPI errato
  (commix/theHarvester). Guardia: `test_engine_install_hints`.
- **CI — least-privilege del `GITHUB_TOKEN`.** Ogni workflow dichiara `permissions` top-level
  con `contents: read`, elevando solo per-job dove serve. Guardia:
  `test_threat_model::test_every_workflow_sets_least_privilege_token_permissions`.
- **Supply chain — versione unica di gitleaks.** pre-commit e CI usano la stessa versione
  (`v8.28.0`). Guardia:
  `test_threat_model::test_gitleaks_version_is_consistent_between_pre_commit_and_ci`.
- **Docs — conteggio engine nativi bilingue.** README EN/IT dichiarano lo stesso numero di
  engine nativi (16/24), legato al conteggio reale degli adapter. Guardia:
  `test_themis_scanners::test_readme_native_engine_count_matches_reality`.
- **Docs — procedura di aggiornamento engine.** `docs/engines/UPDATES.md` documenta la
  procedura **manuale** attuale e il criterio di policy; l'automazione `check-updates`/
  `update` resta pianificata (Fase 4).

Le decisioni `DEC-3`, `DEC-4`, `DEC-5`, `DEC-6`, `DEC-7`, `DEC-8`, `DEC-9`, `DEC-10`, `DEC-11`,
`DEC-12`, `DEC-13`, `DEC-14`, `DEC-15`, `DEC-16`
restano **aperte**: non sono state prese in questa sessione perché la loro accettazione
richiede capacità non disponibili qui (CI, lab autorizzato, rete verso terze parti) o
dipendono da workstream non ancora avviati.

### 19. Debito tecnico e rischi residui


#### Incremento export SIEM Elasticsearch _bulk (BLUE-2) — 2026-11-04

- `BLUE-2`: aggiunto il formatter **Elasticsearch `_bulk`** accanto a
  ECS/OCSF/HEC. Nuovo `olympus.apollo.elastic` (`alerts_to_elastic_bulk`): per
  ogni alert una riga azione `{"create": {"_index": …, "_id": alert_id}}` seguita
  dal documento ECS, con newline finale come richiede l'API `_bulk`; l'azione
  `create` per-alert_id rende l'ingest idempotente (un alert ri-inviato è rifiutato
  come duplicato, non sovrascrive). `export_alerts_elastic_bulk` e le opzioni
  `--elastic-bulk`/`--elastic-index` (default `olympus-apollo`) su `apollo test`
  e `apollo run` scrivono file owner-only `0o600`.
- Puro e offline: scrive file, **nessuna chiamata di rete**; la consegna al
  cluster live resta un passo separato gated da scope/autorizzazione (parte
  rimanente di BLUE-2, con dispatch via transport iniettato e formatter Sentinel).
- QA: `tests/unit/test_apollo_elastic.py` (coppia azione/documento, newline finale,
  default/override indice, due righe per alert, `0o600` via CLI). Ruff/mypy verdi;
  `docs/cli-reference.md` rigenerato; `docs/apollo.md` aggiornato.

#### Incremento export SIEM Splunk HEC (BLUE-2) — 2026-11-02

- `BLUE-2`: aggiunto il formatter **Splunk HTTP Event Collector** accanto a
  ECS/OCSF. Nuovo `olympus.apollo.hec` (`alert_to_hec`, `alerts_to_hec`): envelope
  HEC (`time` epoch, `host`/`source`/`sourcetype`, `event`) con il documento ECS
  riusato come payload (nessuna mappatura duplicata). `export_alerts_hec` e
  l'opzione `--hec` su `apollo test` e `apollo run` scrivono NDJSON owner-only
  `0o600`, come i formatter ECS/OCSF esistenti.
- Puro e offline: scrive file, **nessuna chiamata di rete**. La consegna a un SIEM
  live resta un passo separato, da implementare con transport iniettato e gating
  scope/autorizzazione (parte rimanente di BLUE-2, insieme a Elastic bulk/Sentinel
  dispatch e validazione in lab autorizzato).
- QA: `tests/unit/test_apollo_hec.py` (mappatura envelope, time=created_at, NDJSON
  una riga per alert, vuoto→vuoto, permessi `0o600` via CLI). Ruff/mypy verdi;
  `docs/cli-reference.md` rigenerato; `docs/apollo.md` aggiornato.

#### Incremento demo dashboard (DEMO-2) — 2026-11-02

- `DEMO-2`: nuova pagina statica `public/dashboard.html` (voce nav "Dashboard")
  che riproduce la dashboard operativa WEB-4 nella demo Vercel. Stato sistema con
  le versioni reali (`olympus.__version__`, `ATTACK_MAP_VERSION`); findings per
  severità e copertura ATT&CK per tattica prodotti dai **motori reali**
  (`severity_breakdown`, `tactic_counts`, `associate_all`) su findings sintetici
  etichettati con CWE mappabili; conteggi job esplicitamente illustrativi (la demo
  statica non esegue job). Mantiene la coerenza fra demo e Web UI dopo WEB-4.
- Offline e senza rete; rigenerabile e coperta dal drift gate preview (14 pagine).
- QA: `tests/unit/test_build_preview.py` aggiornato (PAGES, conteggio pagine,
  asserzioni su stato sistema/severità/tattiche); Ruff lint/format verdi.
- Resta `DEMO-2` parziale: identità visiva completa, grafici/visualizzazioni e
  ulteriori flussi rappresentativi.

#### Incremento dashboard WEB-4 (stato sistema + coverage ATT&CK per tattica) — 2026-11-02

- `WEB-4`: completata la dashboard principale `/`. Nuova card **System status**
  (versione piattaforma, versione mappa ATT&CK e stato onesto per-sottosistema —
  job store, catalogo/lifecycle/baseline findings, engagements, incidenti, rule
  pack Apollo — in base alla configurazione del server, mai un segreto o un
  target). Nuova sezione **Tactic coverage** nella card ATT&CK: tecniche distinte
  per tattica dal nuovo helper offline `olympus.vulcan.attack.tactic_counts`
  (ogni coppia tecnica/tattica contata una volta). Le altre widget (job, progresso,
  findings per severità/sorgente/asset, prontezza scanner, incidenti) erano già
  presenti.
- Tutto read-only e offline, dalle stesse sorgenti già esposte da CLI/API; nessuna
  nuova scansione, nessun accesso di rete. Le widget restano gated per scope.
- QA: nuovi test unit `tactic_counts` (dedup per tattica, insieme vuoto) e Web
  (card system-status, coverage per tattica); suite web/vulcan-attack verdi.
  `mypy --strict` e Ruff lint/format verdi sui file toccati. Verifiche offline con
  TestClient; nessun controllo o quality gate disabilitato.

#### Incremento workbench Argus + Artemis (Web + API) — 2026-11-01

- `WEB-3`/`API-2`: ultimi due tool dell'ecosistema senza pagina Web. **Argus:**
  workbench `/argus` e `POST /api/v1/argus/ct-subdomains`
  (`olympus.argus-ct-subdomains` 1.0.0) — estrazione offline dei sottodomini
  in-dominio da un export Certificate Transparency (crt.sh JSON) con il core
  condiviso `parse_crtsh_response`; nessuna query CT inviata. **Artemis:**
  workbench `/artemis` e `POST /api/v1/artemis/fingerprint`
  (`olympus.artemis-fingerprint` 1.0.0) — fingerprint passivo di una risposta
  HTTP acquisita (status/header/body) contro le signature tecnologiche con il core
  condiviso `fingerprint_response`; nessuna richiesta inviata. Nuovi scope
  `argus:read` e `artemis:read`; CSRF, rate limit e bound su input mantenuti.
- Entrambe le analisi sono pure, deterministiche e senza rete: operano su dati che
  l'utente ha già raccolto, non eseguono né scansioni né query. Demo statiche
  `public/argus.html` e `public/artemis.html` generate dai motori reali su dati
  sintetici (dominio di laboratorio fittizio `acme.lab.invalid`), coperte dal drift
  gate preview.
- **Copertura Web per-tool di `WEB-3` completa:** ogni tool dell'ecosistema ha ora
  una pagina Web dedicata. Proseguono le funzionalità operative trasversali
  (`WEB-4` dashboard, `WEB-5` wizard, `WEB-6` configurazione guidata).
- QA: nuovi test API (estrazione/fingerprint, 422, scope-gating) e Web
  (estrazione/fingerprint, input malformato, scope, CSRF), più asserzioni preview;
  golden OpenAPI e manifest route parity rigenerati. `mypy --strict`, Ruff
  lint/format verdi. Verifiche offline con TestClient; nessun claim di test browser
  reale o di pubblicazione live. Nessun controllo o quality gate disabilitato.

#### Incremento pianificatore Athena (Web + API) — 2026-11-01

- `WEB-3`/`API-2`/`INT-3`: pianificatore `/athena` e slice API `GET /api/v1/athena/profiles`
  (`olympus.athena-profile-list` 1.0.0) + `POST /api/v1/athena/plan`
  (`olympus.athena-plan` 1.0.0). Browser, API e CLI (`athena plan from-profile`)
  condividono lo stesso core offline `ScanProfile.build_plan`: il piano prodotto è
  byte-per-byte identico. Nuovo scope `athena:read`; CSRF, rate limit e bound su
  numero di target/domini mantenuti.
- La costruzione del piano è pura, deterministica e senza rete: produce un
  documento `olympus.athena.plan` firmabile (con digest piano e digest scope), non
  esegue alcuna scansione. Un profilo non si auto-autorizza mai: senza conferma
  esplicita dell'autorizzazione la richiesta è rifiutata (422), così come un target
  fuori forma, uno scope vuoto o un formato di report sconosciuto.
- Demo statica `public/athena.html` generata dal motore reale: elenca i profili e
  costruisce un piano d'esempio su un dominio di laboratorio fittizio
  (`app.acme.lab.invalid`, non risolvibile); rigenerabile e coperta dal drift gate.
- QA: nuovi test API (profili, piano, conferma obbligatoria, target malformato,
  scope-gating) e Web (build, conferma, messaggio statico, scope, CSRF), più
  asserzioni preview; golden OpenAPI e manifest route parity rigenerati. Ruff
  lint/format e mypy verdi sui file toccati. Verifiche offline con TestClient;
  nessun claim di test browser reale o di pubblicazione live. Nessun controllo o
  quality gate disabilitato.
- Resta parziale `WEB-3`: Argus e Artemis non hanno ancora pagine Web dedicate.

#### Incremento verifica custody Minerva (Web + API) — 2026-11-01

- `WEB-3`/`API-2`/`INT-3`: workbench `/minerva` e `POST /api/v1/minerva/verify-ledger`
  per la verifica della catena di custodia `olympus.custody`. Il motore è stato
  rifattorizzato estraendo un core I/O-free `inspect_ledger_text(text, …)` che
  `inspect_ledger` (file) e le superfici API/Web condividono: la verifica dal
  browser è byte-per-byte quella della CLI. Nuovo scope `minerva:read`; firma
  Ed25519 verificata solo con chiave pubblica server-owned
  (`--minerva-custody-public-key`), altrimenti un ledger firmato è riportato come
  non verificato. Nessun input di chiavi, path o payload di evidenze dal client;
  body limitato a 64 KiB; CSRF e audit esistenti mantenuti.
- Demo statica ampliata con `public/minerva.html`, che verifica il ledger
  d'esempio incluso (`examples/output/minerva-custody.json`) con il motore reale;
  rigenerabile e coperta dal drift gate preview.
- Contratto golden OpenAPI, inventario route native e riferimento CLI rigenerati.
- QA: 11 nuovi test mirati (core/API/Web) verdi; suite Themis web/api/identity,
  custody, contract e preview verdi; Ruff lint/format e mypy sui moduli toccati.
  Verifiche offline con TestClient; nessun claim di test browser reale o di
  pubblicazione live su Vercel. Nessun controllo o quality gate disabilitato.
#### Incremento estrazione CTI Metis (API + Web) — 2026-11-01

- `WEB-3`/`API-2`: nuovo motore condiviso offline
  `olympus.metis.extraction.extract_from_source` che unifica testo libero, STIX 2.1
  e MISP in un'unica forma onesta (indicatori normalizzati + scartati con
  motivazione). `POST /api/v1/metis/extract` espone `olympus.metis-extraction`
  1.0.0; la pagina Web `/metis` riusa lo stesso motore. Nuovo scope `metis:read`;
  CSRF, rate limit e bound su input (1 MB) e numero di item mantenuti.
- Parsing locale e deterministico: nessuna raccolta o chiamata di rete; set vuoto
  di indicatori ≠ input pulito quando ci sono elementi scartati. Demo statica
  `public/metis.html` generata dal motore reale su un campione sintetico.
- QA: `tests/unit/test_metis_extraction.py` (core: ordinamento/dedupe/bound/errori),
  test API e Web mirati, `tests/unit/test_build_preview.py` e drift gate preview,
  golden OpenAPI e manifest route parity rigenerati. Ruff lint/format e mypy verdi
  sui file toccati. Verifiche offline con TestClient; nessun claim di test browser
  reale o di promozione live-tested. Il test TUI
  `test_closing_tui_stops_running_command_process_tree` fallisce anche sulla
  baseline in questo ambiente (kill del process-tree), non correlato a questo
  intervento; nessun controllo di sicurezza o quality gate disabilitato.
- Resta parziale `WEB-3`: Argus e Artemis non hanno ancora pagine Web dedicate
  (Minerva e Athena ora sì); nessuna CTI live (TAXII/MISP/OpenCTI).

#### Incremento Web Vulcan — 2026-11-01

- Dashboard e pagina operativa ATT&CK con export Navigator: riuso della mappa
  offline versionata, autorizzazione `findings:read`, provenienza automatica e
  distinzione esplicita dalla copertura difensiva. Nessuna scansione di rete.
- Demo statica ampliata con `public/attack.html`, rigenerabile e verificata dal
  drift gate. Verifica del deployment Vercel bloccata da HTTP 403 del provider;
  nessun claim di pubblicazione live.
- QA: test Web/Vulcan/preview e contratto inventario route; lint, formato e
  typing. I test di processo/sandbox di questo ambiente falliscono sul cambio
  proprietario `os.chown(..., 65534, 65534)` (EINVAL), anche sulla baseline:
  serve riesecuzione in un host che supporti l'isolamento richiesto. Nessun
  controllo di sicurezza o quality gate è stato disabilitato.
- `WEB-3` resta parziale; gli altri tool e la copertura detection Apollo
  richiedono ulteriori interventi. Nessuna promozione di adapter live-tested.

- Web UI copre solo un sottoinsieme dei tool → rischio "catalogo" se non si completa `WEB-3`.
- Operatività reale impossibile solo-su-Vercel → mitigato dallo split (`DEPLOY-2`).
- Molti adapter restano `catalog-only`/`offline-tested` → non promuovere senza lab.
- Persistenza SQLite single-writer → limite multiutente finché manca `DATA-2`.
- Dipendenza da azioni owner per release-signing, branch protection, import Vercel e lab autorizzato.
- Sviluppo concorrente sul repo → necessario riallineo Git frequente.
- `main` senza gate dimostrati (nessun ruleset; PR unite in pochi secondi con check in corso) → un'integrazione può precedere la verifica: mitigazione `SEC-4.1–4.3`.
- Workflow presente ≠ eseguito sullo SHA corretto ≠ obbligatorio → non dedurre protezione dall'esistenza dei workflow (`SEC-4.2`).
- Un assessment può partire senza engine obbligatori e senza evidenza firmata nei percorsi job/API/Web/worker → mitigazione `TOOLS-4.1`, `TOOLS-4.5`.
- Immagine scanner verificata con probe e commit ma non con scansioni reali nel container; misure di risorse ottenute in un solo ambiente → non generalizzare (`TOOLS-4.2`, `TOOLS-4.3`).
- Parser che ignorano righe non riconosciute possono nascondere errori → classificazione per regole verificabili (`TOOLS-4.4`).
- Rischio di complessità: correlazione, validazione continua, spiegabilità e AI non devono precedere il consolidamento P0/P1 né duplicare moduli esistenti (§21).

#### Incremento ingest Web Apollo — 2026-11-01

- `WEB-3`: selezione formato, normalizzazione offline ed evaluation nel browser;
  righe scartate elencate senza estratti grezzi, input incompleto segnalato.
- Contratto API invariato (eventi normalizzati); CSRF, scope, rate limit, audit
  e limite body esistenti mantenuti. Nessuna raccolta di rete o claim live-tested.
- QA: 135 test Web/ingest verdi, 32 test mirati Apollo/preview verdi, Ruff
  lint/format, mypy Web e drift gate preview superati. Verifiche offline con
  TestClient, nessun claim di test browser reale o suite completa.
- Demo statica Apollo aggiornata e rigenerata, senza simulare invio/esecuzione.
- Verifica deployment Vercel impedita da HTTP 403 sui deployment del progetto;
  pubblicazione live non attestata.

---

## Avanzamento per ciclo

Conteggio derivato esclusivamente dagli stati dei task padre nel documento sorgente; i sotto-task e i requisiti continui non sono conteggiati separatamente. Non rappresenta una nuova verifica tecnica.

| Ciclo | Completati `[x]` | Parziali `[~]` | Pianificati `[ ]` | Totale | Stato |
|---|---:|---:|---:|---:|---|
| A — Integrità, sicurezza e governance degli engine | 11 | 4 | 2 | 17 | In corso |
| B — Architettura, Execution Engine e persistenza | 9 | 6 | 0 | 15 | In corso |
| C — Capacità Red, Blue e Purple Team | 2 | 6 | 0 | 8 | In corso |
| D — Correlazione, spiegabilità e validazione continua | 3 | 4 | 0 | 7 | In corso |
| E — Web UI ed esperienza operativa | 4 | 4 | 0 | 8 | In corso |
| F — Deployment, demo e documentazione | 7 | 1 | 2 | 10 | In corso |
| G — Quality Assurance e validazione in laboratorio | 2 | 2 | 0 | 4 | In corso |
| H — Orchestrazione AI-native multi-agente | 1 | 2 | 5 | 8 | In corso |
| I — Evoluzioni differite | 0 | 0 | 3 | 3 | Pianificato |
| **Totale** | 39 | 29 | 12 | 80 | — |

---

*Le evidenze storiche della pianificazione precedente restano in Git. Questa
roadmap è il riferimento unico; va aggiornata a ogni intervento completato.*


Verifica TOOLS-4.1 del 2026-11-25: [prova container senza nmap, exit 8](https://github.com/chiaraberti13/OLYMPUS-SECURITY/actions/runs/45702883200).

<a id="j-osint-arsenal"></a>

## J — Integrazione selettiva dell'arsenale OSINT

Dettaglio tecnico del **Ciclo J** della [roadmap](ROADMAP.md#ciclo-j--integrazione-selettiva-dellarsenale-osint).
Fonte della gap analysis (29 novembre 2026): inventario pubblico di
[`rawfilejson/awesome-osint-arsenal`](https://github.com/rawfilejson/awesome-osint-arsenal) (v2.1, ~753
tool in 50 sezioni), letto per intero e **non verificato tool-per-tool**: è una mappa di categorie, non un
elenco di dipendenze da adottare. Il confronto è con la superficie già matura di Olympus (Argus OSINT,
Metis CTI, Apollo detection, Artemis web recon, Hermes secret scanning, Themis engine di scansione).

### Principio di adozione

Una capability entra solo se: (1) colma un gap reale non già coperto; (2) è **passiva o offline-first**;
(3) è **gated da scope/autorizzazione** e opera su dati propri o autorizzati; (4) distingue osservato da
ipotesi senza promuovere; (5) è esposta **sia da CLI sia da Web UI** sullo stesso backend e con gli stessi
controlli. I nomi seguono lo schema Olympus (sottocomando del modulo). Ogni voce riusa i primitivi
esistenti (porte iniettabili dell'enrichment, grafo di investigazione, parser d'output, escaper Markdown)
invece di creare motori paralleli.

### Già coperto da Olympus (nessuna nuova voce)

- Username/handle enumeration (§1) → Argus `accounts` (registry dichiarativo); ampliato, non ricreato, da `OSINT-4`.
- Email/phone/IP/DNS/WHOIS/Certificate-Transparency OSINT (§2/§3/§4) → Argus `email`/`phone`/`ip`/`dns`/`whois`/`scan` (CT subdomain discovery).
- Web app scanning/recon (§14/§16) → Themis (nikto, wpscan, whatweb, httpx, katana, nuclei…) e Artemis.
- Phishing autorizzato (§15) → Proteus. Credential auditing (§11/§33) → Nemesis (offline, per design).
- CTI/threat-intel platform (§44) → Metis (MISP, OpenCTI, TAXII 2.1, STIX). Detection su eventi Windows/Sysmon (§43) → Apollo.
- Grafo/pivoting stile Maltego/SpiderFoot/Recon-ng (§32) → Argus `investigate`/`correlate`.

### Red Team offensivo: adottato con gating, non scartato

Olympus è una piattaforma **Red + Blue + Purple** e `AGENTS.md` (§Governance) dichiara che «non esistono
vincoli autoimposti che vietino nuovi moduli, riscritture, sostituzioni di stack o capacità». Gli strumenti
offensivi dell'arsenale (C2, AD attack, cracking online, exploitation web, wireless/mobile) esistono in
numerosi progetti pubblici e **entrano** in roadmap (`REDK-1…5`), integrati nel telaio di autorizzazione già
operativo per `themis run`: **manifest d'ingaggio firmato Ed25519 + scope registrato + `--i-am-authorized` +
laboratorio isolato/autorizzato su bersagli propri o sintetici + evidenza firmata + audit**, fail-closed
senza autorizzazione, con il **disclaimer d'uso** della roadmap. Olympus li orchestra, non reinventa le
tecniche. Decisione del team (Technical Lead + Offensive Security + Security Architect + GRC).

### Nessuna esclusione a priori: liceità per autorizzazione e consenso

Sono strumenti dual-use; a renderli leciti è l'uso **autorizzato e consensuale**, non la loro assenza. Le
categorie prima elencate come escluse entrano in roadmap con lo stesso gating e un **vincolo di liceità**
esplicito:

- **Resilienza/DoS autorizzato** (§16 GoldenEye) → `REDK-6`: test di disponibilità solo su bersagli propri/autorizzati, con tetti rigidi di durata/intensità (`SEC-1`) e kill-switch. Non un flooder generico.
- **Tracking di persone in ingaggio** (§26 Grabify/IPLogger/Seeker) → `REDK-7`: link/beacon di telemetria **dentro un ingaggio di social-engineering autorizzato** (cliente consenziente), come la simulazione Proteus già esistente.
- **OSINT su persone / people-search** e **reverse-image/face-match** (§7/§49 Pipl/Spokeo/ThatsThem/PimEyes) → `OSINT-6`: investigazione su un soggetto nominato con **base di liceità documentata obbligatoria** (consenso o autorità investigativa) registrata nel manifest; biometria/localizzazione = GDPR art. 9, gate aggiuntivo e minimizzazione.
- **Dispositivi/telecamere esposti** (§23 webcam dork) → `OSINT-7`: scoperta passiva dei **soli asset dell'org in scope**, mai accesso ai flussi né dispositivi di terzi.

**Rinviato (non escluso), rivalutabile con requisito:** dark web / Tor crawling (§12) come sorgente CTI gated (Metis). **Fuori perimetro perché non capability di piattaforma:** fonti country-specific (Georgia §50), bot Telegram (§27), estensioni browser (§37), hardware (§34), sistemi operativi (§35), materiale formativo/CTF/bug bounty (§38/§46/§47/§48).

**Responsabilità e tutela.** Olympus **registra e fa rispettare** autorizzazione, scope e base di liceità (manifest firmato + audit) ma non li sostituisce: l'uso lecito dei dati personali e dei test di disponibilità resta dell'operatore autorizzato. Questo è esattamente il modello «si usa con consenso specifico» richiesto dalla proprietaria del repository.

### Note per-voce

- **OSINT-1 Argus `metadata`** (§6/§22 ExifTool/Metagoofil/Get-Metadata): parser offline di metadati immagine/documento. Difensivo: misura cosa l'org **pubblica** (autore, software, GPS, utenze). Redazione dei valori sensibili nei log come per gli altri output Argus.
- **OSINT-2 Argus `archive`** (waybackurls/gau, §49): URL storici dal CDX del Wayback. Passivo: nessun crawl del bersaglio; porta HTTP iniettabile, test con risposte registrate.
- **OSINT-3 Argus `breach`** (§9 HIBP/h8mail): esposizione da breach per dominio/email, **solo conteggi/sorgenti**, mai dump di password; complementa l'esposizione telefonica già presente (Hudson Rock). Osservato vs ipotesi esplicito.
- **OSINT-4** (§1 WhatsMyName, §8/§32 export Maltego): registry account dati-driven rivedibile + export del grafo (GraphML/Maltego CSV) scaricabile da Web e CLI.
- **OSINT-5 Argus `asn`** (§4 bgp.he.net): ASN→prefissi via RDAP/BGP per dimensionare la superficie autorizzata; entità `asn` già nel grafo, manca il comando.
- **INTEL-1** (§4/§44/§49 GreyNoise/AbuseIPDB/abuse.ch/ThreatFox/URLhaus): reputazione IP in Argus + feed in Metis, con provenienza e limiti espliciti; porte iniettabili, zero dipendenza da server reali in CI.
- **INTEL-2 Metis `screen`** (§20 OpenSanctions): screening sanzioni per due-diligence dell'ingaggio (GRC); dataset offline o API con porta iniettabile.
- **DET-1 Apollo Sigma** (§43 Sigma/sigma-cli): ingestione di regole Sigma nella valutazione SIEM-lite di Apollo; sottoinsieme supportato dichiarato, fail-closed sulle regole non supportate, crescita della matrice ATT&CK.
- **DEF-1 honeytoken** (§26 Canary Tokens, variante difensiva): generazione/tracciamento di honeytoken per rilevare accessi non autorizzati durante un ingaggio; innesco correlato in Apollo/Minerva. Non è tracciamento di persone.
- **EXPO-1 Hermes esposizione pubblica** (§49 git-hound/GrayhatWarfare/trufflehog): scoperta di segreti/asset pubblici di un'org **autorizzata**; redazione dei segreti trovati, correlazione con i finding Hermes.
- **ART-1 Artemis `snapshot`** (§41/§49 EyeWitness/gowitness/Aquatone): screenshot dei servizi web in scope col Chromium headless preinstallato (`--no-sandbox`), galleria nella Web UI.
- **REDK-1 Adversary emulation & C2** (§42/§43 CALDERA/Atomic Red Team/Sliver/Mythic): emulazione avversaria guidata dal workflow Purple di Athena in lab autorizzato; esegue TTP mappati ad ATT&CK e chiude il quarto anello di `VAL-3`/`PURPLE-1` (attacco→telemetria→regola→esito). Riusa il runner lab-only isolato e l'evidenza firmata di `TOOLS-4.2`/`TOOLS-4.5`. È il veicolo Purple, non un C2 malevolo generico: scope-bound, fail-closed, auditato.
- **REDK-2 Helios AD attack-path** (§42 BloodHound/SharpHound/Impacket/NetExec): enumerazione e grafo dei percorsi d'attacco su AD **autorizzata** in lab isolato; priorità di remediation. Raccolta via porta iniettabile, grafo riusabile da Argus/Vulcan. Testabile offline su dataset AD sintetico.
- **REDK-3 Nemesis online** (§11 Hydra/Medusa): modalità online autorizzata di test credenziali che estende l'auditor offline esistente; rate-limited, lockout-safe, solo su servizi in scope, nessun traffico senza manifest/scope. I tetti sono quelli di `SEC-1` (execution policy).
- **REDK-4 Themis engine offensivi web** (§42 Ghauri/SSRFmap/CRLFuzz/kiterunner): estensione del catalogo engine governato (`TOOLS-4`); `dalfox`/`xsstrike`/`nosqlmap`/`commix` sono **già** catalogati. Ogni engine aggiunto porta `engine.toml` pinnato, adapter, grammatica d'output (`TOOLS-4.4`) e preflight (`TOOLS-4.1`); i percorsi live restano gated.
- **REDK-5 Helios wireless/mobile** (§17/§18 Aircrack-ng/Bettercap/Frida/MobSF): criterio d'ingresso **misurato** (richiede hardware/lab fisico). Decisione documentata (adozione o rinvio); se adottata, adapter gated con evidenza e audit. Bassa confidenza finché il lab fisico non è disponibile.
- **REDK-6 Resilienza/DoS autorizzato** (§16 GoldenEye): test di disponibilità/stress solo su bersagli in scope propri/autorizzati, con tetti rigidi non alzabili (`SEC-1`), kill-switch e misura dell'impatto; fuori scope o senza manifest → nessun pacchetto. Rischio 5 (impatto su disponibilità): i tetti e il kill-switch sono il controllo primario.
- **REDK-7 Proteus tracking di ingaggio** (§26 Grabify/IPLogger/canary): link/beacon di telemetria dentro un ingaggio di social-engineering autorizzato; la telemetria è coperta dalle regole d'ingaggio del cliente consenziente, come la simulazione Proteus. Redazione/retention (`DATA-3`), correlazione in Proteus/Minerva; nessun link senza ingaggio firmato. Complementare al honeytoken difensivo `DEF-1`.
- **OSINT-6 Argus OSINT su persone** (§7/§49 Pipl/Spokeo/ThatsThem/PimEyes): aggregazione su soggetto nominato con **base di liceità documentata obbligatoria** nel manifest (consenso o autorità investigativa), altrimenti fail-closed; connettore reverse-image/face-match opzionale con gate aggiuntivo GDPR art. 9, minimizzazione e retention. Priorità P4, confidenza bassa: alto onere legale, non tecnico.
- **OSINT-7 Argus dispositivi/telecamere esposti** (§23): scoperta passiva dei soli asset esposti dell'org **in scope** (query Shodan/Censys/dork), mai accesso ai flussi né a dispositivi di terzi; vincolata allo scope via porta iniettabile, rifiuto fuori scope testato.

<a id="archivio-roadmap-2026-12-27"></a>

## Archivio della roadmap operativa fino al 27 dicembre 2026

Sezioni sostituite dalla riformulazione del 27 dicembre 2026 e conservate senza modifiche di contenuto. Non pianificano nuovo lavoro.

### Assessment del 28 novembre 2026

Base analizzata: `d71f855`. Il progetto è maturo nei contratti e nella struttura
dei moduli, con validazione operativa ancora parziale. Il [catalogo delle
competenze](COMPETENZE.md) guida le valutazioni di prodotto, ingegneria, design,
localizzazione, qualità e sicurezza.

| Ambito | Evidenza e decisione |
|---|---|
| Architettura e tecnologie | CLI Python, Web/API Themis e persistenza SQLite condividono contratti documentati. Mantenere il monolite modulare e valutare separazione e storage alternativi con misure di carico. |
| Funzionalità e sicurezza | Apollo, Minerva e Vulcan forniscono i punti di ingresso per rilevazione, custodia e reportistica. Dare priorità a consultazione, integrità delle evidenze e tutela dei dati. |
| Prestazioni e scalabilità | I [benchmark esistenti](performance.md) coprono ingest, deduplicazione, rendering e code. Una misura sintetica in memoria della singola allocazione di un ID ha rilevato 0,25 ms con mille record e 26,35 ms con centomila, senza I/O su disco o contesa. Estendere il profilo con storico di remediation e serie di snapshot di volumi crescenti. |
| Visual design e accessibilità | La Web nativa ha navigazione da tastiera e test browser. Applicare alla documentazione statica landmark principale, salto della navigazione e contrasto del footer in modalità scura. |
| Bilinguismo e documentazione | README IT/EN disponibili, Web operativa prevalentemente inglese. Correggere i link della roadmap e dare priorità alla localizzazione dei flussi di consultazione. |
| Qualità e release | Makefile e workflow versionati. La verifica sul commit candidato, i test browser e il rilascio stabile richiedono evidenze dedicate. |

| ID | Stato e priorità | Impatto, stima e dipendenze | Criterio di chiusura |
|---|---|---|---|
| DOCS-4 | FEATURE_DONE · P1 | Navigazione documentale e accessibilità di base, meno di un giorno, collegata a DOCS-3 | Percorso canonico unico, link interni validi, HTML aggiornato e verifica di landmark, skip link e lingua della roadmap. Prima tranche verificata su main (`1322660`), con 108 file Markdown e 86 pagine HTML. Seconda verifica mirata sulle ancore HTML della roadmap. |
| WEB-9 | PARTIAL · P2 | Orientamento e bilinguismo nei percorsi dashboard e risultati, 2–4 giorni, con QA-2 e DOCS-3 | Catalogo IT/EN con parità e fallback, pagina corrente identificata semanticamente, stati vuoto/errore tradotti, test browser esistenti estesi per tastiera e reflow. **Consegnato (28 nov 2026):** navigazione primaria con sorgente unica in `web.py` (`_NAV_ITEMS`/`_active_nav`) e `aria-current="page"` risolto per prefisso più lungo su ogni pagina, con indicatore visivo non basato sul solo colore (WCAG 2.2); tre test unitari offline (`tests/unit/test_themis_web.py`) verificano logica, parità dei link e assenza di marcatore nella pagina di login. **Residuo:** catalogo i18n IT/EN con parità/fallback, traduzione degli stati vuoto/errore, estensione dei test browser per tastiera e reflow. |
| PERF-1 | DONE · P2 | Ridurre il costo di lettura e scrittura dello storico difensivo, 2–4 giorni, con DB e QA-4 | Misurare append concorrente delle transizioni e serie Vulcan su volumi crescenti. Verificare compatibilità con database precedenti e parità di output prima di adottare contatore transazionale o lettura incrementale. |

Le tre voci di assessment sono tracciate sopra, fuori dal conteggio storico dei
cicli. `FUT-1` resta nello storico tecnico come voce assorbita dal ciclo H.
La validazione finale comprende installazione pulita, test applicabili, revisione
IT/EN, accessibilità browser, audit delle dipendenze, deploy e rollback.

### Fondamenta già disponibili

Consultare lo [stato verificato dei componenti](#2-stato-verificato-dei-componenti) e le relative istantanee: non sono task aggiuntivi.

### Ordine di implementazione

Le tappe originali T1–T13 e i criteri di chiusura restano vincolanti nei limiti delle dipendenze documentate. Consultare [priorità e dipendenze](#priorità-di-implementazione-e-dipendenze).

| Ordine | Tappa | Riferimento tecnico |
|---|---|---|
| T1 (P0) | Gate del repository: `SEC-4.1–4.4` | [Prerequisiti e accettazione](#218-sequenza-proposta-di-implementazione) |
| T2 (P0) | Stati e output: `TOOLS-4.4` (prima nmap, nuclei, httpx) | [Prerequisiti e accettazione](#218-sequenza-proposta-di-implementazione) |
| T3 (P0) | Preflight: `TOOLS-4.1` | [Prerequisiti e accettazione](#218-sequenza-proposta-di-implementazione) |
| T4 (P0) | Evidenze condivise: `TOOLS-4.5` | [Prerequisiti e accettazione](#218-sequenza-proposta-di-implementazione) |
| T5 (P1) | Doctor rigoroso e immagine: `TOOLS-4.2` | [Prerequisiti e accettazione](#218-sequenza-proposta-di-implementazione) |
| T6 (P1) | Risorse: `TOOLS-4.3` | [Prerequisiti e accettazione](#218-sequenza-proposta-di-implementazione) |
| T7 (P1) | Supply chain: `TOOLS-4.6`, `TOOLS-5`, `CICD-1/2/3` | [Prerequisiti e accettazione](#218-sequenza-proposta-di-implementazione) |
| T8 (P2) | Contratti di conoscenza: `EXPL-1`, `CORR-1` | [Prerequisiti e accettazione](#218-sequenza-proposta-di-implementazione) |
| T9 (P2) | Motori e verifica continua: `CORR-2`, `EXPL-2`, `VAL-1/2/3`, `PURPLE-1/2` | [Prerequisiti e accettazione](#218-sequenza-proposta-di-implementazione) |
| T10 (P3) | Esperienza d'uso: `WEB-5/6/7/8` | [Prerequisiti e accettazione](#218-sequenza-proposta-di-implementazione) |
| T11 (P4) | Rivalutazione `FUT-2/3` | [Prerequisiti e accettazione](#218-sequenza-proposta-di-implementazione) |
| T12 (P2) | Fondamenta AI (21.9): `AI-0` (ADR+licenze), `AI-2` (router), `AI-3` (fact graph), `AI-7` (eval) | [Prerequisiti e accettazione](#218-sequenza-proposta-di-implementazione) |
| T13 (P2/P3) | Orchestrazione e agenti (21.9): `AI-1`, `AI-4`, `AI-5`, `AI-6` | [Prerequisiti e accettazione](#218-sequenza-proposta-di-implementazione) |

> T1/T2 indipendenti; T7 dopo T1/T5. Per T3/T4 rispettare i prerequisiti di `API-3`; T5/T6 vanno coordinati secondo i criteri tecnici. Le dipendenze prevalgono sulla numerazione dei cicli.

---

### Piano di chiusura per dipendenze

Analisi del 26 novembre 2026. Il riepilogo conta **80 task padre**, di cui **29 completati, 39 in corso e 12 da iniziare**. Le 51 voci aperte hanno dimensioni diverse. Per stimare il calendario servono il lavoro residuo per criterio, la disponibilità del laboratorio e i tempi osservati sui primi collaudi.

#### Prima consegna: T3, con T4 in parallelo

| Tappa | Evidenza già disponibile | Lavoro residuo e criterio di chiusura |
|---|---|---|
| T3 · Preflight | Il worker registra sei motivi di rifiuto. Il [collaudo nel container](https://github.com/chiaraberti13/OLYMPUS-SECURITY/actions/runs/45702883200) conferma codice 8 e stato `missing` senza nmap. | Per i sei rifiuti il test rilegge il job tramite l’identificativo del record di audit e verifica stato `failed`, risultato assente e codice 8. Il preflight diagnostico distingue l’opzionale assente accettato (5). Il job degradato è ora dimostrato: motivazione di audit `degraded` (codice 5) e risultato parziale persistente. |
| T4 · Evidenze | Produttore e verificatore condivisi, firma Ed25519 e tentativi immutabili sono integrati con la [PR #279](https://github.com/chiaraberti13/OLYMPUS-SECURITY/pull/279). | Durante la CI di T3, seguire un job da API o Web fino al report Vulcan. Conservare il collegamento verificabile fra job, audit, manifesto firmato e report. Documentare e provare rotazione e revoca delle chiavi, compresa la verifica delle evidenze storiche. |

Per ogni cella della matrice T3 registrare il test o il run esistente, il risultato atteso e quello osservato. Per esempio, il test del worker copre il rifiuto del job accodato dalla Web; serve una verifica distinta per ciò che la pagina mostra all’operatore. Ripetere una prova quando cambia il comportamento sotto esame.

#### Consegne successive

Verifica T3 del 26 novembre 2026: con `--allow-missing-engines` solo una dipendenza opzionale implicita assente può produrre exit 5. Engine errato, inutilizzabile, pin di versione o commit diverso e dati non conformi restano bloccanti (exit 8). La CLI in formato tabella riporta il motivo canonico per engine; la TUI distingue il blocco dalla copertura parziale.

**Verifica offline del 26 novembre 2026.** CLI, API, Web e Athena sono provate sui sei motivi di blocco già coperti dal worker. Per ciascun motivo, i test di CLI, worker e Athena falliscono anche se il codice intercetta un tentativo di risoluzione con `getaddrinfo`, connessione con `connect` o `connect_ex`, o invio con `sendto` su socket IPv4/IPv6. Tutte le 18 combinazioni hanno restituito il rifiuto previsto senza attivare questi controlli. La prova T4 segue un job simulato dal registro persistente alla verifica API, al digest di audit e alla provenienza nel report Vulcan. La rotazione usa due coppie Ed25519 temporanee e verifica il rifiuto della firma con la chiave diversa. La prova operativa e la gestione delle chiavi di deployment restano distinte dai risultati offline.

**Verifica TUI di T3.** Per ciascuno dei sei motivi di blocco, `test_preflight_screen_displays_each_blocking_reason` avvia il comando dal modulo TUI e verifica il motivo accanto al nome del motore nel log e il codice 8 nella barra di stato. Il test usa la CLI reale in memoria e simula il confine del sottoprocesso. I due test della conferma degradata verificano che Esc annulli e che Invio trasmetta il flag esplicito. Tutti gli otto casi sono passati.

**Verifica job degradato di T3 (26 novembre 2026).** Il worker ora distingue il rifiuto dal degrado: un verdetto con engine opzionale tollerato assente (`exit 5`, `blocking` vuoto) non fa fallire il job ma lascia proseguire la scansione e ne declassa l'esito. `test_live_job_degraded_optional_engine_proceeds_partial_and_audits_motivation` inietta un verdetto degradato, esegue l'adapter reale e verifica: record di audit `themis.engine-preflight` con `outcome="degraded"`, `exit_code=5`, `blocking_engines` vuoto e l'engine opzionale in `degraded_engines`; job riletto dall'identificativo del record in stato `partial`, con risultato persistito `partial=true`, `schema_version` 1.3.0 e `partial_reason` che nomina l'engine mancante. È il contraltare dei sei rifiuti: motivazione di audit e risultato parziale persistente, mai un successo pulito.

**Rotazione e revoca operativa.** Sospendere i nuovi job e attendere la fine dei tentativi in corso. Conservare in sola lettura le evidenze precedenti e la chiave pubblica con il suo periodo di validità. Generare la nuova coppia nel gestore di segreti e sostituire il signer dei worker e le chiavi pubbliche fidate di API e Web. Riavviare i processi, verificare un nuovo tentativo e il rifiuto con la chiave precedente prima di riaprire la coda. In caso di compromissione, ritirare subito il vecchio signer, registrare il momento della revoca e mettere in quarantena le evidenze di data incerta. Per le verifiche storiche usare la chiave pubblica archiviata e una data attestata indipendentemente: la sola firma non dimostra quando fu prodotta.

| Quando partire | Lavoro raggruppabile | Evidenza da riutilizzare |
|---|---|---|
| Dopo T3 | T5 prepara l’immagine verificata. Dopo T5, T6 e T7 possono procedere in parallelo, rispettando T1 per T7. | Fissare il digest dell’immagine. Collegare a quel digest la diagnostica rigorosa, le misure di risorse e i controlli di provenienza. Ogni criterio conserva il proprio esito. |
| Chiuse le P0 precedenti e disponibili T2/T4 | T8 consolida i contratti. Da T8 possono partire T9 con il laboratorio QA-3 e T12 per le fondamenta AI. | Riutilizzare catalogo e casi versionati per verificare correlazioni, spiegazioni e distinzione fra ipotesi e fatti. |
| Disponibili API-3, ARCH-4 e T3–T6 | T10 raggruppa i percorsi Web con le verifiche browser e accessibilità di QA-2. WEB-8 richiede anche T9. | Un percorso end-to-end può documentare più criteri se conserva separatamente esito funzionale, audit e riscontro di accessibilità. |
| Disponibili T9, T12 e prerequisiti di laboratorio | T13 integra i componenti. Dopo il consolidamento di T8–T9, T11 rivaluta separatamente le tre evoluzioni differite. | Per T11 registrare, per ciascuna voce, requisito osservato e decisione di avvio o rinvio. |

Per pianificare le voci in corso, partire da quelle che sbloccano la prossima consegna. Accanto a ciascun criterio aperto registrare cosa manca (codice, prova, documentazione o accesso esterno), il riferimento alla prova riutilizzabile e la dipendenza che determina la data. Stimare separatamente giornate di lavoro e attesa esterna. Aggiornare checkbox e riepilogo quando la Definition of Done della voce è soddisfatta su `main`.

La [triage di chiusura per criterio](piano-chiusura-triage.md) classifica le voci aperte in tre bucket — codice e test già sufficienti (chiusura a costo basso), sviluppo offline, o bloccate su laboratorio/infra esterna — e fissa la convenzione per le voci lab: implementare la fetta offline fino a «verificato in CI», lasciare la voce `[~]` con il blocker annotato e non riaprirla come codice da scrivere.

### Avanzamento per ciclo

Conteggio dei task padre dalle checkbox correnti, aggiornato il 29 novembre 2026.

| Ciclo | Completati | In corso | Da fare | Totale |
|---|---:|---:|---:|---:|
| Ciclo A — Integrità, sicurezza e governance degli engine | 11 | 4 | 2 | 17 |
| Ciclo B — Architettura, Execution Engine e persistenza | 9 | 6 | 0 | 15 |
| Ciclo C — Capacità Red, Blue e Purple Team | 2 | 6 | 0 | 8 |
| Ciclo D — Correlazione, spiegabilità e validazione continua | 3 | 4 | 0 | 7 |
| Ciclo E — Web UI ed esperienza operativa | 4 | 4 | 0 | 8 |
| Ciclo F — Deployment, demo e documentazione | 7 | 1 | 2 | 10 |
| Ciclo G — Quality Assurance e validazione in laboratorio | 2 | 2 | 0 | 4 |
| Ciclo H — Orchestrazione AI-native multi-agente | 1 | 2 | 5 | 8 |
| Ciclo I — Evoluzioni differite | 0 | 0 | 2 | 2 |
| Ciclo J — Integrazione dell'arsenale OSINT e Red Team | 0 | 0 | 20 | 20 |
| **Totale** | 39 | 29 | 31 | 99 |

---

### Identità di ecosistema — anteprima statica (2026-12-12)

Ciclo F (deployment, demo e documentazione) PARZIALE: la palette dell'anteprima statica (`scripts/build_preview.py`, `_STYLE`) è stata allineata ai token dello Studio Design System canonico, condiviso con gli altri repository dell'ecosistema, così che l'anteprima di Olympus legga come parte della stessa suite senza somigliare a un artefatto generico. Modifiche di sola presentazione, nessun cambio di contenuto, logica o dati:

- Rail dell'header `#285784` → ciano accent `#22d3ee`; link in chiaro `#1d4ed8` → primario `#0e7490`.
- Tema scuro: canvas `#0b0f19` → `#020617`; testo `#e5e7eb` → `#f1f5f9`; superfici/bordi tabella `#1f2937`/`#374151` → `#1e293b`; link `#93c5fd` → `#22d3ee`.
- I riempimenti dei grafici di severità (`.sev-*`) restano invariati per leggibilità del dato.

Pagine rigenerate con `PYTHONPATH=src python3 scripts/build_preview.py` (14 pagine) e `python3 scripts/build_docs_site.py` (87 pagine). Quest'ultimo era in deriva su `main`: la pagina `public/docs/DESIGN_SYSTEM.html` mancava e `COMPETENZE.html`/`index.html` erano obsolete (difetto preesistente, non introdotto da questa modifica). Verifiche: `tests/unit/test_themis_preview_cli.py` 8/8, `tests/unit/test_docs_site.py` 9/9 (sito ora in sincrono), screenshot Chromium chiaro/scuro di `public/index.html` confermano la palette ecosistema. Nessun gestore inline aggiunto; CSP invariata. Residuo: osservazione su deploy reale.
