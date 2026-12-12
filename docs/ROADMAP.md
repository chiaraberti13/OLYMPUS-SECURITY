<!-- lang: it -->

# 🏛️ OLYMPUS-SECURITY — Roadmap

> Checklist canonica operativa per la piattaforma Red/Blue/Purple Team. Requisiti, criteri di accettazione, evidenze, decisioni e storico completi sono conservati nel [riferimento tecnico](ROADMAP-REFERENCE.md). Non costituisce una seconda roadmap operativa.

## Assessment del 28 novembre 2026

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
| PERF-1 | TODO · P2 | Ridurre il costo di lettura e scrittura dello storico difensivo, 2–4 giorni, con DB e QA-4 | Misurare append concorrente delle transizioni e serie Vulcan su volumi crescenti. Verificare compatibilità con database precedenti e parità di output prima di adottare contatore transazionale o lettura incrementale. |

Le tre voci di assessment sono tracciate sopra, fuori dal conteggio storico dei
cicli. `FUT-1` resta nello storico tecnico come voce assorbita dal ciclo H.
La validazione finale comprende installazione pulita, test applicabili, revisione
IT/EN, accessibilità browser, audit delle dipendenze, deploy e rollback.

## Regole di utilizzo

- `[x]` completato; `[ ]` aperto; **In corso** indica lo stato originale `[~]`, ora rappresentato con checkbox Markdown standard.
- Gli ID originali sono immutati. I suffissi `-check-N` identificano esclusivamente verifiche già presenti ma prive di ID; non introducono nuovi requisiti.
- Prima di lavorare su un task, leggere il relativo link tecnico, i prerequisiti e i criteri di accettazione; le note storiche non costituiscono una nuova verifica.
- Se un task padre ha sotto-task, chiuderlo soltanto dopo tutte le verifiche applicabili e la Definition of Done. Non contare due volte padre e figli.
- Se un task è bloccato, documentare causa, evidenza e condizione di sblocco; non spuntarlo. Non avviare P2–P4 con P0 precedente ancora aperta.
- Dopo ogni intervento aggiornare la checkbox, rimuovere **In corso** se concluso, registrare evidenza/SHA nel riferimento tecnico come nuova nota datata e aggiornare il riepilogo. Non riscrivere le evidenze storiche.
- Le checkbox sono compatibili con GitHub; la modifica persistente richiede un commit. Il riepilogo non è un calcolo automatico di Markdown.

## Visione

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

## Definition of Done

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

## Governance e limiti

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

## Fondamenta già disponibili

Consultare lo [stato verificato dei componenti](ROADMAP-REFERENCE.md#2-stato-verificato-dei-componenti) e le relative istantanee: non sono task aggiuntivi.

## Ordine di implementazione

Le tappe originali T1–T13 e i criteri di chiusura restano vincolanti nei limiti delle dipendenze documentate. Consultare [priorità e dipendenze](ROADMAP-REFERENCE.md#priorità-di-implementazione-e-dipendenze).

| Ordine | Tappa | Riferimento tecnico |
|---|---|---|
| T1 (P0) | Gate del repository: `SEC-4.1–4.4` | [Prerequisiti e accettazione](ROADMAP-REFERENCE.md#218-sequenza-proposta-di-implementazione) |
| T2 (P0) | Stati e output: `TOOLS-4.4` (prima nmap, nuclei, httpx) | [Prerequisiti e accettazione](ROADMAP-REFERENCE.md#218-sequenza-proposta-di-implementazione) |
| T3 (P0) | Preflight: `TOOLS-4.1` | [Prerequisiti e accettazione](ROADMAP-REFERENCE.md#218-sequenza-proposta-di-implementazione) |
| T4 (P0) | Evidenze condivise: `TOOLS-4.5` | [Prerequisiti e accettazione](ROADMAP-REFERENCE.md#218-sequenza-proposta-di-implementazione) |
| T5 (P1) | Doctor rigoroso e immagine: `TOOLS-4.2` | [Prerequisiti e accettazione](ROADMAP-REFERENCE.md#218-sequenza-proposta-di-implementazione) |
| T6 (P1) | Risorse: `TOOLS-4.3` | [Prerequisiti e accettazione](ROADMAP-REFERENCE.md#218-sequenza-proposta-di-implementazione) |
| T7 (P1) | Supply chain: `TOOLS-4.6`, `TOOLS-5`, `CICD-1/2/3` | [Prerequisiti e accettazione](ROADMAP-REFERENCE.md#218-sequenza-proposta-di-implementazione) |
| T8 (P2) | Contratti di conoscenza: `EXPL-1`, `CORR-1` | [Prerequisiti e accettazione](ROADMAP-REFERENCE.md#218-sequenza-proposta-di-implementazione) |
| T9 (P2) | Motori e verifica continua: `CORR-2`, `EXPL-2`, `VAL-1/2/3`, `PURPLE-1/2` | [Prerequisiti e accettazione](ROADMAP-REFERENCE.md#218-sequenza-proposta-di-implementazione) |
| T10 (P3) | Esperienza d'uso: `WEB-5/6/7/8` | [Prerequisiti e accettazione](ROADMAP-REFERENCE.md#218-sequenza-proposta-di-implementazione) |
| T11 (P4) | Rivalutazione `FUT-2/3` | [Prerequisiti e accettazione](ROADMAP-REFERENCE.md#218-sequenza-proposta-di-implementazione) |
| T12 (P2) | Fondamenta AI (21.9): `AI-0` (ADR+licenze), `AI-2` (router), `AI-3` (fact graph), `AI-7` (eval) | [Prerequisiti e accettazione](ROADMAP-REFERENCE.md#218-sequenza-proposta-di-implementazione) |
| T13 (P2/P3) | Orchestrazione e agenti (21.9): `AI-1`, `AI-4`, `AI-5`, `AI-6` | [Prerequisiti e accettazione](ROADMAP-REFERENCE.md#218-sequenza-proposta-di-implementazione) |

> T1/T2 indipendenti; T7 dopo T1/T5. Per T3/T4 rispettare i prerequisiti di `API-3`; T5/T6 vanno coordinati secondo i criteri tecnici. Le dipendenze prevalgono sulla numerazione dei cicli.

---

## Piano di chiusura per dipendenze

Analisi del 26 novembre 2026. Il riepilogo conta **80 task padre**, di cui **29 completati, 39 in corso e 12 da iniziare**. Le 51 voci aperte hanno dimensioni diverse. Per stimare il calendario servono il lavoro residuo per criterio, la disponibilità del laboratorio e i tempi osservati sui primi collaudi.

### Prima consegna: T3, con T4 in parallelo

| Tappa | Evidenza già disponibile | Lavoro residuo e criterio di chiusura |
|---|---|---|
| T3 · Preflight | Il worker registra sei motivi di rifiuto. Il [collaudo nel container](https://github.com/chiaraberti13/OLYMPUS-SECURITY/actions/runs/45702883200) conferma codice 8 e stato `missing` senza nmap. | Per i sei rifiuti il test rilegge il job tramite l’identificativo del record di audit e verifica stato `failed`, risultato assente e codice 8. Il preflight diagnostico distingue l’opzionale assente accettato (5). Il job degradato è ora dimostrato: motivazione di audit `degraded` (codice 5) e risultato parziale persistente. |
| T4 · Evidenze | Produttore e verificatore condivisi, firma Ed25519 e tentativi immutabili sono integrati con la [PR #279](https://github.com/chiaraberti13/OLYMPUS-SECURITY/pull/279). | Durante la CI di T3, seguire un job da API o Web fino al report Vulcan. Conservare il collegamento verificabile fra job, audit, manifesto firmato e report. Documentare e provare rotazione e revoca delle chiavi, compresa la verifica delle evidenze storiche. |

Per ogni cella della matrice T3 registrare il test o il run esistente, il risultato atteso e quello osservato. Per esempio, il test del worker copre il rifiuto del job accodato dalla Web; serve una verifica distinta per ciò che la pagina mostra all’operatore. Ripetere una prova quando cambia il comportamento sotto esame.

### Consegne successive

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

## Ciclo A — Integrità, sicurezza e governance degli engine

**Obiettivo:** Garantire autorizzazione, integrità degli esiti, supply chain e maturità verificabile.

**Priorità di riferimento:** P0/P1.


### Sicurezza e affidabilità del prodotto

- [x] **SEC-1** — Scope/authorization gate, execution policy (tetti non alzabili), sandbox processi, redaction, audit firmato · [Dettagli](ROADMAP-REFERENCE.md#13-sicurezza-e-affidabilità-del-prodotto)
- [x] **SEC-2** — Manifest d'ingaggio firmati (Ed25519), gate di rischio, input non fidato trattato come ostile (anti terminal-injection, escaping export) · [Dettagli](ROADMAP-REFERENCE.md#13-sicurezza-e-affidabilità-del-prodotto)
- [ ] **SEC-3** — Egress scanner/DNS vincolato allo scope a livello kernel/container — richiede validazione lab — **In corso** · [Dettagli](ROADMAP-REFERENCE.md#13-sicurezza-e-affidabilità-del-prodotto)
- [x] **SEC-4** — Release signing, protezione di main e gate di pubblicazione · [Dettagli](ROADMAP-REFERENCE.md#13-sicurezza-e-affidabilità-del-prodotto)
  - [x] **SEC-4.1** — (P0) Ruleset e protezione del branch `main` · [Dettagli](ROADMAP-REFERENCE.md#13-sicurezza-e-affidabilità-del-prodotto)
  - [x] **SEC-4.2** — (P0) Check obbligatori vincolati allo SHA corretto · [Dettagli](ROADMAP-REFERENCE.md#13-sicurezza-e-affidabilità-del-prodotto)
  - [x] **SEC-4.3** — (P0) Verifica post-merge, registro SHA e rollback · [Dettagli](ROADMAP-REFERENCE.md#13-sicurezza-e-affidabilità-del-prodotto)
  - [x] **SEC-4.4** — (P0) Gate di pubblicazione per immagini validate · [Dettagli](ROADMAP-REFERENCE.md#13-sicurezza-e-affidabilità-del-prodotto)
  - [x] **SEC-4.5** — (P2) Release signing, SLSA/Cosign, provenance degli artefatti (contenuto originale di `SEC-4`). Dipende da `SEC-4.1–4.4` e `CICD-3` · [Dettagli](ROADMAP-REFERENCE.md#13-sicurezza-e-affidabilità-del-prodotto)
- [x] **SEC-5** — SAST CodeQL in CI; dependency-audit + secret-scan · [Dettagli](ROADMAP-REFERENCE.md#13-sicurezza-e-affidabilità-del-prodotto)

### Inventario dei tool e capacità

- [x] **TOOLS-1** — Catalogo capability allineato e verificabile · [Dettagli](ROADMAP-REFERENCE.md#6-inventario-dei-tool-e-capacità)
- [ ] **TOOLS-2** — Colmare le capability missing/simulated con strumenti reali — **In corso** · [Dettagli](ROADMAP-REFERENCE.md#6-inventario-dei-tool-e-capacità)
- [ ] **TOOLS-3** — Promuovere adapter a *live-tested* in lab autorizzato (con evidenze committate) · [Dettagli](ROADMAP-REFERENCE.md#6-inventario-dei-tool-e-capacità)
- [ ] **TOOLS-4** — Governance supply-chain degli engine esterni — **In corso** · [Dettagli](ROADMAP-REFERENCE.md#6-inventario-dei-tool-e-capacità)
  - [x] **TOOLS-4.1** — (P0) Preflight fail-closed condiviso (CLI, API, Web, worker, step Athena) · [Dettagli](ROADMAP-REFERENCE.md#6-inventario-dei-tool-e-capacità)
  - [ ] **TOOLS-4.2** — (P1) Diagnostica rigorosa: `olympus engines doctor --strict` — **In corso** · [Dettagli](ROADMAP-REFERENCE.md#6-inventario-dei-tool-e-capacità)
  - [ ] **TOOLS-4.3** — (P1) Risorse, timeout e profili per engine — **In corso** · [Dettagli](ROADMAP-REFERENCE.md#6-inventario-dei-tool-e-capacità)
  - [x] **TOOLS-4.4** — (P0) Gestione rigorosa degli output e stati canonici · [Dettagli](ROADMAP-REFERENCE.md#6-inventario-dei-tool-e-capacità)
  - [x] **TOOLS-4.5** — (P0) Evidenze firmate e coerenza tra percorsi di esecuzione · [Dettagli](ROADMAP-REFERENCE.md#6-inventario-dei-tool-e-capacità)
  - [ ] **TOOLS-4.6** — (P1) Supply chain e distribuzione — **In corso** · [Dettagli](ROADMAP-REFERENCE.md#6-inventario-dei-tool-e-capacità)
- [ ] **TOOLS-5** — Debito tecnico immagine scanner ed engine · [Dettagli](ROADMAP-REFERENCE.md#6-inventario-dei-tool-e-capacità)

### Piano di integrazione dei tool

- [x] **INT-1** — Contract test degli adapter, fuzzing e fail-closed · [Dettagli](ROADMAP-REFERENCE.md#7-piano-di-integrazione-dei-tool)
- [x] **INT-2** — Template SDK plugin stabile e documentato per adapter esterni (entry-point discovery) · [Dettagli](ROADMAP-REFERENCE.md#7-piano-di-integrazione-dei-tool)
- [x] **INT-3** — Ogni tool espone un contratto input/output tipizzato riusabile da CLI, API e Web · [Dettagli](ROADMAP-REFERENCE.md#7-piano-di-integrazione-dei-tool)

### Packaging, deployment e CI/CD

- [x] **CICD-1** — CI, quality gate, CodeQL e build/smoke scanner · [Dettagli](ROADMAP-REFERENCE.md#16-packaging-deployment-e-cicd)
- [x] **CICD-2** — `docker/Dockerfile` + immagine scanner; wheel/sdist; SBOM CycloneDX · [Dettagli](ROADMAP-REFERENCE.md#16-packaging-deployment-e-cicd)
- [ ] **CICD-3** — Release firmata e pubblicazione PyPI via Trusted Publishing — **In corso** · [Dettagli](ROADMAP-REFERENCE.md#16-packaging-deployment-e-cicd)
- [x] **CICD-4** — Backend containerizzato documentato con [procedura Compose](themis-runtime.md#avvio-riproducibile-con-compose), migrazione ripetuta in CI e smoke container nativo · [Dettagli](ROADMAP-REFERENCE.md#16-packaging-deployment-e-cicd)

**Completato quando:** I gate, gli stati e le evidenze sono coerenti e verificati secondo i criteri SEC, TOOLS, INT e CICD.


---

## Ciclo B — Architettura, Execution Engine e persistenza

**Obiettivo:** Consolidare il nucleo condiviso, i contratti e l’esecuzione persistente.

**Priorità di riferimento:** P0/P1.


### Architettura di riferimento

- [x] **ARCH-1** — Core di dominio I/O-free con contratti versionati · [Dettagli](ROADMAP-REFERENCE.md#3-architettura-di-riferimento)
- [ ] **ARCH-2** — Confini `domain → application → ports → adapters` formalizzati per tutti i moduli — **In corso** · [Dettagli](ROADMAP-REFERENCE.md#3-architettura-di-riferimento)
- [x] **ARCH-3** — Execution Engine esplicito e documentato (job, worker, code, cancellazione) come servizio separabile · [Dettagli](ROADMAP-REFERENCE.md#3-architettura-di-riferimento)
- [ ] **ARCH-4** — Contratto UI/API stabile e versionato per tutti i tool — **In corso** · [Dettagli](ROADMAP-REFERENCE.md#3-architettura-di-riferimento)

### Strategia di evoluzione tecnologica

- [x] **TECH-1** — Backend Python 3.11+ (Pydantic v2, Typer, FastAPI, Textual) confermato: adeguato e maturo · [Dettagli](ROADMAP-REFERENCE.md#4-strategia-di-evoluzione-tecnologica)
- [x] **TECH-2** — Frontend Web: valutare e selezionare uno stack moderno (SSR/SPA) integrato realmente all'API; decisione del team su basi tecniche (oggi la Web UI è Jinja2+SSE, adeguata ma limitata) · [Dettagli](ROADMAP-REFERENCE.md#4-strategia-di-evoluzione-tecnologica)
- [ ] **TECH-3** — Persistenza: SQLite come default locale; astrazione verso Postgres per deployment multiutente/concorrente — **In corso** · [Dettagli](ROADMAP-REFERENCE.md#4-strategia-di-evoluzione-tecnologica)
- [x] **TECH-4** — Valutazione coda e worker fuori Vercel · [Dettagli](ROADMAP-REFERENCE.md#4-strategia-di-evoluzione-tecnologica)

### Backend, API e orchestrazione

- [x] **API-1** — API FastAPI tipizzata (auth per-scope, accountability, `/jobs`, `/capabilities`, health/ready/metrics) · [Dettagli](ROADMAP-REFERENCE.md#9-backend-api-e-orchestrazione)
- [x] **API-2** — Estendere l'API a tutti i tool con contratti versionati (non solo Themis) · [Dettagli](ROADMAP-REFERENCE.md#9-backend-api-e-orchestrazione)
- [ ] **API-3** — Execution Engine: worker, retry, backpressure, checkpoint e cancellazione — **In corso** · [Dettagli](ROADMAP-REFERENCE.md#9-backend-api-e-orchestrazione)
- [ ] **API-4** — CORS/origin policy verso il dominio Web di deploy; autenticazione multiutente — **In corso** · [Dettagli](ROADMAP-REFERENCE.md#9-backend-api-e-orchestrazione)

### Database, persistenza ed evidenze

- [x] **DATA-1** — SQLite transazionale per job/engagement/finding/audit; export portabile NDJSON/SARIF; backup/restore coordinato · [Dettagli](ROADMAP-REFERENCE.md#12-database-persistenza-ed-evidenze)
- [ ] **DATA-2** — Astrazione repository/persistenza con Postgres opzionale per multiutente/concorrenza — **In corso** · [Dettagli](ROADMAP-REFERENCE.md#12-database-persistenza-ed-evidenze)
- [x] **DATA-3** — Retention/privacy di sistema e storicizzazione evidenze con catena di custodia verificabile · [Dettagli](ROADMAP-REFERENCE.md#12-database-persistenza-ed-evidenze)

**Completato quando:** I contratti e i percorsi di esecuzione soddisfano i criteri ARCH, TECH, API e DATA.


---

## Ciclo C — Capacità Red, Blue e Purple Team

**Obiettivo:** Consolidare i moduli e le integrazioni operative senza confondere fixture e laboratorio.

**Priorità di riferimento:** P1/P2.


### Piano moduli Red / Blue / Purple

- [ ] **RED-1** — Recon attiva ProjectDiscovery/OSINT: adapter `subfinder`, `dnsx`, `naabu`, `amass`, `theHarvester` — **In corso** · [Dettagli](ROADMAP-REFERENCE.md#5-piano-moduli-red--blue--purple)
- [ ] **RED-2** — Adapter web residui e validazione live — **In corso** · [Dettagli](ROADMAP-REFERENCE.md#5-piano-moduli-red--blue--purple)
- [ ] **RED-3** — Password auditor Nemesis e validazione residua — **In corso** · [Dettagli](ROADMAP-REFERENCE.md#5-piano-moduli-red--blue--purple)
- [x] **BLUE-1** — Apollo ingest Sysmon/Windows Event · [Dettagli](ROADMAP-REFERENCE.md#5-piano-moduli-red--blue--purple)
- [ ] **BLUE-2** — Connettori SIEM/EDR (Splunk HEC, Elastic, Sentinel) via porte iniettate, test offline — **In corso** · [Dettagli](ROADMAP-REFERENCE.md#5-piano-moduli-red--blue--purple)
  - [x] **BLUE-2-check-1** — Splunk HEC: prova live locale · [Dettagli](ROADMAP-REFERENCE.md#5-piano-moduli-red--blue--purple)
  - [x] **BLUE-2-check-2** — Microsoft Sentinel: test HTTPS locale · [Dettagli](ROADMAP-REFERENCE.md#5-piano-moduli-red--blue--purple)
  - [ ] **BLUE-2-check-3** — Microsoft Sentinel: ingest Azure e rilettura live · [Dettagli](ROADMAP-REFERENCE.md#5-piano-moduli-red--blue--purple)
- [ ] **BLUE-3** — CTI live in Metis (TAXII 2.1, MISP, OpenCTI) — **In corso** · [Dettagli](ROADMAP-REFERENCE.md#5-piano-moduli-red--blue--purple)
- [ ] **PURPLE-1** — Workflow Purple autorizzato: simulazione, detection e report gap — **In corso** · [Dettagli](ROADMAP-REFERENCE.md#5-piano-moduli-red--blue--purple)
- [x] **PURPLE-2** — Profilo di laboratorio ripetibile `labs/mars` · [Dettagli](ROADMAP-REFERENCE.md#5-piano-moduli-red--blue--purple)

**Completato quando:** I moduli raggiungono i livelli di verifica richiesti dalle rispettive voci.


---

## Ciclo D — Correlazione, spiegabilità e validazione continua

**Obiettivo:** Integrare conoscenza, evidenze e verifica continua sui contratti esistenti.

**Priorità di riferimento:** P2.


### Correlazione unificata (`CORR`)

- [x] **CORR-1** — Modello di correlazione sui contratti condivisi · [Dettagli](ROADMAP-REFERENCE.md#213-correlazione-unificata-corr)
- [x] **CORR-2** — Motore di correlazione e superfici · [Dettagli](ROADMAP-REFERENCE.md#213-correlazione-unificata-corr)

### Spiegabilità e provenienza dei risultati (`EXPL`)

- [ ] **EXPL-1** — Contratto dati condiviso per spiegabilità dei finding — **In corso** · [Dettagli](ROADMAP-REFERENCE.md#215-spiegabilità-e-provenienza-dei-risultati-expl)
- [x] **EXPL-2** — Spiegabilità su backend, CLI, API, Web e reporting · [Dettagli](ROADMAP-REFERENCE.md#215-spiegabilità-e-provenienza-dei-risultati-expl)

### Validazione continua della sicurezza (`VAL`)

- [ ] **VAL-1** — Confronto assessment, asset diff e monitoraggio ricorrente — **In corso** · [Dettagli](ROADMAP-REFERENCE.md#214-validazione-continua-della-sicurezza-val)
- [ ] **VAL-2** — Validazione remediation e retest autorizzato — **In corso** · [Dettagli](ROADMAP-REFERENCE.md#214-validazione-continua-della-sicurezza-val)
- [ ] **VAL-3** — Copertura difensiva, gap e metriche di efficacia — **In corso** · [Dettagli](ROADMAP-REFERENCE.md#214-validazione-continua-della-sicurezza-val)

**Completato quando:** I criteri CORR, EXPL e VAL sono soddisfatti senza promuovere ipotesi a fatti.


---

## Ciclo E — Web UI ed esperienza operativa

**Obiettivo:** Fornire flussi Web completi sul medesimo backend e con i medesimi controlli.

**Priorità di riferimento:** P1/P3.


### Web UI completa (obiettivo portante)

- [x] **WEB-1** — Web control plane nativo sopra l'API tipizzata (submit job, SSE, cancel), con security headers/CSP/CSRF/sessioni · [Dettagli](ROADMAP-REFERENCE.md#8-web-ui-completa-obiettivo-portante)
- [x] **WEB-2** — Pagine operative dei tool esistenti (Themis scan, findings, diff, trend, report, engagement) · [Dettagli](ROADMAP-REFERENCE.md#8-web-ui-completa-obiettivo-portante)
- [x] **WEB-3** — Copertura Web di tutti i tool dell'ecosistema (Argus, Apollo, Metis, Minerva, Athena, Artemis…) con pagine dedicate operative · [Dettagli](ROADMAP-REFERENCE.md#8-web-ui-completa-obiettivo-portante)
- [x] **WEB-4** — Dashboard principale (`/`): stato sistema (versione piattaforma, versione mappa ATT&CK, stato per-sottosistema configurato/non configurato), job attivi e istogramma stati, avanzamento assessment, findings · [Dettagli](ROADMAP-REFERENCE.md#8-web-ui-completa-obiettivo-portante)
- [ ] **WEB-5** — Wizard New Assessment end-to-end (modalità guidata) — **In corso** · [Dettagli](ROADMAP-REFERENCE.md#8-web-ui-completa-obiettivo-portante)
- [ ] **WEB-6** — Configurazione guidata, feedback e gestione uniforme degli errori — **In corso** · [Dettagli](ROADMAP-REFERENCE.md#8-web-ui-completa-obiettivo-portante)
- [ ] **WEB-7** — Modalità avanzata sullo stesso backend e controlli — **In corso** · [Dettagli](ROADMAP-REFERENCE.md#8-web-ui-completa-obiettivo-portante)
- [ ] **WEB-8** — Esperienza coerente, correlazioni e spiegabilità — **In corso** · [Dettagli](ROADMAP-REFERENCE.md#8-web-ui-completa-obiettivo-portante)

**Completato quando:** Le superfici Web soddisfano i criteri di parità, sicurezza e operatività delle voci WEB.


---

## Ciclo F — Deployment, demo e documentazione

**Obiettivo:** Rendere distribuzione, demo e documentazione coerenti con l’operatività reale.

**Priorità di riferimento:** P1/P2.


### Strategia Vercel e infrastrutture alternative

- [x] **DEPLOY-1** — UI/anteprima statica pubblicabile su Vercel (`public/`, `vercel.json`) · [Dettagli](ROADMAP-REFERENCE.md#10-strategia-vercel-e-infrastrutture-alternative)
- [ ] **DEPLOY-2** — Architettura split: frontend su Vercel ↔ Execution backend su host container (Render/Railway/Fly.io/Cloud Run/VPS; `docker/Dockerfile` presente), un'unica Web UI per l'utente · [Dettagli](ROADMAP-REFERENCE.md#10-strategia-vercel-e-infrastrutture-alternative)
- [ ] **DEPLOY-3** — Funzioni serverless solo come proxy/BFF verso il backend (nessuno scanner su Vercel) — **In corso** · [Dettagli](ROADMAP-REFERENCE.md#10-strategia-vercel-e-infrastrutture-alternative)
- [x] **DEPLOY-4** — Documentati segreti, endpoint backend, persistenza e sicurezza delle comunicazioni nel [runbook Themis](themis-runtime.md#inventario-operativo-del-deployment) · [Dettagli](ROADMAP-REFERENCE.md#10-strategia-vercel-e-infrastrutture-alternative)

### Demo professionale su Vercel

- [x] **DEMO-1** — Demo statica/fixture navigabile (panoramica, catalogo tool, pagine, report d'esempio nel formato reale) con banner «DEMO — nessuna esecuzione, dati sintetici» · [Dettagli](ROADMAP-REFERENCE.md#11-demo-professionale-su-vercel)
- [x] **DEMO-2** — Ampliare la demo: dashboard, identità visiva completa, flussi rappresentativi, grafici/visualizzazioni, esempi realistici etichettati · [Dettagli](ROADMAP-REFERENCE.md#11-demo-professionale-su-vercel)
- [ ] **DEMO-3** — Quando possibile, integrare funzioni realmente eseguibili via backend dedicato (split), senza confondere live e demo · [Dettagli](ROADMAP-REFERENCE.md#11-demo-professionale-su-vercel)

### Documentazione e localizzazione

- [x] **DOCS-1** — README IT/EN, docs per modulo, CLI reference generata, disclaimer d'uso · [Dettagli](ROADMAP-REFERENCE.md#15-documentazione-e-localizzazione)
- [x] **DOCS-2** — Guide Web UI per ogni tool; documentazione API completa; guida deploy split + Vercel · [Dettagli](ROADMAP-REFERENCE.md#15-documentazione-e-localizzazione)
- [x] **DOCS-3** — Sito doc statico bilingue (Pages/Vercel) dalla stessa fonte `docs/` · [Dettagli](ROADMAP-REFERENCE.md#15-documentazione-e-localizzazione)

**Completato quando:** I criteri DEPLOY, DEMO e DOCS sono soddisfatti, con separazione esplicita tra demo e live.


---

## Ciclo G — Quality Assurance e validazione in laboratorio

**Obiettivo:** Mantenere verifiche riproducibili, regressione, accessibilità e qualità.

**Priorità di riferimento:** P0–P3, trasversale.


### Quality Assurance e test

- [x] **QA-1** — Suite unit, contract e integration verdi su Ubuntu con Python 3.11–3.14 · [Dettagli](ROADMAP-REFERENCE.md#14-quality-assurance-e-test)
- [ ] **QA-2** — Test end-to-end Web (browser reali), accessibilità WCAG, responsive — **In corso** · [Dettagli](ROADMAP-REFERENCE.md#14-quality-assurance-e-test)
  - [x] **QA-2-check-1** — Quattro test Chromium verificano gli stati degli archivi e la navigazione da tastiera su mobile e desktop · [Dettagli](ROADMAP-REFERENCE.md#14-quality-assurance-e-test)
  - [x] **QA-2-check-2** — La matrice Chromium verifica le 23 pagine HTML GET statiche, le tre pagine di dettaglio e due risposte 404 · [Dettagli](ROADMAP-REFERENCE.md#14-quality-assurance-e-test)
  - [x] **QA-2-check-3** — Due percorsi end-to-end verificano il recupero dopo un login rifiutato e il risultato dell’estrazione offline di indicatori in Metis · [Dettagli](ROADMAP-REFERENCE.md#14-quality-assurance-e-test)
  - [x] **QA-2-check-4** — Flussi dopo l'invio dei moduli (19 novembre 2026) · [Dettagli](ROADMAP-REFERENCE.md#14-quality-assurance-e-test)
  - [ ] **QA-2-check-5** — Resta la parità E2E del wizard guidato end-to-end (`WEB-5`, dipende da `API-3`) e la documentazione IT/EN della revisione di accessibilità · [Dettagli](ROADMAP-REFERENCE.md#14-quality-assurance-e-test)
- [ ] **QA-3** — Validazione adapter su output reale in lab autorizzato — **In corso** · [Dettagli](ROADMAP-REFERENCE.md#14-quality-assurance-e-test)
- [x] **QA-4** — Matrice OS/Python e performance/concorrenza sotto carico · [Dettagli](ROADMAP-REFERENCE.md#14-quality-assurance-e-test)
  - [x] **QA-4-check-1** — Contratti portabili superati in tutti gli otto ambienti macOS e Windows con Python 3.11–3.14 · [Dettagli](ROADMAP-REFERENCE.md#14-quality-assurance-e-test)
  - [x] **QA-4-check-2** — Profilo prestazionale standard completato su Ubuntu · [Dettagli](ROADMAP-REFERENCE.md#14-quality-assurance-e-test)
  - [x] **QA-4-check-3** — Avvio concorrente su database vuoto — corretto (2026-11-18) · [Dettagli](ROADMAP-REFERENCE.md#14-quality-assurance-e-test)

**Completato quando:** I gate QA applicabili sono superati e le evidenze richieste sono registrate.


---

## Ciclo H — Orchestrazione AI-native multi-agente

**Obiettivo:** Evolvere lo strato AI opzionale senza sostituire i controlli deterministici.

**Priorità di riferimento:** P1–P3.


### Orchestrazione AI-native multi-agente (`AI`)

- [x] **AI-0** — (P2) Audit architetturale, gap analysis e ADR dedicato · [Dettagli](ROADMAP-REFERENCE.md#219-orchestrazione-ai-native-multi-agente-ai)
- [ ] **AI-1** — (P2) Strato di orchestrazione multi-agente — **In corso** · [Dettagli](ROADMAP-REFERENCE.md#219-orchestrazione-ai-native-multi-agente-ai)
- [ ] **AI-2** — (P1/P2) Model Router multi-provider — **In corso** · [Dettagli](ROADMAP-REFERENCE.md#219-orchestrazione-ai-native-multi-agente-ai)
- [ ] **AI-3** — (P2) Memoria/knowledge condivisa verificabile (Fact Graph): · [Dettagli](ROADMAP-REFERENCE.md#219-orchestrazione-ai-native-multi-agente-ai)
- [ ] **AI-4** — (P2) Agenti specializzati Red/Blue/Purple/CTI/QA + Verifier + Remediation · [Dettagli](ROADMAP-REFERENCE.md#219-orchestrazione-ai-native-multi-agente-ai)
- [ ] **AI-5** — (P2/P3) Self-healing / recovery: · [Dettagli](ROADMAP-REFERENCE.md#219-orchestrazione-ai-native-multi-agente-ai)
- [ ] **AI-6** — (P3) Console AI e osservabilità dei workflow · [Dettagli](ROADMAP-REFERENCE.md#219-orchestrazione-ai-native-multi-agente-ai)
- [ ] **AI-7** — (P1/P2) Benchmark, regression ed eval riproducibile degli agenti: · [Dettagli](ROADMAP-REFERENCE.md#219-orchestrazione-ai-native-multi-agente-ai)

**Completato quando:** Sono rispettati i criteri AI e i prerequisiti deterministici, autorizzativi e di audit.


---

## Ciclo I — Evoluzioni differite

**Obiettivo:** Rivalutare le opportunità future solo sulla base dei prerequisiti e dei requisiti reali.

**Priorità di riferimento:** P4.


### Evoluzioni future

- [ ] **FUT-2** — Ulteriori motori di scansione, solo se necessari ai workflow prioritari: criterio d'ingresso è una capability mancante in `olympus catalog` e la Definition of Done di §18, non il numero di engine · [Dettagli](ROADMAP-REFERENCE.md#20-evoluzioni-future)
- [ ] **FUT-3** — Evoluzione verso microservizi, solo con un requisito misurato di scalabilità, isolamento o manutenzione; il monolite modulare (§3) resta l'architettura di riferimento e `ARCH-3` precede qualunque separazione · [Dettagli](ROADMAP-REFERENCE.md#20-evoluzioni-future)

**Completato quando:** Ogni opportunità è rivalutata e la decisione documentata secondo i criteri FUT.


---


## Ciclo J — Integrazione selettiva dell'arsenale OSINT

**Obiettivo:** Colmare i gap reali — OSINT/CTI/detection **e Red Team offensivo** — individuati
confrontando Olympus con l'inventario pubblico
[`rawfilejson/awesome-osint-arsenal`](https://github.com/rawfilejson/awesome-osint-arsenal)
(v2.1, ~753 tool in 50 sezioni), senza duplicare ciò che Argus/Metis/Apollo/Artemis/Hermes/Themis già
coprono. Olympus è una piattaforma **Red + Blue + Purple**: le capacità offensive sono parte del mandato
(§Governance: «non esistono vincoli autoimposti che vietino nuovi moduli o capacità») e vanno aggiunte, non
scartate, purché gated e tracciabili.

**Priorità di riferimento:** P2/P3.

**Metodo e filtro (gap analysis del 29 novembre 2026).** Il Technical Lead ha coinvolto OSINT/Recon,
Offensive Security / Red Team, Security Architect, Privacy Engineer, Threat Intelligence, Detection
Engineer, GRC e Localization. Ogni voce è disponibile **sia da CLI sia da Web UI** con lo stesso backend e
gli stessi controlli (`ARCH-4`/`WEB-3`); i nomi sono adattati allo schema Olympus (sottocomandi del modulo
mitologico). Le voci OSINT/CTI/difensive sono **passive o offline-first**. Le voci **Red Team** sono attive
e perciò **gated** (vedi disclaimer sotto): gli strumenti esistono in numerosi progetti pubblici
(Metasploit, Sliver, BloodHound, Impacket, Hydra, Aircrack-ng…) e Olympus li integra con il proprio
telaio di autorizzazione, non li reinventa.

**Disclaimer e gating delle capacità offensive (Red Team).** «Strumento destinato a finalità didattiche,
formative e di ricerca nell'ambito della cybersecurity. L'utilizzo è consentito esclusivamente su sistemi
propri o esplicitamente autorizzati, nel rispetto delle normative applicabili.» Ogni capacità attiva del
Ciclo J eredita i gate già operativi per `themis run`: **manifest d'ingaggio firmato (Ed25519) + scope
registrato + `--i-am-authorized` + esecuzione in laboratorio isolato/autorizzato su bersagli propri o
sintetici + evidenza firmata + audit**, ed è **fail-closed senza autorizzazione** (nessun avvio, nessun
traffico). Il disclaimer non sostituisce l'autorizzazione né giustifica funzionalità incomplete.

**Nessuna categoria è esclusa a priori.** Sono strumenti dual-use: ciò che li rende leciti è l'uso
**autorizzato e consensuale**, non la loro assenza. Tutte le capacità dell'arsenale — comprese resilienza
DoS, tracking di ingaggio, OSINT su persone e scoperta di dispositivi esposti — **entrano** in roadmap con
il gating sopra e il disclaimer. **Vincolo di liceità (non un'esclusione):** le capacità che toccano dati
personali o la disponibilità di un servizio richiedono, oltre allo scope tecnico, una **base di liceità
documentata** (consenso dell'interessato o autorità investigativa/contrattuale legittima); i dati biometrici
e di localizzazione sono categoria particolare (GDPR art. 9) e l'uso resta responsabilità dell'operatore
autorizzato. Olympus **registra e fa rispettare** questo requisito (manifest + audit); non lo sostituisce.
Il razionale esteso è nel [riferimento tecnico](ROADMAP-REFERENCE.md#j-osint-arsenal).

### Valutazione delle proposte accettate

| ID | Valore (1–5) | Impatto tecnico (1–5) | Rischio (1–5) | Complessità | Confidenza | Allineamento obiettivi |
|---|---:|---:|---:|---|---|---|
| OSINT-1 Argus `metadata` | 4 | 3 | 2 | M | alta | Esposizione informativa dell'org autorizzata |
| OSINT-2 Argus `archive` | 4 | 3 | 2 | M | alta | Superficie storica passiva |
| OSINT-3 Argus `breach` | 4 | 3 | 3 | M | media | Esposizione credenziali (difensivo) |
| OSINT-4 Argus catalogo account + export grafo | 3 | 3 | 2 | M | alta | Ampiezza recon + interoperabilità |
| OSINT-5 Argus `asn` | 3 | 3 | 2 | S | alta | Dimensionamento superficie autorizzata |
| INTEL-1 Metis/Argus reputazione & feed | 5 | 4 | 2 | L | media | Correlazione CTI, osservato vs ipotesi |
| INTEL-2 Metis `screen` (sanzioni) | 3 | 2 | 3 | M | media | Due-diligence/GRC dell'ingaggio |
| DET-1 Apollo Sigma | 5 | 4 | 2 | L | media | Detection in formato standard + ATT&CK |
| DEF-1 Apollo/Minerva honeytoken | 4 | 3 | 3 | M | media | Rilevazione difensiva (non tracking) |
| EXPO-1 Hermes esposizione pubblica | 4 | 3 | 3 | L | media | Scoperta leak pubblici dell'org |
| ART-1 Artemis `snapshot` | 3 | 3 | 2 | M | alta | Triage visivo del perimetro web |
| REDK-1 Athena adversary emulation / C2 | 5 | 4 | 4 | XL | media | Validazione Red↔Blue in lab (Purple) |
| REDK-2 Helios AD attack-path | 4 | 4 | 4 | L | media | Mappa percorsi d'attacco autorizzati |
| REDK-3 Nemesis online credential testing | 4 | 3 | 4 | M | media | Password auditing attivo autorizzato |
| REDK-4 Themis engine offensivi web | 4 | 3 | 3 | M | alta | Copertura exploitation web governata |
| REDK-5 Helios wireless/mobile offensivo | 3 | 3 | 4 | L | bassa | Perimetro wireless/mobile in lab |
| REDK-6 Helios/Themis resilienza (DoS autorizzato) | 3 | 3 | 5 | L | bassa | Test di disponibilità autorizzato |
| REDK-7 Proteus tracking di ingaggio | 3 | 2 | 4 | M | media | Telemetria social-engineering consentita |
| OSINT-6 Argus OSINT su persone / people-search | 4 | 3 | 5 | L | bassa | Investigazione con base di liceità |
| OSINT-7 Argus dispositivi/telecamere esposti | 3 | 3 | 4 | M | media | Attack-surface in scope autorizzato |

### Attività

- [ ] **OSINT-1** — TODO · P2 · dip. `ARCH-4`, scope Argus. **Argus `metadata`**: estrazione passiva di metadati EXIF/documento (autore, software, GPS, utenze) dai file/URL **in scope** pubblicati dall'organizzazione, per misurarne l'esposizione informativa. *Chiusura:* parser offline deterministico su formati immagine/documento, redazione dei valori sensibili nei log, pagina Web dedicata + comando CLI con output tabella/JSON, gating di scope; test unit+contract su fixture sintetiche e parità CLI/Web. (arsenale §6/§22)
- [ ] **OSINT-2** — TODO · P2 · dip. `ARCH-4`, scope Argus. **Argus `archive`**: scoperta passiva degli URL storici di un dominio in scope dal Wayback Machine/CDX (nessun crawl attivo del bersaglio). *Chiusura:* client CDX con porta iniettabile, deduplicazione/normalizzazione, exit code canonici, CLI+Web, gating di scope; test offline con risposte CDX registrate. (waybackurls/gau, §49)
- [ ] **OSINT-3** — TODO · P2 · dip. enrichment Argus (porta esistente). **Argus `breach`**: valutazione dell'esposizione da data-breach per domini/email in scope (sorgente keyless o key-gated, stile HIBP), complemento dell'esposizione telefonica già presente. *Chiusura:* porta `BreachSource` iniettabile come l'enrichment esistente, mai dump di password, solo conteggi/sorgenti; distinzione osservato vs ipotesi; CLI+Web; test con doppio offline. (§9)
- [ ] **OSINT-4** — TODO · P3 · scope Argus. **Catalogo account esteso + export grafo**: catalogo account `accounts` ampliato in formato dati-driven rivedibile (stile WhatsMyName), mantenendo il modello a config dichiarativa; **export** del grafo di investigazione in formato interscambiabile (GraphML/Maltego CSV). *Chiusura:* registry versionato con validazione, export deterministico scaricabile da Web e da CLI; test di validazione del registry e round-trip dell'export. (§1/§8/§32)
- [ ] **OSINT-5** — TODO · P2 · scope Argus (entità `asn` già presente). **Argus `asn`**: mappatura passiva ASN→prefissi/netblock (RDAP/BGP) per dimensionare la superficie autorizzata. *Chiusura:* risoluzione via porta iniettabile, nessuna scansione attiva, CLI+Web, gating di scope; test offline con risposte registrate. (§4 BGP Toolkit)
- [ ] **INTEL-1** — TODO · P2 · dip. `BLUE-3`, enrichment Argus. **Metis/Argus reputazione & feed CTI**: connettori a sorgenti di reputazione/feed keyless o key-gated (GreyNoise community, AbuseIPDB, abuse.ch/ThreatFox/URLhaus) come arricchimento IP in Argus e feed in Metis, trattando osservato vs ipotesi senza promuovere. *Chiusura:* porte iniettabili con test offline, cache/limiti, provenienza esplicita, CLI+Web; nessuna dipendenza da server reali in CI. (§4/§44/§49)
- [ ] **INTEL-2** — TODO · P3 · scope Metis. **Metis `screen`**: screening di un'organizzazione/dominio in scope contro dataset aperti di sanzioni (OpenSanctions/OFAC) per due-diligence dell'ingaggio. *Chiusura:* dataset offline o API con porta iniettabile, esito con fonte e limiti, CLI+Web; test su dataset sintetico. (§20)
- [ ] **DET-1** — TODO · P2 · dip. `BLUE-1`, scope Apollo. **Apollo Sigma**: ingestione di regole di detection in formato **Sigma** (YAML standard) mappate sulla valutazione SIEM-lite di Apollo, così le detection si scrivono nella lingua franca e la matrice di copertura ATT&CK cresce. *Chiusura:* parser Sigma→modello Apollo con sottoinsieme supportato dichiarato e fail-closed sulle regole non supportate, CLI+Web, nessuna rete; test su corpus Sigma reale + copertura ATT&CK. (§43)
- [ ] **DEF-1** — TODO · P3 · scope Apollo/Minerva. **Honeytoken/canary difensivi**: generazione e tracciamento di honeytoken (web beacon, DNS, documento) per rilevare accessi non autorizzati durante un ingaggio — difensivo, non tracciamento di persone. *Chiusura:* generazione offline, registro dei token e correlazione dell'innesco in Apollo/Minerva, disclaimer d'uso, CLI+Web; test di generazione e di rilevazione dell'innesco simulato. (§26 — la variante difensiva, non gli IP-logger)
- [ ] **EXPO-1** — TODO · P3 · dip. scope Hermes. **Hermes esposizione pubblica**: scoperta dell'esposizione pubblica di segreti/asset di un'organizzazione **autorizzata** (ricerca codice su GitHub pubblico, bucket cloud aperti stile GrayhatWarfare), come valutazione di esposizione gated allo scope. *Chiusura:* porte iniettabili, redazione dei segreti trovati, correlazione con i finding Hermes, CLI+Web; test offline con risposte registrate. (§49 git-hound/GrayhatWarfare)
- [ ] **ART-1** — TODO · P3 · scope Artemis. **Artemis `snapshot`**: cattura screenshot dei servizi web in scope (stile EyeWitness/gowitness) con il Chromium headless preinstallato, per il triage visivo del perimetro. *Chiusura:* cattura headless `--no-sandbox` con timeout/limiti, galleria nella Web UI e output file da CLI, gating di scope; test con server di loopback. (§41/§49)

#### Red Team offensivo (tutte gated: manifest firmato + scope + `--i-am-authorized` + lab isolato + evidenza firmata + audit; fail-closed senza autorizzazione)

- [ ] **REDK-1** — TODO · P2 · dip. `PURPLE-1`, `ARCH-3`, `TOOLS-4.5`, scope Athena. **Adversary emulation & C2**: integrare un framework di emulazione avversaria / command-and-control (stile Caldera/Sliver/Mythic) guidato dal workflow Purple di Athena, in laboratorio autorizzato, per eseguire TTP ATT&CK e **validare la detection** (chiude il quarto anello di `VAL-3`/`PURPLE-1`: attacco→telemetria→regola→esito). *Chiusura:* runner lab-only con manifest firmato e isolamento (come il runner L3 di `TOOLS-4.2`), catalogo TTP mappato ad ATT&CK, evidenza firmata dell'esercizio, CLI+Web; nessun avvio senza autorizzazione; demo riproducibile su `labs/mars`. (§42/§43 CALDERA/Atomic Red Team/Sliver)
- [ ] **REDK-2** — TODO · P3 · dip. `ARCH-4`, scope Helios. **Active Directory attack-path mapping**: enumerazione e analisi dei percorsi d'attacco su una directory **autorizzata** in lab isolato (stile BloodHound/SharpHound, raccolta via Impacket/NetExec), con grafo dei percorsi e priorità di remediation. *Chiusura:* raccolta via porta iniettabile contro AD di laboratorio, grafo dei percorsi riusabile da Argus/Vulcan, evidenza e audit, CLI+Web; test offline su dataset AD sintetico. (§42 BloodHound/Impacket/NetExec)
- [ ] **REDK-3** — TODO · P2 · dip. `SEC-1` (tetti), scope Nemesis. **Online credential testing**: estendere Nemesis (oggi auditor offline) con una **modalità online autorizzata** di test credenziali (stile Hydra/Medusa) — rate-limited, scope-gated, solo su servizi in scope dichiarati, con lockout-safe e stop su primo successo opzionale. *Chiusura:* esecuzione gated e rate-limited via porta iniettabile, nessun traffico senza manifest/scope, stati canonici ed evidenza, CLI+Web; test con servizio loopback. (§11 Hydra/Medusa)
- [ ] **REDK-4** — TODO · P2 · scope Themis (governance engine `TOOLS-4`). **Engine offensivi web mancanti**: portare nel catalogo engine governato gli strumenti di exploitation web dell'arsenale non ancora presenti (es. Ghauri, SSRFmap, CRLFuzz, kiterunner; `dalfox`/`xsstrike`/`nosqlmap`/`commix` **già** catalogati), ciascuno con `engine.toml` pinnato, adapter, grammatica d'output (`TOOLS-4.4`) e preflight (`TOOLS-4.1`). *Chiusura:* manifest + adapter + contract test + classificazione d'output per ogni engine aggiunto, pagina/azione Web e CLI, gating d'autorizzazione dei percorsi live. (§42 web/API exploitation)
- [ ] **REDK-5** — TODO · P3 · scope Helios. **Wireless/mobile offensivo (lab)**: valutare, con criterio d'ingresso misurato, capability wireless/mobile (stile Aircrack-ng/Bettercap per il wireless; Frida/MobSF per l'analisi mobile) in laboratorio fisico/isolato autorizzato. *Chiusura:* decisione documentata (adozione o rinvio) con prerequisiti hardware/lab, e — se adottata — adapter gated con evidenza e audit, CLI+Web. (§17/§18)
- [ ] **REDK-6** — TODO · P3 · dip. `SEC-1` (tetti), scope Helios/Themis. **Resilienza/DoS autorizzato**: test di **disponibilità e resilienza** (flood/stress controllato stile GoldenEye) **solo** su bersagli in scope dichiarati come propri/autorizzati, con **tetti rigidi di durata e intensità** non alzabili (execution policy `SEC-1`), kill-switch e misurazione dell'impatto. Non è un flooder generico: fuori scope o senza manifest → nessun pacchetto. *Chiusura:* esecuzione gated e rate/time-capped via porta iniettabile, metriche di resilienza ed evidenza, CLI+Web, audit; test con servizio loopback e verifica del rifiuto fuori scope. (§16 GoldenEye)
- [ ] **REDK-7** — TODO · P3 · dip. `PROTEUS`, scope Proteus. **Tracking di ingaggio**: link/beacon di telemetria (stile Grabify/IPLogger/canary) **dentro un ingaggio di social-engineering autorizzato** (cliente consenziente, come la simulazione Proteus già esistente) — chi clicca è coperto dalle regole d'ingaggio. *Chiusura:* generazione dei link legata al manifest d'ingaggio firmato, raccolta della telemetria con redazione e retention (`DATA-3`), correlazione in Proteus/Minerva, CLI+Web; nessun link senza ingaggio. (§26 — variante di ingaggio, complementare al honeytoken difensivo `DEF-1`)
- [ ] **OSINT-6** — TODO · P4 · scope Argus. **OSINT su persone / people-search**: aggregazione OSINT su un **soggetto nominato** dell'investigazione (stile ThatsThem/Pipl; connettore opzionale di reverse-image/face-match stile PimEyes) con **base di liceità documentata obbligatoria** (consenso o autorità investigativa) registrata nel manifest. Dati biometrici/di localizzazione = categoria particolare (GDPR art. 9): gate aggiuntivo e minimizzazione. *Chiusura:* esecuzione subordinata alla base di liceità nel manifest (altrimenti fail-closed), minimizzazione e retention (`DATA-3`), provenienza e limiti espliciti, CLI+Web, audit; test con sorgenti doppio offline e verifica del rifiuto senza base di liceità. (§7/§49)
- [ ] **OSINT-7** — TODO · P3 · scope Argus (scope-gated). **Dispositivi/telecamere esposti**: scoperta passiva di dispositivi/telecamere/IoT **esposti dell'organizzazione in scope** (query stile Shodan/Censys, dork), come riduzione della superficie d'attacco — mai accesso ai flussi, mai dispositivi di terzi fuori scope. *Chiusura:* query vincolate allo scope via porta iniettabile, nessun accesso al contenuto del dispositivo, exit code canonici, CLI+Web; test offline con risposte registrate e rifiuto fuori scope. (§23)

**Completato quando:** Ogni voce raggiunge la Definition of Done (criteri funzionali, test mirati,
documentazione IT/EN, parità CLI/Web, scope-gating) e ogni capacità attiva o che tocca dati personali
applica il gating di autorizzazione e la base di liceità, fail-closed senza di essi, con disclaimer e audit.


---


## Requisiti trasversali (continui, non milestone)

- [ ] Preservare scope, autorizzazione, isolamento, audit e fail-closed.
- [ ] Mantenere test, coverage, quality gate e documentazione IT/EN.
- [ ] Distinguere osservazioni, risultati deterministici, correlazioni e ipotesi; non sovrastimare maturità o validazione.
- [ ] Proteggere segreti, privacy, cronologia Git e integrità delle evidenze.
- [ ] Applicare la Definition of Done e verificare lo SHA effettivo.

Questa checklist sintetizza i vincoli originari e resta aperta perché continua.

## Avanzamento per ciclo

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

## Identità di ecosistema — anteprima statica (2026-12-12)

Ciclo F (deployment, demo e documentazione) PARZIALE: la palette dell'anteprima statica (`scripts/build_preview.py`, `_STYLE`) è stata allineata ai token dello Studio Design System canonico, condiviso con gli altri repository dell'ecosistema, così che l'anteprima di Olympus legga come parte della stessa suite senza somigliare a un artefatto generico. Modifiche di sola presentazione, nessun cambio di contenuto, logica o dati:

- Rail dell'header `#285784` → ciano accent `#22d3ee`; link in chiaro `#1d4ed8` → primario `#0e7490`.
- Tema scuro: canvas `#0b0f19` → `#020617`; testo `#e5e7eb` → `#f1f5f9`; superfici/bordi tabella `#1f2937`/`#374151` → `#1e293b`; link `#93c5fd` → `#22d3ee`.
- I riempimenti dei grafici di severità (`.sev-*`) restano invariati per leggibilità del dato.

Pagine rigenerate con `PYTHONPATH=src python3 scripts/build_preview.py` (14 pagine) e `python3 scripts/build_docs_site.py` (87 pagine). Quest'ultimo era in deriva su `main`: la pagina `public/docs/DESIGN_SYSTEM.html` mancava e `COMPETENZE.html`/`index.html` erano obsolete (difetto preesistente, non introdotto da questa modifica). Verifiche: `tests/unit/test_themis_preview_cli.py` 8/8, `tests/unit/test_docs_site.py` 9/9 (sito ora in sincrono), screenshot Chromium chiaro/scuro di `public/index.html` confermano la palette ecosistema. Nessun gestore inline aggiunto; CSP invariata. Residuo: osservazione su deploy reale.

---

© Chiara Berti — 2026
