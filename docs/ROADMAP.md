
# 🏛️ OLYMPUS-SECURITY — Roadmap

> Unica roadmap operativa del progetto, riformulata il **27 dicembre 2026** dopo l'analisi completa del repository. Requisiti estesi, decisioni e storico sono nel [riferimento tecnico](ROADMAP-REFERENCE.md); i ruoli che hanno guidato l'analisi sono nel [catalogo delle competenze](COMPETENZE.md) e sono prospettive di lavoro, non revisioni di persone reali.

## Sintesi

- **Il motore è solido.** 263 file sorgente superano mypy strict, i test superati sono oltre 3.800, la copertura dei rami è dell'82,7% e i 47 contratti pubblicati sono allineati.
- **Il prodotto è più indietro del motore.** Navigazione, lingua, identità visiva e primo utilizzo non sono all'altezza del codice che espongono.
- **Alcune dichiarazioni erano più ottimistiche dei fatti.** La CI di `main` era rossa dal 29 novembre, le protezioni di `main` segnate come chiuse non sono attive e il sito documentale non è bilingue.
- **Decisione di prodotto:** prima si completa e si rende usabile ciò che esiste. Le nuove capacità del Ciclo J e lo strato AI ripartono dopo la prima release stabile.
- **Stato complessivo:** funzionalmente parziale, **non** production-ready. Nessuno dei 24 motori catalogati è `production-ready`.

## Analisi del 27 dicembre 2026

Base analizzata: `b408c85`. Metodo: lettura del codice, suite locale su Python 3.13, comandi dei README eseguiti in una cartella pulita, Web UI e anteprima statica aperte in Chromium a 1280 e 375 px, prove dinamiche su sessioni e permessi, cronologia dei workflow GitHub.

### Valutazione per area

| Area (ruoli applicati) | Giudizio | Punti di forza verificati | Cosa manca o va migliorato |
|---|---|---|---|
| Progettazione (Software Architect, Technical Lead) | Buono | Contratti versionati, porte e adattatori, ADR, macchine a stati esplicite | `create_web_app` è una sola funzione di circa 2.700 righe; `integrations/cli.py` supera 3.000 righe (entrambi divisi con `ARCH-5`) |
| Sviluppo (Backend, Quality Engineer) | Buono | mypy strict pulito, nessun `shell=True`, nessun finding Bandit di gravità alta | Codici di uscita diversi da quelli documentati; formati di scope diversi per ogni modulo |
| Sicurezza (AppSec, Red/Blue Team, Supply Chain) | Buono con lacune | Scope e manifest firmati, CSP senza inline, CSRF, sandbox, redazione | Sessione valida dopo il logout, login bloccabile da terzi, audit delle dipendenze limitato al nucleo |
| Contenuti e accuratezza (SME, Content QA) | Discreto | Maturità dei motori derivata dal codice e non dichiarata a mano | Voci già implementate segnate come da iniziare, note di stato ferme a ottobre |
| Completezza (Product Manager, QA Lead) | Parziale | 12 motori su 24 provati dal vivo, tutti i moduli hanno CLI | 62 voci aperte su 99, di cui 20 sono funzioni nuove del Ciclo J; prove in laboratorio ed Execution Engine da completare |
| README e documentazione (Technical Writer, Editor) | Discreto | README in due lingue, comandi locali funzionanti | README lunghi oltre 480 righe, versione italiana incompleta, 36 guide solo in inglese e 10 solo in italiano |
| UI (Visual, UI, Design System) | Insufficiente | Focus visibile, tabelle scorrevoli, stati vuoti espliciti | Tre identità diverse (Web, documentazione, anteprima) e palette Web lontana dal design system |
| UX (UX, Accessibility, UX Writer) | Insufficiente | Skip link, pagina corrente marcata, anteprima prima dell'esecuzione | 22 voci di menu allo stesso livello, che su telefono occupano il 43% dello schermo |
| Lingue (Localization, Linguistic QA) | Insufficiente | Coppia di README | Web UI, TUI e CLI solo in inglese; demo pubblica solo in italiano |
| Consegna (DevSecOps, Release) | Discreto | Immagini fissate per digest, release firmata, CodeQL verde | CI rossa per quattro settimane senza reazione; `main` senza regole attive |

### Riscontri principali

Gravità: **A** alta, **M** media, **B** bassa. «Corretto» indica una correzione inclusa in questa tranche.

| # | Gravità | Riscontro ed evidenza | Voce |
|---|:---:|---|---|
| 1 | A | CI di `main` rossa a ogni push completato dopo `f96a3e6` (28 novembre): ancora non riconosciuta, sito documentale non rigenerato, due righe oltre il limite, un file non formattato | `CI-1` · corretto |
| 2 | A | Un cookie copiato restava valido dopo il logout: la richiesta a `/jobs` rispondeva 200 fino alla scadenza di otto ore | `SEC-6` · corretto |
| 3 | A | Con la chiave predefinita (`capabilities:read`) il login portava a un errore 403 il cui unico pulsante riportava allo stesso errore | `WEB-10` · corretto |
| 4 | A | 60 tentativi di login errati al minuto, da chiunque, bloccano l'accesso a tutti: il limite è unico per l'intero server | `SEC-7` · corretto |
| 5 | A | L'audit delle dipendenze in CI copre solo il nucleo. FastAPI, Jinja2, PyJWT e ReportLab restano fuori; l'audit completo locale segnala Pillow 13.0.0 (CVE-2026-137940, senza versione corretta) | `SEC-8` · corretto; deroga fino al 25 febbraio 2027 |
| 6 | A | Web UI senza catalogo di traduzione: 31 template in inglese. Demo pubblica solo in italiano, collegata anche dal README inglese | `I18N-1`, `DEMO-4` |
| 7 | A | Menu piatto di 22 voci, mostrate anche a chi non ha i permessi per aprirle | `WEB-11` |
| 8 | M | Un errore di rete in Argus usciva con codice 4 (autorizzazione mancante) invece di 6 (fallito) in sei comandi, più uno di Themis | `CLI-1` · corretto |
| 9 | M | Lo `scope.json` del README era rifiutato da `themis run`, con un errore Python grezzo e codice 6 invece di 2 | `DOCS-6`, `CLI-2` · corretto |
| 10 | M | README italiano senza codice 4 e senza tabella di maturità, quindi senza lo «zero production-ready»; Nemesis, Engagements ed Engines assenti in entrambe le lingue | `DOCS-6` · corretto |
| 11 | M | Regole di `main` assenti (API: nessun ruleset), mentre `SEC-4.1` risultava completata | `SEC-4.1` · riaperta |
| 12 | M | Sito documentale dichiarato bilingue, ma ogni pagina ha una sola lingua; nove guide italiane sono pubblicate come inglesi, con pronuncia errata negli screen reader | `DOCS-3` · riaperta |
| 13 | M | Azioni GitHub richiamate per tag o branch mobile, comprese quelle che firmano e pubblicano | `SEC-8` · corretto |
| 14 | M | Pagine demo senza landmark principale, descrizione e anteprima social; tabella strumenti e roadmap escono dallo schermo a 375 px | `DEMO-4`, `DOCS-3` |
| 15 | B | `color-scheme` dichiara un tema chiaro che la Web UI non possiede | `WEB-12` |
| 16 | B | `DET-1` e l'export GraphML di `OSINT-4` erano già presenti nel codice ma segnati come da iniziare | Ciclo J · corretto |
| 17 | B | Una connessione SQLite restava aperta a ogni avvio del limitatore di concorrenza | `QA-5` · corretto |
| 18 | B | Circa 1,4 secondi per mostrare `olympus --help` | `PERF-2` |
| 19 | M | Tre guide online si aprivano mostrando codice HTML, il riferimento della roadmap esponeva le ancore come testo e due collegamenti davano errore 404 | `DOCS-3` · corretto |
| 20 | A | Helios e Artemis ignoravano `excluded_networks`: un indirizzo escluso, ma dentro una rete autorizzata, veniva autorizzato. Argus ignorava le esclusioni scritte con un errore di battitura | `SEC-10` · corretto |
| 21 | M | La guida `reference` dichiarava la licenza MIT e l'assenza di obblighi di condivisione; la licenza reale è GPL-3.0-only | `DOCS-6` · corretto |

**Limiti dell'analisi.** La demo pubblicata è stata verificata online: le pagine corrispondono ai file del repository e i collegamenti interni funzionano, tranne i due corretti al punto 19. I lookup verso Internet non sono stati provati, perché la rete di questo ambiente è limitata. Non sono state eseguite prove con screen reader, scansioni in laboratorio o la suite di mutazione. L'analisi non equivale a un penetration test indipendente.

## Ordine di lavoro

Le ondate sostituiscono le tappe T1–T13, archiviate nel [riferimento tecnico](ROADMAP-REFERENCE.md#archivio-roadmap-2026-12-27). Un'ondata può iniziare mentre la precedente è bloccata da fattori esterni; il lavoro bloccato non ferma quello indipendente.

| Ondata | Obiettivo per chi usa Olympus | Voci | Si chiude quando |
|---|---|---|---|
| **0 · Verità** | Ciò che il repository dichiara corrisponde ai fatti | `CI-1`, `SEC-6`, `CLI-1`, `WEB-10`, `DOCS-6` | CI verde sul commit pubblicato |
| **1 · Sicurezza e primo utilizzo** | Accesso affidabile e primo comando riuscito | `SEC-7`, `SEC-8`, `CLI-2`, `SEC-9`, `SEC-10` | Nessun riscontro A o M di sicurezza aperto, salvo `SEC-4.1` (ondata 5); percorso del README eseguito in CI |
| **2 · Esperienza** | Una sola interfaccia, chiara, in italiano e inglese | `WEB-11`, `WEB-12`, `I18N-1`, `DEMO-4`, `DOCS-3`, `WEB-5`, `WEB-8`, `QA-2`; prima parte di `WEB-6` e `WEB-7` | Percorso da login a report completato in due lingue, a 375 e 1280 px |
| **3 · Nucleo** | Esecuzioni lunghe affidabili e codice mantenibile | `ARCH-5`, `API-3`, `ARCH-2`, `ARCH-4`, `TOOLS-4.2`, `TOOLS-4.3`, `TOOLS-4.6`, `TOOLS-5`, `WEB-6`, `WEB-7`, `I18N-2`, `EXPL-1`, `VAL-1`, `PERF-1`, `PERF-2`, `QA-5`, `QA-6`, `DOCS-5`, `QA-7` | Criteri delle voci soddisfatti in CI |
| **4 · Prove reali** | Capacità dimostrate, non solo implementate | `QA-3`, `TOOLS-2`, `TOOLS-3`, `SEC-3`, `RED-1`, `RED-2`, `RED-3`, `BLUE-2`, `BLUE-3`, `PURPLE-1`, `VAL-2`, `VAL-3` | Evidenze firmate da laboratorio autorizzato |
| **5 · Release stabile** | Una versione installabile e sostenibile | `REL-1`, `SEC-4.1`, `CICD-3`, `DEPLOY-2`, `DEPLOY-3`, `DEMO-3`, `API-4`, `DATA-2`, `TECH-3` | Validazione finale superata, tag firmato, protezioni attive |
| **6 · Evoluzione** | Nuove capacità su basi stabili | Cicli H, I e J | Valutazione voce per voce dopo l'ondata 5 |

**Avanzamento:** ondate 0, 1 e 2 implementate, in attesa di una CI interamente verde. Il criterio dell'ondata 2 è verificato da due percorsi automatici in browser, in due lingue, a 375 e 1280 px. Dell'ondata 3 restano `TOOLS-4.6` (confronto fra due build, parere sulle licenze) e la prova con lettore di schermo di `QA-6`. **Ondata 4 avviata:** 15 adapter su 16 sono *live-tested* (`whatweb`, `wapiti` e `testssl` promossi il 28 dicembre 2026 con evidenza firmata); harness riproducibile `labs/l3/run_all.sh`. Il 28 dicembre 2026 è stato aggiunto `labs/wordpress/wp_lab.sh` (WordPress reale + runner engagement firmato) per l'ultimo adapter `wpscan`: il motore è funzionante nell'immagine scanner canonica (smoke CI verde su HEAD), ma la promozione *live-tested* con evidenza firmata è bloccata in questa sessione dalla rete ([dettagli](verify/2026-12-28-wordpress-wpscan.md)).

**Prima attività da riprendere:** ondata 4 — promozione *live-tested* di `wpscan` (harness `labs/wordpress/wp_lab.sh` pronto; da eseguire sull'immagine scanner canonica dove `deb.debian.org` è raggiungibile — bloccato in questa sessione) e i restanti motori API/daemon con licenza (OpenVAS/Nessus/Burp/Acunetix). L'adapter ZAP è implementato e validato live il 28 dicembre 2026. Misure reali di risorse (`TOOLS-5`) completate per 14 motori il 28 dicembre 2026. Le prove manuali del proprietario sono in [manual-testing.it.md](manual-testing.it.md).

Le voci dell'ondata 5 dedicate a Postgres, multiutenza e backend separato (`DATA-2`, `TECH-3`, `DEPLOY-2`, `API-4`) entrano nella release solo se esiste un uso reale multiutente. In caso contrario si rinviano con motivazione, senza bloccare il tag.

## Nuove attività

Stima relativa: S fino a mezza giornata, M uno o due giorni, L da tre a cinque giorni.

| ID | Stato · Priorità | Stima e dipendenze | Lavoro e criterio di chiusura | Test |
|---|---|---|---|---|
| **CI-1** | FEATURE_DONE · P0 | S | Riportare `main` in verde: ancore HTML esplicite riconosciute dal controllo dei link, sito rigenerato, lint e formato corretti. Evidenza: run `ci` 52149944292 su `8568e70`, superati tutti i job tranne uno macOS annullato da GitHub per mancanza di macchine; diventa DONE con un run completo verde. | `test_doc_links.py`, `test_docs_site.py`, Ruff |
| **SEC-6** | FEATURE_DONE · P0 | S | Il logout revoca la sessione sul server e non tocca quelle degli altri utenti. Limite: registro per processo, come il segreto che firma i cookie. | `test_logout_revokes_the_session_server_side_and_leaves_others_signed_in` |
| **CLI-1** | FEATURE_DONE · P1 | S | Rete o provider non raggiungibili escono con 6; il codice 4 resta riservato all'autorizzazione mancante. | Test CLI di `dns`, `whois`, `web`, `myip` |
| **WEB-10** | FEATURE_DONE · P1 | S | Dopo il login ogni identità con `capabilities:read` arriva a una pagina utilizzabile. | `test_sign_in_with_the_default_scope_lands_on_a_usable_page` |
| **DOCS-6** | FEATURE_DONE · P1 | S | README allineati fra loro e al codice: moduli mancanti, codici di uscita, maturità, scope di Themis, stato della CI. | Controllo dei link; comando `--simulate` del README eseguito |
| **SEC-7** | FEATURE_DONE · P1 | S | Tentativi falliti limitati per origine (10 al minuto), accessi riusciti non contati, soglia globale che rallenta solo chi ha già fallito. L'indirizzo reale dietro un proxy si usa solo con `--trusted-proxy`. Limite: contatori per processo. | `test_themis_web_boundary.py`: 60 errori da un'origine non bloccano l'altra; header falsificato ignorato |
| **SEC-8** | FEATURE_DONE · P1 | M | Audit in CI di tutti gli extra distribuiti; azioni GitHub fissate per SHA (il generatore SLSA accetta solo un tag); Dependabot attivo; attribuzione dell'icona Font Awesome. CVE-2026-137940 in deroga fino al 25 febbraio 2027, perché il codice vulnerabile non viene usato. | `test_supply_chain_pins.py`; job `pip-audit` |
| **SEC-9** | FEATURE_DONE · P2 | S | HSTS solo su HTTPS e mai su `localhost`, Permissions-Policy su ogni risposta, limite separato per le letture. L'annullamento dei job resta sempre possibile. | `test_themis_web_boundary.py` |
| **SEC-10** | FEATURE_DONE · P0 | S | Un'esclusione prevale sempre su un permesso in Helios e Artemis; un campo `allowed_*` o `excluded_*` sconosciuto o non in forma di elenco blocca il comando invece di essere ignorato. | `test_scopes.py`, sezione SEC-10 |
| **CLI-2** | FEATURE_DONE · P1 | M | `olympus scope init`, `validate` e `list` per i nove formati di scope; errori con campo, correzione ed esempio, codice 2. I file esistenti restano leggibili. | `test_scopes.py`: i comandi di scope e simulazione dei due README eseguiti in una cartella vuota |
| **WEB-11** | FEATURE_DONE · P1 | M | Menu in cinque gruppi per compito più l'uscita, filtrato per permessi, richiudibile su telefono e usabile da tastiera. Intestazione di 56 px. | `test_web_design.py`; test browser del menu a 320, 375, 1040, 1160 e 1280 px, anche con un font più largo di Inter; axe su tutte le pagine |
| **WEB-12** | FEATURE_DONE · P1 | M | Colori definiti in un solo file (`tokens.css`), condiviso da Web UI, documentazione e demo; tema chiaro e scuro; marchio unico; moduli a tutta larghezza; nomi leggibili al posto dei codici. | `test_web_design.py`: nessun colore fuori dai token, contrasto calcolato nei due temi; axe in entrambi i temi |
| **I18N-1** | FEATURE_DONE · P1 | L | Web, report esportati e interfaccia da terminale in italiano e inglese: catalogo unico `locales/it.json` con l'inglese come ripiego; lingua del browser, pulsante e cookie sul Web, `--language` o `OLYMPUS_LANGUAGE` nel terminale; API ed esportazioni per programmi invariate. I messaggi dei singoli comandi sono in `I18N-2`. | `test_i18n.py` (parità, segnaposto, nessuna frase fissa nei template); `test_web_language.py`; `test_tui.py`; percorso da login a report e axe nelle due lingue |
| **I18N-2** | FEATURE_DONE · P2 | L, dopo `ARCH-5` | Aiuto, errori d'uso, titoli e messaggi dei comandi CLI in italiano con `OLYMPUS_LANGUAGE=it` (`cli_language.py`); inglese predefinito e identico a prima, JSON e codici di uscita invariati. L'interfaccia da terminale mostra le descrizioni nella propria lingua. Restano in inglese i dettagli interni degli errori sollevati dai livelli sotto la CLI. | `test_cli_language.py`: stesso JSON e stesso codice di uscita nelle due lingue, ripristino dopo il comando; `test_i18n.py`: ogni aiuto e ogni messaggio ha la traduzione, nessuna inutilizzata |
| **QA-6** | PARTIAL · P2 | M | Completare la revisione di accessibilità: lettore di schermo reale, zoom al 200% e 400%, spaziatura del testo, contrasto elevato, Firefox e Safari. La prova con un lettore di schermo richiede una persona. | Esiti riportati in `accessibility.md`; test automatici per zoom, spaziatura e contrasto. **Fatto (27 dicembre 2026):** zoom, spaziatura e contrasto elevato su ogni pagina Web nelle due lingue, con due difetti corretti; prove in Firefox e WebKit in CI. **Resta:** la prova con un lettore di schermo reale, del proprietario (`QA-7`) |
| **DEMO-4** | FEATURE_DONE · P1 | M | Demo in inglese su `/` e in italiano su `/it`; ogni README apre la propria lingua; punto di riferimento principale, descrizione, anteprima social e un solo avviso per pagina; tabelle scorrevoli a 375 px; pagina iniziale su a chi serve Olympus e come funziona. | `test_build_preview.py`: struttura uguale nelle due lingue, collegamenti risolti come li serve il sito; `test_static_site_browser.py`: axe e larghezza a 375 e 1280 px |
| **DOCS-5** | DONE · P2 | M | README sotto le 200 righe, con i dettagli spostati nelle guide; archiviazione di `upgrade.md` e dei registri storici; date e stati superati rimossi; guide d'uso principali in due lingue. | Controllo dei link; elenco delle guide bilingui verificato da test. **Fatto (27 dicembre 2026):** README da 532 e 482 righe a meno di 200, con lo stesso contenuto nelle due lingue verificato da test; nuova guida bilingue `control-plane`; `upgrade.md` in `docs/archive/` |
| **ARCH-5** | FEATURE_DONE · P2 | L, dopo `WEB-11` | `create_web_app` divisa in nove aree (`themis/web_views/`) sopra un contesto comune (`web_context.py`): `web.py` passa da 3.680 a 289 righe. Comandi `olympus themis` divisi in dieci moduli (`integrations/themis_cli/`): `cli.py` passa da 3.076 a 144 righe. Stesse 50 rotte, stessi permessi, stesso testo di aiuto. | Inventario di rotte, permessi e campi uguale prima e dopo; `docs/cli-reference.md` invariato; suite Web invariata salvo i percorsi dei nomi interni sostituiti nei test |
| **QA-7** | FEATURE_DONE · P1 | M, a fine ondata 3 | Ambiente locale completo: `scripts/local_env.py start` serve Web, API e worker su dati sintetici; `test` esegue ogni suite e nomina quelle non eseguite; `reset` cancella i dati. Guida ai test manuali in due lingue. Richiesto il 27 dicembre 2026. | [manual-testing.it.md](manual-testing.it.md), `test_local_env.py`, avvio in CI su Linux e macOS. Sezioni 1–4 percorse con un browser vero: trovati e corretti sei difetti (vedi `CHANGELOG.md`). **Resta al proprietario:** eseguire l'elenco, comprese lettore di schermo, Windows, Safari e telefono |
| **PERF-2** | DONE · P3 | S | Caricare i moduli solo quando servono: `olympus --help` sotto 0,7 secondi sulla stessa macchina. | Misura prima e dopo; budget in CI. **Fatto (27 dicembre 2026):** da 1,08 a 0,28 secondi. In CI il limite è sugli import, che non dipende dalla velocità del runner; il tempo è registrato nel benchmark |
| **QA-5** | DONE · P2 | S | Eliminare gli avvisi di connessioni SQLite non chiuse nella suite e trasformarli in errori. Corretta la connessione aperta all'avvio del limitatore. | Suite con `ResourceWarning` bloccante. **Fatto (27 dicembre 2026):** corretti quattro archivi che lasciavano aperta la connessione se il file era danneggiato, le letture del formato VAP e la scansione della storia Git |
| **REL-1** | PARTIAL · P1 | M, dopo le ondate 1–3 | Release successiva alla 0.2.0 con changelog leggibile, installazione da copia pulita, prova di aggiornamento e di ritorno alla versione precedente. **Fatto (29 dicembre 2026):** installazione da copia pulita verificata — `git archive` → venv isolato → `pip install .` (esito positivo), `olympus --version` = 0.2.0, moduli cablati, import da `site-packages`; difetto `themis maturity` su install pulito corretto. Evidenza: `docs/verify/2026-12-29-clean-checkout-install.md`. **Resta:** prova di aggiornamento/ritorno fra versioni pubblicate e la release su PyPI (`CICD-3`, proprietario). | Validazione finale descritta sotto; `docs/verify/2026-12-29-clean-checkout-install.md` |

### Attività ereditate fuori dai cicli

| ID | Stato · Priorità | Residuo |
|---|---|---|
| **DOCS-4** | FEATURE_DONE · P1 | Nessuno; la prova sui link è di nuovo verde con `CI-1` |
| **WEB-9** | FEATURE_DONE · P2 | Nessuno: pagina corrente marcata; localizzazione chiusa con `I18N-1`, tastiera e reflow con `WEB-11` |
| **PERF-1** | DONE · P2 | Misurare append concorrente delle transizioni e serie Vulcan su volumi crescenti; verificare la compatibilità con i database precedenti prima di cambiare strategia. **Fatto (27 dicembre 2026):** su 80.000 decisioni un'aggiunta passa da 51 a 0,12 ms; con otto processi le scritture rifiutate passano dal 9% a zero. Schema del database invariato. La serie Vulcan cresce in modo lineare e resta com'è |

## Blocchi esterni

| Voce | Cosa serve | Cosa si può fare senza |
|---|---|---|
| `QA-3`, `TOOLS-3`, `SEC-3`, `PURPLE-1`, `VAL-2` | Laboratorio autorizzato con traffico reale | Adapter, contratti e test su output registrato |
| `BLUE-2-check-3` | Ambiente Azure compatibile con il limite di spesa di 0 € | Prova HTTPS locale, già completata |
| `CICD-3` | Trusted Publisher su PyPI, configurato dal proprietario | Pipeline e firma, già pronte |
| `SEC-4.1` | Riattivazione delle regole su `main` nella fase finale, dal proprietario | Verifica automatica delle regole, già pronta |
| `DEPLOY-2`, `DEMO-3` | Host per il backend e relativo costo autorizzato | Proxy in sola lettura, già pronto |

Finché le regole di `main` sono assenti per scelta di sviluppo, il workflow `post-merge-verification` resta rosso: segnala correttamente la mancanza e non indica un difetto del codice.

## Regole di utilizzo

- `[x]` completato; `[ ]` aperto; **In corso** indica lo stato originale `[~]`, ora rappresentato con checkbox Markdown standard.
- Gli ID originali sono immutati. I suffissi `-check-N` identificano esclusivamente verifiche già presenti ma prive di ID; non introducono nuovi requisiti.
- Gli stati estesi sono TODO, PARTIAL, READY_TO_CLOSE, FEATURE_DONE, DONE, BLOCKED e OBSOLETE, con il significato definito in [AGENTS.md](../AGENTS.md).
- Dopo ogni push su `main` controllare l'esito della CI su quel commit. Una CI rossa ha la precedenza su ogni nuova funzionalità.
- Prima di segnare una voce come TODO, cercare nel codice se è già implementata in parte.
- Prima di lavorare su un task, leggere il relativo link tecnico, i prerequisiti e i criteri di accettazione; le note storiche non costituiscono una nuova verifica.
- Se un task padre ha sotto-task, chiuderlo soltanto dopo tutte le verifiche applicabili e la Definition of Done. Non contare due volte padre e figli.
- Se un task è bloccato, documentare causa, evidenza e condizione di sblocco; non spuntarlo. L'ordine di esecuzione è quello delle ondate.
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

## Catalogo delle voci per ciclo

I cicli raggruppano le voci per argomento e conservano gli ID originali. L'ordine di esecuzione è quello delle ondate.

## Ciclo A — Integrità, sicurezza e governance degli engine

**Obiettivo:** Garantire autorizzazione, integrità degli esiti, supply chain e maturità verificabile.

**Priorità di riferimento:** P0/P1.


### Sicurezza e affidabilità del prodotto

- [x] **SEC-1** — Scope/authorization gate, execution policy (tetti non alzabili), sandbox processi, redaction, audit firmato · [Dettagli](ROADMAP-REFERENCE.md#13-sicurezza-e-affidabilità-del-prodotto)
- [x] **SEC-2** — Manifest d'ingaggio firmati (Ed25519), gate di rischio, input non fidato trattato come ostile (anti terminal-injection, escaping export) · [Dettagli](ROADMAP-REFERENCE.md#13-sicurezza-e-affidabilità-del-prodotto)
- [~] **SEC-3** — Egress scanner/DNS vincolato allo scope a livello kernel/container — **In corso**: prova di laboratorio firmata (`labs/l3/egress_probe.sh`) che il contenitore scanner indurito, su rete `--internal` vincolata allo scope, raggiunge il target in-scope ma **non** ha egress verso host off-scope (pubblici o privati) e non ha rotta di default; `olympus themis doctor` riporta la postura di egress (`sandbox:egress`). Evidenza in [docs/verify/2026-12-28-l3-egress.md](verify/2026-12-28-l3-egress.md). Il 29 dicembre 2026 aggiunto il **generatore di allowlist di egress per-engagement** (`olympus.themis.sandbox.build_egress_allowlist`): compila lo scope validato in un ruleset **nftables fail-closed** (`policy drop`, solo loopback + traffico di ritorno, DNS ai soli resolver autorizzati, destinazioni in-scope solo sulle porte autorizzate), funzione pura/deterministica che rifiuta hostname e scope vuoto ⇒ nessun egress (test `tests/unit/test_sandbox_egress.py`), esposto via `olympus themis egress-allowlist`. Residuo: applicazione del ruleset a un engagement **esterno** vivo con prova firmata in laboratorio autorizzato · [Dettagli](ROADMAP-REFERENCE.md#13-sicurezza-e-affidabilità-del-prodotto)
- [ ] **SEC-4** — Release signing, protezione di main e gate di pubblicazione — **In corso**, riaperta per `SEC-4.1` · [Dettagli](ROADMAP-REFERENCE.md#13-sicurezza-e-affidabilità-del-prodotto)
  - [ ] **SEC-4.1** — (P0) Ruleset e protezione del branch `main` — **Riaperta il 27 dicembre 2026**: nessuna regola attiva su `main`; si ripristina nell'ondata 5 · [Dettagli](ROADMAP-REFERENCE.md#13-sicurezza-e-affidabilità-del-prodotto)
  - [x] **SEC-4.2** — (P0) Check obbligatori vincolati allo SHA corretto · [Dettagli](ROADMAP-REFERENCE.md#13-sicurezza-e-affidabilità-del-prodotto)
  - [x] **SEC-4.3** — (P0) Verifica post-merge, registro SHA e rollback · [Dettagli](ROADMAP-REFERENCE.md#13-sicurezza-e-affidabilità-del-prodotto)
  - [x] **SEC-4.4** — (P0) Gate di pubblicazione per immagini validate · [Dettagli](ROADMAP-REFERENCE.md#13-sicurezza-e-affidabilità-del-prodotto)
  - [x] **SEC-4.5** — (P2) Release signing, SLSA/Cosign, provenance degli artefatti (contenuto originale di `SEC-4`). Dipende da `SEC-4.1–4.4` e `CICD-3` · [Dettagli](ROADMAP-REFERENCE.md#13-sicurezza-e-affidabilità-del-prodotto)
- [x] **SEC-5** — SAST CodeQL in CI; dependency-audit + secret-scan · [Dettagli](ROADMAP-REFERENCE.md#13-sicurezza-e-affidabilità-del-prodotto)

### Inventario dei tool e capacità

- [x] **TOOLS-1** — Catalogo capability allineato e verificabile · [Dettagli](ROADMAP-REFERENCE.md#6-inventario-dei-tool-e-capacità)
- [~] **TOOLS-2** — Colmare le capability missing/simulated con strumenti reali — **In corso**: il 30 dicembre 2026 la capability `network-scanner` (ultima rimasta `missing` nel catalogo-suite) è passata a `present` implementando **OpenVAS** come motore API reale di prima classe (`src/olympus/themis/api_engines/openvas.py`, comando `olympus themis api-scan openvas`). Il motore pilota il daemon **openvasd** via REST (ciclo `create`/`start`/`poll`/`results`, autenticazione `X-API-KEY`), con parser esercitato offline sui payload di risultato registrati nella **specifica OpenAPI upstream** (`greenbone/openvas-scanner`, `rust/api`) — `tests/unit/test_openvas_api_engine.py`; stadio maturità **offline-tested**. Il `HttpTransport` API è stato esteso con metodo/header (POST + `X-API-KEY`) via protocollo `HttpRequester`. Nel riconciliare il ledger di maturità con la realtà, **ZAP** (già implementato e con evidenza live firmata del 28 dicembre 2026) è stato correttamente dichiarato **live-tested** nel catalogo (era un sotto-conteggio). Residuo: `nessus`/`burp`/`acunetix` restano solo catalogati; il test *live* di OpenVAS richiede uno stack Greenbone GVM reale + feed NVT in laboratorio autorizzato (vedi `TOOLS-3`/`QA-3`). · [Dettagli](ROADMAP-REFERENCE.md#6-inventario-dei-tool-e-capacità)
- [~] **TOOLS-3** — Promuovere adapter a *live-tested* in lab autorizzato (con evidenze committate) — **In corso**: 15 adapter su 16 sono *live-tested*. Il 28 dicembre 2026 `whatweb`, `wapiti` e `testssl` sono stati eseguiti dal vivo contro un bersaglio volutamente vulnerabile (`labs/l3/`) con evidenza firmata committata. Per `wpscan` il 28 dicembre 2026 è stato aggiunto l'harness `labs/wordpress/wp_lab.sh` (WordPress reale + runner engagement firmato): il motore è funzionante nell'immagine scanner canonica (smoke CI verde su HEAD, `presence_probe` `wpscan --version`), ma la promozione *live-tested* con evidenza firmata è **BLOCCATA in questa sessione** — l'immagine locale è stantia (Ruby 3.2.3, gem assente) e non ricostruibile perché `deb.debian.org` non è in allowlist; `wpscan 4.2.1` richiede Ruby ≥ 3.3. Sblocco: eseguire l'harness sull'immagine canonica (CI) o consentire `deb.debian.org` ([dettagli](verify/2026-12-28-wordpress-wpscan.md)). Resta la Definition of Done per *production-ready* · [Dettagli](ROADMAP-REFERENCE.md#6-inventario-dei-tool-e-capacità)
- [ ] **TOOLS-4** — Governance supply-chain degli engine esterni — **In corso** · [Dettagli](ROADMAP-REFERENCE.md#6-inventario-dei-tool-e-capacità)
  - [x] **TOOLS-4.1** — (P0) Preflight fail-closed condiviso (CLI, API, Web, worker, step Athena) · [Dettagli](ROADMAP-REFERENCE.md#6-inventario-dei-tool-e-capacità)
  - [x] **TOOLS-4.2** — (P1) Diagnostica rigorosa: `olympus engines doctor --strict` — **Fatto (27 dicembre 2026)**: tre livelli separati per motore (presenza, avvio, scansione reale), contratto `olympus.engine-doctor` 2.0.0, evidenza firmata committata per `nmap`, `httpx` e `nuclei` ([verifica](verify/2026-12-27-httpx-nuclei-l3-engagement.md)) · [Dettagli](ROADMAP-REFERENCE.md#6-inventario-dei-tool-e-capacità)
  - [x] **TOOLS-4.3** — (P1) Risorse, timeout e profili per engine — **FEATURE_DONE** il 27 dicembre 2026: profili fissi nel manifest (`nuclei quick`), durata massima per job, controllo di memoria libera (host e contenitore) e spazio temporaneo prima della scansione; stesso esito su CLI, API, Web e worker. Misure reali degli altri motori **completate** il 28 dicembre 2026 (14 motori, `labs/l3/measure.sh`): 15 su 16 `reviewed`. Residuo: `wpscan`, la cui misura reale dipende dall'esecuzione dell'harness `labs/wordpress/wp_lab.sh` sull'immagine canonica (bloccata in sessione, vedi `TOOLS-3`) · [Dettagli](ROADMAP-REFERENCE.md#6-inventario-dei-tool-e-capacità)
  - [x] **TOOLS-4.4** — (P0) Gestione rigorosa degli output e stati canonici · [Dettagli](ROADMAP-REFERENCE.md#6-inventario-dei-tool-e-capacità)
  - [x] **TOOLS-4.5** — (P0) Evidenze firmate e coerenza tra percorsi di esecuzione · [Dettagli](ROADMAP-REFERENCE.md#6-inventario-dei-tool-e-capacità)
  - [ ] **TOOLS-4.6** — (P1) Supply chain e distribuzione — **In corso**: dal 27 dicembre 2026 `engines check-updates` ed `engines update` con rollback provato, lock con hash per ogni motore Python e Ruby, audit delle vulnerabilità dei motori Python, Ruby e Go bloccante in CI (in Ruby e Go 78 trovate, 77 corrette, 1 in deroga a termine), SBOM dell'immagine come artefatto CI. Residuo: confronto fra due build, parere sulle licenze (decisione del proprietario) · [Dettagli](ROADMAP-REFERENCE.md#6-inventario-dei-tool-e-capacità)
- [ ] **TOOLS-5** — Debito tecnico immagine scanner ed engine — **In corso**: immagine su Python 3.12, nikto incluso, wapiti 3.3.8, nessun compilatore nell'immagine finale. `nosqlmap` (Python 2) e `theharvester` (nessun adapter) restano fuori con motivazione. Il 28 dicembre 2026 **14 motori sono stati misurati dal vivo** (`labs/l3/measure.sh`) e promossi da *estimated* a *measured* (`reviewed = true` con `[adapter.measurement]`); 15 su 16 sono ora misurati. Residuo: `wpscan`. Il 28 dicembre 2026 è emerso che l'immagine scanner **locale** è stantia (Ruby 3.2.3, gem wpscan assente) mentre `wpscan 4.2.1` richiede Ruby ≥ 3.3: l'immagine canonica (base trixie, Ruby 3.3) lo costruisce correttamente (smoke CI verde su HEAD); la ricostruzione in sessione è impedita dall'allowlist di rete (`deb.debian.org`) · [Dettagli](ROADMAP-REFERENCE.md#6-inventario-dei-tool-e-capacità)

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
- [x] **ARCH-2** — Confini tra i moduli formalizzati per tutto il codice — **Fatto (27 dicembre 2026):** quattro anelli, import solo verso l'interno, elenco chiuso degli adapter che usano rete, processi e database; un test legge tutti gli import ([ADR-013](architecture/adr-013-module-rings.md)) · [Dettagli](ROADMAP-REFERENCE.md#3-architettura-di-riferimento)
- [x] **ARCH-3** — Execution Engine esplicito e documentato (job, worker, code, cancellazione) come servizio separabile · [Dettagli](ROADMAP-REFERENCE.md#3-architettura-di-riferimento)
- [x] **ARCH-4** — Contratto UI/API stabile e versionato per tutti i tool — **Fatto (27 dicembre 2026):** la superficie è pubblicata come `olympus.api-surface` 1.0.0, letta dalle rotte vere; ogni pagina Web è legata alla sua operazione API, con lo stesso permesso, o dichiara perché non ne ha · [Dettagli](ROADMAP-REFERENCE.md#3-architettura-di-riferimento)

### Strategia di evoluzione tecnologica

- [x] **TECH-1** — Backend Python 3.11+ (Pydantic v2, Typer, FastAPI, Textual) confermato: adeguato e maturo · [Dettagli](ROADMAP-REFERENCE.md#4-strategia-di-evoluzione-tecnologica)
- [x] **TECH-2** — Frontend Web: valutare e selezionare uno stack moderno (SSR/SPA) integrato realmente all'API; decisione del team su basi tecniche (oggi la Web UI è Jinja2+SSE, adeguata ma limitata) · [Dettagli](ROADMAP-REFERENCE.md#4-strategia-di-evoluzione-tecnologica)
- [~] **TECH-3** — Persistenza: SQLite come default locale; astrazione verso Postgres per deployment multiutente/concorrente — **In corso**: porta `JobStore` + factory `resolve_job_store` presenti; il 30 dicembre 2026 anche tutti i comandi `themis jobs` one-shot risolvono lo store tramite la factory (DSN Postgres → errore USAGE fail-closed, nessun file spurio), parità con worker/API/Web (vedi `DATA-2`). Resta l'adapter Postgres concreto (richiede un server, fuori perimetro offline) e il DSN nei settings di API/Web · [Dettagli](ROADMAP-REFERENCE.md#4-strategia-di-evoluzione-tecnologica)
- [x] **TECH-4** — Valutazione coda e worker fuori Vercel · [Dettagli](ROADMAP-REFERENCE.md#4-strategia-di-evoluzione-tecnologica)

### Backend, API e orchestrazione

- [x] **API-1** — API FastAPI tipizzata (auth per-scope, accountability, `/jobs`, `/capabilities`, health/ready/metrics) · [Dettagli](ROADMAP-REFERENCE.md#9-backend-api-e-orchestrazione)
- [x] **API-2** — Estendere l'API a tutti i tool con contratti versionati (non solo Themis) · [Dettagli](ROADMAP-REFERENCE.md#9-backend-api-e-orchestrazione)
- [x] **API-3** — Execution Engine: worker, retry, backpressure, checkpoint e cancellazione — **FEATURE_DONE** il 27 dicembre 2026: limite ai job in attesa (`THEMIS_MAX_QUEUED_JOBS`, risposta 503 o codice 6) e punto di controllo salvato prima del contatto col bersaglio: un worker perso prima della scansione non consuma il tentativo. Contratto `olympus.themis-job` 4.0.0 · [Dettagli](ROADMAP-REFERENCE.md#9-backend-api-e-orchestrazione)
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

- [~] **RED-1** — Recon attiva ProjectDiscovery/OSINT: adapter `subfinder`, `dnsx`, `naabu`, `amass`, `theHarvester` — **Completata offline**: tutti e cinque gli adapter nativi scope-gated sono implementati e promossi ad adapter-ready (`subfinder` 28 dic, `theHarvester` 29 dic, `dnsx`/`naabu`/`amass` 29 dic con nuove voci di catalogo+manifest pinnati e verificati upstream, `SCANNER_COUNT` 24→27, nativi 21/27). Resta solo la promozione a *live-tested* in laboratorio autorizzato (unico residuo, non chiudibile offline). · [Dettagli](ROADMAP-REFERENCE.md#5-piano-moduli-red--blue--purple)
- [ ] **RED-2** — Adapter web residui e validazione live — **In corso** · [Dettagli](ROADMAP-REFERENCE.md#5-piano-moduli-red--blue--purple)
- [ ] **RED-3** — Password auditor Nemesis e validazione residua — **In corso** · [Dettagli](ROADMAP-REFERENCE.md#5-piano-moduli-red--blue--purple)
- [x] **BLUE-1** — Apollo ingest Sysmon/Windows Event · [Dettagli](ROADMAP-REFERENCE.md#5-piano-moduli-red--blue--purple)
- [~] **BLUE-2** — Connettori SIEM/EDR (Splunk HEC, Elastic, Sentinel) via porte iniettate, test offline — **Completata offline**: formatter ECS/OCSF/Splunk HEC/Elasticsearch `_bulk`/Azure Monitor–Sentinel puri e deterministici; dispatch offline via `SiemTransport` iniettato con autorizzazione, gate di scope sull'URL di destinazione, token da `OLYMPUS_SIEM_*`, URL HTTPS/dimensioni bounded e controlli dei successi applicativi; adapter HTTPS per Elasticsearch/Splunk HEC/Azure Monitor con IP fissato, verifica TLS e rifiuto redirect; test loopback per i tre protocolli (verdi). Splunk HEC ha una prova live locale (2026-11-20); Sentinel ha il test HTTPS loopback (HTTP 204). **Residuo (impedimento esterno del proprietario, non offline):** la prova *live* di Microsoft Sentinel resta sospesa finché non è verificata la compatibilità con il limite di spesa di 0 € · [Dettagli](ROADMAP-REFERENCE.md#5-piano-moduli-red--blue--purple)
  - [x] **BLUE-2-check-1** — Splunk HEC: prova live locale · [Dettagli](ROADMAP-REFERENCE.md#5-piano-moduli-red--blue--purple)
  - [x] **BLUE-2-check-2** — Microsoft Sentinel: test HTTPS locale · [Dettagli](ROADMAP-REFERENCE.md#5-piano-moduli-red--blue--purple)
  - [ ] **BLUE-2-check-3** — Microsoft Sentinel: ingest Azure e rilettura live · [Dettagli](ROADMAP-REFERENCE.md#5-piano-moduli-red--blue--purple)
- [~] **BLUE-3** — CTI live in Metis (TAXII 2.1, MISP, OpenCTI) — **In corso**: i tre connettori sono completi e testati offline; il 28 dicembre 2026 **tutti e tre i connettori (TAXII 2.1, MISP, OpenCTI) sono stati validati live** contro server reali (processi separati) sullo stack HTTPS pinned, con invariante pull-live == import-offline, cursore incrementale, esclusione dei revoked (OpenCTI) e controlli negativi (gate di pinning; auth fail-closed) — `labs/metis/taxii_lab.sh` ([TAXII](verify/2026-12-28-blue3-taxii-live.md)), `labs/metis/misp_lab.sh` ([MISP](verify/2026-12-28-blue3-misp-live.md)), `labs/metis/opencti_lab.sh` ([OpenCTI](verify/2026-12-28-blue3-opencti-live.md)). Resta la promozione contro deployment CTI di produzione completi in lab autorizzato · [Dettagli](ROADMAP-REFERENCE.md#5-piano-moduli-red--blue--purple)
- [x] **PURPLE-1** — Workflow Purple autorizzato: simulazione, detection e report gap — **FEATURE_DONE** il 29 dicembre 2026. Chiuso il residuo live: nuovo `olympus.athena.purple_live` che **genera** la telemetria da un'azione reale e scope-safe (scansione **nmap reale** sotto l'autorità Themis — stesso percorso validato per `AI-1`: scope-gate, sandbox, audit), la proietta fedelmente in eventi Apollo `network.scan` (l'azione di network-service-discovery ATT&CK `T1046` è realmente avvenuta) e la valuta con lo **stesso** motore (`evaluate_stream` + `evaluate_detection_exercise` di `athena.purple`), **mai** un motore parallelo. Non è più un replay di telemetria pre-registrata. L'esercizio è sigillato come documento di **evidenza firmata** Ed25519 versionato (`olympus.purple-exercise-evidence` 1.0.0) il cui digest SHA-256 è un riferimento valido per il gate di chiusura `VAL-2`. Regola lab additiva `APL-PURPLE-NETWORK-SERVICE-SCAN` (`examples/input/apollo-purple-live`). Validato **live** (`tests/live_lab/test_ai_themis_live.py`): nmap reale → `T1046` rilevato → evidenza firmata verificata; una tecnica non coperta resta un gap onesto. Test unit (8) con regola e primitive di firma reali. · [Dettagli](ROADMAP-REFERENCE.md#5-piano-moduli-red--blue--purple)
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

- [x] **EXPL-1** — Contratto dati condiviso per spiegabilità dei finding — **Fatto (27 dicembre 2026)**: contratto `olympus.finding-explanation` 1.2.0 con motore, versione, dati e comando presi soltanto dalla prova firmata e verificata dello stesso job; CLI, API e Web · [Dettagli](ROADMAP-REFERENCE.md#215-spiegabilità-e-provenienza-dei-risultati-expl)
- [x] **EXPL-2** — Spiegabilità su backend, CLI, API, Web e reporting · [Dettagli](ROADMAP-REFERENCE.md#215-spiegabilità-e-provenienza-dei-risultati-expl)

### Validazione continua della sicurezza (`VAL`)

- [x] **VAL-1** — Confronto assessment, asset diff e monitoraggio ricorrente — **Fatto (27 dicembre 2026)**: confronto a tre assessment e ricorrenza eseguita dal worker con i controlli ordinari, da CLI, API e Web; database dei job versione 5 · [Dettagli](ROADMAP-REFERENCE.md#214-validazione-continua-della-sicurezza-val)
- [x] **VAL-2** — Validazione remediation e retest autorizzato — **FEATURE_DONE** il 29 dicembre 2026. Il gate del lifecycle (chiusura solo con evidenza di retest, fail-closed) era già fatto offline; il residuo era la simulazione autorizzata che **produce** l'evidenza firmata del retest. Chiuso via `olympus.athena.purple_live`: un retest è un esercizio purple su una scansione **reale** scope-safe che emette un documento di evidenza firmata Ed25519, il cui digest SHA-256 è accettato da `core.references.evidence_reference` — cioè è un riferimento di retest valido per `close_after_retest`. Dimostrato **live** end-to-end (scansione nmap reale → evidenza firmata verificata → riferimento valido) in `tests/live_lab/test_ai_themis_live.py`, su lab riproducibile (`PURPLE-2`). · [Dettagli](ROADMAP-REFERENCE.md#214-validazione-continua-della-sicurezza-val)
- [x] **VAL-3** — Copertura difensiva, gap e metriche di efficacia — **FEATURE_DONE** il 29 dicembre 2026. La serie temporale di copertura *strutturale* (`apollo.coverage_trend`) era già fatta offline; il residuo era il **quarto anello** ATT&CK↔regola↔telemetria↔**esito della simulazione** da una simulazione reale (non replay). Chiuso via `olympus.athena.purple_live`: una scansione **reale** genera la telemetria, lo stesso motore Apollo la valuta e l'esito di detection (rilevato/gap) è legato alla tecnica ATT&CK con evidenza firmata e riproducibile sul lab (`PURPLE-2`). Invariante di onestà preservata **live**: una tecnica non coperta è un gap reale, mai contata come rilevata perché «una scansione è avvenuta». Validato in `tests/live_lab/test_ai_themis_live.py`. · [Dettagli](ROADMAP-REFERENCE.md#214-validazione-continua-della-sicurezza-val)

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
- [x] **WEB-5** — Wizard New Assessment end-to-end (modalità guidata) — **FEATURE_DONE**: quattro fasi visibili, esito con finding per rischio e report scaricabile dalla pagina del job; stesso record in coda di quello creato da CLI, confrontato campo per campo; percorso in browser nelle due lingue. La prova con motore reale resta in `QA-3` · [Dettagli](ROADMAP-REFERENCE.md#8-web-ui-completa-obiettivo-portante)
- [x] **WEB-6** — Configurazione guidata, feedback e gestione uniforme degli errori — **FEATURE_DONE** il 27 dicembre 2026: durata e profilo del motore nelle opzioni avanzate, limiti effettivi nell'anteprima, spiegazione e rimedio per coda piena, risorse insufficienti e campi non validi · [Dettagli](ROADMAP-REFERENCE.md#8-web-ui-completa-obiettivo-portante)
- [x] **WEB-7** — Modalità avanzata sullo stesso backend e controlli — **Fatto (27 dicembre 2026)**: parametri dei motori entro i limiti e programmi ricorrenti con più strumenti in ordine (`/schedules`), sullo stesso servizio di CLI e API · [Dettagli](ROADMAP-REFERENCE.md#8-web-ui-completa-obiettivo-portante)
- [x] **WEB-8** — Esperienza coerente, correlazioni e spiegabilità — **FEATURE_DONE**: panoramica che parte dal lavoro recente e segue i permessi, componenti visivi unici (`WEB-12`), [revisione documentata](accessibility.it.md) dei percorsi reali con le correzioni fatte · [Dettagli](ROADMAP-REFERENCE.md#8-web-ui-completa-obiettivo-portante)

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
- [x] **DOCS-3** — Sito doc statico bilingue (Pages/Vercel) dalla stessa fonte `docs/` — **FEATURE_DONE**: lingua riconosciuta e dichiarata per ogni pagina e per i passaggi nell'altra lingua; installazione, configurazione, terminale e guida Web in italiano e inglese; nessun superamento a 375 px sulle pagine controllate. Corretto l'indice online, i cui collegamenti davano 404. Le altre guide principali in due lingue restano in `DOCS-5` · [Dettagli](ROADMAP-REFERENCE.md#15-documentazione-e-localizzazione)

**Completato quando:** I criteri DEPLOY, DEMO e DOCS sono soddisfatti, con separazione esplicita tra demo e live.


---

## Ciclo G — Quality Assurance e validazione in laboratorio

**Obiettivo:** Mantenere verifiche riproducibili, regressione, accessibilità e qualità.

**Priorità di riferimento:** P0–P3, trasversale.


### Quality Assurance e test

- [x] **QA-1** — Suite unit, contract e integration verdi su Ubuntu con Python 3.11–3.14 · [Dettagli](ROADMAP-REFERENCE.md#14-quality-assurance-e-test)
- [x] **QA-2** — Test end-to-end Web (browser reali), accessibilità WCAG, responsive — **FEATURE_DONE** · [Dettagli](ROADMAP-REFERENCE.md#14-quality-assurance-e-test)
  - [x] **QA-2-check-1** — Quattro test Chromium verificano gli stati degli archivi e la navigazione da tastiera su mobile e desktop · [Dettagli](ROADMAP-REFERENCE.md#14-quality-assurance-e-test)
  - [x] **QA-2-check-2** — La matrice Chromium verifica le 23 pagine HTML GET statiche, le tre pagine di dettaglio e due risposte 404 · [Dettagli](ROADMAP-REFERENCE.md#14-quality-assurance-e-test)
  - [x] **QA-2-check-3** — Due percorsi end-to-end verificano il recupero dopo un login rifiutato e il risultato dell’estrazione offline di indicatori in Metis · [Dettagli](ROADMAP-REFERENCE.md#14-quality-assurance-e-test)
  - [x] **QA-2-check-4** — Flussi dopo l'invio dei moduli (19 novembre 2026) · [Dettagli](ROADMAP-REFERENCE.md#14-quality-assurance-e-test)
  - [x] **QA-2-check-5** — Percorso guidato completo in browser, dal modulo al report, e revisione di accessibilità in [italiano](accessibility.it.md) e [inglese](accessibility.md). Le verifiche che restano sono in `QA-6` · [Dettagli](ROADMAP-REFERENCE.md#14-quality-assurance-e-test)
- [~] **QA-3** — Validazione adapter su output reale in lab autorizzato — **In corso**: nuovo harness riproducibile `labs/l3/run_all.sh` + bersaglio vulnerabile `labs/l3/target/app.py` + attese versionate `labs/l3/expected.toml`; una scansione che finisce bene ma non trova la debolezza presente fa fallire il laboratorio. Il 28 dicembre 2026 ha promosso `whatweb`, `wapiti` e `testssl` a *live-tested* con evidenza firmata e ha aggiunto un lab **API/daemon**: il daemon OWASP ZAP è stato pilotato dal vivo via REST API contro il bersaglio L3 (`labs/api/zap_lab.sh`, 44 alert fra cui XSS, SQLi e OS command injection, [evidenza firmata](verify/2026-12-28-api-zap.md)). Il 28 dicembre 2026 ZAP è diventato un **motore API di prima classe** in Olympus (`src/olympus/themis/api_engines/`, comando `olympus themis api-scan zap`): un run live reale ha prodotto 44 finding mappati nel contratto condiviso, con evidenza firmata ([dettagli](verify/2026-12-28-api-zap-olympus.md)). Il 28 dicembre 2026 ha aggiunto `labs/wordpress/wp_lab.sh`: monta un WordPress reale (MariaDB + `wordpress`, installato con `wp-cli`) su rete `--internal` e vi guida `wpscan` tramite lo stesso runner engagement firmato (`labs/l3/run_engagement.sh`), con verifica che il risultato sia `state=live` e rilevi WordPress (test `tests/unit/test_wordpress_lab.py`). Residuo: gli altri motori API/daemon (OpenVAS/Nessus/Burp/Acunetix, dichiarati ma non implementati) e l'esecuzione firmata di `wpscan` sull'immagine canonica (bloccata in sessione dalla rete, vedi `TOOLS-3`) · [Dettagli](ROADMAP-REFERENCE.md#14-quality-assurance-e-test)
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
- [x] **AI-1** — (P2) Strato di orchestrazione multi-agente — **FEATURE_DONE** il 29 dicembre 2026. Core task-graph + gating DEC-14 già presenti; il 29 dicembre 2026 aggiunti **budget control** (`Budget` fail-closed, consultato prima della delega all'autorità) e **recovery a checkpoint** (`OrchestratorCheckpoint` deterministico + `resume()` che non riesegue i passi `completed` e **ri-gata** tutti gli altri, senza bypass dell'autorità), test in `tests/unit/test_ai_orchestrator.py` (15 invarianti); il 29 dicembre 2026 aggiunto il **Planner** (`olympus.ai.planner`): compila un obiettivo dichiarativo (`PlanRequest`) nel grafo `AgentAction` dell'orchestratore, puro/offline/deterministico, fail-closed (target/scanner invalidi → `PlanError`), con `ActionClass` derivata dalla `RiskClass` senza sottostimare il rischio (passivo/attivo → `ACTIVE`, intrusivo → `DESTRUCTIVE`, proibito → rifiutato), test end-to-end Planner→Orchestrator (`tests/unit/test_ai_planner.py`, 12 invarianti); stesso giorno aggiunto il **Verifier** (`olympus.ai.verifier`): controllo indipendente, puro/offline/deterministico e fail-closed che ri-deriva la coerenza di una run (coverage, gating DEC-14, integrità delle dipendenze, budget, coerenza del checkpoint), cogliendo un trail derivato/troncato/manomesso; test end-to-end Planner→Orchestrator→Verifier (`tests/unit/test_ai_verifier.py`, 13 invarianti); stesso giorno aggiunto il **pipeline** (`olympus.ai.pipeline.run_goal`) che compone Planner→Coordinator→Verifier in un unico punto d'ingresso gated e fail-closed (6 invarianti, `tests/unit/test_ai_pipeline.py`) — il seam dove `API-3` cabla l'autorità Themis viva. **Cablaggio Themis vivo completato e validato live** il 29 dicembre 2026: `olympus.ai.themis_authority.ThemisExecutionAuthority` implementa la porta `ExecutionAuthority` dell'orchestratore mappando un `AgentAction` su una run reale di `ThemisApplicationService` (nessuna logica di scansione propria: Themis resta l'unica autorità di scope/isolamento/autorizzazione, ADR-011). Due controlli indipendenti: `authorize` carica il file di scope reale e usa `ensure_allowed` (nessuna rete, fail-closed) prima di eseguire; `execute` dispatcha alla pipeline Themis reale che ri-verifica scope e autorizzazione prima dell'engine. Validazione **live** end-to-end con engine reale in `tests/live_lab/test_ai_themis_live.py` (marcata `live_lab`, opt-in, fuori dal gate di default): la pipeline `run_goal` pianifica → gata → autorizza → esegue **nmap reale** sotto la sandbox Themis contro un servizio sintetico su `127.0.0.1` → checkpoint → verifica indipendente (`verification.ok`); i percorsi fuori-scope e non-autorizzato sono rifiutati **senza** avviare l'engine. L'autorità può inoltre produrre un **manifesto di evidenza firmato** per scansione (firmatario iniettato, nessuna chiave privata nella richiesta), verificato live da una run reale. Residuo di AI-1 tracciato sotto `AI-2`: adapter di runtime LLM locale **reale**, la cui validazione live con pesi di produzione è bloccata dall'allowlist di rete (host dei pesi — huggingface.co, ollama.com, registry.ollama.ai — rifiutati con 403). · [Dettagli](ROADMAP-REFERENCE.md#219-orchestrazione-ai-native-multi-agente-ai)
- [ ] **AI-2** — (P1/P2) Model Router multi-provider — **PARTIAL**. Router locale-di-default con egress opt-in, budget fail-closed e fallback deterministico già presenti; il 29 dicembre 2026 la redazione di egress (`redact`) estesa a mascherare anche gli **IPv6** (DEC-13/DATA-3), senza mangling di `::` non-indirizzo. Il 29 dicembre 2026 aggiunto l'**adapter di runtime LLM locale reale** `olympus.ai.local_runtime.LocalSubprocessProvider`: esegue un binario d'inferenza locale (llama.cpp/Ollama-class) come subprocess con **argv fisso** (prompt come singolo argomento, mai shell), tetti di risorsa e timeout applicati nel figlio prima dell'exec, output catturato limitato e ambiente minimo; fail-closed (`available()` falso se binario o pesi mancano → il router ricade trasparentemente sul provider deterministico; uscita non-zero/timeout/output vuoto → `LocalRuntimeError`, mai un completamento inventato). `default_router` ora antepone i provider reali e tiene il deterministico come **fallback finale garantito**. Test con **processo reale** (binario stand-in eseguibile che rispetta il contratto CLI `-m/-n/-p`, non un mock): exec/argv/cattura/fail-closed/preferenza-router e inerzia dei metacaratteri shell (`tests/unit/test_ai_local_runtime.py`, 9 invarianti). **Impedimento esterno ancora aperto:** la validazione live con **pesi di produzione** reali non è eseguibile in questa sessione cloud perché gli host dei pesi (huggingface.co, ollama.com, registry.ollama.ai) sono rifiutati dall'allowlist di rete (403); l'adapter è pronto per un runtime installato dall'operatore. Resta inoltre: selezione/benchmark multi-provider esteso. · [Dettagli](ROADMAP-REFERENCE.md#219-orchestrazione-ai-native-multi-agente-ai)
- [x] **AI-3** — FEATURE_DONE · (P2) Memoria/knowledge condivisa verificabile (Fact Graph). Fatto il 29 dicembre 2026: nuovo substrato puro offline `src/olympus/ai/fact_graph.py` in cui **ogni nodo e arco è un'asserzione** con `Provenance` (fonte, `Confidence`, `EpistemicClass` della tassonomia condivisa `EXPL-1`/`CORR-1`, e riferimenti alle evidenze custody — solo id `EVD-YYYY-NNNNN` o digest SHA-256, i diagnostici testuali scartati). **Invariante di non-promozione strutturale**: l'unico modo di combinare due asserzioni sullo stesso nodo/arco (`add_node`/`add_edge`/`merge`, via `_combine`) mantiene la classe epistemica **più debole** e la confidenza **minima**; nessuna API alza lo standing, quindi un `suggested_correlation` o un `unverified_hypothesis` non viene mai promosso a `observed_evidence`. `facts()` restituisce solo il tier dimostrabile (osservato/deterministico), `hypotheses()` il resto. Riusa (non reimplementa) `argus.graph.Investigation` (`from_investigation`) e `vulcan.correlate.Correlation` (`from_correlations`, che preserva la classe di ciascuna correlazione). Ispezionabile e riproducibile: `to_dict` deterministico (ordinato) con round-trip `from_dict`; nessuna chiamata di rete nel core. Layer AI off di default invariato (ADR-011). Test `tests/unit/test_ai_fact_graph.py` (provenienza su ogni nodo/arco, non-promozione per inserimento/merge/builder, determinismo+round-trip, assenza rete). *Verifiche differite:* storage persistente del grafo (`DEC-15`) e cablaggio agli agenti (`AI-4`). · [Dettagli](ROADMAP-REFERENCE.md#219-orchestrazione-ai-native-multi-agente-ai)
- [x] **AI-4** — (P2) Agenti specializzati Red/Blue/Purple/CTI/QA + Verifier + Remediation — **FEATURE_DONE** il 29 dicembre 2026. Aggiunto `olympus.ai.agents`, lo strato di agenti deterministico che realizza il **ciclo Purple end-to-end** componendo i moduli già completi (non un motore parallelo): **Red** propone una verifica controllata (`planner.build_plan`) e la esegue tramite la pipeline gated (`pipeline.run_goal`, autorità Themis viva, evidenza firmata) — Red non esegue mai direttamente; **Blue** valuta i finding osservati verso le regole di detection caricate (copertura ATT&CK via `apollo.attack`, finding senza supporto di correlazione segnalati come *candidati* gap, mai asseriti); **Purple** correla i finding osservati (`vulcan.correlate`, ogni correlazione conserva la propria classe epistemica) ed emette un layer ATT&CK Navigator; **Verifier** è l'audit indipendente del trail già prodotto dalla pipeline (`ai.verifier`), solo riesposto; **Remediation** propone un fix per finding e **richiede un retest** — una proposta non è mai `resolved` finché non si registra un retest superato (invariante VAL-2 strutturale: nessun costruttore/mutatore chiude un finding senza `record_retest(passed=True)`). `ThemisExecutionAuthority` ora trattiene i `ScanResult` reali, così gli agenti leggono i `Finding` osservati. Onestà epistemica strutturale: finding osservati = fatti, correlazioni con la loro classe, gap/remediation come proposte; nulla promuove l'una all'altra; layer AI off di default (la pipeline rifiuta a flag spento). Test offline con autorità doppio (`tests/unit/test_ai_agents.py`, 7 invarianti) e **validazione live** del ciclo su scansione **nmap reale** (`tests/live_lab/test_ai_themis_live.py::test_purple_cycle_over_a_real_scan`). **Aggiornamento 29 dicembre 2026 — dipendenze upstream sbloccate:** `PURPLE-1`, `VAL-2` e `VAL-3` sono ora FEATURE_DONE (generazione live scope-safe, esito di detection e **evidenza firmata** del retest via `olympus.athena.purple_live`), quindi il ciclo Purple dispone della simulazione reale, dell'esito ATT&CK↔regola↔telemetria↔esito e della chiusura retest-validata. I criteri funzionali di `AI-4` sono soddisfatti e validati live. **Resta tracciato separatamente** (non blocca il completamento funzionale): l'automazione del lab in CI (`QA-3`, *In corso*), un CTI-agent dedicato (Metis) e la console (`AI-6`). · [Dettagli](ROADMAP-REFERENCE.md#219-orchestrazione-ai-native-multi-agente-ai)
- [x] **AI-5** — (P2/P3) Self-healing / recovery — **FEATURE_DONE** il 29 dicembre 2026 (dipendenze `AI-1`+`API-3` complete). Aggiunto `olympus.ai.recovery`, il wrapper self-healing attorno al `resume` dell'orchestratore: accetta un checkpoint anche da storage non fidato e lo valida **fail-closed** (`OrchestratorCheckpoint.from_dict` → `RecoveryError` su documento malformato/ostile), riprende sotto l'autorità e le approvazioni correnti, e restituisce un `SelfHealingReport` che distingue ciò che è stato *trusted* (passo completato, non rieseguito), *reauthorized* (ri-tentato e ri-gated) e *refused_on_resume*. Le due invarianti AI-5 rese osservabili: (1) un task interrotto riprende **senza ripetere un effetto attivo già compiuto** — un passo attivo completato è trusted, mai rieseguito; (2) **riesecuzione fuori autorizzazione rifiutata** — se l'autorizzazione è stata revocata, il passo è ri-gated e rifiutato, mai eseguito. Un checkpoint manomesso non può avallare un passo le cui dipendenze non sono completate in questa esecuzione. Off di default (resume solleva `OrchestratorDisabledError` a flag spento). Test offline (`tests/unit/test_ai_recovery.py`, 6 invarianti, con autorità che conta le esecuzioni) e **validazione live** (`tests/live_lab/test_ai_themis_live.py::test_resume_does_not_rerun_a_completed_real_scan`): dopo una scansione **nmap reale** completata, il resume la tratta come trusted e nmap **non** viene rieseguito. · [Dettagli](ROADMAP-REFERENCE.md#219-orchestrazione-ai-native-multi-agente-ai)
- [x] **AI-6** — (P3) Console AI e osservabilità dei workflow — **FEATURE_DONE** il 29 dicembre 2026 (dipendenze `AI-1` + `WEB-7/8` complete). Aggiunto il read model puro `olympus.ai.console` (`summarize_pipeline_result` → `ConsoleView`) e la pagina web **read-only** `/ai` (`themis.web_views.ai_console`): legge un documento `olympus.ai-pipeline-result` (lo **stesso** contratto che emettono pipeline e API — parità di stati/costi/verdetto) e ne mostra il **grafo dei task** (azione, classe, gate, stato), lo stato del checkpoint (completati/rifiutati/saltati/falliti), i **costi** (chiamate/token) e il verdetto del **verificatore indipendente**. Non pianifica, non esegue, non recupera e non memorizza nulla; gated dallo **stesso** scope `athena:read` delle altre interfacce di orchestrazione, con CSRF, cap dimensione e messaggi d'errore statici (fail-closed). **Invariante WEB-8 onorata:** ogni passo mostra la propria **attendibilità epistemica** (`verified` solo se il verificatore non ha sollevato violazioni a suo carico; altrimenti `recorded-unverified`; rifiutati/saltati/falliti mostrati com'è) — nessun gap nascosto, nessuna ipotesi presentata come fatto; un documento che dichiara `ok` pur portando violazioni è trattato come non pulito. Parità CLI/API, nav scope-filtrata, i18n IT/EN (26 stringhe), surface contract (`WEB_ONLY`) e `api-surface`/`api-reference` rigenerati. Test: unit del core (`tests/unit/test_ai_console.py`, 8) + 6 web-parity in `test_themis_web.py` (form, verdetto pulito/con violazioni, malformato→422, scope 403, CSRF). *Verifica differita:* revisione UX/accessibilità estesa (WCAG completo) nella fase finale. · [Dettagli](ROADMAP-REFERENCE.md#219-orchestrazione-ai-native-multi-agente-ai)
- [x] **AI-7** — FEATURE_DONE · (P1/P2) Benchmark, regression ed eval riproducibile degli agenti. Fatto il 29 dicembre 2026 (ADR-012/`DEC-16`): nuovo `src/olympus/ai/eval_harness.py`, gate di qualità **deterministico e offline** che **riusa il percorso di valutazione esistente** (`athena.purple.evaluate_detection_exercise` su telemetria Apollo), **non** un nuovo motore di scoring. Ogni caso del **corpus committato** (`tests/fixtures/ai/eval/corpus.json`) è valutato in metriche oneste — detection coverage, conteggio gap, false-positive rate e **riproducibilità** (stessa valutazione eseguita due volte, deve coincidere). Il "miglioramento" è un **delta misurato** vs baseline committata (`baseline.json`), mai un punteggio appreso opaco; una run non riproducibile è una regressione, non un miglioramento. `run_eval_suite` riporta in modo deterministico i casi migliorati/regrediti/nuovi; `regressed` è la condizione di fallimento del gate. **Additivo** (nessun gate esistente indebolito); risultati tracciabili e confrontabili tra versioni (una guardia di drift verifica che la baseline committata coincida con una valutazione fresca del corpus). Test `tests/unit/test_ai_eval_harness.py` (corpus vs baseline, determinismo, drift-guard, regressione per coverage/gap/FP, miglioramento, non-riproducibilità = regressione, fail-closed su corpus malformato). · [Dettagli](ROADMAP-REFERENCE.md#219-orchestrazione-ai-native-multi-agente-ai)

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

**Rinviato all'ondata 6 (decisione del 27 dicembre 2026).** Il ciclo resta interamente in roadmap e
nessuna capacità viene esclusa, ma parte dopo la prima release stabile: venti funzioni nuove aumenterebbero
superficie d'attacco e manutenzione prima che le interfacce attuali siano complete. Alla ripresa l'ordine
consigliato per rapporto fra valore e rischio è `DET-1`, `INTEL-1`, `OSINT-2`, `OSINT-5`, `OSINT-1`, poi le
altre voci passive. Le voci attive (`REDK-*`) richiedono `QA-3` e `SEC-3` chiuse. `OSINT-6`, `REDK-6` e
`REDK-7` richiedono anche una valutazione legale e privacy documentata, voce per voce.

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
| REDK-4 Themis engine offensivi web | 4 | 4 | 4 | M | alta | FEATURE_DONE: 4/4 engine end-to-end (Ghauri, CRLFuzz, SSRFmap, kiterunner); residue solo verifiche TOOLS-4/TOOLS-5 |
| REDK-5 Helios wireless/mobile offensivo | 3 | 3 | 4 | L | bassa | Perimetro wireless/mobile in lab |
| REDK-6 Helios/Themis resilienza (DoS autorizzato) | 3 | 3 | 5 | L | bassa | Test di disponibilità autorizzato |
| REDK-7 Proteus tracking di ingaggio | 3 | 2 | 4 | M | media | Telemetria social-engineering consentita |
| OSINT-6 Argus OSINT su persone / people-search | 4 | 3 | 5 | L | bassa | Investigazione con base di liceità |
| OSINT-7 Argus dispositivi/telecamere esposti | 3 | 3 | 4 | M | media | Attack-surface in scope autorizzato |

### Attività

- [x] **OSINT-1** — FEATURE_DONE · P2 · dip. `ARCH-4`, scope Argus. **Argus `metadata`**: estrazione passiva di metadati EXIF/documento (autore, software, GPS, utenze) dai file/URL **in scope** pubblicati dall'organizzazione, per misurarne l'esposizione informativa. Fatto il 28 dicembre 2026: parser offline deterministico stdlib-only per PNG (tEXt/zTXt/iTXt), JPEG (Exif IFD0 + coordinate GPS), PDF (`/Info`) e OOXML (`docProps`), limitato in dimensione/profondità; redazione dei valori sensibili (GPS, autore/utenze, email) nei log, pacchetto completo solo-proprietario (0o600); comando `olympus argus metadata` con gating di scope sull'host di `--source-url` ed exit code canonici; form di upload nella pagina Web `/argus` che mostra solo i tag redatti e i titoli dei rilievi (parità di core con la CLI). Mappa su `Asset`/`Finding` condivisi (GPS=medium, autore=low, software=info). Test `tests/unit/test_argus_metadata.py` (unit+contract+CLI+Web, 86% branch sul modulo). (arsenale §6/§22)
- [x] **OSINT-2** — FEATURE_DONE · P2 · dip. `ARCH-4`, scope Argus. **Argus `archive`**: scoperta passiva degli URL storici di un dominio in scope dal Wayback Machine/CDX (nessun crawl attivo del bersaglio). Fatto il 28 dicembre 2026: parser offline deterministico di una risposta CDX JSON (`src/olympus/argus/archive.py`) che rileva il layout colonne (header `original`, layout completo o `fl=original`), filtra agli URL in-dominio, normalizza (schema/host/porta/path/query), deduplica e ordina; porta iniettabile `CdxClient` + client live `WaybackCdxClient` (lettura passiva dell'archivio, nessun crawl), così i test restano offline con risposte registrate; comando `olympus argus archive` (parse `--input` offline **o** `--fetch` live, mutuamente esclusivi) con gating di scope dominio ed exit code canonici; form di paste nella pagina Web `/argus` (parità di core con la CLI). Mappa su `Asset`/`Finding`. Test `tests/unit/test_argus_archive.py` (unit+contract+CLI+Web, 93% branch). (waybackurls/gau, §49)
- [x] **OSINT-3** — FEATURE_DONE · P2 · dip. enrichment Argus (porta esistente). **Argus `breach`**: valutazione dell'esposizione da data-breach per domini/email in scope (sorgente keyless o key-gated, stile HIBP), complemento dell'esposizione telefonica già presente. Fatto il 28 dicembre 2026: parser offline deterministico (`src/olympus/argus/breach.py`) di un array JSON in stile HIBP → `BreachReport` con `Breach` (nome, dominio, data, conteggio, categorie di dati); porta `BreachSource` iniettabile + sorgente live `HibpBreachSource` (metadati soltanto). **Due invarianti**: (1) nessun segreto — il modulo registra solo nome/data/conteggi e le *etichette di categoria* dichiarate (es. "Passwords"), mai una password, un hash o un record trafugato, anche con payload ostile; (2) osservato vs ipotesi — ogni violazione restituita è un record *osservato*, nessuna promozione di congetture. Comando `olympus argus breach` (`--input` offline **o** `--fetch` live, mutuamente esclusivi) con gating di scope dominio (le email sono validate sulla parte dominio) ed exit code canonici; finding INFO/LOW per presenza in violazioni e MEDIUM per esposizione di categoria credenziali. Form di paste nella pagina Web `/argus` (parità di core con la CLI) che **non** ri-echeggia il payload incollato. Mappa su `Asset`/`Finding`. Test `tests/unit/test_argus_breach.py` (unit+contract+CLI+Web, incl. verifica che nessun segreto compaia, 97% branch). (§9)
- [x] **OSINT-4** — FEATURE_DONE · P3 · scope Argus (completata il 28 dicembre 2026). **Catalogo account esteso + export grafo**: catalogo account ampliato a 32 siti pubblici noti in config dichiarativa rivedibile, ora in **registry versionato** `{"schema_version":"1.0.0","sites":[...]}` con validazione del contratto (`REGISTRY_SCHEMA_VERSION`, stesso major e minor non più recente; array legacy ancora accettato); **export** del grafo d'indagine in formati interscambiabili — GraphML, Graphviz DOT, Mermaid (già presenti) e nuovo **Maltego connectivity CSV** (`Investigation.to_maltego_csv`, deterministico: righe ordinate, nodi isolati preservati, separatori quotati). *Evidenze:* CLI `olympus argus investigate --maltego PATH` (0o600) e nuova parità Web `POST /argus/graph-export` (CSRF, cap dimensione, scelta formato, conversione offline deterministica di un JSON d'indagine incollato). Superficie/`WEB_ONLY`, manifest VAP e manifest di parità Argus (`docs/parity/argus.json`, opzione `--maltego`) aggiornati; i18n IT; api-surface/goldens/cli-reference/docs rigenerati. Test: validazione registry (envelope versionato, versione non supportata, `sites` mancante, dict senza envelope, scalare) in `test_argus_accounts.py`; determinismo + nodi isolati + escaping del Maltego CSV in `test_argus_graph.py`; 2 web-parity in `test_themis_web.py`. (§1/§8/§32)
- [x] **OSINT-5** — FEATURE_DONE · P2 · scope Argus (entità `asn` già presente). **Argus `asn`**: mappatura passiva ASN→prefissi/netblock (RDAP/BGP) per dimensionare la superficie autorizzata. Fatto il 28 dicembre 2026: parser offline deterministico di un payload RIPEstat `announced-prefixes` (`src/olympus/argus/asn.py`) con validazione CIDR IPv4/IPv6 via stdlib, dedup e ordinamento stabile; porta iniettabile `AsnResolver` + client live `RipeStatAsnResolver` (passivo, nessuna scansione), così i test restano offline con risposte registrate; comando `olympus argus asn` (parse `--input` offline **o** `--fetch` live, mutuamente esclusivi) con gating di scope ASN (`asn_scope.py`, nuovo campo `allowed_asns`/`excluded_asns`) ed exit code canonici; form di paste nella pagina Web `/argus` (parità di core con la CLI). Mappa su `Asset`/`Finding` e sull'entità grafo `ASN`. Test `tests/unit/test_argus_asn.py` (unit+contract+CLI+Web, 97%/81% branch sui due moduli). (§4 BGP Toolkit)
- [x] **INTEL-1** — FEATURE_DONE · P2 · dip. `BLUE-3`, enrichment Argus. **Metis/Argus reputazione & feed CTI**: connettori a sorgenti di reputazione/feed keyless o key-gated (GreyNoise community, AbuseIPDB, abuse.ch/ThreatFox/URLhaus) come arricchimento IP in Argus e feed in Metis, trattando osservato vs ipotesi senza promuovere. **Lato Argus completato il 28 dicembre 2026** (`src/olympus/argus/reputation.py`): parser offline deterministici di GreyNoise Community e AbuseIPDB `/check` → `ReputationObservation` con provenienza esplicita (campi grezzi da cui è derivata); normalizzazione in `Classification` (malicious/suspicious/benign/unknown); `aggregate_verdict` combina le osservazioni in un `ReputationVerdict` marcato `derived=True` (ipotesi, mai promozione) prendendo la classificazione peggiore; porte iniettabili `ReputationSource` (`GreyNoiseCommunitySource` keyless, `AbuseIpdbSource` key-gated) e cache TTL `ReputationCache` (clock iniettabile) per rispettare i rate limit; comando `olympus argus reputation` (offline `--greynoise`/`--abuseipdb` **o** `--fetch` live, mutuamente esclusivi) ed exit code canonici; form di paste nella pagina Web `/argus` (parità di core). Mappa su `Asset`(IP)/`Finding` (MEDIUM malicious, LOW suspicious). Test `tests/unit/test_argus_reputation.py` (unit+contract+CLI+Web, incl. cache hit/expiry, 91% branch). **Lato Metis completato il 28 dicembre 2026** (`src/olympus/metis/abusech.py`): parser offline deterministici dei feed abuse.ch ThreatFox (`get_iocs`: domini, URL, endpoint `ip:port` → IP, hash) e URLhaus (URL malevoli), che mappano il sottoinsieme fedele sugli `IndicatorType` esatti e **saltano il resto con motivazione** (stessa onestà di STIX/MISP), con deduplicazione; comandi `olympus metis case threatfox-import`/`urlhaus-import` che inseriscono gli IOC in una case riusando `CaseStore.add_indicators` e la provenienza visibile all'analista. Test `tests/unit/test_metis_abusech.py` (unit+CLI, 91% branch). Nessuna dipendenza da server reali in CI. (§4/§44/§49)
- [x] **INTEL-2** — FEATURE_DONE · P3 · scope Metis (completata il 28 dicembre 2026). **Metis `screen`**: screening di un'organizzazione/dominio in scope contro dataset aperti di sanzioni (OpenSanctions/OFAC) per due-diligence dell'ingaggio. *Evidenze:* nuovo `src/olympus/metis/sanctions.py` — parser offline `parse_opensanctions` (array, envelope `results`/`entities`, NDJSON), matching deterministico esatto su nome/alias normalizzato (`screen_subject`), `ScreeningReport` con fonte, conteggio dataset e **limiti espliciti** (potenziale omonimo da verificare, nessuna corrispondenza fuzzy/traslitterazione, copertura limitata al dataset), porta iniettabile `OpenSanctionsSearchSource` su `HttpClient` (GET search API), export JSON solo-proprietario (0o600). CLI `olympus metis screen SUBJECT --input|--fetch [--output]` (exit 1 su match, 0 se pulito, 2 su input errato o modalità ambigua) e parità Web (`/metis` → `POST /metis/screen`, CSRF, mostra match e limiti o il motivo del rifiuto). Test: `test_metis_sanctions.py` (parser, match nome/alias, esito pulito, sorgente live su HttpClient fittizio, export 0o600, CLI) + 3 web-parity in `test_themis_web.py`; superficie/`WEB_ONLY` e manifest VAP aggiornati; nessuna rete in test (branch coverage 94%). (§20)
- [x] **DET-1** — FEATURE_DONE · P2 (completata il 28 dicembre 2026) · dip. `BLUE-1`, scope Apollo. **Apollo Sigma**: ingestione di regole di detection in formato **Sigma** (YAML standard) mappate sulla valutazione SIEM-lite di Apollo. *Evidenze:* il contratto `olympus.apollo-rule` è stato evoluto a **1.1.0** (`src/olympus/apollo/rules.py`): nuovo modello `FieldMatch` e campo opzionale `matchers` accanto alle `conditions` esatte, `matches()` esteso (operatori `equals`/`contains`/`startswith`/`endswith`/`wildcard`, AND fra matcher, OR fra i valori), migrazione in-load deterministica 1.0.0→1.1.0 e dei rule header-less; `ApolloRuleList` bumpato a 1.1.0; schema/goldens rigenerati (vecchi `1.0.0.schema.json` rimossi) e catalogo verificato da `test_schema_catalog`. L'importer `apollo/sigma.py` ora traduce **fedelmente** modificatori `|contains`/`|startswith`/`|endswith`, liste-OR, wildcard `*`/`?` e `and` di selezioni con campi disgiunti, rifiutando con motivo compound-modifier, modificatori non supportati (`|re`/`|base64`/...), liste miste wildcard/esatte, `or`/`not`/`1 of`/aggregazione e campi ripetuti. Parità CLI (`olympus apollo sigma-import`) e Web (`/apollo` → `POST /apollo/sigma-import`, CSRF, mostra conditions e matcher o il motivo del rifiuto). Test: `test_apollo_sigma.py` (conversioni in matcher, valutazione reale su telemetria, corpus realistico fedele-vs-rifiutato, copertura ATT&CK), `test_themis_web.py` (parità Web), contract su catalogo/superficie/parità VAP e Argus aggiornati. Nessuna rete. *Verifica globale differita:* nessuna. (§43)
- [x] **DEF-1** — FEATURE_DONE · P3 · scope Apollo (completata il 28 dicembre 2026). **Honeytoken/canary difensivi**: generazione e correlazione di honeytoken (web beacon, DNS canary, marcatore di documento) per rilevare accessi all'esca — difensivo, non tracciamento di persone. *Evidenze:* nuovo `src/olympus/apollo/honeytoken.py` — `generate_honeytoken` offline e deterministico (sorgente slug e clock iniettabili; dominio canary validato come hostname controllato dal difensore), modelli `Honeytoken`/`HoneytokenRegistry` (id `HNT-`), registro persistito 0600 con round-trip, `scan_observations` che correla solo un artefatto effettivamente presente nel testo raccolto (match esatto, case-insensitive per hostname/marcatori), promozione a `Finding` HIGH con la riga come evidenza, e `LIMITATIONS` esplicite (serve infrastruttura propria; un innesco è prova di accesso, non attribuzione; nessuna raccolta di dati personali). CLI `olympus apollo honeytoken-gen` (0600, exit OK/USAGE) e `honeytoken-scan` (exit FINDINGS su innesco, OK se pulito); parità Web `/apollo` con form di generazione e di scansione (`POST /apollo/honeytoken-gen`, `POST /apollo/honeytoken-scan`, CSRF, cap dimensione). Superficie/`WEB_ONLY`, manifest VAP e i18n IT aggiornati; api-surface/goldens/cli-reference/docs rigenerati. Test: generazione deterministica dei tre tipi, rifiuto dominio/slug non validi, round-trip registro, correlazione selettiva, promozione a Finding, flusso CLI gen→scan, 3 web-parity. Offline, nessuna rete nei test. (§26 — variante difensiva, non gli IP-logger)
- [x] **EXPO-1** — FEATURE_DONE · P3 · scope Hermes (completata il 28 dicembre 2026). **Hermes esposizione pubblica**: scoperta dell'esposizione pubblica di segreti/asset di un'organizzazione **autorizzata** (ricerca codice su GitHub pubblico, bucket cloud aperti stile GrayhatWarfare), come valutazione di esposizione gated allo scope. *Evidenze:* nuovo `src/olympus/hermes/exposure.py` — `ExposureScope` (contratto `olympus.hermes-exposure-scope` 1.0.0: owner GitHub/domini/bucket autorizzati, normalizzati e con requisito di almeno una fonte) che vincola ogni query; porte iniettabili `CodeSearchClient`/`BucketClient` con parser puri (`parse_github_code_search`, `parse_s3_bucket_listing`) testati offline su risposte registrate; i risultati fuori scope vengono **scartati**; i frammenti esposti passano per `scan_text` di Hermes e sono riportati **solo mascherati** (nessun valore grezzo in manifest/finding); `assess_exposure` richiede l'autorizzazione (fail-closed) e registra il fallimento di una fonte senza abortire; `ExposureRun.findings()` correla con `Finding` core (Source.HERMES, tag `exposure`). Adapter live `GitHubCodeSearchClient`/`S3BucketClient` sulla porta `HttpClient`. CLI `olympus hermes exposure --scope ... --i-am-authorized` (exit FINDINGS/OK/PARTIAL/FAILED/NOT_AUTHORIZED/USAGE); analizzatore Web **offline** `POST /hermes/exposure` che effettua il parsing di una risposta registrata incollata con lo scope autorizzato (nessuna rete). Esempio `examples/input/hermes-exposure.json`; superficie/`WEB_ONLY`, manifest VAP, i18n IT, goldens/api-surface/cli-reference/docs rigenerati. Test: 9 unit (scope-gating, mascheratura, fail-closed, correlazione, errori registrati), 3 CLI, 2 web. (§49 git-hound/GrayhatWarfare)
- [x] **ART-1** — FEATURE_DONE · P3 · scope Artemis (completata il 28 dicembre 2026). **Artemis `snapshot`**: cattura screenshot dei servizi web in scope (stile EyeWitness/gowitness) con il Chromium headless, per il triage visivo del perimetro. *Evidenze:* nuovo `src/olympus/artemis/snapshot.py` — porta `Screenshotter` (logica di cattura pura e testabile con doppio in-memory) e adapter `PlaywrightScreenshotter` (Chromium headless `--no-sandbox`, `executable_path` da `OLYMPUS_CHROMIUM`, timeout di navigazione, viewport, `device_scale_factor=1`); `capture_snapshots` richiede **prima** l'autorizzazione (`--i-am-authorized`), poi applica lo scope per ogni bersaglio (out-of-scope auditato e saltato, non fatale), scrive un PNG per pagina (0600) e un manifest `gallery.json` (0600) con miniatura base64 inline; limiti su numero bersagli/timeout e `LIMITATIONS` esplicite. CLI `olympus artemis snapshot --url/--targets ... --i-am-authorized` (exit OK/PARTIAL/FAILED/NOT_AUTHORIZED/USAGE); galleria Web **offline** `POST /artemis/snapshot-gallery` che rende il manifest incollato (solo data URI PNG validati, nessuna cattura né rete nel Web, coerente con la superficie Themis). Superficie/`WEB_ONLY`, manifest VAP e i18n IT aggiornati; api-surface/goldens/cli-reference/docs rigenerati; token CSS `.snapshot`/`.snapshot-gallery` aggiunti. Test: unit con screenshotter fittizio (autorizzazione, scope, PARTIAL, parsing manifest, rifiuto data URI ostili), integrazione `integration` con Chromium reale su server di loopback (PNG valido), 3 web-parity. (§41/§49)

#### Red Team offensivo (tutte gated: manifest firmato + scope + `--i-am-authorized` + lab isolato + evidenza firmata + audit; fail-closed senza autorizzazione)

- [ ] **REDK-1** — TODO · P2 · dip. `PURPLE-1`, `ARCH-3`, `TOOLS-4.5`, scope Athena. **Adversary emulation & C2**: integrare un framework di emulazione avversaria / command-and-control (stile Caldera/Sliver/Mythic) guidato dal workflow Purple di Athena, in laboratorio autorizzato, per eseguire TTP ATT&CK e **validare la detection** (chiude il quarto anello di `VAL-3`/`PURPLE-1`: attacco→telemetria→regola→esito). *Chiusura:* runner lab-only con manifest firmato e isolamento (come il runner L3 di `TOOLS-4.2`), catalogo TTP mappato ad ATT&CK, evidenza firmata dell'esercizio, CLI+Web; nessun avvio senza autorizzazione; demo riproducibile su `labs/mars`. (§42/§43 CALDERA/Atomic Red Team/Sliver)
- [x] **REDK-2** — FEATURE_DONE · P3 · dip. `ARCH-4`, scope Helios. **Active Directory attack-path mapping**: enumerazione e analisi dei percorsi d'attacco su una directory **autorizzata** in lab isolato (stile BloodHound/SharpHound, raccolta via Impacket/NetExec), con grafo dei percorsi e priorità di remediation. *Chiusura:* raccolta via porta iniettabile contro AD di laboratorio, grafo dei percorsi riusabile da Argus/Vulcan, evidenza e audit, CLI+Web; test offline su dataset AD sintetico. (§42 BloodHound/Impacket/NetExec)
  - **Nucleo offline completato il 29 dicembre 2026** (`src/olympus/helios/attack_path.py`): `AttackPathScope` (dominî AD autorizzati, almeno uno; sotto-dominî inclusi) che vincola l'analisi — un principal fuori scope e ogni arco che lo tocca vengono **scartati**, così la directory di terzi non è mai analizzata; porta iniettabile `DirectoryCollector` (la raccolta live SharpHound/Impacket/NetExec resta all'operatore e alimenta la porta via snapshot) con parser puro `parse_directory` testato offline su dataset **sintetico** registrato; grafo diretto dei principal con archi di controllo riconosciuti stile BloodHound (`MemberOf`, ACL pericolosi `GenericAll`/`WriteDacl`/`ForceChangePassword`/…, laterali `AdminTo`/`HasSession`/…), gli archi di tipo sconosciuto vengono scartati (nessuna traversata inventata); `find_attack_paths` calcola via BFS il **percorso più breve** da ogni foothold `owned` a ogni target `high_value`, ordinamento deterministico `(lunghezza, start, target)`, severità per lunghezza (≤1 CRITICAL → ≤3 HIGH → ≤5 MEDIUM → LOW) e **priorità di remediation** (primo arco ACL pericoloso del percorso, il diritto da revocare per primo); **nessun segreto letto** (solo identità e tipo d'arco, mai password/hash/ticket); `assess_attack_paths` richiede l'autorizzazione (fail-closed, `AuthorizationRequiredError`), cattura gli errori del collector senza abortire; guardie su dimensione e profondità JSON del payload (come `argus.devices`); `AttackPathRun.findings()` correla con `Finding` core (Source.HELIOS, tag `attack-path`/`active-directory`), riusabile da Vulcan; la priorità di remediation distingue un ACL concedibile da tagliare da un arco laterale da rivedere/limitare. Dataset sintetico `tests/fixtures/helios/ad/snapshot.json`. **CLI completata il 29 dicembre 2026**: `olympus helios attack-path --input SNAPSHOT --scope SCOPE --i-am-authorized [--output]` (analizzatore offline di uno snapshot già raccolto via la porta `DirectoryCollector`, fail-closed, manifest JSON, output 0600, exit FINDINGS/OK/NOT_AUTHORIZED/USAGE), con esempi `examples/input/helios-ad-scope.json` e `helios-ad-snapshot.json`, i18n IT e `cli-reference` rigenerato. **Parità Web completata il 29 dicembre 2026**: analizzatore offline `POST /helios/attack-paths` sulla pagina `/helios` (CSRF, cap dimensione, scope incollato + snapshot registrato → tabella dei percorsi con target, passi, severità e remediation; nessuna rete né raccolta nel Web), voce `WEB_ONLY` nel contratto di superficie, `api-surface`/`api-reference` rigenerati, i18n IT. Test `tests/unit/test_helios_attack_path.py` (22: ranking/severità/remediation ACL-vs-laterale, scope-gating e drop archi fuori scope/sconosciuti, mappatura Finding, fail-closed + gating via `ExecutionPolicy`, errori del collector catturati, determinismo, payload malformato/profondo rifiutato, `load_scope`, nessuna rete, 4 CLI) + 3 web-parity in `test_themis_web.py` (ranking scope-gated, rifiuto malformato/CSRF, scope `helios:read`). *Verifica globale differita (coerente con OSINT-7):* la validazione **live** su un AD di laboratorio autorizzato resta all'operatore (richiede un lab AD, non disponibile in questa sessione); il percorso live usa la stessa porta `DirectoryCollector` degli adapter SharpHound/Impacket/NetExec. (§42 BloodHound/Impacket/NetExec)
  - **`REDK-2.1` — CHIUSO il 29 dicembre 2026 (FEATURE_DONE):** lo scope kind `olympus.helios-ad-scope` è ora **registrato** in `olympus.scopes.documents.KINDS` (`helios-ad`), quindi `olympus scope init/validate helios-ad` lo copre come ogni altro kind. *Approccio scelto (il meno invasivo, nessun bump di contratto):* poiché lo scope AD non è engagement-scoped `allowed_`/`excluded_` ma autorizza un insieme di **domini AD** col suo schema `extra="forbid"`, ho aggiunto a `ScopeKind` un hook opzionale `build_document`; `build()` vi delega e salta il loop generico allow/exclude, passando comunque per la stessa coda di validazione (`_validated_json`, che conferma che il reader del modulo accetta il file). Il builder AD (`_build_ad_document`) rifiuta esclusioni e `--port` (non si applicano a uno scope AD), normalizza/deduplica i domini con lo stesso `_hostname` degli altri kind ed emette `{schema_name, schema_version, domains}`; il loader del kind riusa `helios.attack_path.load_scope`. Lo schema pubblicato `olympus.helios-ad-scope` e i suoi golden **non** cambiano. Il default CLI `DEFAULT_AD_SCOPE` è stato classificato come **input read-only** nel guard dei default-path (come già `helios.cli.DEFAULT_SCOPE`), non spostato: legge l'esempio spedito, non scrive, quindi l'invariante «nessun default di *scrittura* dentro il repo» resta intatto. *Esito:* i tre test prima rossi sono verdi — `test_scopes.py::test_shipped_examples_are_valid[helios-ad-scope.json]`, `test_scopes.py::test_the_suggested_command_creates_a_file_its_module_accepts[helios-ad]` (nuovo, coperto dalla registrazione) e `test_cli_default_paths.py::*[olympus.helios.cli-DEFAULT_AD_SCOPE-value16]` — senza indebolire alcun invariante; i18n IT aggiornato per le 2 nuove stringhe del kind.
  - **Nota ambiente (non un difetto di codice):** 6 test del sandbox Themis (`tests/platform/posix/test_themis_sandbox_posix.py` ×5, `test_themis_execution.py::test_runner_caps_output_sanitizes_environment_and_cancels`) falliscono **solo** in questa sessione cloud perché il runner scende a utente non privilegiato (`nobody`) ed esegue l'interprete del venv collocato nello scratchpad non attraversabile/eseguibile da `nobody`; i test live_lab che eseguono `/usr/bin/nmap` (world-readable) passano. Verificato: concedendo traversal/esecuzione sul path diventano verdi. In CI (python di sistema accessibile) passano; nessuna azione di codice richiesta.
- [ ] **REDK-3** — TODO · P2 · dip. `SEC-1` (tetti), scope Nemesis. **Online credential testing**: estendere Nemesis (oggi auditor offline) con una **modalità online autorizzata** di test credenziali (stile Hydra/Medusa) — rate-limited, scope-gated, solo su servizi in scope dichiarati, con lockout-safe e stop su primo successo opzionale. *Chiusura:* esecuzione gated e rate-limited via porta iniettabile, nessun traffico senza manifest/scope, stati canonici ed evidenza, CLI+Web; test con servizio loopback. (§11 Hydra/Medusa)
- [ ] **REDK-4** — FEATURE_DONE (4/4 engine; contratto request-file aggiunto; verifiche finali sotto TOOLS-4/TOOLS-5) · P2 · scope Themis (governance engine `TOOLS-4`). **Engine offensivi web mancanti**: portare nel catalogo engine governato gli strumenti di exploitation web dell'arsenale non ancora presenti (es. Ghauri, SSRFmap, CRLFuzz, kiterunner; `dalfox`/`xsstrike`/`nosqlmap`/`commix` **già** catalogati), ciascuno con `engine.toml` pinnato, adapter, grammatica d'output (`TOOLS-4.4`) e preflight (`TOOLS-4.1`). *Chiusura:* manifest + adapter + contract test + classificazione d'output per ogni engine aggiunto, pagina/azione Web e CLI, gating d'autorizzazione dei percorsi live. (§42 web/API exploitation)
  - [x] **Ghauri 1.4.3** (SQLi, pin git `18e3677…`, licenza MIT) — FEATURE_DONE: `engine.toml` pinnato + adapter `GhauriAdapter` con grammatica d'output reale (regex `appears to be '<tecnica>' injectable`, strip ANSI, errore di connessione → `ParseError`/coverage parziale come sqlmap), registrato nel registry e nel catalogo (28 scanner), classificazione rischio `intrusive`, maturità `adapter-ready` con evidenza `tests/unit/test_ghauri_adapter.py` (7 test, parser su output sintetico fedele al formato 1.4.3), esposto automaticamente su CLI/Web via catalogo generico, i18n IT, doc rigenerati (maturity/matrix/sito). `in_scanner_image=false` con `TODO(TOOLS-4)` nel Dockerfile (richiede venv dedicato per le sue dipendenze). Contract+gate verdi; promozione a `offline-tested` richiede output reale registrato, `live-tested` un bersaglio di laboratorio SQLi autorizzato.
  - [x] **CRLFuzz v1.4.1** (CRLF injection / HTTP response splitting, Go, pin `v1.4.1` = `0a8bcc8…`, MIT) — FEATURE_DONE: `engine.toml` pinnato (`go install github.com/dwisiswant0/crlfuzz/cmd/crlfuzz`) + adapter `CrlfuzzAdapter` con grammatica d'output reale (marcatore `[VLN] <url>` verde ANSI dal sorgente v1.4.1; stream vuoto = pulito, mai errore), ogni URL confermato → finding HIGH `CWE-93`, registrato nel registry e nel catalogo (29 scanner), rischio `intrusive`, maturità `adapter-ready` con evidenza `tests/unit/test_crlfuzz_adapter.py` (5 test), esposto su CLI/Web via catalogo generico, i18n IT, doc rigenerati. `in_scanner_image=false` + `TODO(TOOLS-4)` (profilo risorse non ancora misurato, come `dnsx`/`naabu`/`amass`). Compatibile col contratto url-token (`-u URL`). Promozione a `offline-tested`/`live-tested` richiede output reale registrato / bersaglio di laboratorio CRLF autorizzato.
  - [x] **kiterunner v1.0.2** (content/route discovery, Go, pin `v1.0.2` = `7d5824c…`, **AGPL-3.0**) — FEATURE_DONE: sblocco del provisioning wordlist completato. `kr` **richiede** una wordlist e l'host assetnote (`wordlist.assetnote.io`) non è in allowlist; invece di dipendere da un fetch esterno, Olympus **spedisce una wordlist di route di default governata e versionata nel repo** (`src/olympus/engines/kiterunner/routes.txt`, ~45 route comuni di API/admin/discovery, autoriale, nessun vincolo di licenza) e `build_argv` punta sempre `-w` a quella (risolta via `ENGINES_ROOT`). `engine.toml` pinnato (`go install …/cmd/kiterunner@v1.0.2`, binario `kiterunner`) + adapter `KiterunnerAdapter` in modalità `brute <url> -w <routes> -o text -q`; grammatica d'output reale (`AppendBytes` v1.0.2: `<METHOD> <STATUS> [<bytes>,<words>,<lines>] <url> …`, strip ANSI, tabella opzioni/banner ignorati), ogni route scoperta → finding `LOW` (superficie d'attacco, non vuln provata). Registrato nel registry e nel catalogo (31 scanner), rischio `active`, maturità `adapter-ready` con evidenza `tests/unit/test_kiterunner_adapter.py` (9 test). `in_scanner_image=false` + `TODO(TOOLS-4)`. Promozione a `offline-tested`/`live-tested` richiede output reale registrato / bersaglio di laboratorio web autorizzato. *Limite onesto:* la wordlist di default è minimale; un operatore può fornirne una più ampia fuori banda.
  - [x] **SSRFmap 290e07d7** (Server-Side Request Forgery, Python/git, licenza MIT) — FEATURE_DONE: **sblocco del contratto** completato. Esteso il contratto condiviso `ScannerAdapter`/`ScanRequest` per i tool basati su **file-di-richiesta**: `ScanRequest.request_file` (percorso materializzato dal runner), `ScannerAdapter.uses_request_file` + hook `build_request_file`, e `run()` che materializza il file di richiesta in una temp dir privata (dir `0755`/file `0644`, leggibile dall'utente non privilegiato della sandbox; contiene solo la richiesta HTTP del target, nessun segreto) e la rimuove in `finally`. Adapter `SsrfmapAdapter` (`-r` file + `-p` parametro dedotto dalla query + `-m portscan` come modulo meno intrusivo); parser sui marcatori verdi ANSI di SSRFmap → finding `CWE-918` HIGH/CRITICAL per effetto, **senza mai riecheggiare** valori sensibili (es. credenziali Redis) recuperati. Registrato in registry+catalogo (30 scanner), rischio `intrusive`, maturità `adapter-ready` con evidenza `tests/unit/test_ssrfmap_adapter.py` (11 test, incl. meccanismo di materializzazione). `in_scanner_image=false` + `TODO(TOOLS-4)`. Contract test adattato (host portato atomico nel file di richiesta per questi adapter). Promozione a `offline-tested`/`live-tested` richiede output reale registrato / bersaglio di laboratorio SSRF autorizzato.
  - [ ] Residui: misurazione risorse reale (`TOOLS-4` review) e packaging immagine di ghauri/crlfuzz/ssrfmap/kiterunner. **Stato REDK-4:** 4/4 engine individuati aggiunti end-to-end (Ghauri SQLi, CRLFuzz CRLF, SSRFmap SSRF con estensione del contratto request-file, kiterunner content-discovery con wordlist governata in-repo); nessun residuo bloccato da accessi esterni. Restano solo le verifiche finali comuni (pilot `TOOLS-4` per misurare timeout/profilo risorse e packaging immagine), tracciate sotto `TOOLS-4`/`TOOLS-5`.
- [ ] **REDK-5** — TODO · P3 · scope Helios. **Wireless/mobile offensivo (lab)**: valutare, con criterio d'ingresso misurato, capability wireless/mobile (stile Aircrack-ng/Bettercap per il wireless; Frida/MobSF per l'analisi mobile) in laboratorio fisico/isolato autorizzato. *Chiusura:* decisione documentata (adozione o rinvio) con prerequisiti hardware/lab, e — se adottata — adapter gated con evidenza e audit, CLI+Web. (§17/§18)
- [ ] **REDK-6** — TODO · P3 · dip. `SEC-1` (tetti), scope Helios/Themis. **Resilienza/DoS autorizzato**: test di **disponibilità e resilienza** (flood/stress controllato stile GoldenEye) **solo** su bersagli in scope dichiarati come propri/autorizzati, con **tetti rigidi di durata e intensità** non alzabili (execution policy `SEC-1`), kill-switch e misurazione dell'impatto. Non è un flooder generico: fuori scope o senza manifest → nessun pacchetto. *Chiusura:* esecuzione gated e rate/time-capped via porta iniettabile, metriche di resilienza ed evidenza, CLI+Web, audit; test con servizio loopback e verifica del rifiuto fuori scope. (§16 GoldenEye)
- [ ] **REDK-7** — TODO · P3 · dip. `PROTEUS`, scope Proteus. **Tracking di ingaggio**: link/beacon di telemetria (stile Grabify/IPLogger/canary) **dentro un ingaggio di social-engineering autorizzato** (cliente consenziente, come la simulazione Proteus già esistente) — chi clicca è coperto dalle regole d'ingaggio. *Chiusura:* generazione dei link legata al manifest d'ingaggio firmato, raccolta della telemetria con redazione e retention (`DATA-3`), correlazione in Proteus/Minerva, CLI+Web; nessun link senza ingaggio. (§26 — variante di ingaggio, complementare al honeytoken difensivo `DEF-1`)
- [ ] **OSINT-6** — TODO · P4 · scope Argus. **OSINT su persone / people-search**: aggregazione OSINT su un **soggetto nominato** dell'investigazione (stile ThatsThem/Pipl; connettore opzionale di reverse-image/face-match stile PimEyes) con **base di liceità documentata obbligatoria** (consenso o autorità investigativa) registrata nel manifest. Dati biometrici/di localizzazione = categoria particolare (GDPR art. 9): gate aggiuntivo e minimizzazione. *Chiusura:* esecuzione subordinata alla base di liceità nel manifest (altrimenti fail-closed), minimizzazione e retention (`DATA-3`), provenienza e limiti espliciti, CLI+Web, audit; test con sorgenti doppio offline e verifica del rifiuto senza base di liceità. (§7/§49)
- [x] **OSINT-7** — FEATURE_DONE · P3 · scope Argus (scope-gated) (completata il 28 dicembre 2026). **Dispositivi/telecamere esposti**: scoperta passiva di dispositivi/telecamere/IoT **esposti dell'organizzazione in scope** (query stile Shodan/Censys, dork), come riduzione della superficie d'attacco — mai accesso ai flussi, mai dispositivi di terzi fuori scope. *Evidenze:* nuovo `src/olympus/argus/devices.py` — `DeviceScope` (contratto `olympus.argus-device-scope` 1.0.0: reti CIDR + domini autorizzati, almeno una fonte) che vincola ogni query; porta iniettabile `DeviceSearchClient` con parser puro `parse_host_search` testato offline su risposte registrate; i record fuori dalle reti/domini autorizzati vengono **scartati** (containment CIDR + suffisso di dominio); **nessun contenuto del dispositivo** viene letto (banner/`data`/screenshot/certificati ignorati), solo metadati di esposizione (indirizzo, porta, servizio, tipo); servizi/porte ad alto rischio (telnet/RDP/VNC/SMB/FTP/RTSP…) → severità HIGH; `assess_devices` richiede l'autorizzazione (fail-closed), deduplica per ip:port e registra i fallimenti di query senza abortire; `DeviceRun.findings()` correla con `Finding` core (Source.ARGUS, tag `exposed-device`). Adapter live `ShodanHostSearchClient` sulla porta `HttpClient` (chiave fornita dall'operatore; `api.shodan.io` non è nell'allowlist di rete della sessione, quindi la verifica live resta all'operatore). CLI `olympus argus devices --scope ... --i-am-authorized --api-key ...` (exit FINDINGS/OK/PARTIAL/FAILED/NOT_AUTHORIZED/USAGE); analizzatore Web **offline** `POST /argus/device-exposure` che effettua il parsing di una risposta registrata incollata con lo scope (nessuna rete). Esempio `examples/input/argus-devices.json`; manifest di parità `argus.json` (comando `devices`), superficie/`WEB_ONLY`, manifest VAP, i18n IT, goldens/api-surface/cli-reference/docs rigenerati. Test: 9 unit (scope-gating per rete/dominio, nessun contenuto, severità, fail-closed, dedup, errori registrati), 3 CLI, 2 web. (§23)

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

Conteggio delle voci padre dei cicli A–J, calcolato dalle checkbox il 29 dicembre 2026. Le nuove attività e quelle ereditate fuori dai cicli non sono incluse. Il conteggio non pesa la dimensione delle voci e non misura la stabilità del prodotto.

| Ciclo | Completati | In corso | Da fare | Totale |
|---|---:|---:|---:|---:|
| Ciclo A — Integrità, sicurezza e governance degli engine | 10 | 6 | 1 | 17 |
| Ciclo B — Architettura, Execution Engine e persistenza | 12 | 3 | 0 | 15 |
| Ciclo C — Capacità Red, Blue e Purple Team | 2 | 6 | 0 | 8 |
| Ciclo D — Correlazione, spiegabilità e validazione continua | 5 | 2 | 0 | 7 |
| Ciclo E — Web UI ed esperienza operativa | 8 | 0 | 0 | 8 |
| Ciclo F — Deployment, demo e documentazione | 7 | 1 | 2 | 10 |
| Ciclo G — Quality Assurance e validazione in laboratorio | 3 | 1 | 0 | 4 |
| Ciclo H — Orchestrazione AI-native multi-agente | 3 | 2 | 3 | 8 |
| Ciclo I — Evoluzioni differite | 0 | 0 | 2 | 2 |
| Ciclo J — Integrazione selettiva dell'arsenale OSINT | 1 | 2 | 17 | 20 |
| **Totale** | **51** | **23** | **25** | **99** |

Rispetto al 29 novembre: `SEC-4` e `DOCS-3` riaperte, `DET-1` chiusa come FEATURE_DONE (28 dicembre 2026, contratto `olympus.apollo-rule` 1.1.0 con matcher Sigma fedeli), `INTEL-2` chiusa (Metis `screen` sanzioni), `OSINT-4` chiusa come FEATURE_DONE (28 dicembre 2026, registry account versionato a 32 siti + export grafo Maltego CSV con parità CLI/Web), `DEF-1` chiusa come FEATURE_DONE (28 dicembre 2026, honeytoken difensivi con generazione/correlazione offline e parità CLI/Web), `ART-1` chiusa come FEATURE_DONE (28 dicembre 2026, Artemis `snapshot` gated con Chromium headless e galleria Web offline), `EXPO-1` chiusa come FEATURE_DONE (28 dicembre 2026, valutazione di esposizione pubblica Hermes scope-gated con redazione dei segreti e analizzatore Web offline), `OSINT-7` chiusa come FEATURE_DONE (28 dicembre 2026, scoperta passiva di dispositivi esposti Argus scope-gated senza accesso al contenuto e analizzatore Web offline).

Aggiornamento 29 dicembre 2026 (AI-6 FEATURE_DONE — console AI read-only): nuovo `olympus.ai.console` + pagina web `/ai` che legge il contratto `olympus.ai-pipeline-result` (stesso di pipeline/API) e mostra task graph, stato, costi e verdetto del verificatore indipendente; non esegue nulla, scope `athena:read`, CSRF/cap/fail-closed; attendibilità epistemica per passo sempre visibile (invariante WEB-8), gap mai nascosti; i18n IT/EN, surface/api-reference rigenerati; test unit (8) + web-parity (6). Con questo la famiglia AI è completa salvo AI-2 (pesi di produzione bloccati dall'allowlist, impedimento esterno aperto). — Aggiornamento 29 dicembre 2026 (PURPLE-1 + VAL-2 + VAL-3 FEATURE_DONE — generazione purple live): nuovo `olympus.athena.purple_live` chiude il residuo condiviso dei tre item. Genera telemetria da una scansione **nmap reale** sotto l'autorità Themis (non replay), la valuta con lo stesso motore Apollo ed emette **evidenza firmata** Ed25519 il cui digest è un riferimento di retest valido per `VAL-2`. Validato live (nmap reale → `T1046` rilevato → evidenza verificata; tecnica non coperta = gap onesto) su lab riproducibile `labs/mars`/`PURPLE-2`. Sblocca `AI-4`, ora FEATURE_DONE (resta tracciato a parte solo il lab-in-CI `QA-3`). Corretta anche una flakiness latente della fixture live (sonda porta con SO_REUSEADDR, porte in `nmap -F`). — Aggiornamento 29 dicembre 2026 (AI-5 FEATURE_DONE — self-healing/recovery): aggiunto `olympus.ai.recovery`, wrapper attorno al `resume` dell'orchestratore che valida fail-closed un checkpoint non fidato (`RecoveryError`), riprende sotto autorità/approvazioni correnti e riporta trusted/reauthorized/refused_on_resume. Invarianti osservabili: un'azione attiva completata è trusted e mai rieseguita; una riesecuzione fuori-autorizzazione è rifiutata (ri-gated), mai eseguita; un checkpoint manomesso non avalla passi con dipendenze non completate. Test offline (6 invarianti) + validazione live (dopo nmap reale completato, il resume non riesegue nmap). — Aggiornamento 29 dicembre 2026 (AI-4 PARTIAL — agenti Purple deterministici): aggiunto `olympus.ai.agents`, lo strato di agenti che realizza il ciclo Purple end-to-end (Red propone+esegue gated → Blue valuta copertura ATT&CK e finding non correlati → Purple correla + layer Navigator → Verifier riespone l'audit della pipeline → Remediation propone un fix con retest obbligatorio, `resolved` solo dopo `record_retest(passed=True)`, invariante VAL-2) componendo moduli già completi (planner, pipeline/autorità Themis viva, apollo.attack, vulcan.correlate, verifier). `ThemisExecutionAuthority` trattiene i `ScanResult` reali per i finding osservati. Test offline (7 invarianti) + validazione live del ciclo su nmap reale. Accettazione differita alle dipendenze upstream ancora In corso (PURPLE-1, VAL-2, VAL-3, lab QA-3). — Aggiornamento 29 dicembre 2026 (AI-2 PARTIAL — adapter runtime LLM locale reale): aggiunto `olympus.ai.local_runtime.LocalSubprocessProvider`, la porta `ModelProvider` realizzata da un runtime locale reale (llama.cpp/Ollama-class) eseguito come subprocess con argv fisso (prompt come singolo argomento, mai shell), tetti di risorsa e timeout nel figlio prima dell'exec, output limitato, ambiente minimo; fail-closed su assenza binario/pesi (il router ricade sul deterministico) e su uscita non-zero/timeout/output vuoto. `default_router` antepone i provider reali e tiene il deterministico come fallback finale. Test con processo reale (binario stand-in che rispetta il contratto CLI, non un mock): 9 invarianti, inclusa l'inerzia dei metacaratteri shell nel prompt. Impedimento esterno ancora aperto: la validazione live con pesi di produzione è bloccata dall'allowlist (host dei pesi rifiutati con 403); si prosegue. — Aggiornamento 29 dicembre 2026 (AI-1 FEATURE_DONE — cablaggio Themis vivo validato live): aggiunto `olympus.ai.themis_authority.ThemisExecutionAuthority`, il bridge reale che collega l'orchestratore AI-1 all'autorità Themis (seam `API-3`). Implementa la porta `ExecutionAuthority` senza logica di scansione propria (Themis resta l'unica autorità di scope/isolamento/autorizzazione, ADR-011); `authorize` usa il gate canonico `ensure_allowed` sul file di scope reale (fail-closed, nessuna rete) e `execute` dispatcha a `ThemisApplicationService`, che ri-verifica scope e autorizzazione prima dell'engine. Validazione **live** reale in `tests/live_lab/test_ai_themis_live.py` (opt-in, `live_lab`): la pipeline `run_goal` esegue **nmap reale** sotto la sandbox Themis (drop a utente non privilegiato, tetti di risorsa) contro un servizio HTTP sintetico su `127.0.0.1`, con piano→gating→autorizzazione→esecuzione→checkpoint→verifica indipendente tutti coerenti; bersaglio fuori scope e ingaggio non autorizzato rifiutati senza avviare l'engine. Con questo AI-1 è FEATURE_DONE. Impedimento esterno ancora aperto (tracciato sotto `AI-2`): l'adapter di runtime LLM locale **reale** non è validabile live perché gli host dei pesi (huggingface.co, ollama.com, registry.ollama.ai) sono rifiutati dall'allowlist di rete (403); si prosegue con le attività indipendenti. — Aggiornamento 29 dicembre 2026 (AI-1, pipeline — arco offline completo): aggiunto `olympus.ai.pipeline.run_goal` che compone Planner→Coordinator→Verifier in un unico punto d'ingresso gated e fail-closed (pianifica l'obiettivo, lo esegue via orchestratore delegando all'autorità iniettata, verifica la run e restituisce `PipelineResult` con piano/esiti/checkpoint/verdetto). È il seam dove `API-3` caberà l'autorità Themis viva senza toccare gating né verifica; test offline con doppi (6 invarianti). Con questo l'arco **offline** di AI-1 è completo: Planner, Coordinator (budget/checkpoint/gating), Verifier, Memory (`fact_graph`) e Model Router (`AI-2`) presenti e testati offline. Unico residuo di AI-1: cablaggio all'autorità Themis viva (`API-3`), che richiede esecuzione live. — Aggiornamento 29 dicembre 2026 (AI-1, Verifier): aggiunto `olympus.ai.verifier`, il controllo indipendente che il coordinator abbia fatto ciò che dichiara — prende il piano e gli esiti registrati e ri-deriva da zero la coerenza del trail (coverage, gating DEC-14, integrità delle dipendenze, budget, coerenza del checkpoint), cogliendo un trail derivato/troncato/gonfiato/manomesso. Puro/offline/deterministico, nessuna riesecuzione né autorità contattata; fail-closed (qualunque incoerenza è una violazione; report non `ok`); riusa `gate_for` dell'orchestratore. `verify_checkpoint_dict` fa parsing fail-closed di un checkpoint non fidato. Test end-to-end Planner→Orchestrator→Verifier (13 invarianti). Restano di AI-1 le estensioni Coordinator/Memory e il cablaggio a Themis vivo (`API-3`). — Aggiornamento 29 dicembre 2026 (AI-1, Planner): aggiunto `olympus.ai.planner`, la metà a monte del coordinator — compila un obiettivo dichiarativo (`PlanRequest`: target + scanner, con passi opzionali *ingest-findings* e *correlate*) nel grafo `AgentAction` che l'orchestratore già schedula. Puro/offline/deterministico, riusa l'unica classificazione di rischio rivista (`integrations.activity`, incluse le voci RED-1) senza riderivarla; fail-closed (target/lista/scanner invalidi → `PlanError`, nessun grafo parziale); l'`ActionClass` deriva dalla `RiskClass` senza sottostimare il rischio (passivo/attivo → ACTIVE con autorizzazione, intrusivo → DESTRUCTIVE con approvazione umana, proibito → rifiutato). Test end-to-end Planner→Orchestrator con gating applicato (12 invarianti). Restano di AI-1 i componenti Coordinator/Verifier/Memory e il cablaggio a Themis vivo (`API-3`). — Aggiornamento 29 dicembre 2026 (RED-1 completata offline): aggiunti gli adapter nativi scope-gated `dnsx` (risoluzione DNS A/AAAA/CNAME), `naabu` (porte TCP aperte) e `amass` (enumerazione passiva di sottodomini) come nuove voci di catalogo con manifest `engine.toml` pinnati e verificati upstream (`check-updates` ha risolto i tre upstream: `dnsx` v1.3.1, `naabu` v2.8.0, `amass` v4.2.0), portando il catalogo da 24 a 27 scanner (nativi 21/27, istogramma maturity *adapter-ready* 6 / *catalog-only* 6). Doppio parser JSON+testo, scope-gating difensivo, token argv atomici, guardia di profondità JSON, output vuoto come risultato zero onesto; `amass` PASSIVE (solo modalità passiva), `dnsx`/`naabu` ACTIVE; fuori immagine (`in_scanner_image=false`, `TODO(TOOLS-4)`) fino a revisione pilota. Test per adapter + contratto condiviso, i18n IT in parità, doc generati rigenerati (matrix, maturity, inventory engine, cli-reference). Unico residuo RED-1: promozione dei cinque adapter a *live-tested* in laboratorio autorizzato. — Aggiornamento 29 dicembre 2026: `RED-1` avanzata con gli adapter nativi offline `subfinder` e `theHarvester` (scope-gated, promossi ad adapter-ready). Revisione indipendente del codice recon recente con cinque difetti corretti, due di sicurezza (chiave API Shodan che poteva finire negli errori del manifest; guardia di profondità JSON mancante sulle risposte di terze parti, anche nel percorso Web offline). `REL-1` portata a PARTIAL: installazione da copia pulita verificata in venv isolato, con correzione del comando `themis maturity` su pacchetto installato (evidenza `docs/verify/2026-12-29-clean-checkout-install.md`). `REDK-2` chiusa come FEATURE_DONE: analisi dei percorsi d'attacco Active Directory (`src/olympus/helios/attack_path.py`) scope-gated e fail-closed, con porta di raccolta iniettabile, path-finding BFS deterministico, priorità di remediation (ACL vs laterale) e mappatura `Finding` riusabile da Vulcan; parità CLI (`olympus helios attack-path`) e Web offline (`POST /helios/attack-paths`), 22 test di modulo/CLI + 3 web-parity, revisione indipendente del nucleo senza difetti bloccanti. Validazione live su AD di laboratorio differita all'operatore (coerente con OSINT-7). `AI-1` avanzata (resta In corso): aggiunti al core di orchestrazione **budget control** fail-closed e **recovery a checkpoint** con `resume()` che ri-gata ogni passo non completato (nessun bypass dell'autorità Themis); residuo: componenti pieni Planner/Coordinator/Verifier/Memory e cablaggio a Themis vivo (`API-3`).

## Validazione finale

Si esegue nell'ondata 5, sul commit candidato. Il tag stabile richiede tutti i punti superati.

Gli sblocchi di competenza del proprietario, del laboratorio autorizzato e delle persone (riattivazione protezioni `main`, pubblicazione PyPI, parere licenze, host del backend demo, validazioni live in laboratorio, prova con screen-reader, Azure) sono raccolti, in ordine e con le verifiche, in [owner-go-live-runbook.md](owner-go-live-runbook.md).

- [ ] Installazione da copia pulita e percorso del README completato nelle due lingue.
- [ ] Suite completa, copertura, mutazione, container e test browser verdi sullo stesso commit.
- [ ] Revisione di sicurezza dell'applicazione e della catena di fornitura, con audit di tutti gli extra.
- [ ] Verifica di accessibilità automatica e manuale, con tastiera e screen reader.
- [ ] Revisione linguistica IT/EN nel contesto d'uso.
- [ ] Nessuna funzione dichiarata ma non implementata; demo e collegamenti dei README verificati online.
- [ ] Prova di backup, ripristino, aggiornamento e ritorno alla versione precedente.
- [ ] Protezioni di `main` e controlli obbligatori riattivati e provati.
- [ ] Nessun segreto nella cronologia; tag firmato e verificato sul remoto.

## Registro delle sessioni

### 27 dicembre 2026

- **Fatto:** analisi completa, riformulazione della roadmap, correzioni di `CI-1`, `SEC-6`, `CLI-1`, `WEB-10`, `DOCS-6` e parte di `QA-5`.
- **Verifiche eseguite:** Ruff, formato, mypy strict, catalogo dei contratti, suite locale e 65 test nel browser con Chromium. Cinque test della sandbox e uno del runner non possono riuscire in questo ambiente, perché l'interprete si trova in una cartella non leggibile dall'utente isolato; in CI risultavano superati su `b408c85`.
- **In CI su `8568e70`:** superati mutazione, container, copertura, gitleaks, pip-audit, CodeQL e pytest su Python 3.11–3.14.
- **Demo online:** 16 pagine confrontate con il repository, identiche; 60 collegamenti interni provati.
- **Ripresa:** ondata 1.

### 27 dicembre 2026 — ondata 1

- **Fatto:** `SEC-7`, `SEC-8`, `SEC-9`, `CLI-2` e `SEC-10`, emersa durante la lettura dei contratti di scope.
- **Verifiche eseguite:** Ruff, formato, mypy strict, suite locale con test nel browser (restano i sei test della sandbox impossibili in questo ambiente), audit dei 56 pacchetti distribuiti.
- **CI su `8568e70`:** conclusa in rosso. GitHub ha annullato il job macOS Python 3.11 dopo 15 minuti senza una macchina disponibile e il controllo riepilogativo è fallito di conseguenza; tutti gli altri job erano superati.
- **Differito:** gli aggiornamenti proposti da Dependabot vanno valutati uno per uno; la deroga su Pillow va rimossa appena esiste una versione corretta.
- **Ripresa:** `WEB-11`.

### 27 dicembre 2026 — ondata 2

- **Fatto:** `WEB-11`, `WEB-12`, `I18N-1`, `DEMO-4`, `DOCS-3`, `WEB-5`, `WEB-8`, `QA-2` e la prima parte di `WEB-6`.
- **Difetti trovati dai nuovi test:** stato e gravità non tradotti nel dettaglio di un finding; collegamenti dell'indice documentale interrotti online, perché il controllo precedente non simulava l'indirizzo senza barra finale.
- **Verifiche eseguite:** Ruff, formato, mypy strict, suite locale completa (restano i sei test della sandbox impossibili in questo ambiente), axe su tutte le pagine Web e della demo nelle due lingue.
- **CI su `9eedeff`:** superati 21 job su 22, compresi Chromium, Windows e tutti i contratti macOS. L'ultimo, `CLI smoke · macOS`, è stato annullato da GitHub per mancanza di una macchina, quindi il run risulta rosso.
- **Dipendenze:** le richieste Dependabot 304, 305 e 306 sono aperte e non ancora valutate.
- **CI su `ff0808d`:** il job Chromium ha trovato un difetto reale: a 1040 px, senza il font Inter, l'intestazione andava su due righe. Corretto, e il test ora usa sempre un font largo.
- **CI su `d18eff4`, `fce5f22` e `cbbf6b0`:** in rosso. GitHub ha annullato job macOS rimasti 15 minuti senza una macchina, e il job Windows che dipende da loro è fallito di conseguenza; il controllo delle protezioni di `main` fallisce come previsto finché `SEC-4.1` è aperta.
- **Limiti:** le traduzioni sono state riviste dal team simulato, non da un traduttore esterno. Il percorso guidato in browser usa un risultato sintetico del motore, dichiarato nel test; la prova con un motore reale appartiene a `QA-3`. Lettori di schermo, zoom e altri browser sono elencati come non verificati in [accessibility.it.md](accessibility.it.md) e passano a `QA-6`.
- **Ripresa:** `ARCH-5`.

### 27 dicembre 2026 — ondata 3, in corso

- **Fatto:** `ARCH-5`, `API-3`, `TOOLS-4.3`, `WEB-6`, `ARCH-2`, `ARCH-4`, `TOOLS-4.2`, `VAL-1`, `WEB-7`, `EXPL-1`, `PERF-1`, `PERF-2`, `QA-5`, `DOCS-5`, `I18N-2`, `QA-7`; `QA-6` tranne la prova con un lettore di schermo.
- **Ricorrenza (`DEC-8`):** vive nel worker, non in uno scheduler esterno. Ripete soltanto job già autorizzati, ha sempre una data di fine e non recupera le esecuzioni perse.
- **Decisione:** il punto di controllo non riprende uno scanner a metà, perché gli strumenti non offrono un modo comune per farlo. Distingue invece un'interruzione innocua da una che può aver raggiunto il bersaglio.
- **Compatibilità:** i database dei job passano alla versione 5 al primo avvio. Per tornare indietro serve la copia fatta con `themis jobs backup`.
- **Verifiche eseguite:** Ruff, formato, mypy strict, suite locale completa (restano i sei test della sandbox impossibili in questo ambiente), migrazione da database versione 2, 3 e 4.
- **Dipendenze:** adottati gli otto aggiornamenti delle azioni CI della richiesta 306, dopo aver confrontato ogni SHA con il tag ufficiale. Non adottate la 305 (Typer 0.29 nasconde i tipi letti da moduli guidati e TUI) e la 304 (Python 3.15 non è ancora fra le versioni provate): il motivo è in `.github/dependabot.yml`. I flussi di pubblicazione aggiornati girano solo a una release: vanno provati con `REL-1`.
- **CI su `58326e2`:** in rosso per due difetti veri, corretti in `8f10ba2`: una risposta HTTP di errore non chiusa e la barra che usciva da una pagina di 320 px.
- **Motori:** `TOOLS-4.2`, `TOOLS-4.6` e `TOOLS-5` avanzate. Ogni pin è stato trovato all'upstream e sei motori sono stati aggiornati. Il primo audit dei lock ha trovato una `cryptography` vulnerabile richiesta da dirsearch, ora corretta.
- **Vulnerabilità dei motori:** il primo audit dei motori Ruby e Go ne ha trovate 78, contate per motore: 77 erano già corrette a monte. I motori restano alla stessa versione, con le librerie corrette; WhatWeb, WPScan e Nuclei sono stati eseguiti con le nuove librerie, httpx, Katana, subfinder e Dalfox soltanto avviati. Deroga unica, fino al 25 febbraio 2027, per un pacchetto ritirato dentro Nuclei.
- **CI su `923c857`:** due job rossi per un difetto vero: a 320 px, con un carattere largo, l'intestazione andava su due righe. Corretto, e il test impone ora il carattere largo nelle due lingue.
- **CI su `c80bc05`:** immagine, audit dei motori e SBOM superati alla prima costruzione reale. Rosso Python 3.11: tutti i test passano, ma la misura di carico invia 2.000 job e la coda ne accetta 1.000 da quando esiste il limite (`API-3`). La misura usa ora un limite adatto al proprio carico; il limite del prodotto non cambia.
- **CI su `e92a371`:** due impedimenti distinti. I job macOS sono stati annullati da GitHub per mancanza di macchine. Il job WebKit non era mai arrivato in fondo dalla sua introduzione: Safari rifiuta i cookie `Secure` su HTTP anche in locale, quindi ogni test aspettava un accesso impossibile. I test usano ora HTTPS; con il motore reale nell'immagine Playwright sono 85 superati su 85, in due minuti e mezzo.
- **CI su `9f45a47`:** superati tutti i job di prodotto eseguiti, compresi WebKit (per la prima volta), Firefox, Chromium, Windows, Python 3.11–3.14 e macOS con Python 3.11, 3.12 e 3.14. Il job macOS con Python 3.13 è stato annullato da GitHub per mancanza di macchine: era passato su `923c857`. Da questo dipende il rosso dei job CLI che lo aspettano.
- **Limite:** la base Debian dell'immagine non è scaricabile in questo ambiente. La ricetta è stata provata su Ubuntu 24.04 con lo stesso Python; la prova sulla base reale è il job CI `scanner-image`.

---

© Chiara Berti — 2026
