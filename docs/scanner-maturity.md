# Maturità delle integrazioni scanner

Il catalogo Themis elenca **27 scanner**. Elencarli non significa eseguirli. Questo
documento descrive la scala con cui Olympus dichiara *quanto* ogni integrazione è
stata davvero validata, e il meccanismo che impedisce a quella dichiarazione di
mentire.

> Stato enforcement al 31 ottobre 2026: i gate CI sono definiti in
> `.github/workflows/ci.yml`; il run verde sul commit corrente e la branch
> protection non sono verificati (`DEV-C-01`). I riferimenti storici alla CI
> non attestano esecuzioni automatiche correnti.

Modulo di riferimento: `olympus.integrations.maturity`.
Comando: `olympus themis capabilities`.

## Due assi, non uno

È la distinzione centrale, e confonderli è il modo più rapido per costruire un
catalogo disonesto.

| Asse | Domanda | Modulo | Dipende da |
| --- | --- | --- | --- |
| **Readiness** | "Questo motore può girare **qui e ora**?" | `integrations.capabilities` | la macchina corrente: binario nel PATH, API configurata |
| **Maturity** | "Quanto lontano ha portato questa integrazione **il progetto**?" | `integrations.maturity` | il repository: adapter, test, evidenze |

I due assi sono indipendenti e devono restarlo. Esempi concreti:

- `nmap` è `live-tested` dal progetto, ma su una macchina senza il binario resta
  `dependency-missing` e **non** eseguibile;
- `wpscan` può essere installato sulla tua macchina — quindi "disponibile" — e
  restare `catalog-only`, perché una `ScannerSpec` è una voce di catalogo, non
  un'implementazione.

Un comando che collassasse i due assi direbbe "wpscan disponibile" e lascerebbe
credere che Olympus sappia eseguirlo. Non lo sa.

C'è un caso peggiore, e non è ipotetico: **`httpx` è anche il nome dell'eseguibile
della libreria HTTP Python**. `shutil.which("httpx")` non sa distinguerli, quindi
una macchina con quella libreria installata riporta lo scanner come "disponibile"
mentre la sonda di ProjectDiscovery non c'è affatto. L'adapter rifiuta l'output
che non è JSONL della sonda con un errore che *nomina* la collisione: un tool
sbagliato non deve mai risultare una scansione pulita.

## La scala

| Stadio | Significato |
| --- | --- |
| `catalog-only` | Esiste una `ScannerSpec`. Non esegue nulla. |
| `adapter-ready` | Adapter registrato in `olympus.themis.registry`: Olympus sa costruire la command line e possiede codice di parsing. Nessuno dei due è dimostrato. |
| `offline-tested` | Il parser è esercitato contro output reale registrato: una regressione **fa fallire il test quando eseguito**. |
| `live-tested` | L'adapter è stato eseguito end-to-end contro un motore reale in un lab autorizzato, e l'evidenza è committata. |
| `production-ready` | `live-tested` **più** l'intera Definition of Done: evidence manifest con digest, SBOM, vulnerability scan, compatibilità di versione documentata. |

## Lo stato oggi

_Il blocco seguente è generato da `olympus.integrations.maturity` tramite
`olympus themis maturity --write`. Non modificarlo a mano: un test locale
(`tests/unit/test_scanner_maturity.py`) fallisce se diverge dal registry._

<!-- GENERATED:maturity-status START -->
```text
catalog-only      4   acunetix, burp, nessus, nosqlmap
adapter-ready    10   amass, crlfuzz, dnsx, ghauri, kiterunner, naabu, ssrfmap, subfinder, theharvester, wpscan
offline-tested    1   openvas
live-tested      16   arjun, commix, dalfox, dirsearch, httpx, katana, nikto, nmap, nuclei, sqlmap, testssl, wafw00f, wapiti, whatweb, xsstrike, zap
production-ready  0
```
<!-- GENERATED:maturity-status END -->

**Nessun adapter è `production-ready`**, e dirlo è il punto di questo modulo. La
Definition of Done non è soddisfatta per nessun motore: mancano l'evidence
manifest per adapter, l'SBOM e la scansione vulnerabilità. Dichiarare
`production-ready` oggi sarebbe esattamente l'overpromise che la scala esiste per
impedire.

### Configurazione: nuclei e i suoi template

nuclei è inutile senza template, e li cerca tramite `$HOME`. Sotto il sandbox
Themis il processo gira come utente non privilegiato con una home diversa, quindi
il checkout `nuclei-templates` dell'operatore è invisibile e il motore esce
diverso da zero con "no templates provided for scan". La directory si dichiara
esplicitamente:

```bash
export THEMIS_NUCLEI_TEMPLATES=/opt/nuclei-templates   # leggibile dall'utente sandbox
olympus themis run nuclei --target http://lab.interno --kind url \
  --scope scope.json --i-am-authorized \
  --signed-manifest engagement.signed.json \
  --manifest-public-key approver.pub.pem \
  --engagement-storage .olympus/engagements
```

`whatweb` merita una nota: l'unica esecuzione live catturata è **fallita** su un
ambiente Ruby rotto (`docs/themis-execution-evidence.md`), quindi l'adapter non ha
mai analizzato output reale del motore. Il parser è coperto da test offline, e lo
stadio si ferma lì.

## Perché la dichiarazione non può mentire

Un registro scritto a mano invecchia e diventa marketing. Per questo
`verify_declarations()` ri-deriva dal repository ciò che è dimostrabile e
segnala ogni affermazione che lo supera:

- una dichiarazione esiste solo per uno scanner effettivamente a catalogo;
- qualsiasi stadio sopra `catalog-only` ha davvero un adapter registrato;
- qualsiasi stadio sopra `catalog-only` cita un'evidenza, **e quel file esiste**;
- `offline-tested` e oltre richiedono una funzione `test_<scanner>_parser*` da
  qualche parte in `tests/unit/` — se il test non c'è, manca la prova offline della dichiarazione. La ricerca copre l'intera suite, così
  gli adapter si possono raggruppare per famiglia senza vincolarli a un file solo;
- `production-ready` non convive con un blocker aperto;
- un adapter registrato ma **non** dichiarato è anch'esso una deriva: sottostimare
  il progetto non è un default sicuro, è comunque un'informazione sbagliata.

`test_declared_ledger_matches_the_repository` asserisce che l'elenco dei problemi
sia vuoto. Se quel test fallisce, si corregge la dichiarazione o si aggiunge
l'evidenza — **mai** l'asserzione.

## Diagnostica per motore

`olympus themis doctor --scanner <nome>` risponde, per un singolo motore, alle
domande che un operatore si pone prima di aggiungerlo a un engagement: è a
catalogo? Olympus ha un adapter nativo? il binario è su PATH e a quale versione
(o, per i motori via API, quali variabili di endpoint/segreto sono impostate —
solo i **nomi**, mai i valori)? a che stadio di maturità è? è pronto per un job
live? `--scanner all` lo fa per tutti i 24 motori; un nome sconosciuto esce `2`.

```bash
olympus themis doctor --scanner nuclei
olympus themis doctor --scanner all
```

## Uso in CI

```bash
# Ispezione: readiness + maturità per ogni motore
olympus themis capabilities

# Gate: fallisce se meno di 15 integrazioni raggiungono live-tested
olympus themis capabilities --min-maturity live-tested --count 15
```

Codici di uscita del gate:

| Codice | Causa |
| --- | --- |
| `0` | La soglia è raggiunta. |
| `2` | Stadio sconosciuto, **oppure** deriva nel registro: è un bug di reporting, non un risultato di readiness, e non deve travestirsi da tale. |
| `4` | Troppo poche integrazioni raggiungono lo stadio richiesto. |

## Aggiungere un'integrazione

Il meccanismo non cambia (vedi `ROADMAP.md`, Fase 5 e prerequisiti D1/D2):

1. registrare la `ScannerSpec` in `olympus/integrations/scanners.py` → `catalog-only`;
2. scrivere l'adapter in `olympus/themis/adapters/<nome>.py` e registrarlo in
   `olympus/themis/registry.py` → `adapter-ready`;
3. aggiungere fixture di output reale e `test_<nome>_parser` → `offline-tested`;
4. eseguire contro un motore reale in lab autorizzato e committare l'evidenza in
   `docs/themis-execution-evidence.md` → `live-tested`;
5. completare la Definition of Done → `production-ready`.

A ogni passo si aggiorna `DECLARED` in `olympus/integrations/maturity.py`. Se si
salta un passo, il verificatore se ne accorge.

## Adapter opzionali via plugin (entry point, `DEV-B`)

Un'installazione professionale può distribuire adapter aggiuntivi come pacchetti
separati, esponendoli nel gruppo di entry point `olympus.scanner_adapters`. La
scoperta è **default-deny** e verificata (`olympus/themis/plugins.py`):

- viene caricato **solo** un plugin il cui nome è nell'allowlist dell'operatore
  (`OLYMPUS_SCANNER_PLUGIN_ALLOWLIST`, nomi separati da virgola; vuota = nessun
  plugin). Un plugin presente ma non approvato è **saltato** e riportato, mai
  caricato implicitamente;
- un plugin approvato deve risultare una sottoclasse **concreta** di
  `ScannerAdapter`, altrimenti è **rifiutato** con motivazione (anche se l'import
  fallisce: un plugin difettoso non interrompe la scoperta degli altri);
- un plugin **non può mai oscurare** un adapter nativo: `available_adapters()`
  dà sempre precedenza al registry di prima parte, quindi un plugin approvato col
  nome `nmap` non sostituisce l'adapter integrato.
- nomi duplicati, nomi riservati o malformati, classi astratte, nomi di adapter
  discordanti e override del confine `run`/`resolve` sono rifiutati. Il runtime
  Themis e la preview usano lo stesso resolver; il report capability include
  provenienza e versione della distribuzione. Questi metadati non attestano la
  firma o la sicurezza del pacchetto, e la maturità resta `catalog-only`.

In questo modo la superficie di supply-chain resta esplicita: un entry point
malevolo sul sistema non viene eseguito finché l'operatore non ne approva il nome.
La **firma crittografica** dei plugin (oltre all'allowlist per nome) è tracciata a
parte in [`ROADMAP.md`](ROADMAP.md) sotto `DEV-B`.

## Riferimenti

- Catalogo e licenze: [`docs/scanner-matrix.md`](scanner-matrix.md)
- Evidenze di esecuzione reale: [`docs/themis-execution-evidence.md`](themis-execution-evidence.md)
- Definition of Done: [`ROADMAP.md`](ROADMAP.md)
- Licenze di terze parti: [`THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md)
