# Aggiornare gli engine esterni

Roadmap: **TOOLS-4**. Questa è la procedura operativa per portare un engine (o una
sua dipendenza dati) a una nuova versione **in modo controllato e riproducibile**.
Il principio è uno solo: la versione che gira è **esattamente** quella dichiarata nel
manifest, e il manifest è l'**unica fonte di verità**.

In breve:

| Che cosa | Comando |
| --- | --- |
| C'è una versione nuova? Il pin esiste ancora? | `olympus engines check-updates` |
| Vedere la modifica senza scrivere nulla | `olympus engines update httpx --to v1.13.1` |
| Scrivere la modifica nei file | lo stesso comando con `--apply` |
| Rifare i lock delle dipendenze | `python scripts/lock_engine_environments.py wapiti` |

## 1. Che cosa è pinnato, e dove

Ogni engine ha un manifest `src/olympus/engines/<nome>/engine.toml`. Il pin vive in
`[engine]` (e nel `[engine.source]` corrispondente) e la sua forma dipende da
`distribution`:

| `distribution` | Campo di pin | Forma |
| --- | --- | --- |
| `go` | `pinned_version` | tag di modulo, es. `v3.11.1` (sempre con `v`) |
| `pip` | `pinned_version` + `source.package` | `nome==X.Y.Z` |
| `gem` | `pinned_version` + `source.package` | `nome -v X.Y.Z` |
| `git` | `source.commit` (+ `pinned_version` come tag leggibile) | **commit SHA-1 a 40 cifre** |
| `binary` | `source.sha256` (+ `source.url`) | checksum SHA-256 del file |
| `docker` | `source.digest` | `sha256:…` (mai un tag mobile) |
| `api` | — | nessun pin: prodotto esterno, mai eseguito |

Riferimenti mobili (`latest`, `main`, `master`, `head`, …) sono **vietati** dallo
schema (`olympus.engines.schema.MOBILE_REFERENCES`): un manifest che ne contiene uno
non valida. Il comando d'installazione mostrato all'operatore è **derivato** dal pin
(`EngineManifest.install_command()`, esposto agli adapter via
`olympus.engines.loader.install_hint`), quindi non può divergere dalla versione che
la build verifica — niente `@latest`, niente pacchetto sbagliato.

Le **dipendenze dati** (es. i template di nuclei) sono pinnate allo stesso modo in
`src/olympus/engines/_data/<nome>.toml` (per commit), perché cambiano ciò che
l'engine trova senza alcuna modifica al codice.

## 2. Policy di aggiornamento (`update_policy`)

Ogni manifest dichiara la cadenza con cui il pin va rivisto. Non è un automatismo: è
l'impegno che il team si prende sul *quando* guardare, e quanto salto è accettabile
senza una revisione dedicata dell'adapter.

| `update_policy` | Significato | Esempi |
| --- | --- | --- |
| `patch` | Solo correzioni (`X.Y.Z` → `X.Y.Z+1`). Aggiornabile con la sola suite verde. | — |
| `minor` | Fino a nuove feature compatibili (`X.Y` → `X.Y+1`). Rileggere le note di rilascio per cambi di output. | engine con parser stabile |
| `major` | Cambi potenzialmente rotti (`X` → `X+1`). Richiede revisione dell'adapter e nuovi test di contratto. | — |
| `manual` | Nessuna cadenza: il progetto upstream è lento, archiviato o il salto va sempre valutato a mano. | nmap, nuclei-templates |

Un cambio di **major**, o il passaggio di un engine `git` a un nuovo commit che
altera il formato di output, **non è mai** un semplice bump del pin: va accompagnato
dall'adeguamento del parser dell'adapter e dei test di contratto (vedi §4).

## 3. Procedura

1. **Controlla gli upstream.** `olympus engines check-updates` interroga GitHub, PyPI e
   RubyGems e non modifica nulla. Ogni pin riceve uno stato:

   | Stato | Significato |
   | --- | --- |
   | `current` | il pin è l'ultima versione stabile |
   | `update-available` | c'è una versione nuova e la `update_policy` la ammette (exit 1) |
   | `held-by-policy` | c'è una versione nuova, ma il salto va deciso a mano |
   | `pin-not-found` | la versione pinnata non è più pubblicata (exit 6) |
   | `pin-moved` | il tag punta a un commit diverso da quello pinnato: possibile manomissione (exit 6) |
   | `unreachable` | l'indirizzo è sbagliato o non risponde (exit 6) |

2. **Leggi le note di rilascio**, cercando cambi nell'output che l'adapter legge.
3. **Prepara la modifica** dalla radice di un checkout dei sorgenti:
   `olympus engines update <nome> --to <versione>`. Il comando cerca la versione
   all'upstream, risolve il commit completo per gli engine `git` e mostra le differenze
   di manifest e `docker/Dockerfile.scanners`. Un salto oltre la `update_policy` richiede
   `--beyond-policy`. Con `--apply` scrive i file; se il manifest risultante non è valido,
   li rimette com'erano.
4. **Rifai il lock** per gli engine Python e Ruby:
   `python scripts/lock_engine_environments.py <nome>`. Il file `docker/locks/<nome>.txt`
   elenca ogni dipendenza con versione e hash; l'immagine non installa altro. Per gli
   engine Go le dipendenze sono quelle del loro `go.mod`, verificate con `sum.golang.org`.
5. **Rigenera l'inventario**: `python scripts/generate_engine_inventory.py --write`.
6. **Adegua adapter e test** se il formato di output cambia. Metti `reviewed = true`
   **solo** quando `timeout_seconds` e `resource_profile` sono stati *misurati*.
7. **Esegui i controlli** (§4) e pubblica con un messaggio che cita il salto di versione.

Una dipendenza con vulnerabilità note, che l'engine fissa a una versione vecchia, si
sposta alla versione corretta: in `SECURITY_OVERRIDES` dello script dei lock per Python e Ruby
(`cryptography` di dirsearch, `uri` di WPScan), accanto a `go_engine` in
`docker/Dockerfile.scanners` per i motori Go. Tre controlli bloccanti in CI la trovano: `pip-audit` sui lock
Python, `scripts/audit_scanner_engines.py ruby` sui lock Ruby e
`scripts/audit_scanner_engines.py go` sui programmi Go presenti nell'immagine. Una deroga va in
`.github/audit-exceptions.toml`, con motivo e scadenza. Il job dell'immagine pubblica anche
l'elenco completo dei componenti (`scanner-image-sbom`, formato CycloneDX).

## 4. Verifica (gate che tengono il pin onesto)

Nessun aggiornamento è "fatto" senza questi controlli verdi:

- `pytest -m "not container and not live_lab"` — in particolare:
  - `tests/unit/test_engine_manifests.py`: il manifest valida, il pin non è mobile,
    l'adapter dichiarato si importa.
  - `tests/unit/test_engine_install_hints.py`: l'hint d'installazione **uguaglia** il
    comando pinnato del manifest e non contiene riferimenti mobili o pacchetti errati.
  - `tests/unit/test_engine_dockerfile_pins.py`: `docker/Dockerfile.scanners`
    installa **esattamente** il pin del manifest (tag per go, `==`/`-v` per
    pip/gem, `git_pin … <commit> …` per git).
  - `tests/unit/test_engine_locks.py`: ogni ambiente Python e Ruby ha il suo lock, con il
    pin del manifest e un hash per ogni file.
  - `tests/unit/test_engine_inventory_doc.py`: `docs/engines/INVENTORY.md` è
    rigenerato.
- `ruff check` · `ruff format --check` · `mypy --strict src/olympus`.
- `olympus engines doctor` sull'host (o nell'immagine): presenza, engine corretto
  (non un omonimo), versione/commit allineati al pin, dipendenze dati al commit
  giusto. Exit **8** (`ENGINE_MISSING`) se un `mandatory` non è a posto.
- **CI `scanner-image`** (`.github/workflows/docker-build.yml`): su ogni modifica
  sotto `src/olympus/engines/**` ricostruisce l'immagine e lancia
  `scripts/smoke_scanner_image.py`, che esegue il `presence_probe` di ogni engine
  *dentro l'immagine* e, per gli engine `git`, verifica `git rev-parse HEAD` contro
  il commit pinnato. È il precursore di `olympus engines doctor --strict`.

Se un controllo applicabile fallisce, si corregge e si ripete **prima** del push.

## 5. Rollback

Il pin è un dato in git, quindi ci sono due modi equivalenti di tornare indietro:

- `olympus engines update <nome> --to <versione precedente> --beyond-policy --apply`;
- ripristinare i file con git.

Un test (`tests/unit/test_engine_updates.py`) applica un aggiornamento, torna alla versione
precedente e verifica che ogni file sia identico a prima. Rifai poi il lock e i controlli
della §4.

## 6. Che cosa resta manuale

- La lettura delle note di rilascio e l'adeguamento del parser.
- Il livello L3 (scansione reale con evidenza firmata) va ripetuto sulla nuova versione:
  fino ad allora `engines doctor` lo segna `outdated`.
