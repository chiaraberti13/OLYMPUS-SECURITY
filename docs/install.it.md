# Installazione e uso quotidiano

[English](install.md)

Argus e Themis nativi e il catalogo dei motori specialistici da un'unica copia del
repository. I comandi sono per Linux Debian o Ubuntu; su RHEL e Arch cambia il gestore di
pacchetti.

Themis usa il piano di controllo nativo di Olympus (archivio dei job su SQLite, migrazioni
e worker nativi): **niente Redis, Celery o Alembic**. La preparazione obbligatoria di
ambito, identità e TLS è descritta nella [guida al runtime](themis-runtime.md).

## 1. Installazione di base

```bash
git clone https://github.com/chiaraberti13/olympus-security
cd olympus-security
python -m pip install -e ".[dev]"
olympus --version
olympus doctor            # controlla programmi, servizi e dipendenze
```

## 2. Dipendenze di Argus e Themis

```bash
olympus argus --help                      # già compreso nel pacchetto base
bash scripts/setup-vendored-tools.sh      # installa il runtime .[themis,dev]
# oppure:
pip install -e ".[themis]"                # API, Web e worker nativi di Themis
```

## 3. Themis su un solo computer

```bash
mkdir -p .olympus/scopes
# Metti qui i documenti di ambito validati, con nome <scope-id>.json
export OLYMPUS_THEMIS_API_KEY='<almeno 32 caratteri casuali>'
olympus themis migrate --database .olympus/themis-jobs.sqlite3   # crea o aggiorna l'archivio dei job
olympus themis api --scope-directory .olympus/scopes             # terminale 1
olympus themis workers --database .olympus/themis-jobs.sqlite3   # terminale 2 o supervisore
olympus themis scan --scanner nmap --target example.com \
  --kind domain --scope-id customer-1 --i-am-authorized
```

Con `--ssl-certfile` e `--ssl-keyfile` l'API può ascoltare fuori da localhost; server e
client rifiutano l'HTTP remoto in chiaro. Sostituisci `example.com` con un bersaglio per
cui hai un'autorizzazione scritta.

### Interfaccia Web

```bash
olympus themis migrate --database .olympus/themis-jobs.sqlite3   # prepara l'archivio dei job
olympus themis doctor                        # controlla Web, archivio, scansioni reali, segreti e scanner
olympus themis serve --host 127.0.0.1 --port 8600 \
  --scope-directory .olympus/scopes \
  --ssl-certfile cert.pem --ssl-keyfile key.pem   # applicazione Web (terminale 1)
olympus themis workers --database .olympus/themis-jobs.sqlite3   # worker (terminale 2)
```

I cookie dell'interfaccia sono `Secure`: usa HTTPS anche in locale. Per fermare un
processo premi Ctrl-C; la scansione in corso viene annullata. Per ripartire da zero,
ferma i processi ed elimina l'archivio SQLite (`.olympus/themis-jobs.sqlite3`) e la
cartella dei report. Il primo utilizzo è spiegato nella
[guida all'interfaccia Web](web-guide.it.md).

## 4. Themis con Docker

La configurazione Compose è nativa e non richiede un broker: `themis-migrate` (migrazioni),
`themis-api` (API HTTPS), `themis-app` (Web HTTPS) e `themis-worker`. Certificati TLS,
registro delle identità e ambiti sono montati in sola lettura e **vanno preparati prima
dell'avvio**: i file richiesti sotto `.olympus/` sono elencati nella
[guida al runtime](themis-runtime.md). API e Web usano solo la rete interna `control`;
worker e motori facoltativi usano solo `scan-egress`; la migrazione non ha rete e nessun
servizio sta su due reti. Questa separazione non limita ancora l'uscita degli scanner ai
soli indirizzi e porte dell'ambito.

```bash
docker compose up --build                  # avvia migrazione, API, Web e worker
docker compose ps                          # stato dei servizi
docker compose logs -f themis-app          # segui i registri
docker compose down                        # ferma
docker compose down -v                     # ferma ED ELIMINA il volume themis-data
docker compose pull && docker compose up --build -d   # aggiorna

# Con gli scanner open source nell'immagine del worker:
docker compose -f docker-compose.yml -f docker-compose.scanners.yml up --build
```

Copia `.env.docker.example` in `.env` per cambiare `THEMIS_API_PORT`, `THEMIS_WEB_PORT`,
`THEMIS_ENABLE_LIVE_SCANS` e, se serve, `THEMIS_ZAP_API_KEY`. L'API risponde su
`127.0.0.1:${THEMIS_API_PORT:-8443}`, il Web su `127.0.0.1:${THEMIS_WEB_PORT:-8600}`. Il
volume `themis-data` contiene archivio, registro di audit e report: evita
`docker compose down -v` se vuoi conservare evidenze e job.

## 5. Scanner

`docker/Dockerfile.scanners` installa 19 scanner open source. Per vedere che cosa è
davvero presente:

```bash
olympus themis scanners --check      # disponibilità, licenza e classe di rischio
olympus themis deps                  # Web, scanner e versioni
```

I 5 motori commerciali o basati su API (zap, openvas, nessus, burp, acunetix) richiedono
installazione manuale, licenza e variabili `THEMIS_*`: vedi la
[matrice degli scanner](scanner-matrix.md). Le scansioni reali richiedono anche
`THEMIS_ENABLE_LIVE_SCANS=true`, un'autorizzazione e un ambito; in caso contrario
l'esecuzione viene rifiutata o risulta non disponibile. La simulazione parte solo se la
chiedi in modo esplicito.

## 6. Diagnostica

```bash
olympus doctor            # tutto l'ecosistema: Python, git, Docker, curl, scanner
olympus themis doctor     # Themis: Web, archivio, report, scansioni reali, segreti, scanner
olympus argus doctor      # Argus: dnspython, phonenumbers, chiavi API facoltative
```

I comandi `doctor` dicono se un segreto è *impostato*, mai il suo valore.

## 7. Dipendenze da installare a mano

| Dipendenza | Serve per | Installazione |
| --- | --- | --- |
| 19 scanner open source | Scansioni reali con Themis | `docker-compose.scanners.yml` o `docker/Dockerfile.scanners` |
| OWASP ZAP | Scanner `zap` | Demone o immagine Docker di ZAP e configurazione API |
| OpenVAS/GVM | Scanner `openvas` | Stack Greenbone GVM, Docker o manuale |
| Nessus, Burp, Acunetix | I rispettivi scanner | Installatore del produttore, licenza e configurazione API |

## Piattaforme realmente provate

| | Verificato dalla suite di test | Non verificato |
| --- | --- | --- |
| **Sistema** | Ubuntu, suite completa; macOS e Windows, comandi principali | L'isolamento degli scanner su macOS e Windows |
| **Python** | Da 3.11 a 3.14; l'isolamento su 3.11 | L'isolamento da 3.12 a 3.14 |

L'isolamento che limita gli scanner usa funzioni POSIX assenti in Windows.
