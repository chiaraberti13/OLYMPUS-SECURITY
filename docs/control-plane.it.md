# Avviare il control plane

[English](control-plane.md)

Il control plane è formato dall'API, dall'interfaccia Web e dai worker che eseguono le
scansioni in coda. I processi condividono un database SQLite: niente Redis o Celery. Questa
pagina riporta i comandi; il [riferimento del runtime](themis-runtime.md) descrive identità,
chiavi, rotazione e ripristino, e la [guida all'interfaccia Web](web-guide.it.md) spiega come
usarla.

## 1. Prepara

```bash
python -m pip install -e ".[themis,report]"
mkdir -p .olympus/scopes
olympus themis migrate --database .olympus/themis-jobs.sqlite3
olympus themis doctor
```

Metti in `.olympus/scopes` un file di scope per ogni cliente: il nome del file, senza
`.json`, è lo scope che un job indica. `olympus scope init themis` ne scrive uno. Poi imposta
la credenziale, almeno 32 caratteri casuali:

```bash
export OLYMPUS_THEMIS_API_KEY='<almeno 32 caratteri casuali>'
```

Questa chiave condivisa può solo leggere le capacità. Per inviare job o leggere i finding,
assegna a ogni persona una voce nel [registro delle identità](themis-api-identities.md). Con
più utenti l'API accetta anche token OIDC verificati offline (`--oidc-issuer`,
`--oidc-audience`, `--oidc-jwks`); è comunque il registro a decidere che cosa può fare
ciascuno.

## 2. Avvia

Le sessioni del browser richiedono HTTPS, anche su questo computer. `serve` e `web` sono lo
stesso comando.

```bash
olympus themis serve --scope-directory .olympus/scopes \
  --ssl-certfile cert.pem --ssl-keyfile key.pem \
  --engagement-storage .olympus/engagements \
  --manifest-public-key approver-ed25519-public.pem \
  --findings-directory .olympus/findings \
  --findings-storage .olympus/finding-transitions.sqlite3
```

In un secondo terminale avvia un worker:

```bash
olympus themis workers --database .olympus/themis-jobs.sqlite3 \
  --engagement-storage .olympus/engagements \
  --manifest-public-key approver-ed25519-public.pem
```

`olympus themis api` avvia la sola API, con le stesse opzioni.

- **Autorizzazione.** Con `--engagement-storage` e `--manifest-public-key` ogni invio
  richiede un manifest firmato. Il worker ha bisogno delle stesse due opzioni: ricontrolla
  firma, scadenza e revoche subito prima della scansione e rifiuta un job senza manifest.
- **Le scansioni reali** sono disattivate finché non imposti `THEMIS_ENABLE_LIVE_SCANS=true`.
- **Job in parallelo.** Tutti i worker sullo stesso database condividono un solo limite, in
  origine un job alla volta. Per alzarlo, dai a ogni worker lo stesso
  `--max-concurrent-jobs`.
- **Finding.** `--findings-directory` riempie il catalogo dei finding e `--findings-storage`
  conserva le decisioni prese, in un registro che si può solo allungare.

Ferma ogni processo con Ctrl-C: un worker annulla la scansione in corso prima di chiudersi.
Con `workers --once` un worker elabora un solo job e restituisce il suo
[codice di uscita](run-status.md).

## 3. Invia da riga di comando

```bash
olympus themis jobs submit nmap --target example.com --scope themis-scope.json \
  --signed-manifest signed-manifest.json --manifest-public-key approver-public.pem \
  --engagement-storage .olympus/engagements --i-am-authorized
olympus themis jobs work
```

La riga di comando richiede sempre il manifest firmato. Un laboratorio che controlli
direttamente può usare invece `--lab-policy` con `olympus themis run`: vedi la
[politica di esecuzione](policy.md).

## 4. Docker

Prepara prima scope, identità e file TLS, come descritto nel
[riferimento del runtime](themis-runtime.md).

```bash
docker compose up --build
```

Per aggiungere gli scanner open source all'immagine del worker:

```bash
docker compose -f docker-compose.yml -f docker-compose.scanners.yml up --build
```

| Aspetto | Installazione |
| --- | --- |
| Servizi | `themis-migrate`, `themis-api`, `themis-app`, `themis-worker` |
| Indirizzi | API `https://localhost:8443`, Web `https://localhost:8600`, solo da questo computer |
| Dati | Volume `themis-data`; `docker compose down -v` lo cancella |
| Protezione | Identità e TLS obbligatori, utente senza privilegi, file system in sola lettura, scansioni reali disattivate |
| Scanner | Solo nel worker; se uno manca la copertura è parziale e il risultato lo dichiara |
