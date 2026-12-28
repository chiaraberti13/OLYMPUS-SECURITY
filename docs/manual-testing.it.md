# Prove manuali

[English](manual-testing.md)

Un comando prepara Olympus sul tuo computer con dati inventati; un altro esegue tutte le
prove automatiche. Poi restano i controlli che solo una persona può fare, elencati qui con
l'esito atteso. Nulla contatta la rete: ogni bersaglio è un indirizzo riservato alla
documentazione.

## Che cosa serve

- Linux, macOS oppure Windows con [WSL](https://learn.microsoft.com/windows/wsl/install).
- [Python](https://www.python.org/downloads/) 3.11 o successivo e
  [Git](https://git-scm.com/downloads).
- [Node.js](https://nodejs.org/) per le prove automatiche dell'interfaccia Web.
- Facoltativi: [Nmap](https://nmap.org/download) per la sezione 3 e
  [Docker](https://docs.docker.com/get-started/get-docker/) per la sezione 8.

Ogni CI avvia l'ambiente su Linux e macOS. Su WSL i comandi sono gli stessi, ma nessuno li ha
ancora eseguiti lì: segna anche questo tra gli esiti.

## Avvia l'ambiente

```bash
git clone https://github.com/chiaraberti13/olympus-security
```

```bash
cd olympus-security
```

```bash
OLYMPUS_LANGUAGE=it python3 scripts/local_env.py start
```

La prima volta scarica le librerie. Alla fine stampa l'indirizzo dell'interfaccia Web e la
chiave d'accesso. Lascia aperto il terminale: **Ctrl-C** ferma tutto. Tutto sta in
`.olympus/local`, che Git ignora.

Il browser avvisa che il certificato non è riconosciuto: è creato in quel momento, solo per
questo computer. Scegli «Avanzate» e prosegui. Non farlo mai su un sito che non hai avviato tu.

## Esegui le prove automatiche

In un secondo terminale, nella stessa cartella:

```bash
OLYMPUS_LANGUAGE=it python3 scripts/local_env.py test
```

Ogni riga dice `superata`, `FALLITA` o `non eseguita`, con il motivo e il file di log. Una
prova non eseguita non è una prova superata. Per eseguirne solo alcune scrivi una parte del
nome, per esempio `test unit` o `test firefox`. Con `--all` si aggiungono copertura,
mutazioni, prestazioni e container: possono servire decine di minuti.

Su Linux i browser possono chiedere librerie di sistema. Questo comando le installa:

```bash
sudo .olympus/local/venv/bin/python -m playwright install-deps
```

## Elenco dei controlli manuali

Per ogni riga annota **sì**, **no** o **non provato**. Se è «no», copia che cosa hai visto.

### 1. Accesso e pagine

| N. | Che cosa fare | Che cosa deve succedere |
|---|---|---|
| 1.1 | Apri l'indirizzo e scrivi una chiave sbagliata | «Credenziale non valida.», senza altri dettagli |
| 1.2 | Incolla la chiave stampata nel terminale | Si apre la Panoramica con tre job: uno completato, uno con copertura parziale, uno annullato |
| 1.3 | Premi **EN**, poi **IT** | Tutta la pagina cambia lingua, senza parole rimaste nell'altra |
| 1.4 | Premi il pulsante rotondo, poi ricarica la pagina | Il tema passa da chiaro a scuro e resta scelto |
| 1.5 | Apri ogni voce del menu | Nessun errore; testi leggibili e nessuna tabella che esce dalla pagina |
| 1.6 | Restringi la finestra alla larghezza di un telefono | Compare **Menu**; la pagina non scorre di lato |
| 1.7 | Premi **Esci**, poi apri di nuovo `/jobs` | Torna la pagina di accesso |

### 2. Risultati

| N. | Che cosa fare | Che cosa deve succedere |
|---|---|---|
| 2.1 | Apri **Risultati → Finding** | Tre finding, dal rischio più alto (90) al più basso (30) |
| 2.2 | Scegli gravità minima **Alta** e applica i filtri | Resta solo «Administration page open» |
| 2.3 | Apri quel finding, scegli **Confermato** e registra il passaggio | Lo stato cambia e la storia mostra ora, vecchio stato, nuovo stato e autore |
| 2.4 | Scegli **Rischio accettato** senza scrivere il motivo | Il passaggio viene rifiutato e il motivo richiesto |
| 2.5 | Scarica il report **HTML** e il **PDF** e aprili | Stessi finding della pagina, testo leggibile, nessuna parte tagliata |
| 2.6 | Apri **Confronto tra scansioni** | Un finding nuovo, uno risolto («Telnet service exposed»), due persistenti |
| 2.7 | Apri dalla Panoramica il job con copertura parziale | È scritto chiaramente che il risultato non è completo |

### 3. Una nuova valutazione

Richiede Nmap installato: serve a Olympus per proporre lo strumento. Qui le scansioni reali
sono disattivate, quindi Nmap non parte.

| N. | Che cosa fare | Che cosa deve succedere |
|---|---|---|
| 3.1 | **Nuova valutazione**: bersaglio `example.com`, tipo **Dominio**, ambito `local-lab`, attività **Rete**, poi **Anteprima** | Rifiutata: il bersaglio non è nell'ambito. Il modulo conserva i valori scritti |
| 3.2 | Cambia bersaglio in `192.0.2.10` e tipo in **Host o indirizzo IP** | L'anteprima mostra rischio, comando esatto e durata massima; nulla è ancora partito |
| 3.3 | Prova ad avviare senza spuntare l'autorizzazione | Il browser chiede di spuntarla |
| 3.4 | Spunta e avvia | «Non è stata eseguita alcuna scansione», con il motivo: le scansioni reali sono disattivate |

### 4. Strumenti di analisi

Incolla il contenuto del file indicato, che si trova nella cartella del progetto.

| N. | Che cosa fare | Che cosa deve succedere |
|---|---|---|
| 4.1 | **Hermes**: `examples/input/hermes-demo.txt` | Un possibile segreto, con il valore mascherato |
| 4.2 | **Minerva**: `examples/output/minerva-custody.json` | Catena verificata, due voci |
| 4.3 | Come sopra, dopo aver cambiato una lettera di un nome nel testo | La catena non è più valida |
| 4.4 | **Metis**: `203.0.113.9 evil.example.com CVE-2024-3094` | Tre indicatori: un indirizzo, un dominio, una CVE |

### 5. Riga di comando e interfaccia da terminale

Attiva prima l'ambiente:

```bash
source .olympus/local/venv/bin/activate
```

| N. | Che cosa fare | Che cosa deve succedere |
|---|---|---|
| 5.1 | `OLYMPUS_LANGUAGE=it olympus --help` | Aiuto in italiano |
| 5.2 | `olympus --help` | Lo stesso aiuto in inglese |
| 5.3 | `OLYMPUS_LANGUAGE=it olympus themis preview nmap` | Errore d'uso in italiano, che nomina l'opzione mancante |
| 5.4 | `OLYMPUS_LANGUAGE=it olympus` | Si apre l'interfaccia a schermo intero; si usa solo con la tastiera e si chiude con **Q** |

### 6. Accessibilità, con strumenti reali

È la parte che i test non possono sostituire. Percorri accesso, Finding e Nuova valutazione.

| N. | Che cosa fare | Che cosa deve succedere |
|---|---|---|
| 6.1 | Usa solo la tastiera: **Tab**, **Invio**, **Esc** | Si vede sempre dove sei; il primo Tab propone di saltare al contenuto |
| 6.2 | Accendi un lettore di schermo ([NVDA](https://www.nvaccess.org/) su Windows, VoiceOver con **Cmd-F5** su macOS) | Legge titoli, etichette dei campi, gravità e stato; annuncia gli errori |
| 6.3 | Con il lettore, percorri la tabella dei finding | Ogni cella è letta con la sua intestazione |
| 6.4 | Su Windows attiva un [tema a contrasto elevato](https://support.microsoft.com/windows/fedc744c-90ac-69df-aed5-c8a90125e696) | Pulsanti, campi e pagina corrente restano riconoscibili |
| 6.5 | Ingrandisci il browser al 200% e al 400% | Tutto resta leggibile senza scorrere di lato, tranne dentro le tabelle |

### 7. Safari e altri browser

| N. | Che cosa fare | Che cosa deve succedere |
|---|---|---|
| 7.1 | Ripeti le sezioni 1 e 2 in Safari su macOS | Stesso comportamento |
| 7.2 | Apri la [demo pubblica](https://olympus-security-phi.vercel.app/it) da un telefono | Pagine leggibili, senza scorrere di lato |
| 7.3 | Ripeti la sezione 1 in Firefox | Stesso comportamento |

### 8. Una scansione reale, facoltativa

Serve Docker e richiede l'autorizzazione sul bersaglio. Usa soltanto un container avviato da
te. I passi sono all'inizio di
[`labs/l3/run.sh`](https://github.com/chiaraberti13/olympus-security/blob/main/labs/l3/run.sh).
L'esito atteso è una prova firmata in `.olympus/out`.

## Ricomincia o elimina tutto

Ferma prima l'ambiente con **Ctrl-C**. Per ripartire da dati nuovi:

```bash
python3 scripts/local_env.py reset
```

Per eliminare anche i programmi installati:

```bash
python3 scripts/local_env.py reset --all
```

## Se qualcosa non va

- **La porta è occupata:** `python3 scripts/local_env.py start --web-port 8700 --api-port 8500`.
- **Un servizio si ferma:** il motivo è nei file di `.olympus/local/logs`.
- **Su Debian e Ubuntu manca `venv`:** `sudo apt install python3-venv`.
- **Hai trovato un difetto:** apri una
  [segnalazione](https://github.com/chiaraberti13/olympus-security/issues) con il numero del
  controllo, il browser e che cosa hai visto. Per un problema di sicurezza segui
  [SECURITY.md](../SECURITY.md).
