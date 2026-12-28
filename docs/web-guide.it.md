# Guida all'interfaccia Web

[English](web-guide.md)

Questa guida segue una valutazione dall'accesso al report. Per rotte, permessi e scelte
di progetto vedi il [riferimento tecnico](web.md), in inglese; per installare e avviare
il server vedi [installazione](install.it.md).

## 1. Accedi

Apri l'indirizzo del tuo server Olympus e inserisci la chiave API ricevuta da chi lo
amministra. La chiave viene scambiata con una sessione e non resta nel browser. Dopo
dieci tentativi errati in un minuto dallo stesso indirizzo, attendi un minuto prima di
riprovare.

Se Safari torna alla pagina di accesso dopo una chiave corretta, l'indirizzo inizia con
`http://`: Safari conserva la sessione solo con `https://`.

L'intestazione resta disponibile in ogni pagina:

- **IT** o **EN** cambia la lingua. La scelta viene ricordata in questo browser.
- Il pulsante rotondo passa dal tema chiaro a quello scuro.
- Il menu raggruppa le pagine per compito e mostra solo quelle che la tua chiave può
  aprire.

## 2. Avvia una valutazione

1. Apri **Valutazioni → Nuova valutazione**.
2. Scegli il bersaglio, l'ambito registrato che lo autorizza e il tipo di lavoro.
   Olympus sceglie uno strumento pronto, oppure puoi sceglierlo tu.
3. Seleziona **Anteprima**. Non parte ancora nulla: vedi la classe di rischio, che cosa
   verrà contattato e se il motore è pronto.
4. Conferma di essere autorizzato e seleziona **Avvia scansione**.

Se non sai quale scanner usare, **Smart Scan** propone una sequenza ordinata di
passaggi per un bersaglio. Prepara ogni passaggio, ma non ne avvia nessuno da solo.

## 3. Segui il job

La pagina del job si aggiorna da sola. Al termine, **Esito** spiega il risultato.
Leggilo prima dei finding: *Copertura parziale* significa che qualcosa non è stato
controllato, quindi un elenco breve non dimostra che il bersaglio sia sicuro.

La stessa pagina elenca i finding del job, dal più rischioso: aprine uno per leggere perché è
stato segnalato, con quale motore e che cosa lo confermerebbe. Offre anche il report. Il
report di un job parziale lo dichiara nel titolo. Finding e report richiedono il
permesso `findings:read`.

### Ripetila

Dalla pagina del job, **Ripeti a intervalli** apre **Valutazioni → Programmi** con quel job
già selezionato. Aggiungi altri job sullo stesso bersaglio se ti servono più strumenti, poi
scegli l'intervallo e l'ultimo giorno. La pagina del programma mostra che cosa è nuovo,
risolto o ricomparso dopo ogni esecuzione completa. Alla scadenza deve esserci un worker
attivo.

## 4. Esamina i finding

**Risultati → Finding** elenca i finding importati nel catalogo, in ordine di rischio. Filtra per
gravità, stato, fonte, etichetta o testo, poi apri un titolo per vedere le evidenze e
registrare una decisione, per esempio *Confermato* o *Falso positivo*, con il motivo.

## 5. Scarica il report

La pagina del job esporta ciò che quel job ha trovato. I collegamenti sopra la tabella
dei finding esportano esattamente quelli che hai filtrato. HTML,
Markdown e PDF usano la lingua dell'interfaccia; JSON, CSV e SARIF servono ad altri
programmi e non cambiano con la lingua. Titoli e descrizioni restano nella lingua dello
strumento che li ha prodotti.

## Strumenti di analisi

Queste pagine analizzano solo ciò che incolli. Non inviano nulla ad altri sistemi.

| Modulo e pagina | Cosa fare | Come leggere il risultato |
|---|---|---|
| Themis · `/jobs` | Apri il job che ti interessa dal registro. | Controlla stato e copertura prima di interpretare i finding. Un job parziale lascia una parte della valutazione incompleta. |
| Vulcan · `/explain`, `/correlations` | Incolla un finding JSON in Spiega, oppure una lista di finding in Correlazioni. Premi **Spiega** o **Correla**. | Usa la motivazione per risalire ai dati che sostengono una conclusione. Una correlazione segnala una relazione da verificare. |
| Apollo · `/apollo` | Scegli il formato della telemetria, incolla gli eventi e premi **Valuta**. | Confronta regola ed evento per ciascun alert. Controlla le righe scartate e il relativo motivo prima di valutare una prova senza alert. |
| Minerva · `/minerva` | Incolla il registro di custodia JSON e premi **Verifica l'integrità**. | Leggi separatamente integrità della catena, ancoraggio delle evidenze e stato della firma. Anche una catena integra può essere priva di firma. |
| Metis · `/metis` | Seleziona il formato del documento, incolla il testo e premi **Estrai**. | Consulta gli indicatori per tipo e valore. Nella tabella degli elementi scartati trovi il motivo di ogni omissione. |
| Athena · `/athena` | Nel modulo **Crea un piano** inserisci profilo, riferimenti di ingaggio e perimetro da riesaminare. Premi **Crea piano**. | Verifica il perimetro riportato nell’anteprima e conserva i digest del piano e dello scope per il confronto successivo. |
| Argus · `/argus` | Inserisci un dominio e la risposta JSON di Certificate Transparency già acquisita. Premi **Estrai**. | Leggi i sottodomini estratti dal documento. Il conteggio riguarda soltanto l’input fornito. |
| Artemis · `/artemis` | Inserisci etichetta URL, stato e header di una risposta HTTP acquisita, uno per riga. Il corpo è facoltativo. Premi **Rileva l'impronta**. | Per ciascun prodotto rilevato consulta la colonna Evidenza per individuare il dato che ha determinato il riconoscimento. |
| Helios · `/helios` | Inserisci un banner acquisito, una porta o entrambi e premi **Identifica**. | Leggi **Identificato da**. Il valore `port` indica una convenzione sulla porta; `banner` indica un riscontro nel testo acquisito. |
| Hermes · `/hermes` | Assegna un’etichetta al campione, incolla il testo e premi **Analizza**. | Individua la riga e la regola che hanno prodotto il riscontro. Il valore è mascherato e il fingerprint aiuta a riconoscere i duplicati. |
| Proteus · `/proteus` | Compila ingaggio, oggetto, mittente e URL di destinazione, poi premi **Verifica**. | Confronta i metadati normalizzati con quelli attesi. La pagina convalida i campi senza inviare messaggi. |
