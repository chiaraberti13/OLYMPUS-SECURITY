# Interfaccia da terminale di Olympus

[English](tui.md)

`olympus ui` è l'interfaccia da tastiera per tutti i comandi di Olympus. Usa gli stessi
oggetti Typer/Click della riga di comando: i nuovi strumenti compaiono da soli, senza un
secondo catalogo da mantenere.

![Interfaccia da terminale di Olympus](images/olympus-tui.png)

## Uso

- Le **frecce** selezionano strumenti e comandi.
- **Tab** passa dal riquadro degli strumenti a quello dei comandi.
- **Invio** apre il comando selezionato.
- **F5** lo esegue con gli argomenti inseriti nella vista di esecuzione.
- **Ctrl+C** chiede di terminare il processo figlio.
- **Esc** torna all'elenco dei comandi quando nessun processo è in corso.
- **F1** apre la guida e **F10** riporta al menu degli strumenti.

La vista di esecuzione avvia `python -m olympus.cli` con un vettore di argomenti fisso e
senza shell. Output ed errori confluiscono in un registro di dimensione limitata e il
codice di uscita reale resta visibile. L'interfaccia quindi non reinterpreta i risultati
e non sostituisce gli output destinati ad altri programmi.

### Lingua

L'interfaccia è disponibile in italiano e in inglese. L'inglese è il valore predefinito,
così script e schermate non cambiano da soli:

```bash
olympus ui --language it
```

Per usare sempre l'italiano, imposta `OLYMPUS_LANGUAGE=it`. Vale anche per l'aiuto e
i messaggi di ogni comando `olympus`. Nomi dei comandi e delle opzioni, risultati JSON e
codici di uscita sono uguali nelle due lingue, quindi gli script continuano a funzionare.

## Confine di sicurezza

L'interfaccia non può aggirare i controlli su autorizzazione, ambito, SSRF, scadenze,
annullamento e limiti di risorse. I comandi che richiedono `--scope` e
`--i-am-authorized` continuano a richiederli. I segreti restano nelle variabili
d'ambiente e non vanno mai incollati nel campo degli argomenti.

La tavolozza riprende Norton Utilities: area di lavoro blu, bordi avorio, selezione nera
e gialla, barra dei menu bianca e testo di stato rosso. È consigliato un terminale a
colori pieni. Se è impostata `NO_COLOR`, l'interfaccia usa una scala di grigi leggibile.

## Moduli ricavati dalla riga di comando (`UX-A`)

Un modulo guidato non deve ridursi a una sola casella di testo. `olympus.cli_forms`
ricava dall'albero reale dei comandi uno schema **indipendente dall'interfaccia**, così
il terminale e altre interfacce mostrano gli *stessi* campi:

- `form_for("themis scan")` restituisce un `CommandForm` con campi `FormField` tipizzati,
  uno per opzione o argomento: tipo (`text`, `integer`, `number`, `boolean`, `choice`,
  `path`), obbligatorietà, valore predefinito stabile, scelte ammesse, minimo e massimo,
  ripetibilità e testo di aiuto.
- `forms_for_app()` restituisce lo schema di ogni comando eseguibile, in ordine stabile.
- `validate_values(form, values)` controlla i valori **in locale, prima
  dell'esecuzione**: campi obbligatori mancanti, scelte non ammesse, numeri non validi o
  fuori intervallo. Gli errori sono leggibili.
- I valori predefiniti che sono percorsi assoluti o calcolati vengono omessi, per non
  riportare nello schema dati della singola macchina.

### Modulo guidato nella vista di esecuzione

- Ogni opzione booleana è una **casella di controllo**, ogni scelta un **elenco**, ogni
  altro campo un **input** tipizzato che mostra intervallo e valore predefinito. Le
  opzioni ripetibili accettano valori separati da spazi.
- I campi obbligatori sono segnati con `*`. **F5** esegue prima `validate_values`: se
  qualcosa non è valido, l'esecuzione viene **bloccata** con gli errori e nessun processo
  parte.
- I valori diventano un elenco `argv` sicuro, **mai** una stringa per la shell. Il comando
  `olympus …` esatto viene mostrato prima di essere eseguito.
- La casella **Raw arguments mode (expert)** mantiene il testo libero: i campi vengono
  ignorati e la stringa è divisa con `shlex.split`, sempre senza shell.
- **Conferma proporzionata (`UX-B`):** se il comando contiene `--i-am-authorized`, cioè
  un'operazione attiva reale, compare una richiesta di conferma con il comando e il
  bersaglio. I comandi passivi e locali partono senza passaggi in più.
- **Conferma per motori mancanti (`TOOLS-4.1`):** `--allow-missing-engines` richiede una
  conferma distinta. Sono tollerabili solo le dipendenze facoltative; una lacuna tollerata
  risulta sempre **parziale / uscita 5**, mai un risultato pulito.
- **Arresto ed esiti distinti (`UX-B`):** il pulsante **CANCEL** e `Ctrl+C` sono sempre
  disponibili. Se il processo ignora il segnale, viene chiuso con la forza dopo una breve
  attesa. Al termine il codice di uscita è mostrato come stato distinto: riuscito,
  finding, errore d'uso, bloccato (fuori ambito), rifiutato, **parziale**, fallito o
  annullato. Un'esecuzione parziale o fallita non può essere letta come «nessuna
  vulnerabilità».

Modulo guidato e testo libero usano lo stesso schema `cli_forms`. Vedi
[`ROADMAP.md`](ROADMAP.md) alla voce `UX-A`.
