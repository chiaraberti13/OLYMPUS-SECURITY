# Revisione di accessibilità ed esperienza d'uso

[English](accessibility.md)

Questa pagina riporta come sono state controllate l'interfaccia web, la demo pubblica e
questa documentazione, che cosa è stato corretto e che cosa resta da verificare. Non è
una dichiarazione di conformità WCAG 2.2 AA: le regole automatiche trovano solo una parte
delle barriere possibili e nessuna persona che usa tecnologie assistive ha ancora
esaminato il prodotto.

## Che cosa viene controllato a ogni modifica

I test usano Chromium, Firefox e WebKit (il motore di Safari), in inglese e in italiano. Una sola violazione li fa fallire.

| Controllo | Dove | Test |
|---|---|---|
| Regole axe-core per WCAG 2.0, 2.1 e 2.2, livelli A e AA | Ogni pagina web a 320 e 1280 px, tema scuro e chiaro | `test_wcag_a_aa_and_page_reflow` |
| Le stesse regole su ogni pagina della demo pubblica e su pagine campione della documentazione | 375 e 1280 px | `test_static_site_browser.py` |
| Nessuno scorrimento orizzontale della pagina | Tutte le pagine precedenti | Gli stessi test |
| Zoom al 200% e al 400%, spaziatura del testo WCAG 1.4.12 e le due cose insieme: nessuno scorrimento laterale e nessun testo tagliato | Ogni pagina web | `test_wcag_a_aa_and_page_reflow` |
| Contrasto elevato (colori imposti dal sistema, Chromium): i controlli conservano il contorno, la pagina corrente il segno e il focus il bordo | Ogni pagina web | `test_wcag_a_aa_and_page_reflow` |
| La valutazione guidata, dal modulo al report scaricato | 375 e 1280 px | `test_guided_assessment_from_form_to_report` |
| Accesso, esame dei finding ed esportazione del report | 375 e 1280 px | `test_sign_in_to_report_in_both_languages` |
| Accesso e salto al contenuto con la sola tastiera | 360 e 1280 px | `test_keyboard_sign_in_and_skip_navigation` |
| Menu chiuso finché non lo si apre, anche sul telefono | 320 e 375 px | `test_phone_menu_stays_closed_until_asked` |

## Revisione dei percorsi principali

Il team ha osservato le schermate di ogni passaggio su telefono e computer, in italiano e
in inglese. La revisione del 27 dicembre 2026 ha portato a queste correzioni:

| Percorso | Problema | Correzione |
|---|---|---|
| Panoramica | I contatori a zero riempivano la prima schermata; lo stato del sistema precedeva il lavoro | Compaiono solo gli stati con job; i job recenti sono all'inizio e lo stato del sistema alla fine |
| Nuova valutazione | Nulla diceva quanti passaggi ci fossero e quale fosse aperto | Le stesse quattro fasi compaiono in ogni pagina del percorso, con quella corrente segnalata alle tecnologie assistive |
| Nuova valutazione | Una richiesta non valida non diceva che cosa correggere e perdeva alcune scelte | Il messaggio indica i campi e il modulo conserva i valori |
| Job concluso | L'esito seguiva i dettagli tecnici, senza finding né report | L'esito viene per primo, con i finding per rischio e il report da scaricare |
| Dettagli del job | Gli orari avevano i microsecondi e lo scarto dal fuso | Gli orari arrivano al secondo, in UTC |
| Ogni pagina, con il contrasto elevato | I pulsanti perdevano il contorno e il menu il segno della pagina corrente | Entrambi sono disegnati con bordi e contorni |
| Dettagli del job, con testo molto spaziato | Il numero del job allargava la pagina | I titoli lunghi vanno a capo |
| Demo sul telefono | Le tabelle larghe allargavano la pagina | Le tabelle scorrono nella propria area, anche da tastiera |

Altre scelte valgono ovunque. Stato e gravità sono sempre scritti, non affidati al solo
colore. Un risultato parziale non è mai presentato come pulito, e il report scaricato
ripete che la copertura era parziale. Una correlazione dichiara se è un fatto o
un'ipotesi.

## Che cosa non è ancora verificato

- L'uso con un vero lettore di schermo, come NVDA, JAWS o VoiceOver.
- Il contrasto elevato su un vero computer Windows: i test lo emulano.
- Safari su macOS e iOS: i test ne usano il motore su Linux.
- La demo pubblica e questa documentazione fuori da Chromium.
- Prove con persone che non conoscono Olympus.

Le [prove manuali](manual-testing.it.md#6-accessibilità-con-strumenti-reali) dicono come eseguire
questi controlli su dati inventati.

Per segnalare una barriera, apri una issue con l'indirizzo della pagina, la lingua e la
tecnologia assistiva che usi. Non inserire bersagli reali o credenziali.
