<p align="center">
  <img src="assets/banner.svg" alt="Olympus-security" width="100%">
</p>

<p align="center"><a href="README.md">🇬🇧 English</a> · <a href="README.it.md">🇮🇹 Italiano</a></p>

<p align="center">
  <img src="https://img.shields.io/badge/status-active-F2C94C?style=flat-square" alt="Project status: active">
  <img src="https://img.shields.io/badge/category-CYBERSECURITY-22D3EE?style=flat-square" alt="CYBERSECURITY">
  <img src="https://img.shields.io/badge/stack-Python%203.11%2B-8B949E?style=flat-square" alt="Python 3.11+">
  <img src="https://img.shields.io/badge/languages-EN%20%7C%20IT-8B5CF6?style=flat-square" alt="English and Italian">
  <img src="https://img.shields.io/badge/licence-GPL--3.0-2EA043?style=flat-square" alt="GPL-3.0 + third-party licences">
</p>

> Un’unica CLI con controllo dello scope per valutazioni, rilevamento, raccolta delle evidenze e report di sicurezza.

<p align="center"><a href="https://olympus-security-phi.vercel.app/it"><strong>Demo live</strong></a> · <a href="docs/web-guide.it.md">Guida Web</a> · <a href="SECURITY.md">Sicurezza</a> · <a href="CHANGELOG.md">Novità</a></p>

## Cos'è Olympus?

Olympus copre una valutazione di sicurezza dall'autorizzazione al report, per attività
offensive e difensive. Si usa da riga di comando, dall'interfaccia da terminale o dal
browser, in italiano o in inglese.

- **Un solo contratto dati.** `Asset`, `Finding`, `Event`, `Evidence`, `Alert` e `Incident`
  scritti da un modulo sono letti da tutti gli altri senza conversioni.
- **Niente fuori dallo scope.** Ogni comando che tocca un bersaglio reale lo confronta prima
  con uno scope autorizzato esplicito, blocca ciò che ne è fuori e lo registra.
- **Nessun risultato inventato.** Uno scanner assente dà `unavailable`, una copertura
  incompleta dà *parziale* e una simulazione nasce solo se la chiedi.

![La pagina di un job concluso: esito, finding per rischio e report](docs/images/olympus-web.it.png)

*Dati sintetici.*

## 🚀 Installazione

Olympus richiede **Python 3.11+**.

```bash
git clone https://github.com/chiaraberti13/olympus-security
cd olympus-security
python -m pip install -e ".[themis,report]"
olympus --version
```

`themis` aggiunge l'API e l'interfaccia Web, `report` i report in PDF. La
[guida all'installazione](docs/install.it.md) descrive Docker, gli scanner e
[le piattaforme realmente provate](docs/install.it.md#piattaforme-realmente-provate).

## 🎯 Avvio rapido

Ogni comando attivo in rete richiede un file di scope con i domini che sei autorizzato a
toccare:

```bash
olympus scope init argus --allow example.com --output scope.json
olympus scope validate scope.json
olympus argus dns --domain example.com --scope scope.json
```

Gli scope di Themis usano un contratto proprio. `--simulate` mostra l'intero percorso senza
contattare il bersaglio:

```bash
olympus scope init themis --allow example.com --output themis-scope.json
olympus themis run nmap --target example.com --scope themis-scope.json --simulate
```

Una scansione reale richiede anche un'autorizzazione firmata: vedi
[ingaggi](docs/engagements.md) (in inglese).

| Voglio | Inizio da qui |
| --- | --- |
| Usare il browser | [Guida all'interfaccia Web](docs/web-guide.it.md) |
| Provarlo con dati inventati e verificarlo | [Prove manuali](docs/manual-testing.it.md) |
| Usare l'interfaccia da tastiera, `olympus ui` (tutto in italiano: `OLYMPUS_LANGUAGE=it`) | [Guida all'interfaccia da terminale](docs/tui.it.md) |
| Avviare API, interfaccia Web e worker | [Guida al control plane](docs/control-plane.it.md) |
| Orchestrare un'intera valutazione | [`docs/professional-platform.md`](docs/professional-platform.md) (in inglese) |
| Cercare un comando | [Riferimento della CLI](docs/cli-reference.md) (in inglese) |

## 🧰 Moduli

| Modulo | Punto d'ingresso | Cosa fa |
| --- | --- | --- |
| **Argus** | `olympus argus` | OSINT e ricognizione passiva: DNS, WHOIS, header Web, IP, telefono, email, cambiamenti della superficie d'attacco. |
| **Athena** | `olympus athena` | Orchestra una valutazione: piani validati, job limitati, registro di audit, report. |
| **Helios** | `olympus helios` | Superficie di rete dentro lo scope. |
| **Artemis** | `olympus artemis` | Analisi di applicazioni Web dentro lo scope. |
| **Proteus** | `olympus proteus` | Campagne di sensibilizzazione, autorizzate e simulate. |
| **Hermes** | `olympus hermes` | Segreti e dati sensibili nei file e nella storia Git, con output SARIF. |
| **Apollo** | `olympus apollo` | Regole di rilevamento su eventi normalizzati. |
| **Minerva** | `olympus minerva` | Incidenti, evidenze e catena di custodia. |
| **Vulcan** | `olympus vulcan` | Deduplicazione, priorità, confronto fra esecuzioni, spiegazioni e report. |
| **Metis** | `olympus metis` | Casi CTI, correlazione di indicatori e report operativi. |
| **Nemesis** | `olympus nemesis` | Verifica offline di credenziali deboli, predefinite e riutilizzate. |
| **Themis** | `olympus themis` | Esegue scanner esterni entro lo scope, con job persistenti, API e interfaccia Web. |
| **Engagements** | `olympus engagement` | Registro degli ingaggi, autorizzazioni firmate e revoche. |
| **Engines** | `olympus engines` | Versioni fissate dei motori esterni e verifica delle evidenze firmate. |
| **core** | `olympus core` | Strumenti del contratto dati condiviso. |

### Scanner esterni

Themis integra scanner specialistici senza copiarli: conservano licenze e canali
d'installazione propri. Nativo per 25 dei 31 motori catalogati. Oggi:

| Maturità | Numero | Significato |
| --- | --- | --- |
| `catalog-only` | 6 | Solo voce di registro; non esegue nulla. |
| `adapter-ready` | 10 | Adapter registrato, parser non ancora provato. |
| `offline-tested` | 0 | Parser provato su output registrato. |
| `live-tested` | 15 | Eseguito dall'inizio alla fine con il motore reale. |
| **`production-ready`** | **0** | Eseguito dal vivo **e** con l'intera Definition of Done soddisfatta. |

I test confrontano questa tabella con il codice. `olympus themis capabilities` elenca ogni
motore; vedi [maturità degli scanner](docs/scanner-maturity.md) (in inglese).

### Codici di uscita

Gli stessi per ogni comando, così uno script non scambia mai un'[esecuzione
parziale](docs/run-status.md) per pulita:

| Codice | Significato |
| --- | --- |
| `0` | Pulito: copertura completa, nulla da segnalare. |
| `1` | Sono presenti finding. |
| `2` | Uso o input errato. |
| `3` | Il bersaglio è fuori dallo scope autorizzato. |
| `4` | Manca un'autorizzazione obbligatoria. |
| `5` | Parziale: i finding **non** sono esaustivi. |
| `6` | Fallito: nulla è stato completato. |
| `7` | Annullato su richiesta. |
| `8` | Manca un motore esterno obbligatorio; nulla è partito. |

## 🗺️ Architettura

```mermaid
flowchart TD
    accTitle: Architettura di OLYMPUS-SECURITY
    accDescr: La TUI richiama la CLI Python. I moduli espongono funzioni distinte per la gestione delle valutazioni, il rilevamento e i report. Themis offre anche una console web e conserva lo stato dei lavori in SQLite.
    tui["Interfaccia da tastiera · olympus ui"] --> cli["CLI Olympus"]
    cli --> athena["Athena · gestione delle valutazioni"]
    cli --> modules["Moduli specialistici"]
    cli --> themis["Themis · gestione dei lavori"]
    modules --> detect["Apollo · rilevamento"]
    modules --> evidence["Minerva · custodia delle prove"]
    modules --> reports["Vulcan · analisi e report"]
    web["Console web Themis"] --> api["API Themis"]
    api --> db["Database dei lavori Themis · SQLite"]
    themis --> db

    classDef core fill:#23313a,stroke:#7193a7,color:#f4f7f8;
    classDef output fill:#2b3035,stroke:#8b959e,color:#f4f7f8;
    class athena,modules,themis,api core;
    class detect,evidence,reports,db output;
```

Solo piccole porte tipizzate parlano con la rete, così i test sono deterministici e offline.
Vedi le [decisioni di architettura](docs/architecture/README.md) (in inglese).

## 🔐 Modello di sicurezza

- **Scope** controllato prima di ogni richiesta reale; i bersagli bloccati sono registrati.
- **Autorizzazione esplicita** per l'OSINT sensibile (`--i-am-authorized`) e **manifest
  firmato** per le scansioni attive.
- **Protezione dai bersagli deviati**: gli indirizzi sono risolti e ricontrollati prima di
  ogni richiesta (SSRF).
- **Limiti** di tempo, output, concorrenza e frequenza delle richieste, con massimi sicuri.
- **Segreti** letti solo dall'ambiente, mai registrati, esportati o inseriti nei report.

Il [modello delle minacce](docs/threat-model.md) (in inglese) elenca il controllo dietro ogni
minaccia e ciò che non è ancora coperto. Per segnalare una vulnerabilità segui
[SECURITY.md](SECURITY.md). La configurazione è descritta in
[`docs/configuration.it.md`](docs/configuration.it.md).

## 🧪 Sviluppo

```bash
python -m pip install -e ".[dev,themis,report]"
make check
```

`make check` esegue controllo dello stile, tipi stretti, test e copertura; gli stessi controlli
partono a ogni push su `main`. Leggi [CONTRIBUTING.md](CONTRIBUTING.md),
[com'è organizzata la suite](docs/testing.md) (in inglese) e la [roadmap](docs/ROADMAP.md).

## ⚠️ Uso legale ed etico

Olympus è **per uso didattico e test di sicurezza autorizzati**. Usalo esclusivamente dove hai
un **permesso documentato**: i tuoi sistemi, un ingaggio firmato o un laboratorio tuo.
Un'avvertenza non sostituisce il permesso e dell'uso improprio rispondi soltanto tu.

## 📄 Licenza

Olympus è distribuito con licenza **GNU GPL-3.0** ([LICENSE](LICENSE)). Le dipendenze di terze
parti mantengono le proprie licenze: vedi [note di terze parti](THIRD_PARTY_NOTICES.md) e
[provenienza](docs/provenance.md).

[Come contribuire](CONTRIBUTING.md) · [Codice di condotta](CODE_OF_CONDUCT.md) · [Accessibilità](ACCESSIBILITY.md)
