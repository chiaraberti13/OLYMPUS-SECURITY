# Manual tests

[Italiano](manual-testing.it.md)

One command prepares Olympus on your computer with invented data; another runs every automatic
test. What remains are the checks only a person can do, listed here with the expected result.
Nothing contacts the network: every target is an address reserved for documentation.

## What you need

- Linux, macOS, or Windows with [WSL](https://learn.microsoft.com/windows/wsl/install).
- [Python](https://www.python.org/downloads/) 3.11 or later and
  [Git](https://git-scm.com/downloads).
- [Node.js](https://nodejs.org/) for the automatic tests of the Web UI.
- Optional: [Nmap](https://nmap.org/download) for section 3 and
  [Docker](https://docs.docker.com/get-started/get-docker/) for section 8.

Every CI run starts the environment on Linux and macOS. The commands are the same on WSL, but
nobody has run them there yet: record that among your results too.

## Start the environment

```bash
git clone https://github.com/chiaraberti13/olympus-security
```

```bash
cd olympus-security
```

```bash
python3 scripts/local_env.py start
```

The first run downloads the libraries. It then prints the address of the Web UI and the sign-in
key. Leave the terminal open: **Ctrl-C** stops everything. All files are in `.olympus/local`,
which Git ignores.

The browser warns that it does not recognize the certificate: it was made at that moment, for
this computer only. Choose "Advanced" and continue. Never do this on a site you did not start.

## Run the automatic tests

In a second terminal, in the same folder:

```bash
python3 scripts/local_env.py test
```

Each line says `passed`, `FAILED` or `not run`, with the reason and the log file. A test that
was not run is not a test that passed. To run only some, add part of the name, such as
`test unit` or `test firefox`. With `--all` you add coverage, mutation, performance and
containers, which can take tens of minutes.

On Linux the browsers may need system libraries. This command installs them:

```bash
sudo .olympus/local/venv/bin/python -m playwright install-deps
```

## The manual checks

For each row write **yes**, **no** or **not tried**. If it is "no", copy what you saw.

### 1. Sign-in and pages

| No. | What to do | What must happen |
|---|---|---|
| 1.1 | Open the address and type a wrong key | "Invalid credential.", with no other detail |
| 1.2 | Paste the key printed in the terminal | The Overview opens with three jobs: one completed, one with partial coverage, one cancelled |
| 1.3 | Press **IT**, then **EN** | The whole page changes language, with no words left in the other |
| 1.4 | Press the round button, then reload the page | The theme goes from light to dark and stays |
| 1.5 | Open every entry of the menu | No errors; readable text and no table running out of the page |
| 1.6 | Narrow the window to the width of a phone | **Menu** appears; the page does not scroll sideways |
| 1.7 | Press **Sign out**, then open `/jobs` again | The sign-in page is back |

### 2. Results

| No. | What to do | What must happen |
|---|---|---|
| 2.1 | Open **Results → Findings** | Three findings, from the highest risk (90) to the lowest (30) |
| 2.2 | Choose minimum severity **High** and apply the filters | Only "Administration page open" remains |
| 2.3 | Open that finding, choose **Confirmed** and record the transition | The status changes and the history shows time, old status, new status and author |
| 2.4 | Choose **Risk accepted** without writing the reason | The transition is refused and the reason is requested |
| 2.5 | Download the **HTML** and **PDF** reports and open them | The findings of the page, readable text, nothing cut off |
| 2.6 | Open **Scan diff** | One new finding, one resolved ("Telnet service exposed"), two persistent |
| 2.7 | From the Overview, open the job with partial coverage | It says clearly that the result is not complete |

### 3. A new assessment

This needs Nmap installed, so that Olympus can offer it. Real scans are switched off here, so
Nmap never starts.

| No. | What to do | What must happen |
|---|---|---|
| 3.1 | **New assessment**: target `example.com`, kind **Domain**, scope `local-lab`, activity **Network**, then **Preview** | Refused: the target is not in the scope. The form keeps what you typed |
| 3.2 | Change the target to `192.0.2.10` and the kind to **Host or IP address** | The preview shows the risk, the exact command and the longest duration; nothing has run yet |
| 3.3 | Try to launch without ticking the authorization | The browser asks you to tick it |
| 3.4 | Tick it and launch | "Nothing was scanned", with the reason: real scans are switched off |

### 4. Analysis tools

Paste the content of the file named, found in the project folder.

| No. | What to do | What must happen |
|---|---|---|
| 4.1 | **Hermes**: `examples/input/hermes-demo.txt` | One possible secret, with its value masked |
| 4.2 | **Minerva**: `examples/output/minerva-custody.json` | Chain verified, two entries |
| 4.3 | The same, after changing one letter of a name in the text | The chain is no longer valid |
| 4.4 | **Metis**: `203.0.113.9 evil.example.com CVE-2024-3094` | Three indicators: one address, one domain, one CVE |

### 5. Command line and terminal interface

Activate the environment first:

```bash
source .olympus/local/venv/bin/activate
```

| No. | What to do | What must happen |
|---|---|---|
| 5.1 | `OLYMPUS_LANGUAGE=it olympus --help` | Help in Italian |
| 5.2 | `olympus --help` | The same help in English |
| 5.3 | `olympus themis preview nmap` | A usage error that names the missing option |
| 5.4 | `olympus` | The full-screen interface opens; it works with the keyboard alone and closes with **Q** |

### 6. Accessibility, with real tools

This is the part tests cannot replace. Go through sign-in, Findings and New assessment.

| No. | What to do | What must happen |
|---|---|---|
| 6.1 | Use only the keyboard: **Tab**, **Enter**, **Esc** | You always see where you are; the first Tab offers to skip to the content |
| 6.2 | Turn on a screen reader ([NVDA](https://www.nvaccess.org/) on Windows, VoiceOver with **Cmd-F5** on macOS) | It reads headings, field labels, severity and status; it announces errors |
| 6.3 | With the reader, go through the table of findings | Each cell is read with its header |
| 6.4 | On Windows, turn on a [contrast theme](https://support.microsoft.com/windows/fedc744c-90ac-69df-aed5-c8a90125e696) | Buttons, fields and the current page can still be told apart |
| 6.5 | Zoom the browser to 200% and 400% | Everything is readable without scrolling sideways, except inside tables |

### 7. Safari and other browsers

| No. | What to do | What must happen |
|---|---|---|
| 7.1 | Repeat sections 1 and 2 in Safari on macOS | The same behavior |
| 7.2 | Open the [public demo](https://olympus-security-phi.vercel.app) on a phone | Readable pages that do not scroll sideways |
| 7.3 | Repeat section 1 in Firefox | The same behavior |

### 8. A real scan, optional

This needs Docker and an authorization for the target. Use only a container you started. The
steps are at the top of
[`labs/l3/run.sh`](https://github.com/chiaraberti13/olympus-security/blob/main/labs/l3/run.sh).
The expected result is signed evidence in `.olympus/out`.

## Start over or remove everything

Stop the environment first with **Ctrl-C**. To start again from new data:

```bash
python3 scripts/local_env.py reset
```

To remove the installed programs too:

```bash
python3 scripts/local_env.py reset --all
```

## If something goes wrong

- **The port is in use:** `python3 scripts/local_env.py start --web-port 8700 --api-port 8500`.
- **A service stops:** the reason is in the files of `.olympus/local/logs`.
- **Debian and Ubuntu without `venv`:** `sudo apt install python3-venv`.
- **You found a defect:** open an
  [issue](https://github.com/chiaraberti13/olympus-security/issues) with the number of the
  check, the browser and what you saw. For a security problem follow
  [SECURITY.md](../SECURITY.md).
