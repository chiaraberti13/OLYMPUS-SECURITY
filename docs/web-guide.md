# Web user guide

[Italiano](web-guide.it.md)

This guide follows one assessment from sign-in to report. For routes, permissions and
design decisions see the [technical reference](web.md); to install and start the
server see [installation](install.md).

## 1. Sign in

Open the address of your Olympus server and enter the API key your administrator gave
you. The key is exchanged for a session: it is not kept in the browser. After ten wrong
attempts in a minute from the same address, wait a minute before trying again.

If Safari returns to the sign-in page after a correct key, the address starts with `http://`:
Safari keeps the session only over `https://`.

The header stays available on every page:

- **IT** or **EN** changes the language. Your choice is remembered in this browser.
- The round button changes between the light and dark theme.
- The menu groups pages by task and shows only those your key may open.

## 2. Start an assessment

1. Open **Assessments → New assessment**.
2. Choose the target, the registered scope that authorises it and the kind of work.
   Olympus picks a tool that is ready, or you can choose one.
3. Select **Preview**. Nothing runs yet: the preview shows the risk class, what will be
   contacted and whether the engine is ready.
4. Confirm that you are authorised and select **Launch scan**.

If you do not know which scanner to use, **Smart Scan** proposes an ordered sequence of
steps for a target. It prepares each step but never starts one by itself.

## 3. Follow the job

The job page updates by itself. When the job ends, **Outcome** explains the result.
Read it before the findings: *Partial coverage* means that something was not checked,
so a short list does not prove that the target is clean.

The same page lists what the job found, riskiest first: open a finding to read why it was
reported, by which engine and what would confirm it. The page also offers the report. A
report of a partial job says so in its heading. Findings and report need the
`findings:read` permission.

### Repeat it

From the job page, **Repeat at an interval** opens **Assessments → Schedules** with that job
selected. Add other jobs on the same target if you need more tools, then choose the interval
and the last day. The page of the schedule shows what is new, resolved or back after each
complete run. A worker must be active when a run is due.

## 4. Review the findings

**Results → Findings** lists the findings imported into the catalogue, by risk. Filter by severity, status,
source, tag or text, then open a title to see its evidence and record a decision, for
example *Confirmed* or *False positive*, with the reason.

## 5. Download the report

The job page exports what that job found. The links above the findings table export
exactly the findings you filtered. HTML,
Markdown and PDF are written in the language of the interface; JSON, CSV and SARIF are
for other programs and never change with the language. Titles and descriptions keep the
language of the tool that produced them.

## Workbenches

These pages analyse only what you paste. They send nothing to other systems.

| Module | Action | What to check |
|---|---|---|
| Themis · `/jobs` | Open the job from the register. | Check its terminal state and coverage before interpreting findings. A partial result leaves part of the assessment unresolved. |
| Vulcan · `/explain`, `/correlations` | Submit one JSON finding with **Explain**, or submit an array with **Correlate**. | Trace the rationale back to the supplied facts. Review a proposed relationship before treating it as corroborated. |
| Apollo · `/apollo` | Select the telemetry format, paste events and choose **Evaluate**. | Match each alert to its rule and event. Review rejected lines before drawing conclusions from an empty alert list. |
| Minerva · `/minerva` | Paste the custody ledger JSON and choose **Verify integrity**. | Check chain integrity, evidence anchoring and signature status separately. An intact chain can be unsigned. |
| Metis · `/metis` | Select the source format, paste the document and choose **Extract**. | Review the indicators by type and value, then check why any elements were skipped. |
| Athena · `/athena` | Fill in the profile, engagement details and scope for review. Choose **Build plan**. | Review the scope in the preview and retain the plan and scope digests for later comparison. |
| Argus · `/argus` | Enter a domain, paste a previously captured CT JSON response and choose **Extract**. | The names and count describe the submitted document. |
| Artemis · `/artemis` | Enter the URL label, status and captured headers, one per line. Optionally add the body. Choose **Fingerprint**. | Inspect the evidence alongside each proposed product identification. |
| Helios · `/helios` | Supply a captured banner, port or both and choose **Identify**. | **Identified from** distinguishes banner evidence from a port-based convention. |
| Hermes · `/hermes` | Label a text sample, paste it and choose **Scan**. | Use line and rule to locate potential secrets. Compare fingerprints to identify duplicates while keeping the values masked. |
| Proteus · `/proteus` | Enter the engagement, subject, sender and landing URL, then choose **Validate**. | Review the normalized metadata. Validation does not send a message. |
