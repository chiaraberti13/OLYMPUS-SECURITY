# Accessibility and usability review

[Italiano](accessibility.it.md)

This page records how the web interface, the public demo and this documentation were
checked, what was corrected and what is still unverified. It is not a declaration of
WCAG 2.2 AA conformance: automated rules find only part of the possible barriers, and no
person who uses assistive technology has reviewed the product yet.

## What is checked on every change

The tests run in Chromium, Firefox and WebKit (the engine of Safari), in English and Italian. They fail the build on any violation.

| Check | Where | Test |
|---|---|---|
| axe-core rules for WCAG 2.0, 2.1 and 2.2, levels A and AA | Every web page at 320 and 1280 px, dark and light theme | `test_wcag_a_aa_and_page_reflow` |
| The same rules on every page of the public demo and on sample documentation pages | 375 and 1280 px | `test_static_site_browser.py` |
| No horizontal scrolling of the page | All the pages above | The same tests |
| Zoom at 200% and 400%, WCAG 1.4.12 text spacing, and the two together: no sideways scrolling and no cut text | Every web page | `test_wcag_a_aa_and_page_reflow` |
| High contrast (forced colours, Chromium): controls keep an edge, the current page a mark and the focus an outline | Every web page | `test_wcag_a_aa_and_page_reflow` |
| The guided assessment, from form to downloaded report | 375 and 1280 px | `test_guided_assessment_from_form_to_report` |
| Sign-in, triage and report export | 375 and 1280 px | `test_sign_in_to_report_in_both_languages` |
| Sign-in and skip link with the keyboard only | 360 and 1280 px | `test_keyboard_sign_in_and_skip_navigation` |
| Menu closed until asked for, also on a phone | 320 and 375 px | `test_phone_menu_stays_closed_until_asked` |

## Review of the main paths

The team looked at screenshots of each step on a phone and on a desktop, in Italian and
English. The review of 27 December 2026 led to these corrections:

| Path | Problem | Correction |
|---|---|---|
| Overview | Counters at zero filled the first screen; system status came before the work | Only states with jobs are shown; recent jobs come first and system status last |
| New assessment | Nothing said how many steps there were or which one was open | The same four steps appear on every page of the path, with the current one marked for assistive technology |
| New assessment | An invalid request did not say what to correct and lost some choices | The message names the fields and the form keeps its values |
| Finished job | The outcome came after the technical details, without findings or a report | The outcome comes first, with the findings by risk and the report downloads |
| Job details | Times had microseconds and an offset | Times are shown to the second, in UTC |
| Every page, in high contrast | Buttons lost their edge and the menu the mark of the current page | Both are drawn with borders and outlines |
| Job details, with wide text spacing | The job number stretched the page | Long titles wrap |
| Demo on a phone | Wide tables stretched the page | Tables scroll inside their own area, also from the keyboard |

Other decisions apply everywhere. State and severity are always written, not shown by
colour alone. A partial result is never presented as clean, and the downloaded report
repeats that the coverage was partial. A correlation states whether it is a fact or a
hypothesis.

## What is not verified yet

- Use with a real screen reader, such as NVDA, JAWS or VoiceOver.
- High contrast on a real Windows desktop: the tests emulate it.
- Safari on macOS and iOS: the tests use its engine on Linux.
- The public demo and this documentation outside Chromium.
- Tests with people who are new to Olympus.

The [manual tests](manual-testing.md#6-accessibility-with-real-tools) explain how to do these
checks on invented data.

To report a barrier, open an issue with the page address, the language and the assistive
technology you use. Do not include real targets or credentials.
