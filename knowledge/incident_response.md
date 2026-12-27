# Incident response and evidence handling

## Triage
Record what is known, what is assumed and what is missing before deciding on severity. Severity should reflect potential impact as well as how certain the detection is.

## Evidence preservation
Copy relevant logs before retention removes them. Keep the original records unmodified, note the time zone and source of each log, and record who handled the evidence and when.

## Human approval of response actions
Blocking an address or disabling an account can interrupt legitimate work. An analyst should weigh that cost and approve the action explicitly.

## Closing an incident
Document the conclusion and the reasoning. Marking an alert as a false positive should state the benign cause, so that detection can be tuned.

## Sources
- NIST SP 800-61 Rev. 3 (April 2025): https://csrc.nist.gov/pubs/sp/800/61/r3/final
