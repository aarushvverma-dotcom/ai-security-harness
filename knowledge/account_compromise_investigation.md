# Investigating a success after repeated failures

## What it can and cannot show
A successful login after several failures may be a user who finally typed the right password, or someone who guessed it. The log pattern alone cannot distinguish them, so treat compromise as a question to answer rather than a conclusion.

## Investigation steps
1. Contact the account owner through a trusted channel and ask whether the login was theirs.
2. Compare the source address and device with the account's previous successful logins.
3. Review what the session did next: privilege use, new credentials, mailbox rules, data access.
4. Check whether multi-factor authentication was required and how it was satisfied.
5. Look for logins by the same account or source elsewhere after the event.

## If compromise is supported by evidence
Follow the incident response plan. Typical human-approved actions are revoking sessions, resetting the credential and reviewing changes made by the account. Preserve logs before making changes.

## Sources
- MITRE ATT&CK T1078, Valid Accounts: https://attack.mitre.org/techniques/T1078/
- NIST SP 800-61 Rev. 3 (April 2025): https://csrc.nist.gov/pubs/sp/800/61/r3/final
