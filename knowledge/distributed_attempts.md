# Distributed login failures

## What the pattern looks like
One account fails from several source addresses within a short period. Spreading attempts across addresses can defeat controls that count failures per source address, so failures should also be counted per account.

Several addresses do not prove coordination. Mobile networks, VPN changes and load-balanced egress can change a legitimate user's address within minutes.

## Investigation steps
1. Confirm with the account owner whether they were signing in, using a trusted channel.
2. Check whether the addresses belong to one organisation, carrier or VPN service.
3. Look for a successful login to the account from any address near the same time.
4. Check whether the same addresses also attempted other accounts.
5. For a service account, find every host or job that stores its credential.

## Benign causes
A changed service-account password that several servers still use, or a phone and a laptop retrying an old saved password, commonly cause this pattern.

## Sources
- OWASP Authentication Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html
- MITRE ATT&CK T1110, Brute Force: https://attack.mitre.org/techniques/T1110/
