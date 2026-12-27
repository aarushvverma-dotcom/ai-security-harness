# Password spraying

## What the pattern looks like
Password spraying tries one or a few common passwords against many accounts, which keeps the failure count per account low and can avoid lockout. In logs it appears as one source failing against many accounts in a short time.

Authentication logs normally do not record the attempted password. A one-source, many-account pattern is therefore consistent with spraying but cannot confirm it.

## Investigation steps
1. List every account the source attempted, including accounts that failed only once.
2. Check for any successful login from the same source, before and after the failures.
3. Check whether the usernames exist. Many invalid names suggest guessing or a stale directory.
4. Establish what the source is: a proxy, VPN gateway or shared office address can carry many users.
5. Compare the timing between attempts. Even spacing suggests automation.

## Benign causes
Many users behind one shared address, a directory or single sign-on outage, and a misconfigured application that signs in for several users can all produce the same pattern.

## Sources
- MITRE ATT&CK T1110.003, Password Spraying: https://attack.mitre.org/techniques/T1110/003/
