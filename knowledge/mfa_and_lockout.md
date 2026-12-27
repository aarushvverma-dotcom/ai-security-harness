# Authentication hardening

## Multi-factor authentication
Multi-factor authentication limits the value of a guessed password. Phishing-resistant methods, which use cryptographic authentication bound to the site, are stronger than one-time codes that a user can be tricked into sharing.

## Rate limiting and account lockout
Limit consecutive failed attempts per account, not only per source address. Strict lockout has a cost: anyone who knows a username can lock its owner out, which creates a denial of service. Increasing delays and risk checks are alternatives to a hard lock.

## Error messages
Use the same generic response whether the username or the password was wrong, so that attackers cannot learn which accounts exist.

## Sources
- NIST SP 800-63B (Revision 4): https://pages.nist.gov/800-63-4/sp800-63b.html
- OWASP Authentication Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html
