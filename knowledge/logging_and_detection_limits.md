# Authentication logging and detection limits

## What to log
Useful authentication records include a time with an explicit UTC offset, the account, the source address, the result, the authentication method, and a unique record identifier. Never log passwords or tokens.

## Threshold detection limits
Rules that count failures inside a window miss slow attempts that stay under the threshold, and they alert on harmless bursts. The absence of an alert does not show that nothing happened.

## Time quality
Unsynchronised clocks and timestamps without an offset can reorder events or shift them by hours. Check clock synchronisation before relying on exact sequences across systems.

## Sources
- NIST SP 800-92, Guide to Computer Security Log Management (September 2006): https://csrc.nist.gov/pubs/sp/800/92/final
