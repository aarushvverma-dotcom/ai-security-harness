
# Detecting Suspicious Login Activity

## Overview
Repeated failed login attempts can indicate a brute-force attack or password-guessing activity. However, multiple failed attempts do not automatically mean an attack is occurring.

## Common Indicators
1. A large number of failed login attempts within a short period.
2. Multiple accounts receiving login attempts from the same source IP address.
3. One account receiving login attempts from many different IP addresses.
4. Successful authentication immediately following numerous failed attempts.
5. Login attempts occurring at unusual times.

## Investigation Steps
1. Identify the affected accounts.
2. Examine timestamps of failed login attempts.
3. Identify source IP addresses.
4. Check whether any login attempts succeeded.
5. Compare activity against normal user behaviour.
6. Review related authentication and system logs.

## Defensive Recommendations
- Implement multi-factor authentication.
- Apply account lockout or progressive rate limiting.
- Monitor authentication logs.
- Alert on unusual login patterns.
- Investigate suspicious source IP addresses.
- Avoid permanently blocking users based only on a small number of failed attempts.

## Important Considerations
A legitimate user may accidentally enter an incorrect password multiple times. Correlate multiple indicators before classifying activity as malicious.
