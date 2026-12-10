# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's
[private vulnerability reporting](../../security/advisories/new) for this repository.
Do not open a public issue.

Include the affected version, a minimal reproduction and the impact you expect. You will get an
acknowledgement within 5 working days and a status update at least every 14 days until the issue
is resolved. Credit is given in the release notes unless you ask otherwise.

## Scope

In scope: bugs in mcp-audit that leak secrets it reads (for example unredacted evidence in a
report), crash or hang on crafted input, or make it silently skip a file or server it was asked
to scan.

A detection that can be evaded is a limitation, not a vulnerability, but bypasses with a
realistic payload are very welcome as regular issues or pull requests with a test case.
