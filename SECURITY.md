# Security policy

redactseal-verify is a local, read-only tool: no network calls, no
telemetry, no file modification. The security-relevant failure mode is a
false PASS — a listed term present in a file the tool cleared.

If you find a construction that evades detection (for example a term
encoding the search layers miss), please report it privately to
support@redactseal.com with a synthetic reproduction file only. Never
attach a real sensitive document. We will confirm, fix or document the
limitation, and credit you if you wish.

Known limitations are listed in the README and printed in every report;
they are documented behaviour, not vulnerabilities, but reports that
shrink them are welcome.
