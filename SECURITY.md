# Security reporting

For a suspected vulnerability in CRX Local Analyzer, use GitHub's **Report a
vulnerability** option when private reporting is available. Otherwise open a
minimal issue asking the maintainer for a private contact method. Share sensitive
details through that private channel rather than a public issue.

Describe the version, supported Linux environment, trust boundary involved and
steps to reproduce with a synthetic fixture. Do not submit personal reports,
browser profiles, session data, credentials or signing keys.

The beta supports Linux x86-64 on Ubuntu 24.04 LTS and Debian 13 with native Google
Chrome Stable 158+. Other platforms still require their own native containment
and acceptance work. A test that cannot establish containment blocks analysis.

Static observations and scores help prioritize review. Reports must retain the
difference between confirmed behavior, sample-input tests, unresolved caller
authorization and checks that could not run. A report about an analyzed extension
does not establish a vulnerability in this analyzer by itself.

No automatic telemetry, report upload or cloud triage is implemented. Store search
and new CRX acquisition are separate Google-only connected operations; extension
execution and analysis remain local and offline.
