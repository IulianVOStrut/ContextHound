# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| 2.x     | Yes       |
| 1.x     | No        |

## Verifying a Release

- npm packages are published from the release workflow with provenance. Run `npm audit signatures` in a project that installs `context-hound` to verify it.
- The package includes an `npm-shrinkwrap.json` with only its runtime dependencies, so installs use the exact, integrity-checked dependency versions the release was tested with.
- Each GitHub release has the package tarball, a CycloneDX SBOM (`context-hound.cdx.json`) and `SHA256SUMS`. Check a download with `sha256sum -c SHA256SUMS`.
- The tarball has signed GitHub artifact attestations for its SLSA build provenance and its SBOM. Verify that it was built by this repository's release workflow with `gh attestation verify context-hound-<version>.tgz -R IulianVOStrut/ContextHound`.
- The repository is assessed weekly by [OpenSSF Scorecard](https://scorecard.dev); results appear in code scanning and on the public Scorecard API.

## Reporting a Vulnerability

Please do not open a public GitHub issue for security vulnerabilities.

Instead, report them privately via [GitHub's private vulnerability reporting](https://github.com/IulianVOStrut/ContextHound/security/advisories/new).

Include as much detail as possible:

- A description of the vulnerability and its potential impact
- Steps to reproduce
- Any suggested fix if you have one

You can expect an acknowledgement within 48 hours and a resolution or status update within 7 days.

## Scope

This tool runs entirely offline and makes no network requests at runtime. The main security considerations are:

- **False negatives**: a prompt with a real injection risk is not flagged. Please report these so the rules can be improved.
- **Supply chain**: vulnerabilities in npm dependencies. Dependabot is enabled on this repo and PRs are raised automatically for dependency updates.
- **Scan integrity**: anything that lets the code being scanned run code in the scanner, or pass a gate it should fail when scanned with `--ignore-repo-config` and a policy. See "Scanning untrusted code" in the README.

## Out of Scope

- Vulnerabilities in the LLM systems that ContextHound scans (report those to the respective vendors)
- False positives (open a regular issue instead)
