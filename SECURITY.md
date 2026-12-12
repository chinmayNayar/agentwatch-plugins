# Security policy

## Reporting a vulnerability

Please report security issues privately, in either of these ways:

- **Email:** [security@agentwatch.in](mailto:security@agentwatch.in)
- **GitHub:** **Security → Report a vulnerability** on this repository (private advisory)

Do not open a public issue for a vulnerability.

Include what you found, how to reproduce it, and what an attacker gains. We aim to acknowledge within 3 working days.

## Scope

In scope:
- the `agentwatch` binary
- the Claude Code and Cursor plugins (including the download-and-verify shims)
- the VS Code extension
- the release workflow

**Ways around what the sensor documents that it does are in scope.** For example:
- a secret that survives redaction
- a crash that turns a fail-closed deny into an allow
- an agent that can change the sensor's mode
- a way to make a client run an unverified binary

Known, documented limits are not vulnerabilities on their own. For example, self-protection can be evaded by building a path at runtime. See [docs/LIMITS.md](docs/LIMITS.md).

The AgentWatch service itself (`*.agentwatch.in`) has its own disclosure page: https://agentwatch.in/trust.

## How releases are protected

- **Built and listed by CI:** each binary is built by GitHub Actions from a tag, and listed in `SHA256SUMS` on the release.
- **Pinned by the plugins:** they pin those checksums in `scripts/checksums.txt` and refuse a binary that doesn't match, before every run.
- **Signed and attested:** every release asset is signed with Sigstore (keyless, tied to this repository's release workflow and tag). The release also carries a build provenance attestation and a CycloneDX SBOM (`agentwatch-sbom.cdx.json`). To verify a download:
  ```bash
  cosign verify-blob --bundle agentwatch-<v>-<os>-<arch>.sigstore.json \
    --certificate-identity https://github.com/chinmayNayar/agentwatch-plugins/.github/workflows/release.yml@refs/tags/v<v> \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com agentwatch-<v>-<os>-<arch>
  gh attestation verify agentwatch-<v>-<os>-<arch> -R chinmayNayar/agentwatch-plugins
  ```
- **Not code-signed for macOS or Windows yet:** those platforms may warn on the first run of a downloaded binary.
- **Scanned:** the repository is scanned with gitleaks on every push.
