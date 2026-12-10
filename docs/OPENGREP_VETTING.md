# Opengrep v2.1.0: vetting record

Recorded 2026-12-10 on `reduce-weaknesses`. Windows x86_64 binary only. This is a record of what was checked and
what was not. It is not an approval: nothing from Opengrep is part of AegisScan, and no scanner code was changed.
Rule: only add a third-party tool after vetting its code, install scripts and signatures (Trivy and KICS are
excluded after the 2026 compromise).

## Verdict

Usable for a **local trial** on the dev pairs with AegisScan's own rules only. Not yet approved to ship or to
replace Semgrep. Open items are listed at the end; two of them (registry-rule licence, Cosign chain) decide whether
it could ever be a default.

## What was checked

| Check | How | Result |
|---|---|---|
| Release exists and is immutable | GitHub releases API | `v2.1.0`, published 2026-11-25 by `github-actions[bot]`, `immutable: true`. Assets for Linux x86/aarch64, macOS x86/arm64, Windows zip, each with `.cert` and `.sig`. No checksum or SBOM files. |
| Signature matches the file | `openssl dgst -sha256 -verify` with the public key from the `.cert` | `Verified OK` for `opengrep_windows_x86.zip`. A copy with one byte added failed. |
| Signer identity | Certificate fields read with `openssl x509` | Issuer Sigstore intermediate; repo `opengrep/opengrep`; workflow `.github/workflows/rolling-release.yml@refs/heads/main`; trigger `workflow_dispatch`; commit `68a00d2db5c33efc871c59524053887280f2cd7c`; GitHub-hosted runner; OIDC issuer `https://token.actions.githubusercontent.com`; certificate valid 10 minutes on 2026-11-25. |
| Zip contents | Listed with Python `zipfile`, nothing extracted first | 7 flat files, no CRC errors: `opengrep.exe` (204 MB) and six runtime DLLs (`libgcc_s_seh-1`, `libgmp-10`, `libpcre2-8-0`, `libstdc++-6`, `libwinpthread-1`, `libzstd-1`). No scripts, no Python files. |
| Security advisories | Read the three published advisories (2026-11-10) in full | All fixed before v2.0.0; see below. |
| Installer scripts | Read `install.ps1` in full; `install.sh` read through a subagent, not by me | No admin rights, no registry or PATH changes; downloads only from `github.com/opengrep/opengrep/releases`. Both install **without** verifying when `cosign` is missing or the `.cert` returns 404, unless `--verify-signatures` / `-VerifySignatures` is given. Not used. |
| Runs | Extracted with Python (flat names asserted), run from an empty folder | `--version` prints `2.1.0`; `--help` and `scan --help` exit 0. |
| Network use | One scan of a synthetic folder, one local rule, all proxy variables pointed at a local logging port | 0 connection attempts in 40 s. Catches only traffic that honours proxy settings. |

SHA-256 of the verified zip: `de250811f7209619e4fdafff55e5f13cb24a70c9cb0ea86435c2c92393ea04ab`.
Extracted to `D:\tools\opengrep-2.1.0` (outside the repository).

### Advisories (all published 2026-11-10 by the maintainers)

| Advisory | Severity | Affected | Fixed in | v2.1.0 |
|---|---|---|---|---|
| GHSA-p779-wpvx-j33f: on Windows a `git.exe` or other executable in the scanned repository runs in place of the real program | High | 1.x before 1.30.2; 2.x alphas before `2.0.0-nopython-interfile.alpha.4` | 1.30.2; `2.0.0-nopython-interfile.alpha.4` | Fixed |
| GHSA-gr98-vh6p-jh9v: 1.x binaries run Python modules from the current directory | High | 1.5.0 to 1.30.1 | 1.30.2 | Not affected (2.x has no Python CLI) |
| GHSA-jmcx-c6vx-24f5: autofix writes through a symlink outside the repository | Low | Same ranges as the first | Same | Fixed; AegisScan does not use autofix |

The fix changes behaviour: external programs are looked up only in absolute `PATH` entries. With `PATH` unset it
behaves as if git is not installed. Defence in depth for us: run it from a neutral folder, never from inside the
scanned folder, and pass `--project-root`.

A malicious PyPI package named `opengrep` (versions 0.0.1 to 0.0.8, 2025) existed. Never `pip install opengrep`;
use the signed release binary only.

## What this tool offers (from `scan --help`)

- Interfile taint: `--enable-interfile`, `--interfile-depth`, `--interfile-timeout`, `--interfile-dedup-by`. It
  applies only to rules whose options set `interfile` or `taint_interfile`; without that option the flag changes
  nothing for the rule.
- `--project-root`, `--timeout`, `--timeout-threshold`, `--jobs` (default 16), `--json-output`, `--sarif-output`.
- `--config` accepts a local file or folder, a URL, `git+<url>` (clones a repository of rules) or a Semgrep
  registry name such as `p/python`. `--config auto` sends the project URL to the Semgrep Registry; never use it.

## Differences that matter to AegisScan's runner

- There is **no `--metrics` flag**. `scanner/static_analysis/semgrep_runner.py` passes `--metrics=off` to Semgrep,
  and Opengrep would reject it. An Opengrep branch would be needed.
- Rule IDs are built from the rule file's path (for example `Users.Kullo.AppData...test-eval-call`).
  `--no-rewrite-rule-ids` is probably the switch; not tested.

## Not checked

1. **Cosign chain and Rekor log.** Only the signature-to-certificate step was checked, with `openssl`. That the
   certificate chains to Sigstore's root and that the signature is in the transparency log needs `cosign`, which
   has not been vetted or installed.
2. **Source and binary.** The binary is 204 MB of compiled code; it was not reviewed. Trust rests on the signature,
   the advisories and the behaviour check.
3. **Tag versus branch.** The certificate says the build ran from `main` by hand, not from the tag `v2.1.0`. The
   tag and the signed commit were not compared.
4. **Network silence.** Proxy-honouring traffic only, one small scan. A firewall rule or packet capture (both need
   admin rights) would settle it. No usage-reporting setting exists in the help, so it cannot be turned off by
   flag.
5. **Licence of the registry rule packs when run under Opengrep.** AegisScan uses `p/python`, `p/javascript`,
   `p/owasp-top-ten`, `p/security-audit` and `p/nodejsscan` plus its own rules in
   `scanner/static_analysis/rules/`. Semgrep's registry rules carry a separate restrictive licence. Whether
   Opengrep can fetch them, and under what terms, was not established. The engine itself is LGPL-2.1.
6. **Governance.** No named maintainers or governance document were confirmed. The README footer says it is "a fork
   of Semgrep v1.100.0, created by Semgrep Inc.", which was not looked into further.
7. **Interfile taint on the Windows 2.x build.** Not tested beyond the flags existing.
8. **Detection value.** Not measured on any benchmark pair.

## If it is tried next

Local trial only: Opengrep with AegisScan's own rule files (no registry packs), on the dev pairs, scored with the
same two columns as run 11 and compared with run 11's own-rules-only numbers, not with the registry-pack total.
Judge on dev pairs and the OWASP tune half only. A trial result is not an approval.
