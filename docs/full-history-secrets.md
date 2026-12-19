# Secret scans with a contents-only token

On pull requests the default Gitleaks action can call the pull request commits API. That endpoint requires pull-requests read permission. A contents-only token can receive HTTP 403 even when checkout succeeds.

## Adoption

In the job calling reusable-security-orchestrator.yml, keep contents read and add the following input alongside any existing inputs. Use a reviewed revision that includes this option.

```yaml
with:
  scan_full_history: true
```

| Input | Scanner |
|---|---|
| Omitted or false | Existing Gitleaks action and event behavior |
| true | Gitleaks 8.24.3 CLI on the fetched Git history with redaction |

The CLI checks the Linux x64 archive against the release checksum list before extraction. The checksum comes from the same publisher. The scan covers all fetched refs, which costs more time and may find older exposures. It produces job logs without PR comments or action-specific artifacts. Treat findings as sensitive. A failed download, verification, scan or finding blocks the job.

## Compatibility checks

1. Compare the default job, inputs, permissions and downstream jobs against the previous revision. No existing caller needs a new input or additional permission.
2. Exercise the opt-in path on a contents-only pull request. Confirm full-history checkout and success of all security jobs.
3. For rollback, remove the input and restore the previous pin together. On a restricted PR the original API error may return. Do not silence findings.
