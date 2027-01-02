# Security policy

## Reporting

Report vulnerabilities privately to the repository owner through
GitHub private vulnerability reporting for `uaoxxx/uao` when it is
enabled. Do not open a public issue containing exploit details,
credentials, or private data. The full security documentation lives
in the companion repository `uaoxxx/uao-doc` (private at the time of
writing); this file is the short public policy only.

## Declared boundaries

- The kernel decides; the orchestrator and the domestic model only
  propose and rank. Learning is not activated in kernel decisions
  before M3, and no promoted model (`latest`) exists.
- Adapter code runs in a separate OS-isolated process (Z-01/Z-02,
  Z-06); the in-process egress guard is a second layer, not an
  OS boundary by itself.
- `kernel.lock` plus the owner signature protect against accidental
  and non-owner deliberate modification. Control of the process
  environment alone can bypass the lock (owner-accepted limit,
  OWNER_QUESTIONS item 21 in `uaoxxx/uao-map`).
- Production identity mode refuses to boot without five distinct
  registrar humans and a threshold of three (3-of-5). Development
  1-of-1 mode is explicitly labelled and never the official
  default.
- M0-M8 remain No-Go until their human/hardware gates are met;
  no tool pass declares a gate fulfilled.

## External anchor (Z-07, owner/auditor steps, not yet executed)

Signed audit-chain checkpoints are produced and verified by the
code in this repository (`uaoxxx anchor-checkpoint` /
`uaoxxx verify-anchor`). Publishing them needs the independent
public repository, which only the owner/auditor creates:

```bash
gh repo create uaoxxx/uao-anchor --public \
  --description "uaoxxx signed audit-chain checkpoints (hashes only, append-only)"
# then protect its default branch (no force push, no deletion)
# and publish checkpoint JSON files append-only, one per checkpoint.
```

Optional RFC 3161 timestamping of a checkpoint file:

```bash
openssl ts -query -data checkpoint.json -sha256 -cert \
  -out checkpoint.tsq
# send checkpoint.tsq to a public TSA, save the reply as
# checkpoint.tsr, then verify offline against the TSA CA:
openssl ts -verify -data checkpoint.json -in checkpoint.tsr \
  -CAfile tsa-ca.pem
```
