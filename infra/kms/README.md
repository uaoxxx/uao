# KMS/HSM (design only, untested — L-15)

Status: **nothing here is provisioned, run, or measured.** No code
in `src/` calls PKCS#11, Vault, or any cloud KMS. The only related
artifact is a reference-only `hashicorp/vault:1.16` service behind
the `reference-only` profile in `infra/docker-compose.yml`; it is
not started by a plain `docker compose up`, and no key has ever
been generated or stored in it.

Design intent (not implemented): the kernel service key in a
TPM/HSM (PKCS#11 via SoftHSM for development, cloud KMS/HSM in
production), rotation <= 90 days per v3. Human keys never enter
the kernel: public keys only. The anchor HMAC key today is a
0600 file outside the state directory — a local substitute, not
an HSM, and a disk writer who also holds that file defeats the
anchor (declared limit, `docs/GAPS.md`).

What closing this item requires: real TPM/HSM or cloud KMS
provisioned by the owner, key-generation and rotation ceremonies
with records, signing/verification through the device measured in
the official `serve` path, and a loss/rotation drill. Until then
no hardware-backed key protection may be claimed, and M1/M6 stay
No-Go on this item (`docs/GATES.md`).
