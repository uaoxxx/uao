# KMS/HSM (design, untested)
Kernel service key in TPM/HSM (PKCS#11 via SoftHSM for dev, cloud KMS/HSM in
production), rotation <=90 days per v3. Human keys never enter the kernel:
public keys only. Not provisioned in this session.
