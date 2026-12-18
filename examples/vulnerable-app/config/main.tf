resource "tls_private_key" "api" {
  algorithm = "RSA" # EXPECT: config-key-algorithm
  rsa_bits  = 2048 # EXPECT: terraform-rsa-bits
}

resource "aws_kms_key" "signing" {
  customer_master_key_spec = "ECC_NIST_P256" # EXPECT: cloud-kms-classical-key
  key_usage                = "SIGN_VERIFY"
}
