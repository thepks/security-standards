# Known-bad fixture for tests/test_known_bad.py. Do not apply or fix.
# One deliberate misconfiguration: a publicly readable, unencrypted bucket.
resource "aws_s3_bucket" "known_bad" {
  bucket = "known-bad-fixture-bucket"
  acl    = "public-read"
}
