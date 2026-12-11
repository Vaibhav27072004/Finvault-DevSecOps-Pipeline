# =============================================================================
# FinVault Infrastructure — Sample Vulnerable Terraform Configuration
# =============================================================================
# ⚠️  THIS FILE IS INTENTIONALLY VULNERABLE FOR TESTING PURPOSES.
#
# Contains deliberate IaC misconfigurations that Checkov should detect.
# =============================================================================

provider "aws" {
  region = "us-east-1"
}

# =============================================================================
# VULNERABILITY: S3 Bucket — No Encryption, Public ACL (CWE-311, CWE-732)
# =============================================================================
# Checkov checks: CKV_AWS_18, CKV_AWS_19, CKV_AWS_21, CKV_AWS_145
# PCI-DSS Requirement 3.4.1: Encryption of stored cardholder data

resource "aws_s3_bucket" "payment_reports" {
  bucket = "finvault-payment-reports-prod"

  # ⚠️ VULNERABLE: No server-side encryption configured
  # ⚠️ VULNERABLE: No versioning enabled (data loss risk)
  # ⚠️ VULNERABLE: No lifecycle policy

  tags = {
    Name        = "Payment Reports"
    Environment = "production"
    Project     = "finvault"
  }
}

# ⚠️ VULNERABLE: Public ACL on sensitive financial data bucket
resource "aws_s3_bucket_acl" "payment_reports_acl" {
  bucket = aws_s3_bucket.payment_reports.id
  acl    = "public-read"
}

# =============================================================================
# VULNERABILITY: Security Group — Allows All Inbound Traffic (CWE-284)
# =============================================================================
# Checkov checks: CKV_AWS_24, CKV_AWS_25, CKV_AWS_260
# PCI-DSS Requirement 1.2.1: Restrict inbound traffic

resource "aws_security_group" "payment_api_sg" {
  name        = "finvault-payment-api-sg"
  description = "Security group for payment API servers"
  vpc_id      = "vpc-12345678"

  # ⚠️ VULNERABLE: Allows ALL inbound traffic from anywhere
  ingress {
    description = "Allow all inbound"
    from_port   = 0
    to_port     = 65535
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  # ⚠️ VULNERABLE: SSH open to the world
  ingress {
    description = "SSH access"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name = "Payment API Security Group"
  }
}

# =============================================================================
# VULNERABILITY: RDS — No Encryption, Publicly Accessible (CWE-311)
# =============================================================================
# Checkov checks: CKV_AWS_16, CKV_AWS_17, CKV_AWS_157
# PCI-DSS Requirement 3.4.1: Encrypt stored cardholder data

resource "aws_db_instance" "payment_db" {
  identifier           = "finvault-payment-db"
  engine               = "postgresql"
  engine_version       = "15.4"
  instance_class       = "db.t3.medium"
  allocated_storage    = 100
  db_name              = "payments"
  username             = "admin"
  password             = "SuperSecretDBPassword123!"

  # ⚠️ VULNERABLE: No encryption at rest
  storage_encrypted    = false

  # ⚠️ VULNERABLE: Publicly accessible database
  publicly_accessible  = true

  # ⚠️ VULNERABLE: No backup retention
  backup_retention_period = 0

  # ⚠️ VULNERABLE: Deletion protection disabled
  deletion_protection  = false

  # ⚠️ VULNERABLE: No multi-AZ (single point of failure)
  multi_az             = false

  skip_final_snapshot  = true

  tags = {
    Name        = "Payment Database"
    Environment = "production"
  }
}

# =============================================================================
# VULNERABILITY: CloudWatch Logs — No Encryption (CWE-311)
# =============================================================================

resource "aws_cloudwatch_log_group" "payment_api_logs" {
  name              = "/finvault/payment-api"
  retention_in_days = 7

  # ⚠️ VULNERABLE: No KMS encryption for log data
  # kms_key_id is missing

  tags = {
    Application = "finvault"
  }
}
