# =============================================================================
# REALM9 POLICY TEST - Intentionally Insecure Terraform Configuration
# This project is designed to trigger maximum policy violations across
# Checkov, TruffleHog, and Trivy scanners.
# =============================================================================

terraform {
  required_version = ">= 1.0.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = "us-east-1"
  # Intentionally insecure: hardcoded credentials (commented out to let Realm9 inject real creds)
  # access_key = "AKIAIOSFODNN7EXAMPLE"
  # secret_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
}

# =============================================================================
# S3 BUCKETS - Maximum violations
# =============================================================================

# CKV_AWS_18: S3 bucket access logging disabled
# CKV_AWS_19: S3 bucket encryption disabled
# CKV_AWS_21: S3 bucket versioning disabled
# CKV_AWS_53: S3 bucket has block public ACLS disabled
# CKV_AWS_54: S3 bucket has block public policy disabled
# CKV_AWS_55: S3 bucket has ignore public ACLs disabled
# CKV_AWS_56: S3 bucket has restrict public buckets disabled
# CKV_AWS_145: S3 bucket KMS encryption disabled
# CKV2_AWS_6: S3 bucket public access block missing
# CKV2_AWS_61: S3 lifecycle configuration missing
# CKV2_AWS_62: S3 event notifications disabled
resource "aws_s3_bucket" "data_bucket" {
  bucket = "my-insecure-data-bucket"
  acl    = "public-read-write"

  tags = {
    Name = "Insecure Data Bucket"
  }
}

resource "aws_s3_bucket" "logs_bucket" {
  bucket = "my-insecure-logs-bucket"
  acl    = "public-read"

  tags = {
    Name = "Insecure Logs Bucket"
  }
}

# =============================================================================
# EC2 INSTANCES - Maximum violations
# =============================================================================

# CKV_AWS_79: Metadata service v2 not enforced
# CKV_AWS_8: EBS encryption disabled
# CKV_AWS_126: EBS optimized not enabled
# CKV_AWS_135: Instance not using launch template
# CKV2_AWS_41: IAM role not attached
resource "aws_instance" "web_server" {
  ami           = "ami-0c55b159cbfafe1f0"
  instance_type = "t2.micro"

  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = "optional"  # IMDSv2 not required
  }

  root_block_device {
    encrypted = false  # No encryption
  }

  user_data = <<-EOF
    #!/bin/bash
    # Hardcoded credentials in user data
    export DB_PASSWORD="SuperSecret123!"
    export API_KEY="sk-proj-abc123def456ghi789jkl012mno345pqr678stu901vwx234"
    export AWS_ACCESS_KEY_ID="AKIAIOSFODNN7EXAMPLE"
    export AWS_SECRET_ACCESS_KEY="wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
    mysql -h db.example.com -u admin -p"RootPassword!@#$" -e "SELECT * FROM users"
  EOF

  tags = {
    Name = "Insecure Web Server"
  }
}

resource "aws_instance" "database_server" {
  ami           = "ami-0c55b159cbfafe1f0"
  instance_type = "t2.large"

  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = "optional"
  }

  root_block_device {
    encrypted = false
  }

  tags = {
    Name = "Insecure DB Server"
  }
}

# =============================================================================
# SECURITY GROUPS - Maximum violations
# =============================================================================

# CKV_AWS_23: Security group allows ingress from 0.0.0.0/0
# CKV_AWS_24: SSH open to world
# CKV_AWS_25: RDP open to world
# CKV_AWS_260: Security group allows all traffic
# CKV2_AWS_5: Security group not attached to resource
resource "aws_security_group" "allow_all" {
  name        = "allow-all-traffic"
  description = "Allow all inbound and outbound traffic"

  ingress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
    description = "Allow all inbound"
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
    description = "Allow all outbound"
  }

  tags = {
    Name = "Allow All Traffic"
  }
}

resource "aws_security_group" "ssh_open" {
  name        = "ssh-open-to-world"
  description = "SSH open to the world"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
    description = "SSH from anywhere"
  }

  ingress {
    from_port   = 3389
    to_port     = 3389
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
    description = "RDP from anywhere"
  }

  ingress {
    from_port   = 3306
    to_port     = 3306
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
    description = "MySQL from anywhere"
  }

  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
    description = "PostgreSQL from anywhere"
  }

  ingress {
    from_port   = 27017
    to_port     = 27017
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
    description = "MongoDB from anywhere"
  }

  tags = {
    Name = "All Ports Open"
  }
}

# =============================================================================
# RDS DATABASE - Maximum violations
# =============================================================================

# CKV_AWS_16: RDS encryption disabled
# CKV_AWS_17: RDS logging disabled
# CKV_AWS_23: Public accessibility
# CKV_AWS_118: Enhanced monitoring disabled
# CKV_AWS_133: Performance insights disabled
# CKV_AWS_157: Multi-AZ disabled
# CKV_AWS_161: IAM auth disabled
# CKV_AWS_226: Auto minor version upgrade disabled
# CKV2_AWS_30: RDS deletion protection disabled
# CKV2_AWS_60: Backup disabled
resource "aws_db_instance" "main_db" {
  identifier     = "insecure-database"
  engine         = "mysql"
  engine_version = "5.7"
  instance_class = "db.t3.micro"

  allocated_storage = 20
  storage_encrypted = false  # No encryption at rest

  username = "admin"
  password = "password123"  # Weak hardcoded password

  publicly_accessible    = true   # Public access
  skip_final_snapshot    = true   # No final snapshot
  deletion_protection    = false  # No deletion protection
  multi_az               = false  # No high availability
  backup_retention_period = 0     # No backups
  auto_minor_version_upgrade = false  # No auto updates
  iam_database_authentication_enabled = false  # No IAM auth

  tags = {
    Name = "Insecure Main Database"
  }
}

# =============================================================================
# IAM - Maximum violations
# =============================================================================

# CKV_AWS_40: IAM policy attached to user (not group/role)
# CKV_AWS_1: IAM policy allows full admin
# CKV_AWS_287: Wildcard principal
# CKV_AWS_289: Wildcard action
# CKV_AWS_290: Wildcard resource
resource "aws_iam_user" "admin_user" {
  name = "insecure-admin"
  path = "/"
}

resource "aws_iam_user_policy" "admin_policy" {
  name = "full-admin-access"
  user = aws_iam_user.admin_user.name

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "*"
        Resource = "*"
      }
    ]
  })
}

resource "aws_iam_role" "overly_permissive" {
  name = "overly-permissive-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { AWS = "*" }
        Action    = "sts:AssumeRole"
      }
    ]
  })
}

resource "aws_iam_access_key" "admin_key" {
  user = aws_iam_user.admin_user.name
}

# =============================================================================
# LAMBDA - Maximum violations
# =============================================================================

# CKV_AWS_45: Lambda env vars have secrets
# CKV_AWS_115: Function not configured with reserved concurrency
# CKV_AWS_116: Lambda not in VPC
# CKV_AWS_117: Lambda no X-Ray tracing
# CKV_AWS_173: Lambda env vars not encrypted with KMS
# CKV_AWS_272: Lambda code signing not configured
resource "aws_lambda_function" "insecure_function" {
  filename      = "lambda.zip"
  function_name = "insecure-function"
  role          = aws_iam_role.overly_permissive.arn
  handler       = "index.handler"
  runtime       = "nodejs14.x"  # Deprecated runtime

  environment {
    variables = {
      DB_HOST         = "db.example.com"
      DB_PASSWORD     = "SuperSecretDBPassword123!"
      API_SECRET      = "my-super-secret-api-key-do-not-share-12345"
      PAYMENT_KEY     = "pk_test_insecure_payment_key_abc123def456"
      MESSAGING_TOKEN = "bot-token-insecure-1234567890-abcdefghijklmnop"
      GITHUB_TOKEN    = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef12"
      JWT_SECRET      = "my-super-secret-jwt-key-that-should-not-be-here"
      ENCRYPTION_KEY  = "aes-256-cbc-key-1234567890abcdef"
      SENDGRID_API_KEY = "SG.abcdefghijklmnop.qrstuvwxyz123456789"
    }
  }

  tracing_config {
    mode = "PassThrough"  # No active tracing
  }

  tags = {
    Name = "Insecure Lambda"
  }
}

# =============================================================================
# CLOUDFRONT - Maximum violations
# =============================================================================

# CKV_AWS_34: CloudFront no default root object
# CKV_AWS_68: CloudFront WAF not attached
# CKV_AWS_70: CloudFront no access logging
# CKV_AWS_86: CloudFront uses older TLS
# CKV_AWS_174: CloudFront viewer protocol allows HTTP
# CKV2_AWS_32: CloudFront origin not using HTTPS
# CKV2_AWS_42: CloudFront no response headers policy
# CKV2_AWS_47: CloudFront no custom SSL cert
resource "aws_cloudfront_distribution" "insecure_cdn" {
  origin {
    domain_name = aws_s3_bucket.data_bucket.bucket_regional_domain_name
    origin_id   = "S3Origin"

    custom_origin_config {
      http_port              = 80
      https_port             = 443
      origin_protocol_policy = "http-only"  # No HTTPS to origin
      origin_ssl_protocols   = ["TLSv1", "TLSv1.1"]  # Outdated TLS
    }
  }

  enabled = true

  default_cache_behavior {
    allowed_methods        = ["GET", "HEAD", "OPTIONS", "PUT", "POST", "PATCH", "DELETE"]
    cached_methods         = ["GET", "HEAD"]
    target_origin_id       = "S3Origin"
    viewer_protocol_policy = "allow-all"  # HTTP allowed

    forwarded_values {
      query_string = true
      cookies {
        forward = "all"
      }
    }
  }

  restrictions {
    geo_restriction {
      restriction_type = "none"
    }
  }

  viewer_certificate {
    cloudfront_default_certificate = true  # No custom SSL
    minimum_protocol_version       = "TLSv1"  # Weak TLS
  }

  tags = {
    Name = "Insecure CDN"
  }
}

# =============================================================================
# ELB / ALB - Maximum violations
# =============================================================================

# CKV_AWS_91: ELB access logging disabled
# CKV_AWS_131: ALB drop invalid headers disabled
# CKV_AWS_150: ALB deletion protection disabled
# CKV2_AWS_20: ALB redirect HTTP to HTTPS missing
# CKV2_AWS_28: ALB WAF not attached
resource "aws_lb" "insecure_alb" {
  name               = "insecure-alb"
  internal           = false
  load_balancer_type = "application"
  subnets            = [aws_subnet.public_1.id, aws_subnet.public_2.id]

  enable_deletion_protection = false
  drop_invalid_header_fields = false

  tags = {
    Name = "Insecure ALB"
  }
}

resource "aws_lb_listener" "http_listener" {
  load_balancer_arn = aws_lb.insecure_alb.arn
  port              = 80
  protocol          = "HTTP"  # No HTTPS

  default_action {
    type = "fixed-response"
    fixed_response {
      content_type = "text/plain"
      message_body = "OK"
      status_code  = "200"
    }
  }
}

# =============================================================================
# EBS / EFS - Maximum violations
# =============================================================================

# CKV_AWS_3: EBS volume not encrypted
resource "aws_ebs_volume" "unencrypted" {
  availability_zone = "us-east-1a"
  size              = 100
  encrypted         = false

  tags = {
    Name = "Unencrypted EBS Volume"
  }
}

# CKV_AWS_42: EFS not encrypted
resource "aws_efs_file_system" "unencrypted" {
  encrypted = false

  tags = {
    Name = "Unencrypted EFS"
  }
}

# =============================================================================
# SNS / SQS - Maximum violations
# =============================================================================

# CKV_AWS_26: SNS not encrypted
resource "aws_sns_topic" "unencrypted" {
  name = "insecure-topic"
}

# CKV_AWS_27: SQS not encrypted
resource "aws_sqs_queue" "unencrypted" {
  name = "insecure-queue"
}

# =============================================================================
# CLOUDWATCH / CLOUDTRAIL - Missing monitoring
# =============================================================================

# CKV_AWS_35: CloudTrail not encrypted
# CKV_AWS_36: CloudTrail log validation disabled
# CKV_AWS_67: CloudTrail multi-region disabled
resource "aws_cloudtrail" "insecure_trail" {
  name                       = "insecure-trail"
  s3_bucket_name             = aws_s3_bucket.logs_bucket.id
  enable_log_file_validation = false  # No log validation
  is_multi_region_trail      = false  # Single region only
  enable_logging             = true

  tags = {
    Name = "Insecure CloudTrail"
  }
}

# =============================================================================
# ELASTICSEARCH - Maximum violations
# =============================================================================

# CKV_AWS_5: Elasticsearch not encrypted at rest
# CKV_AWS_84: Elasticsearch logging disabled
# CKV_AWS_137: Elasticsearch node-to-node encryption disabled
# CKV_AWS_248: Elasticsearch not in VPC
resource "aws_elasticsearch_domain" "insecure_es" {
  domain_name           = "insecure-search"
  elasticsearch_version = "7.10"

  cluster_config {
    instance_type = "t3.small.elasticsearch"
  }

  encrypt_at_rest {
    enabled = false
  }

  node_to_node_encryption {
    enabled = false
  }

  domain_endpoint_options {
    enforce_https       = false
    tls_security_policy = "Policy-Min-TLS-1-0-2019-07"
  }

  tags = {
    Name = "Insecure Elasticsearch"
  }
}

# =============================================================================
# KINESIS - Maximum violations
# =============================================================================

# CKV_AWS_43: Kinesis stream not encrypted
resource "aws_kinesis_stream" "unencrypted" {
  name        = "insecure-stream"
  shard_count = 1

  encryption_type = "NONE"

  tags = {
    Name = "Unencrypted Kinesis"
  }
}

# =============================================================================
# REDSHIFT - Maximum violations
# =============================================================================

# CKV_AWS_64: Redshift not encrypted
# CKV_AWS_71: Redshift logging disabled
# CKV_AWS_87: Redshift publicly accessible
# CKV_AWS_142: Redshift enhanced VPC routing disabled
resource "aws_redshift_cluster" "insecure_cluster" {
  cluster_identifier = "insecure-redshift"
  database_name      = "insecuredb"
  master_username    = "admin"
  master_password    = "InsecurePassword1!"
  node_type          = "dc2.large"
  cluster_type       = "single-node"

  encrypted                       = false
  publicly_accessible             = true
  skip_final_snapshot             = true
  allow_version_upgrade           = false
  enhanced_vpc_routing            = false

  tags = {
    Name = "Insecure Redshift"
  }
}
