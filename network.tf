# =============================================================================
# NETWORKING - Maximum violations
# =============================================================================

# CKV_AWS_130: VPC subnet auto-assign public IP
# CKV2_AWS_11: VPC flow logs disabled
# CKV2_AWS_12: Default security group allows traffic
resource "aws_vpc" "insecure_vpc" {
  cidr_block           = "10.0.0.0/16"
  enable_dns_hostnames = true
  enable_dns_support   = true

  tags = {
    Name = "Insecure VPC"
  }
}

resource "aws_subnet" "public_1" {
  vpc_id                  = aws_vpc.insecure_vpc.id
  cidr_block              = "10.0.1.0/24"
  availability_zone       = "us-east-1a"
  map_public_ip_on_launch = true  # Auto-assign public IP

  tags = {
    Name = "Public Subnet 1"
  }
}

resource "aws_subnet" "public_2" {
  vpc_id                  = aws_vpc.insecure_vpc.id
  cidr_block              = "10.0.2.0/24"
  availability_zone       = "us-east-1b"
  map_public_ip_on_launch = true

  tags = {
    Name = "Public Subnet 2"
  }
}

# No NACLs configured - using default allow-all
resource "aws_internet_gateway" "igw" {
  vpc_id = aws_vpc.insecure_vpc.id

  tags = {
    Name = "Insecure IGW"
  }
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.insecure_vpc.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.igw.id
  }

  tags = {
    Name = "Public Route Table"
  }
}

# =============================================================================
# ECR - Maximum violations
# =============================================================================

# CKV_AWS_136: ECR image scanning disabled
# CKV_AWS_163: ECR image tag immutability disabled
# CKV_AWS_51: ECR lifecycle policy missing
# CKV_AWS_33: ECR encryption with default key
resource "aws_ecr_repository" "insecure_repo" {
  name = "insecure-app"

  image_tag_mutability = "MUTABLE"  # Tags can be overwritten

  image_scanning_configuration {
    scan_on_push = false  # No vulnerability scanning
  }

  # No encryption configuration - uses default
  # No lifecycle policy

  tags = {
    Name = "Insecure ECR Repo"
  }
}

# =============================================================================
# DYNAMODB - Maximum violations
# =============================================================================

# CKV_AWS_28: DynamoDB PITR disabled
# CKV_AWS_119: DynamoDB encryption with default key
resource "aws_dynamodb_table" "insecure_table" {
  name         = "insecure-table"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "id"

  attribute {
    name = "id"
    type = "S"
  }

  point_in_time_recovery {
    enabled = false  # No point-in-time recovery
  }

  # No server-side encryption configured (uses default)

  tags = {
    Name = "Insecure DynamoDB"
  }
}

# =============================================================================
# API GATEWAY - Maximum violations
# =============================================================================

# CKV_AWS_76: API Gateway access logging disabled
# CKV2_AWS_29: API Gateway WAF not attached
# CKV_AWS_237: API Gateway method settings not configured
resource "aws_api_gateway_rest_api" "insecure_api" {
  name        = "insecure-api"
  description = "API with no security"

  endpoint_configuration {
    types = ["EDGE"]
  }

  tags = {
    Name = "Insecure API Gateway"
  }
}

resource "aws_api_gateway_stage" "insecure_stage" {
  deployment_id = aws_api_gateway_deployment.deploy.id
  rest_api_id   = aws_api_gateway_rest_api.insecure_api.id
  stage_name    = "prod"

  # No access logging
  # No WAF
  # No client certificate
  # No cache encryption

  tags = {
    Name = "Insecure Stage"
  }
}

resource "aws_api_gateway_deployment" "deploy" {
  rest_api_id = aws_api_gateway_rest_api.insecure_api.id
}

# =============================================================================
# KMS - Violations
# =============================================================================

# CKV_AWS_7: KMS key rotation disabled
resource "aws_kms_key" "no_rotation" {
  description         = "KMS key without rotation"
  enable_key_rotation = false  # No automatic rotation

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AllowAll"
        Effect    = "Allow"
        Principal = { AWS = "*" }  # Wildcard principal
        Action    = "kms:*"
        Resource  = "*"
      }
    ]
  })

  tags = {
    Name = "Insecure KMS Key"
  }
}
