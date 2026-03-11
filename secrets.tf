# =============================================================================
# ADDITIONAL SECRETS - Trigger TruffleHog / Secret Detection
# =============================================================================

# Variables with default secret values
variable "database_password" {
  default     = "MyS3cur3P@ssw0rd!2024"
  description = "Database password"
  type        = string
}

variable "api_key" {
  default     = "sk-proj-aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789abcdefghijklmno"
  description = "OpenAI API Key"
  type        = string
}

variable "private_key" {
  default = <<-EOT
-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7MhgHcTz6sE2I2yPB
aFDrBz8vFqUEXpGKjLCRJ7sCBgZUwH3LuBIobGSKRmGhKCBQOxSMi6jJIxl4Y9KL
e0GJe2yJCGEMYRMqWNqQdCGXKRM0rPOKpxZJEkb3stBNAhKeqIyqzRz0jVDNArpy
Q3TmJBiZGcEJO3cH8dHXAj5LOlGJSSRJaYv/ATchBtwPMAf6UAtKzNhGLFOWXMBY
zuSHkiGSCnLqStkSTkVuSE2CJKM0cc0ANwjVE7PRIwVTAMIIEpAIBAAKCAQEKhbs
jb8e3hSLON1DaFWe4pOSTEE0JQalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
-----END RSA PRIVATE KEY-----
  EOT
  description = "RSA Private Key"
  type        = string
}

variable "webhook_url" {
  default     = "https://webhooks.example.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX"
  description = "Webhook URL with token"
  type        = string
}

variable "payment_secret" {
  default     = "pk_test_insecure_payment_secret_ABCDEFGHIJKLMNOP"
  description = "Payment Secret Key"
  type        = string
}

variable "github_pat" {
  default     = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef12"
  description = "GitHub Personal Access Token"
  type        = string
}

variable "sendgrid_key" {
  default     = "SG.XXXXXXXXXXXXXXXXXXXX.YYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYY"
  description = "SendGrid API Key"
  type        = string
}

variable "twilio_auth_token" {
  default     = "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6"
  description = "Twilio Auth Token"
  type        = string
}

# Locals with hardcoded secrets
locals {
  connection_strings = {
    postgres = "postgresql://admin:SuperSecret123@db.prod.example.com:5432/production"
    mysql    = "mysql://root:RootP@ssw0rd@mysql.prod.example.com:3306/app_db"
    mongodb  = "mongodb://admin:M0ng0P@ss!@mongo.prod.example.com:27017/production?authSource=admin"
    redis    = "redis://:RedisP@ssw0rd@redis.prod.example.com:6379/0"
  }

  oauth_secrets = {
    google_client_secret = "GOCSPX-abcdefghijklmnopqrstuvwxyz"
    azure_client_secret  = "~Ab1CdEfGhIjKlMnOpQrStUvWxYz.012345"
    auth0_client_secret  = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMN"
  }

  encryption_keys = {
    aes_key    = "0123456789abcdef0123456789abcdef"
    hmac_key   = "supersecrethmackey1234567890abcdef"
    jwt_secret = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.secret_signing_key"
  }
}
