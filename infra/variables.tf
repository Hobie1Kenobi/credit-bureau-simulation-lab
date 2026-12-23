variable "lab_name" {
  description = "Name prefix for local lab Docker resources."
  type        = string
  default     = "credit-bureau-lab"
}

variable "lab_mode" {
  description = "Security posture for the API: baseline or hardened."
  type        = string
  default     = "baseline"

  validation {
    condition     = contains(["baseline", "hardened"], var.lab_mode)
    error_message = "lab_mode must be baseline or hardened."
  }
}

variable "bind_address" {
  description = "Host bind address. Keep 127.0.0.1 so the lab is never exposed externally."
  type        = string
  default     = "127.0.0.1"
}

variable "api_port" {
  description = "Host port published for the synthetic credit-bureau API."
  type        = number
  default     = 8000
}

variable "portal_port" {
  description = "Host port published for the lab web portal."
  type        = number
  default     = 8080
}

variable "db_port" {
  description = "Host port published for PostgreSQL."
  type        = number
  default     = 5432
}

variable "postgres_user" {
  description = "Local lab PostgreSQL user."
  type        = string
  default     = "lab"
}

variable "postgres_password" {
  description = "Local lab PostgreSQL password. Demo-only credential."
  type        = string
  default     = "lab"
  sensitive   = true
}

variable "postgres_db" {
  description = "Local lab PostgreSQL database name."
  type        = string
  default     = "creditlab"
}

variable "jwt_secret" {
  description = "JWT signing secret for the local lab. Demo-only value."
  type        = string
  default     = "lab-local-only-demo-secret"
  sensitive   = true
}

variable "seed_consumer_count" {
  description = "Number of synthetic consumers the API seeder should create."
  type        = number
  default     = 220
}
