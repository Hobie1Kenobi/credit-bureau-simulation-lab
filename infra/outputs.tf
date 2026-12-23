output "portal_url" {
  description = "Local portal URL."
  value       = "http://${var.bind_address}:${var.portal_port}"
}

output "api_url" {
  description = "Local API URL."
  value       = "http://${var.bind_address}:${var.api_port}"
}

output "openapi_url" {
  description = "OpenAPI documentation URL."
  value       = "http://${var.bind_address}:${var.api_port}/docs"
}

output "lab_mode" {
  description = "Configured lab security mode."
  value       = var.lab_mode
}
