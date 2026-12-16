variable "instance_name" {
  description = "Unique Lightsail instance name for this reusable worker."
  type        = string

  validation {
    condition     = can(regex("^[A-Za-z0-9][A-Za-z0-9-]{1,253}[A-Za-z0-9]$", var.instance_name))
    error_message = "instance_name must be a valid Lightsail name."
  }
}

variable "availability_zone" {
  description = "Availability Zone returned by aws lightsail get-regions."
  type        = string
}

variable "blueprint_id" {
  description = "Ubuntu blueprint discovered during preflight."
  type        = string
}

variable "bundle_id" {
  description = "Lightsail bundle explicitly approved for this run."
  type        = string
}

variable "run_id" {
  description = "Immutable infrastructure identifier shared with approval evidence."
  type        = string
}

variable "expires_at" {
  description = "Approved RFC3339 infrastructure retirement deadline recorded as a tag."
  type        = string

  validation {
    condition     = can(timecmp(var.expires_at, "1970-01-01T00:00:00Z"))
    error_message = "expires_at must be an RFC3339 timestamp."
  }
}
