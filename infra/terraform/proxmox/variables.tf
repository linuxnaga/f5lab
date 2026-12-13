# Lab definition (written by LabForge into terraform.tfvars.json)
variable "lab_id" {
  type = string
}

variable "tmos_version" {
  type = string
}

variable "mgmt_prefix" {
  type    = number
  default = 24
}

variable "mgmt_gateway" {
  type    = string
  default = "172.20.20.1"
}

variable "networks" {
  description = "Data-plane networks, one Linux bridge each"
  type = list(object({
    name   = string
    subnet = string
  }))
}

variable "bigip" {
  type = object({
    name       = string
    vcpu       = number
    ram_mb     = number
    mgmt_ip    = string
    interfaces = list(string) # network names in TMOS interface order (1.1, 1.2, ...)
  })
}

variable "linux_nodes" {
  type = list(object({
    name           = string
    role           = string
    vcpu           = number
    ram_mb         = number
    mgmt_ip        = string
    data_ip        = string
    network        = string
    prefix         = number
    setup_commands = list(string)
  }))
}

variable "bigip_admin_password" {
  type      = string
  sensitive = true
}

variable "ssh_public_key" {
  type    = string
  default = ""
}

# Proxmox connection (secrets arrive as TF_VAR_* environment variables)
variable "proxmox_endpoint" {
  type = string
}

variable "proxmox_api_token" {
  type      = string
  sensitive = true
}

variable "proxmox_insecure" {
  type    = bool
  default = true
}

variable "proxmox_ssh_username" {
  type    = string
  default = "root"
}

variable "proxmox_ssh_password" {
  type      = string
  default   = ""
  sensitive = true
}

variable "proxmox_node" {
  type    = string
  default = "pve"
}

variable "storage" {
  type    = string
  default = "local-lvm"
}

variable "snippets_datastore" {
  type    = string
  default = "local"
}

variable "mgmt_bridge" {
  type    = string
  default = "vmbr0"
}

variable "bridge_base" {
  description = "Lab bridges are created as vmbr<bridge_base + index>"
  type        = number
  default     = 200
}

variable "bigip_template_id" {
  description = "VM ID of the BIG-IP VE template (qcow2 imported, cloud-init drive attached)"
  type        = number
}

variable "linux_template_id" {
  description = "VM ID of a cloud-init enabled Ubuntu/Debian template"
  type        = number
}
