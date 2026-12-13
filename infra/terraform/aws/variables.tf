variable "lab_id" {
  type = string
}

variable "tmos_version" {
  type = string
}

variable "region" {
  type    = string
  default = "us-east-1"
}

variable "mgmt_subnet" {
  type    = string
  default = "172.20.20.0/24"
}

variable "networks" {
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
    interfaces = list(string)
    self_ips   = map(string) # network name -> self IP
  })
}

variable "vip_addresses" {
  description = "Virtual server addresses per network name, attached as secondary IPs on that BIG-IP ENI"
  type        = map(list(string))
  default     = {}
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

variable "bigip_ami_name_filter" {
  type    = string
  default = "F5 BIGIP-17.5.1* PAYG-Good 25Mbps*"
}

variable "bigip_instance_type" {
  type    = string
  default = "m5.xlarge"
}

variable "linux_instance_type" {
  type    = string
  default = "t3.micro"
}

variable "ssh_public_key" {
  type    = string
  default = ""
}

variable "ssh_key_name" {
  description = "Existing EC2 key pair. Leave empty to create one from ssh_public_key."
  type        = string
  default     = ""
}

variable "allowed_mgmt_cidr" {
  description = "Source CIDR allowed to reach SSH/HTTPS on management interfaces"
  type        = string
  default     = "0.0.0.0/0"
}
