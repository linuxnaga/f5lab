output "mgmt_ips" {
  description = "Management address per lab node"
  value = merge(
    { (var.bigip.name) = var.bigip.mgmt_ip },
    { for name, node in local.linux_by_name : name => node.mgmt_ip }
  )
}

output "vm_ids" {
  value = merge(
    { (var.bigip.name) = proxmox_virtual_environment_vm.bigip.vm_id },
    { for name, vm in proxmox_virtual_environment_vm.linux : name => vm.vm_id }
  )
}

output "bridges" {
  value = local.bridge_names
}
