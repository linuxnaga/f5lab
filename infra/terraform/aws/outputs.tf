output "mgmt_ips" {
  description = "Reachable (public) management address per lab node"
  value = merge(
    { (var.bigip.name) = aws_eip.bigip_mgmt.public_ip },
    { for name, eip in aws_eip.linux_mgmt : name => eip.public_ip }
  )
}

output "private_mgmt_ips" {
  value = merge(
    { (var.bigip.name) = var.bigip.mgmt_ip },
    { for name, node in local.linux_by_name : name => node.mgmt_ip }
  )
}

output "instance_ids" {
  value = merge(
    { (var.bigip.name) = aws_instance.bigip.id },
    { for name, inst in aws_instance.linux : name => inst.id }
  )
}

output "bigip_ami" {
  value = data.aws_ami.bigip.name
}
