locals {
  bridge_names  = { for idx, net in var.networks : net.name => "vmbr${var.bridge_base + idx}" }
  linux_by_name = { for n in var.linux_nodes : n.name => n }
}

resource "proxmox_virtual_environment_network_linux_bridge" "lab" {
  for_each  = local.bridge_names
  node_name = var.proxmox_node
  name      = each.value
  comment   = "labforge ${var.lab_id} ${each.key}"
}

resource "proxmox_virtual_environment_vm" "bigip" {
  name      = "${var.lab_id}-${var.bigip.name}"
  node_name = var.proxmox_node
  tags      = ["labforge", var.lab_id, "bigip"]
  started   = true
  on_boot   = false

  clone {
    vm_id = var.bigip_template_id
    full  = false
  }

  cpu {
    cores = var.bigip.vcpu
    type  = "host"
  }

  memory {
    dedicated = var.bigip.ram_mb
  }

  network_device {
    bridge = var.mgmt_bridge
    model  = "virtio"
  }

  dynamic "network_device" {
    for_each = var.bigip.interfaces
    content {
      bridge = local.bridge_names[network_device.value]
      model  = "virtio"
    }
  }

  initialization {
    datastore_id = var.storage
    ip_config {
      ipv4 {
        address = "${var.bigip.mgmt_ip}/${var.mgmt_prefix}"
        gateway = var.mgmt_gateway
      }
    }
    user_account {
      username = "admin"
      password = var.bigip_admin_password
    }
  }

  depends_on = [proxmox_virtual_environment_network_linux_bridge.lab]
}

resource "proxmox_virtual_environment_file" "linux_user_data" {
  for_each     = local.linux_by_name
  content_type = "snippets"
  datastore_id = var.snippets_datastore
  node_name    = var.proxmox_node

  source_raw {
    file_name = "${var.lab_id}-${each.key}-user-data.yaml"
    data = templatefile("${path.module}/templates/linux-user-data.yaml.tftpl", {
      hostname       = each.key
      role           = each.value.role
      ssh_public_key = var.ssh_public_key
      password       = var.bigip_admin_password
      setup_commands = each.value.setup_commands
    })
  }
}

resource "proxmox_virtual_environment_vm" "linux" {
  for_each  = local.linux_by_name
  name      = "${var.lab_id}-${each.key}"
  node_name = var.proxmox_node
  tags      = ["labforge", var.lab_id, each.value.role]
  started   = true
  on_boot   = false

  clone {
    vm_id = var.linux_template_id
    full  = false
  }

  cpu {
    cores = each.value.vcpu
  }

  memory {
    dedicated = each.value.ram_mb
  }

  agent {
    enabled = false
  }

  network_device {
    bridge = var.mgmt_bridge
    model  = "virtio"
  }

  network_device {
    bridge = local.bridge_names[each.value.network]
    model  = "virtio"
  }

  initialization {
    datastore_id      = var.storage
    user_data_file_id = proxmox_virtual_environment_file.linux_user_data[each.key].id
    ip_config {
      ipv4 {
        address = "${each.value.mgmt_ip}/${var.mgmt_prefix}"
        gateway = var.mgmt_gateway
      }
    }
    ip_config {
      ipv4 {
        address = "${each.value.data_ip}/${each.value.prefix}"
      }
    }
  }

  depends_on = [proxmox_virtual_environment_network_linux_bridge.lab]
}
