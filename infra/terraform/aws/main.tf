data "aws_availability_zones" "available" {
  state = "available"
}

data "aws_ami" "bigip" {
  most_recent = true
  owners      = ["aws-marketplace"]
  filter {
    name   = "name"
    values = [var.bigip_ami_name_filter]
  }
}

data "aws_ami" "ubuntu" {
  most_recent = true
  owners      = ["099720109477"]
  filter {
    name   = "name"
    values = ["ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-amd64-server-*"]
  }
}

locals {
  az            = data.aws_availability_zones.available.names[0]
  networks      = { for n in var.networks : n.name => n }
  linux_by_name = { for n in var.linux_nodes : n.name => n }
  key_name      = var.ssh_key_name != "" ? var.ssh_key_name : aws_key_pair.lab[0].key_name
}

resource "aws_key_pair" "lab" {
  count      = var.ssh_key_name == "" ? 1 : 0
  key_name   = "labforge-${var.lab_id}"
  public_key = var.ssh_public_key
}

resource "aws_vpc" "lab" {
  cidr_block           = "10.1.0.0/16"
  enable_dns_hostnames = true
  tags                 = { Name = "labforge-${var.lab_id}" }
}

resource "aws_vpc_ipv4_cidr_block_association" "mgmt" {
  vpc_id     = aws_vpc.lab.id
  cidr_block = "172.20.0.0/16"
}

resource "aws_internet_gateway" "lab" {
  vpc_id = aws_vpc.lab.id
}

resource "aws_subnet" "mgmt" {
  vpc_id                  = aws_vpc.lab.id
  cidr_block              = var.mgmt_subnet
  availability_zone       = local.az
  map_public_ip_on_launch = false
  tags                    = { Name = "labforge-${var.lab_id}-mgmt" }
  depends_on              = [aws_vpc_ipv4_cidr_block_association.mgmt]
}

resource "aws_subnet" "data" {
  for_each          = local.networks
  vpc_id            = aws_vpc.lab.id
  cidr_block        = each.value.subnet
  availability_zone = local.az
  tags              = { Name = "labforge-${var.lab_id}-${each.key}" }
}

resource "aws_route_table" "mgmt" {
  vpc_id = aws_vpc.lab.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.lab.id
  }
}

resource "aws_route_table_association" "mgmt" {
  subnet_id      = aws_subnet.mgmt.id
  route_table_id = aws_route_table.mgmt.id
}

# Data subnets send traffic for the *other* data subnets through the BIG-IP so the
# lab behaves like a routed topology instead of VPC-local shortcuts.
resource "aws_route_table" "data" {
  for_each = local.networks
  vpc_id   = aws_vpc.lab.id

  dynamic "route" {
    for_each = { for name, net in local.networks : name => net if name != each.key }
    content {
      cidr_block           = route.value.subnet
      network_interface_id = aws_network_interface.bigip_data[each.key].id
    }
  }
}

resource "aws_route_table_association" "data" {
  for_each       = local.networks
  subnet_id      = aws_subnet.data[each.key].id
  route_table_id = aws_route_table.data[each.key].id
}

resource "aws_security_group" "mgmt" {
  name   = "labforge-${var.lab_id}-mgmt"
  vpc_id = aws_vpc.lab.id

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.allowed_mgmt_cidr]
  }
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = [var.allowed_mgmt_cidr]
  }
  ingress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = [var.mgmt_subnet]
  }
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_security_group" "data" {
  name   = "labforge-${var.lab_id}-data"
  vpc_id = aws_vpc.lab.id

  ingress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["10.1.0.0/16"]
  }
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# ----------------------------------------------------------------------------- BIG-IP
resource "aws_network_interface" "bigip_mgmt" {
  subnet_id       = aws_subnet.mgmt.id
  private_ips     = [var.bigip.mgmt_ip]
  security_groups = [aws_security_group.mgmt.id]
}

resource "aws_network_interface" "bigip_data" {
  for_each          = local.networks
  subnet_id         = aws_subnet.data[each.key].id
  private_ips       = concat([var.bigip.self_ips[each.key]], lookup(var.vip_addresses, each.key, []))
  security_groups   = [aws_security_group.data.id]
  source_dest_check = false
}

resource "aws_eip" "bigip_mgmt" {
  domain            = "vpc"
  network_interface = aws_network_interface.bigip_mgmt.id
  depends_on        = [aws_internet_gateway.lab]
}

resource "aws_instance" "bigip" {
  ami               = data.aws_ami.bigip.id
  instance_type     = var.bigip_instance_type
  key_name          = local.key_name
  availability_zone = local.az
  user_data = templatefile("${path.module}/templates/bigip-user-data.sh.tftpl", {
    admin_password = var.bigip_admin_password
  })

  network_interface {
    device_index         = 0
    network_interface_id = aws_network_interface.bigip_mgmt.id
  }

  dynamic "network_interface" {
    for_each = var.bigip.interfaces
    content {
      device_index         = network_interface.key + 1
      network_interface_id = aws_network_interface.bigip_data[network_interface.value].id
    }
  }

  root_block_device {
    volume_size = 90
    volume_type = "gp3"
  }

  tags = { Name = "labforge-${var.lab_id}-${var.bigip.name}" }
}

# ----------------------------------------------------------------------------- Linux nodes
resource "aws_network_interface" "linux_mgmt" {
  for_each        = local.linux_by_name
  subnet_id       = aws_subnet.mgmt.id
  private_ips     = [each.value.mgmt_ip]
  security_groups = [aws_security_group.mgmt.id]
}

resource "aws_network_interface" "linux_data" {
  for_each        = local.linux_by_name
  subnet_id       = aws_subnet.data[each.value.network].id
  private_ips     = [each.value.data_ip]
  security_groups = [aws_security_group.data.id]
}

resource "aws_eip" "linux_mgmt" {
  for_each          = local.linux_by_name
  domain            = "vpc"
  network_interface = aws_network_interface.linux_mgmt[each.key].id
  depends_on        = [aws_internet_gateway.lab]
}

resource "aws_instance" "linux" {
  for_each          = local.linux_by_name
  ami               = data.aws_ami.ubuntu.id
  instance_type     = var.linux_instance_type
  key_name          = local.key_name
  availability_zone = local.az
  user_data = templatefile("${path.module}/templates/linux-user-data.sh.tftpl", {
    hostname       = each.key
    role           = each.value.role
    data_ip        = each.value.data_ip
    prefix         = each.value.prefix
    setup_commands = each.value.setup_commands
  })

  network_interface {
    device_index         = 0
    network_interface_id = aws_network_interface.linux_mgmt[each.key].id
  }

  network_interface {
    device_index         = 1
    network_interface_id = aws_network_interface.linux_data[each.key].id
  }

  tags = { Name = "labforge-${var.lab_id}-${each.key}" }
}
