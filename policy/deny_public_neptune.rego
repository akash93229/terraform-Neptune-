package terraform.analysis

# Block Neptune if associated with public access
deny[msg] {
  input.resource_type == "aws_security_group_rule"
  input.config.type == "ingress"
  input.config.from_port == 8182
  input.config.to_port == 8182
  input.config.cidr_blocks[_] == "0.0.0.0/0"
  msg := "Inbound access to Neptune (port 8182) from 0.0.0.0/0 is not allowed"
}

# Optional: Block if 'publicly_accessible' is ever used in Neptune config
deny[msg] {
  input.resource_type == "aws_neptune_cluster_instance"
  input.config.publicly_accessible == true
  msg := "Neptune instance must not be publicly accessible"
}
