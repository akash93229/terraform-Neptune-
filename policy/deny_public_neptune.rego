
package terraform.analysis

# ❌ Deny if any Neptune instance is publicly accessible
deny[msg] {
  resource := input.resources[_]
  resource.type == "aws_neptune_cluster_instance"
  
  instance := resource.instances[_]
  instance.attributes.publicly_accessible == true

  msg := sprintf(
    "Neptune instance '%s' must not be publicly accessible",
    [resource.name]
  )
}

# ❌ Deny if any SG allows ingress to port 8182 from 0.0.0.0/0
deny[msg] {
  resource := input.resources[_]
  resource.type == "aws_security_group"

  instance := resource.instances[_]
  ingress := instance.attributes.ingress[_]

  ingress.from_port == 8182
  ingress.to_port == 8182
  ingress.cidr_blocks[_] == "0.0.0.0/0"

  msg := sprintf(
    "Inbound access to Neptune (port 8182) from 0.0.0.0/0 is not allowed (SG: %s)",
    [resource.name]
  )

}



