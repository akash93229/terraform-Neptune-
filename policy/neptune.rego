
package terraform.neptune

# Neptune resource types
neptune_types = {
    "aws_neptune_cluster",
    "aws_neptune_cluster_instance"
}

# helper function
is_neptune_type(t) {
    neptune_types[t]
}

# helper function to check if action is create/update/replace
action_allowed(action) {
    action == "create"
}
action_allowed(action) {
    action == "update"
}
action_allowed(action) {
    action == "replace"
}

# deny if publicly_accessible is true for any allowed action
deny[msg] {
    rc := input.resource_changes[_]

    is_neptune_type(rc.type)

    some i
    action := rc.change.actions[i]
    action_allowed(action)

    rc.change.after.publicly_accessible == true

    msg := sprintf(
        "❌ Blocked: %s (%s) would be %v with publicly_accessible = true",
        [rc.address, rc.type, rc.change.actions]
    )
}

