package mint.decision

import rego.v1

decision := "Allow" if object.get(input, ["approval", "present"], false) == true
else := "Block"
policy_ids := [] if decision == "Allow"
else := ["ORG-001"]
obligations := []
observable := false
missing_inputs := []
policy_version_id := data.mint.meta.policy_version_id
bundle_sha256 := data.mint.meta.bundle_sha256
