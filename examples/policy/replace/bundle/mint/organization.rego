package mint.decision

import rego.v1

approved := object.get(input, ["approval", "present"], false) == true
decision := "Allow" if approved
else := "Block"
policy_ids := [] if approved
else := ["ORG-001"]
obligations := []
observable := false
missing_inputs := []
policy_version_id := data.mint.meta.policy_version_id
bundle_sha256 := data.mint.meta.bundle_sha256
