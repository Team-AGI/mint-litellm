package mint.organization_test

import rego.v1

test_missing_approval_blocks if {
    result := data.mint.decision with input as {}
    result.decision == "Block"
    result.policy_ids == ["ORG-001"]
}

test_present_approval_allows if {
    result := data.mint.decision with input as {"approval": {"present": true}}
    result.decision == "Allow"
    result.policy_ids == []
    count(object.keys(result)) == 7
}
