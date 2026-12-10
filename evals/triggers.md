# Evals

## Trigger phrases
- triage this device
- IR priority for asset
- remediation tracker for device
- exposed vulnerabilities on this host

## Test cases
- Provide a valid asset UUID → expect Critical/High findings sorted by VPR
- Missing --asset-id → script exits with error
- Missing env keys → script exits with error
