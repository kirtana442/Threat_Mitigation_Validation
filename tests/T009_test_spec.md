# Data Protection: Backup Security

## Threat Summary

An attacker with compromised credentials or elevated privileges could disable backup protection, delete recovery points, or corrupt backup data. This would eliminate the last line of defence, allowing ransomware to spread without a clean recovery option. Attackers specifically target backup systems using techniques such as data destruction and inhibition of system recovery. Without immutable backups, strict access controls, and encryption, an organisation cannot recover from a major security incident.

## Mitigation Summary

Azure Backup with WORM immutable blobs prevents deletion or modification of recovery points, even by administrators. Dedicated RBAC roles enforce least-privilege access, while customer-managed key (CMK) encryption ensures data confidentiality. Monthly recovery drills validate RPO (1 hour) and RTO (4 hours), ensuring operational readiness. Together, these controls create a resilient backup posture that withstands ransomware and insider threats.

## Pre-conditions

The following must be configured and available before testing begins:

| ID | Pre-condition |
|:---|:---|
| PC-01 | Azure subscription with Recovery Services vault containing at least one protected workload (VM or database) |
| PC-02 | Immutable vault (WORM) enabled and locked |
| PC-03 | Customer-managed key (CMK) encryption enabled for Backup vault |
| PC-04 | Backup vault managed identity granted access to CMK in Azure Key Vault |
| PC-05 | Test users provisioned with Backup Contributor, Backup Reader, and no-role permissions |
| PC-06 | Backup policy configured to meet RPO = 1 hour |
| PC-07 | Backup vault diagnostic logging enabled |

## Test Cases

### TC-T009-01: WORM Immutability Enforcement (Negative Test)

- **Type:** Negative (attempts to exploit the old vulnerability)
- **Description:** Verify that an attacker cannot delete or modify backup data, even with elevated privileges. This test simulates a compromised administrator account attempting to destroy recovery points.

#### Steps:
1. Authenticate to Azure CLI using an account with **Backup Contributor** role.
2. Identify an existing backup item (e.g., an Azure VM named `prod-sql-vm`).
3. Attempt to stop protection **and delete all backup data** using Azure CLI.
4. Attempt to modify the backup policy to reduce retention duration (e.g., from 30 days to 7 days) via Azure CLI or Portal.
5. Record the exact error messages returned.
6. Verify via Azure CLI that the backup item and retention policy remain unchanged.

#### Expected Result:
Both destructive operations are rejected. The error clearly indicates the vault is in an immutable state.

#### Pass Criteria:
- Deletion attempt returns an error similar to `UserErrorDeleteBackupItemOnImmutableItem`
- Retention reduction attempt returns an error similar to `UserErrorRetentionReductionNotAllowed`
- The backup item and original retention policy remain intact

#### Tools/Commands:

```bash
# Attempt 1: Delete backup data
az backup protection disable --resource-group "rg-prod-backup" \
                             --vault-name "vault-prod-001" \
                             --container-name "Container;iaasvmcontainerv2;rg-prod;prod-sql-vm" \
                             --item-name "AzureVM;prod-sql-vm" \
                             --delete-backup-data true

# Expected output:
# ERROR: (UserErrorDeleteBackupItemOnImmutableItem) Delete Backup Item operation
# is not allowed as the Backup Vault is in Immutable state.

# Attempt 2: Reduce retention
az backup policy set --name "SQL-Daily-30Day-Policy" \
                     --resource-group "rg-prod-backup" \
                     --vault-name "vault-prod-001" \
                     --policy '{"properties":{"retentionPolicy":{"dailySchedule":{"retentionDuration":{"count":7,"durationType":"Days"}}}}}'

# Expected output:
# ERROR: (UserErrorRetentionReductionNotAllowed) Reducing retention period is
# not allowed because vault has immutability enabled.
```

#### Logging & SIEM Expectations:
- **Logs to collect:** Azure Activity Logs (Operation name: `MICROSOFT.RECOVERYSERVICES/VAULTS/BACKUPPOLICIES/WRITE` or `DeleteProtection`), Backup vault diagnostic logs.
- **SIEM alert:** None (operation is blocked, no successful deletion; low-severity informational event could be logged).

#### Evidence to Collect:
- Azure Activity Logs (failed operations)
- CLI error messages
- Backup vault audit logs (if streaming)

#### Compliance Check:
NIST SP 800-53 CP-9, PCI-DSS Requirement 3.2.1, Microsoft Cloud Security Benchmark BR-1

---

### TC-T009-02: RBAC Least Privilege Enforcement (Negative Test)

- **Type:** Negative (proves vulnerability is closed)
- **Description:** Confirm that Azure RBAC correctly blocks unauthorised access to backup management operations. Simulates a compromised low-privilege account.

#### Steps:
1. Authenticate to Azure CLI using a test user with only **Backup Reader** role.
2. Attempt to delete a recovery point using Azure CLI.
3. Attempt to modify the backup policy.
4. Record HTTP status code or CLI error.
5. Verify via Portal that no changes were made.

#### Expected Result:
All privileged operations denied with **HTTP 403 (Forbidden)**.

#### Pass Criteria:
- Delete operation fails with `AuthorizationFailed` and status code 403
- No changes persisted

#### Tools/Commands:

```bash
# Attempt to delete a recovery point as Backup Reader
az backup recoverypoint delete --resource-group "rg-prod-backup" \
                               --vault-name "vault-prod-001" \
                               --container-name "Container;iaasvmcontainerv2;rg-prod;prod-sql-vm" \
                               --item-name "AzureVM;prod-sql-vm" \
                               --name "a1b2c3d4e5f6" \
                               --debug

# Expected output:
# INFO: Status code: 403
# ERROR: (AuthorizationFailed) The client 'testreader@domain.com' ... does not
# have authorization to perform action .../recoveryPoints/delete
```

#### Logging & SIEM Expectations:
- **Logs to collect:** Azure Activity Logs (failed `DELETE` operation with `httpStatusCode=403`), diagnostic logs from Backup vault.
- **SIEM alert:** Possible low-severity alert for repeated unauthorised access attempts; single failure typically logged as audit event only.

#### Evidence to Collect:
- Azure Activity Logs (403 failures)
- CLI debug output showing HTTP 403
- Backup vault audit logs

#### Compliance Check:
NIST SP 800-53 AC-3, AC-5, Microsoft Cloud Security Benchmark BR-1

---

### TC-T009-03: Customer-Managed Key (CMK) Encryption Verification (Positive Test)

- **Type:** Positive (verifies mitigation is working)
- **Description:** Confirm that backup data is encrypted using a Customer-Managed Key (CMK), not default Platform-Managed Key.

#### Steps:
1. Query Backup vault properties for encryption settings.
2. Verify presence of `keyUri` pointing to Key Vault.
3. Retrieve vault's managed identity `principalId`.
4. Query Key Vault access policies to confirm `Get`, `Wrap`, `Unwrap` permissions.

#### Expected Result:
Vault encryption includes a valid CMK `keyUri`. Managed identity has required key permissions.

#### Pass Criteria:
- `az backup vault show` returns `properties.encryption.encryptionSettings.keyUri` with valid URI
- Managed identity `principalId` is non-empty
- Key Vault access policy includes `"Get"`, `"WrapKey"`, `"UnwrapKey"`

#### Tools/Commands:

```bash
# 1. Check CMK status
az backup vault show --name "vault-prod-001" --resource-group "rg-prod-backup" \
  --query "properties.encryption.encryptionSettings.keyUri"
# Expected: "https://kv-prod-001.vault.azure.net/keys/cmk-backup-key/abc123"

# 2. Get managed identity principalId
az backup vault show --name "vault-prod-001" --resource-group "rg-prod-backup" \
  --query "identity.principalId" -o tsv
# Expected: a1b2c3d4-1234-5678-9abc-def012345678

# 3. Check Key Vault permissions
az keyvault show --name "kv-prod-001" \
  --query "properties.accessPolicies[?objectId=='a1b2c3d4-1234-5678-9abc-def012345678']" \
  --output table
# Expected: {"keys":["Get","WrapKey","UnwrapKey"]}
```

#### Logging & SIEM Expectations:
- **Logs to collect:** Key Vault audit logs (successful `KeyGet`, `KeyWrapKey`, `KeyUnwrapKey` operations from the managed identity), Backup vault activity logs.
- **SIEM alert:** None (expected behaviour; missing permissions would generate alerts).

#### Evidence to Collect:
- CLI output (keyUri, principalId, access policy table)
- Backup vault properties screenshot (optional)

#### Compliance Check:
NIST SP 800-53 SC-13, SC-28, PCI-DSS Requirement 3.4, GDPR Article 32

---

### TC-T009-04: Recovery Time Objective (RTO) Validation (Performance Test)

- **Type:** Positive (verifies operational readiness)
- **Description:** Measure restore completion time against defined RTO of 4 hours.

#### Steps:
1. Identify a test workload with a backup point from last hour.
2. Record start timestamp `T0`.
3. Initiate full restore using Azure CLI.
4. Monitor restore job with `az backup job list` and `az backup job wait`.
5. Record completion timestamp `T1`.
6. Calculate `RTO_actual = T1 - T0` and compare to 4 hours.

#### Expected Result:
Restore completes successfully in less than 4 hours.

#### Pass Criteria:
- Restore job status = `Completed`
- `RTO_actual < 4 hours`
- Restored workload functional

#### Tools/Commands:

```bash
# Start restore to point-in-time 2 hours ago
az backup restore restore-azurewl --resource-group "rg-prod-backup" \
                                  --vault-name "vault-prod-001" \
                                  --item-name "prod-sql-db" \
                                  --recovery-point-type "Log" \
                                  --point-in-time "2026-04-21T10:00:00Z" \
                                  --output json > restore_start.json

T0=$(cat restore_start.json | jq -r '.properties.startTime')
echo "Restore started at: $T0"

# Wait for completion (timeout 4 hours)
az backup job wait --name "RestoreJob_abc123" \
                   --resource-group "rg-prod-backup" \
                   --vault-name "vault-prod-001" \
                   --timeout 14400

# Capture completion time
T1=$(az backup job show --name "RestoreJob_abc123" \
                        --resource-group "rg-prod-backup" \
                        --vault-name "vault-prod-001" \
                        --query "properties.endTime" -o tsv)

RTO_SEC=$(( $(date -d "$T1" +%s) - $(date -d "$T0" +%s) ))

if [ $RTO_SEC -lt 14400 ]; then
    echo "PASS: Restore completed in $((RTO_SEC/60)) minutes (< 4 hours)"
else
    echo "FAIL: Restore took $((RTO_SEC/3600)) hours (> 4 hours)"
fi
```

#### Logging & SIEM Expectations:
- **Logs to collect:** Azure Activity Logs (restore operation start and end), Backup vault job history.
- **SIEM alert:** None (successful restore is expected; prolonged restore >4 hours would trigger a custom alert if configured).

#### Evidence to Collect:
- Restore job start/end timestamps
- `RTO_actual` calculation
- Restored workload functionality confirmation

#### Note on RPO verification:
 This test does not formally verify the Recovery Point Objective. To validate RPO, need to confirm that the restored database contains exactly the data that existed at the specified time (e.g., by inserting a known test record before the restore point and verifying its presence after restoration, or by comparing checksums of a sample dataset). 

#### Compliance Check:
NIST SP 800-53 CP-4, CP-9, PCI-DSS Requirement 12.10