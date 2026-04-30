#!/usr/bin/env python3
"""
Delete Global_CSEO_User_ReadOnly and Global_CSEO_Auto_ReadOnly and Global_CSEO_orca_security
from accounts identified in dry_run_results.json
"""

import boto3
import json
from botocore.exceptions import ClientError
from concurrent.futures import ThreadPoolExecutor, as_completed

MAX_WORKERS = 10

def detach_managed_policies(iam, role_name, profile_name):
    paginator = iam.get_paginator("list_attached_role_policies")
    for page in paginator.paginate(RoleName=role_name):
        for policy in page["AttachedPolicies"]:
            iam.detach_role_policy(RoleName=role_name, PolicyArn=policy["PolicyArn"])
            print(f"  [{profile_name}] Detached managed policy '{policy['PolicyName']}' from '{role_name}'")

def delete_inline_policies(iam, role_name, profile_name):
    paginator = iam.get_paginator("list_role_policies")
    for page in paginator.paginate(RoleName=role_name):
        for policy_name in page["PolicyNames"]:
            iam.delete_role_policy(RoleName=role_name, PolicyName=policy_name)
            print(f"  [{profile_name}] Deleted inline policy '{policy_name}' from '{role_name}'")

def remove_from_instance_profiles(iam, role_name, profile_name):
    paginator = iam.get_paginator("list_instance_profiles_for_role")
    for page in paginator.paginate(RoleName=role_name):
        for profile in page["InstanceProfiles"]:
            iam.remove_role_from_instance_profile(
                InstanceProfileName=profile["InstanceProfileName"],
                RoleName=role_name,
            )
            print(f"  [{profile_name}] Removed '{role_name}' from instance profile '{profile['InstanceProfileName']}'")

def delete_role(iam, role_name, profile_name):
    try:
        detach_managed_policies(iam, role_name, profile_name)
        delete_inline_policies(iam, role_name, profile_name)
        remove_from_instance_profiles(iam, role_name, profile_name)
        iam.delete_role(RoleName=role_name)
        print(f"  [{profile_name}] ✅ Deleted '{role_name}'")
        return True
    except ClientError as e:
        print(f"  [{profile_name}] ❌ Failed to delete '{role_name}': {e.response['Error']['Message']}")
        return False

def process_account(entry):
    profile_name = entry["profile_name"]
    account_id   = entry["account_id"]
    roles        = entry["roles"]

    results = {"profile_name": profile_name, "account_id": account_id, "deleted": [], "failed": []}

    try:
        session = boto3.Session(profile_name=profile_name, region_name="ap-southeast-2")
        iam     = session.client("iam")

        for role_name in roles:
            success = delete_role(iam, role_name, profile_name)
            if success:
                results["deleted"].append(role_name)
            else:
                results["failed"].append(role_name)

    except Exception as e:
        print(f"  ⚠️  [{profile_name}] Session error: {str(e)}")
        results["failed"].extend(roles)

    return results

def main():
    # Load affected accounts from dry run
    with open("dry_run_results.json") as f:
        data = json.load(f)

    affected = data["affected"]
    total    = len(affected)

    print(f"\nDeleting roles from {total} accounts using {MAX_WORKERS} parallel workers...\n")

    deleted_all = []
    partial     = []
    failed_all  = []
    done        = 0

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        futures = {executor.submit(process_account, entry): entry for entry in affected}

        for future in as_completed(futures):
            result  = future.result()
            done   += 1
            print(f"  [{done:>3}/{total}] {result['profile_name']} ({result['account_id']}) "
                  f"— deleted: {result['deleted']} | failed: {result['failed']}")

            if result["failed"] and result["deleted"]:
                partial.append(result)
            elif result["failed"]:
                failed_all.append(result)
            else:
                deleted_all.append(result)

    # ── Summary ──────────────────────────────────────────────────────────────
    print(f"""
{'=' * 55}
DELETION SUMMARY
{'=' * 55}
  Total accounts processed  : {total}
  Fully deleted             : {len(deleted_all)}
  Partially deleted         : {len(partial)}
  Failed                    : {len(failed_all)}
{'=' * 55}
    """)

    if partial:
        print("⚠️  Partial deletions:")
        for r in partial:
            print(f"  • {r['profile_name']} ({r['account_id']}) — failed: {r['failed']}")

    if failed_all:
        print("\n❌ Fully failed accounts:")
        for r in failed_all:
            print(f"  • {r['profile_name']} ({r['account_id']}) — failed: {r['failed']}")

    # Save results
    with open("deletion_results.json", "w") as f:
        json.dump({
            "deleted_all": deleted_all,
            "partial":     partial,
            "failed":      failed_all,
        }, f, indent=2)
    print("\n📄 Full results saved to deletion_results.json")

if __name__ == "__main__":
    main()
