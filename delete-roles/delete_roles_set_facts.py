#!/usr/bin/env python3
"""
Dry-run scan: List all accounts where
Global_CSEO_User_ReadOnly / Global_CSEO_Auto_ReadOnly exist.
Parallelised for faster scanning across many accounts.
No changes are made.
"""

import boto3
import json
import configparser
import os
from botocore.exceptions import ClientError
from concurrent.futures import ThreadPoolExecutor, as_completed

ROLES_TO_DELETE = ["Global_CSEO_User_ReadOnly", "Global_CSEO_Auto_ReadOnly", "Global_CSEO_orca_security"]
MAX_WORKERS     = 10  # Adjust between 5-15, too high may hit API rate limits

def get_sso_profiles(config_file=None):
    config_file = config_file or os.path.expanduser("~/.aws/config")
    config = configparser.ConfigParser()
    config.read(config_file)

    profiles = []
    for section in config.sections():
        if not section.startswith("profile "):
            continue
        profile_name = section.split("profile ", 1)[1].strip()
        items = dict(config[section])
        if items.get("sso_role_name") == "power-sre":
            profiles.append({
                "profile_name": profile_name,
                "account_id":   items.get("sso_account_id", "unknown"),
                "region":       items.get("region", "ap-southeast-2"),
            })
    return profiles

def role_exists(iam_client, role_name):
    try:
        iam_client.get_role(RoleName=role_name)
        return True
    except ClientError as e:
        if e.response["Error"]["Code"] == "NoSuchEntity":
            return False
        raise

def scan_account(p):
    """Scan a single account profile for the target roles. Returns a result dict."""
    profile_name = p["profile_name"]
    account_id   = p["account_id"]
    region       = p["region"]

    try:
        session       = boto3.Session(profile_name=profile_name, region_name=region)
        iam           = session.client("iam")
        roles_present = [r for r in ROLES_TO_DELETE if role_exists(iam, r)]

        return {
            "status":       "found" if roles_present else "clean",
            "profile_name": profile_name,
            "account_id":   account_id,
            "roles":        roles_present,
        }

    except Exception as e:
        return {
            "status":       "skipped",
            "profile_name": profile_name,
            "account_id":   account_id,
            "error":        str(e),
        }

def main():
    profiles = get_sso_profiles()
    total    = len(profiles)
    print(f"\nFound {total} power-sre profiles in ~/.aws/config")
    print(f"Scanning with {MAX_WORKERS} parallel workers...\n")

    found   = []
    clean   = []
    skipped = []
    done    = 0

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        futures = {executor.submit(scan_account, p): p for p in profiles}

        for future in as_completed(futures):
            result = future.result()
            done  += 1
            status = result["status"]

            # Progress indicator
            print(f"  [{done:>3}/{total}] ", end="")

            if status == "found":
                print(f"🔴 FOUND    {result['profile_name']} ({result['account_id']})")
                for r in result["roles"]:
                    print(f"             └─ {r}")
                found.append(result)

            elif status == "clean":
                print(f"✅ CLEAN    {result['profile_name']} ({result['account_id']})")
                clean.append(result)

            else:
                print(f"⚠️  SKIPPED  {result['profile_name']} ({result['account_id']}) — {result['error']}")
                skipped.append(result)

    # ── Summary ──────────────────────────────────────────────────────────────
    print(f"""
{'=' * 55}
DRY-RUN SUMMARY
{'=' * 55}
  Profiles scanned  : {total}
  Accounts affected : {len(found)}
  Clean accounts    : {len(clean)}
  Skipped accounts  : {len(skipped)}
{'=' * 55}
    """)

    if found:
        print("Roles WOULD BE deleted from:")
        for r in found:
            print(f"  • {r['profile_name']} ({r['account_id']}): {', '.join(r['roles'])}")

    if skipped:
        print("\nAccounts that could NOT be accessed:")
        for s in skipped:
            print(f"  • {s['profile_name']} ({s['account_id']}): {s['error']}")

    with open("dry_run_results.json", "w") as f:
        json.dump({"affected": found, "clean": clean, "skipped": skipped}, f, indent=2)
    print("\n📄 Full results saved to dry_run_results.json")

if __name__ == "__main__":
    main()
