# Delete a few IAM roles after searching through all the accounts in the org

## Connecting to AWS
It uses ~/.aws/config profiles to connect to the various accounts. The config file has IAM Identity Center SSO roles configured which can be automatically assumed from the terminal just by setting the profile.

### What it does
The roles to be deleted are hardcoded in the delete_roles_set_facts.py script. This generates a dry_run.json file with the list of accounts/profiles in which the roles were found.

The dry_run.json acts as the input into the delete_roles.py script, which detaches the managed policies from the roles, deletes the inline policies, deletes any instance profiles and then deletes the role itself.
