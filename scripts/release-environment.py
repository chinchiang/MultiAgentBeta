"""Check GitHub release protections. Only --create makes changes, and only to a new environment."""
import argparse
import json
import re
import subprocess
import sys


def api(path, method="GET", body=None):
    command = ["gh", "api", "--method", method, path]
    if body is not None:
        command += ["--input", "-"]
    return json.loads(subprocess.check_output(command, input=json.dumps(body).encode() if body is not None else None))


def verify(environment, policies):
    if environment.get("can_admins_bypass") is not False:
        raise ValueError("Disable administrator bypass for release")
    policy = environment["deployment_branch_policy"]
    if environment["name"] != "release" or not policy or policy["protected_branches"] or not policy["custom_branch_policies"]:
        raise ValueError("release requires a custom deployment policy")
    if policies["total_count"] != 1 or [(p["type"], p["name"]) for p in policies["branch_policies"]] != [("tag", "v*")]:
        raise ValueError("Only v* tags may deploy")
    for rule in environment["protection_rules"]:
        if rule["type"] == "required_reviewers":
            users = {row["reviewer"]["id"] for row in rule["reviewers"] if row["type"] == "User"}
            if len(users) < 2 or rule["prevent_self_review"] is not True:
                raise ValueError("Require two eligible reviewers and prevent self-review")
            return "Independent review enabled"
    raise ValueError("Missing independent release approval")


def configure(repository, create, reviewers=()):
    if not re.fullmatch(r"[\w.-]+/[\w.-]+", repository):
        raise ValueError("Expected owner/repository")
    root = f"repos/{repository}/environments"
    path = root + "/release"
    policies = path + "/deployment-branch-policies"
    if create:
        listing = api(root + "?per_page=100")
        if listing["total_count"] != len(listing["environments"]) or any(
                e["name"].lower() == "release" for e in listing["environments"]):
            raise ValueError("Incomplete list or release already exists. Refusing to overwrite protections")
        if len(set(reviewers)) != 2 or len(reviewers) != 2 or min(reviewers) <= 0:
            raise ValueError("Supply two distinct positive GitHub user IDs with --reviewers")
        api(path, "PUT", {"can_admins_bypass": False, "prevent_self_review": True,
                          "reviewers": [{"type": "User", "id": uid} for uid in reviewers],
                          "deployment_branch_policy": {
            "protected_branches": False, "custom_branch_policies": True}})
        api(policies, "POST", {"type": "tag", "name": "v*"})
    return verify(api(path), api(policies))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repository")
    parser.add_argument("--create", action="store_true")
    parser.add_argument("--reviewers", nargs=2, type=int, default=(), help="Two GitHub user IDs for --create")
    args = parser.parse_args()
    if args.reviewers and not args.create:
        parser.error("--reviewers requires --create")
    try:
        print(configure(args.repository, args.create, args.reviewers))
    except (ValueError, TypeError, KeyError, OSError, subprocess.CalledProcessError) as error:
        sys.exit(f"Release environment not verified. Inspect settings before retrying. {error}")
