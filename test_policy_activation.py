"""Pure tests for exact-commit policy activation evidence and fingerprints."""
from __future__ import annotations

import base64
import json
import os
import unittest
from datetime import datetime, timezone
from unittest.mock import patch

import gateway


OWNER, REPOSITORY = "example-org", "governed-project"
PULL_NUMBER = 17
MERGE_SHA = "a" * 40
TREE_SHA = "b" * 40
BLOB_SHA = "c" * 40
REQUEST = {
    "owner": OWNER,
    "repository": REPOSITORY,
    "pull_number": PULL_NUMBER,
    "proposal_path": "policy-proposals/production.json",
    "merge_sha": MERGE_SHA,
    "expected_digest": "",
}
RAW_POLICY = {
    "policy_id": "governed-project",
    "version": 1,
    "status": "active",
    "repository": {"owner": OWNER, "name": REPOSITORY,
                   "canonical_remote": f"https://github.com/{OWNER}/{REPOSITORY}.git"},
    "protected_actions": list(gateway.DEFAULT_PROTECTED_ACTIONS),
}
POLICY = gateway.validate_policy_proposal(RAW_POLICY)
PROPOSAL = json.dumps(RAW_POLICY, separators=(",", ":")).encode("utf-8")


def response_for(url, **kwargs):
    if url == f"https://api.github.com/repos/{OWNER}/{REPOSITORY}":
        return {"id": 123, "name": REPOSITORY, "full_name": f"{OWNER}/{REPOSITORY}",
                "owner": {"login": OWNER}}
    if url.endswith(f"/pulls/{PULL_NUMBER}"):
        return {"number": PULL_NUMBER, "state": "closed", "merged": True,
                "merged_at": "2026-10-01T00:00:00Z", "merge_commit_sha": MERGE_SHA,
                "base": {"repo": {"id": 123}}, "user": {"id": 10, "login": "author"}}
    if url.endswith(f"/pulls/{PULL_NUMBER}/reviews?per_page=100&page=1"):
        return [{"user": {"id": 20, "login": "maintainer"}, "state": "APPROVED",
                 "submitted_at": "2026-10-01T00:00:00Z"}]
    if url.endswith(f"/git/commits/{MERGE_SHA}"):
        return {"tree": {"sha": TREE_SHA}}
    if url.endswith(f"/git/trees/{TREE_SHA}?recursive=1"):
        return {"truncated": False, "tree": [{"path": REQUEST["proposal_path"], "type": "blob",
                "mode": "100644", "sha": BLOB_SHA}]}
    if url.endswith(f"/contents/{REQUEST['proposal_path']}?ref={MERGE_SHA}"):
        return {"type": "file", "encoding": "base64", "sha": BLOB_SHA, "size": len(PROPOSAL),
                "content": base64.b64encode(PROPOSAL).decode("ascii")}
    raise AssertionError(f"unexpected GitHub endpoint: {url}")


class PolicyActivationEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.request = dict(REQUEST)
        self.request["expected_digest"] = gateway.policy_digest(POLICY)

    def test_reads_merged_proposal_at_the_exact_commit(self):
        with patch.object(gateway, "github_json", side_effect=response_for) as github_call:
            evidence = gateway.read_policy_activation_evidence(
                OWNER, REPOSITORY, self.request, "ghs_" + "x" * 24, gateway.time.monotonic() + 60)
        self.assertEqual(evidence["digest"], self.request["expected_digest"])
        self.assertEqual(evidence["policy"], POLICY)
        self.assertEqual(evidence["pull_author_id"], 10)
        self.assertEqual(len(evidence["reviews"]), 1)
        content_calls = [call.args[0] for call in github_call.call_args_list if "/contents/" in call.args[0]]
        self.assertEqual(content_calls, [
            f"https://api.github.com/repos/{OWNER}/{REPOSITORY}/contents/"
            f"{REQUEST['proposal_path']}?ref={MERGE_SHA}"
        ])

    def test_rejects_non_merged_pull_request_before_reading_content(self):
        def response(url, **kwargs):
            result = response_for(url, **kwargs)
            if url.endswith(f"/pulls/{PULL_NUMBER}"):
                result["merged"] = False
            return result

        with patch.object(gateway, "github_json", side_effect=response):
            with self.assertRaises(gateway.TargetError) as caught:
                gateway.read_policy_activation_evidence(
                    OWNER, REPOSITORY, self.request, "ghs_" + "x" * 24,
                    gateway.time.monotonic() + 60)
        self.assertEqual(caught.exception.code, "POLICY_PULL_NOT_MERGED")

    def test_rejects_symlink_proposal(self):
        def response(url, **kwargs):
            result = response_for(url, **kwargs)
            if url.endswith(f"/git/trees/{TREE_SHA}?recursive=1"):
                result["tree"][0]["mode"] = "120000"
            return result

        with patch.object(gateway, "github_json", side_effect=response):
            with self.assertRaises(gateway.TargetError) as caught:
                gateway.read_policy_activation_evidence(
                    OWNER, REPOSITORY, self.request, "ghs_" + "x" * 24,
                    gateway.time.monotonic() + 60)
        self.assertEqual(caught.exception.code, "POLICY_PROPOSAL_NOT_REGULAR_FILE")

    def test_rejects_weak_proposal_and_digest_mismatch(self):
        weak = dict(RAW_POLICY)
        weak["protected_actions"] = ["production.deploy"]
        encoded = base64.b64encode(json.dumps(weak).encode()).decode("ascii")

        def weak_response(url, **kwargs):
            result = response_for(url, **kwargs)
            if "/contents/" in url:
                result["size"] = len(base64.b64decode(encoded))
                result["content"] = encoded
            return result

        with patch.object(gateway, "github_json", side_effect=weak_response):
            with self.assertRaises(gateway.TargetError) as caught:
                gateway.read_policy_activation_evidence(
                    OWNER, REPOSITORY, self.request, "ghs_" + "x" * 24,
                    gateway.time.monotonic() + 60)
        self.assertEqual(caught.exception.code, "POLICY_PROPOSAL_INVALID")

        self.request["expected_digest"] = "0" * 64
        with patch.object(gateway, "github_json", side_effect=response_for):
            with self.assertRaises(gateway.TargetError) as caught:
                gateway.read_policy_activation_evidence(
                    OWNER, REPOSITORY, self.request, "ghs_" + "x" * 24,
                    gateway.time.monotonic() + 60)
        self.assertEqual(caught.exception.code, "POLICY_PROPOSAL_DIGEST_MISMATCH")

    def test_activation_request_digest_binds_all_evidence_fields(self):
        digest = gateway.policy_activation_request_digest(self.request)
        for field, value in (("pull_number", 18), ("proposal_path", "policy-proposals/other.json"),
                             ("merge_sha", "d" * 40), ("expected_digest", "e" * 64)):
            changed = {**self.request, field: value}
            self.assertNotEqual(digest, gateway.policy_activation_request_digest(changed))
        changed_case = {**self.request, "owner": OWNER.upper(), "repository": REPOSITORY.upper()}
        self.assertEqual(digest, gateway.policy_activation_request_digest(changed_case))


class MaintainerApprovalTests(unittest.TestCase):
    def setUp(self):
        self.t1 = datetime(2026, 10, 1, tzinfo=timezone.utc)
        self.t2 = datetime(2026, 10, 2, tzinfo=timezone.utc)
        self.reviews = [
            {"user_id": 20, "login": "maintainer", "state": "APPROVED", "submitted_at": self.t1},
            {"user_id": 10, "login": "author", "state": "APPROVED", "submitted_at": self.t2},
        ]

    def test_latest_eligible_maintainer_approval_is_required(self):
        approval = gateway.latest_policy_maintainer_approval(self.reviews, {10, 20}, 10)
        self.assertEqual(approval["user_id"], 20)

    def test_author_review_never_counts(self):
        with self.assertRaises(gateway.TargetError) as caught:
            gateway.latest_policy_maintainer_approval(self.reviews[1:], {10}, 10)
        self.assertEqual(caught.exception.code, "POLICY_MAINTAINER_REVIEW_REQUIRED")

    def test_newer_change_request_supersedes_an_approval(self):
        reviews = self.reviews + [
            {"user_id": 20, "login": "maintainer", "state": "CHANGES_REQUESTED", "submitted_at": self.t2}
        ]
        with self.assertRaises(gateway.TargetError) as caught:
            gateway.latest_policy_maintainer_approval(reviews, {20}, 10)
        self.assertEqual(caught.exception.code, "POLICY_MAINTAINER_APPROVAL_REQUIRED")

    def test_conflicting_latest_reviews_fail_closed(self):
        reviews = self.reviews + [
            {"user_id": 21, "login": "maintainer2", "state": "CHANGES_REQUESTED", "submitted_at": self.t1}
        ]
        with self.assertRaises(gateway.TargetError) as caught:
            gateway.latest_policy_maintainer_approval(reviews, {20, 21}, 10)
        self.assertEqual(caught.exception.code, "POLICY_REVIEW_AMBIGUOUS")

    def test_platform_bootstrap_ids_are_strict_and_empty_means_none(self):
        previous = os.environ.get("ACP_PLATFORM_ADMIN_GITHUB_IDS")
        try:
            os.environ["ACP_PLATFORM_ADMIN_GITHUB_IDS"] = ""
            self.assertEqual(gateway.configured_platform_admin_ids(), frozenset())
            os.environ["ACP_PLATFORM_ADMIN_GITHUB_IDS"] = "10,20"
            self.assertEqual(gateway.configured_platform_admin_ids(), frozenset({10, 20}))
            os.environ["ACP_PLATFORM_ADMIN_GITHUB_IDS"] = "10,10"
            with self.assertRaises(ValueError):
                gateway.configured_platform_admin_ids()
            os.environ["ACP_PLATFORM_ADMIN_GITHUB_IDS"] = "user-id"
            with self.assertRaises(ValueError):
                gateway.configured_platform_admin_ids()
        finally:
            if previous is None:
                os.environ.pop("ACP_PLATFORM_ADMIN_GITHUB_IDS", None)
            else:
                os.environ["ACP_PLATFORM_ADMIN_GITHUB_IDS"] = previous


if __name__ == "__main__":
    unittest.main()
