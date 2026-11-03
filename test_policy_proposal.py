"""Project policy proposals are validated but never treated as active policy."""
import runpy
import json
import sys
from pathlib import Path
import tempfile

sys.path.insert(0, str(Path(__file__).parent))
import gateway  # noqa: E402
proposal_tools = runpy.run_path(
    str(Path(__file__).parent / "scripts" / "validate-policy-proposal.py")
)
validate_proposal = proposal_tools["validate_proposal"]
load_proposal = proposal_tools["load_proposal"]
MAX_PROPOSAL_BYTES = proposal_tools["MAX_PROPOSAL_BYTES"]


def proposal(**overrides):
    raw = {
        "policy_id": "example-project",
        "version": 1,
        "status": "active",
        "repository": {
            "owner": "example-org",
            "name": "example-project",
            "canonical_remote": "https://github.com/example-org/example-project.git",
        },
        "protected_actions": sorted(gateway.DEFAULT_PROTECTED_ACTIONS),
    }
    raw.update(overrides)
    return raw


def test_proposal_validates_as_unsigned_proposal_only():
    validated = validate_proposal(proposal())
    assert validated["policy_id"] == "example-project"
    assert set(gateway.DEFAULT_PROTECTED_ACTIONS) <= set(validated["protected_actions"])


def test_proposal_cannot_remove_a_platform_protected_action():
    actions = list(gateway.DEFAULT_PROTECTED_ACTIONS)
    actions.remove("production.deploy")
    try:
        validate_proposal(proposal(protected_actions=actions))
    except ValueError as exc:
        assert "weakens the platform" in str(exc)
    else:
        raise AssertionError("weakened proposal was accepted")


def test_proposal_cannot_carry_a_signature_or_recovery_grant():
    for extra in ({"signature": "a" * 64}, {"recovery_authorizations": [{"recovery_id": "x"}]}):
        try:
            validate_proposal(proposal(**extra))
        except ValueError:
            pass
        else:
            raise AssertionError(f"proposal unexpectedly accepted: {extra}")


def test_proposal_loader_rejects_symlinks_and_oversized_files():
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        proposals = root / "policy-proposals"
        proposals.mkdir()
        target = root / "outside.json"
        target.write_text(json.dumps(proposal()), encoding="utf-8")
        link = proposals / "linked.json"
        link.symlink_to(target)
        try:
            load_proposal(link)
        except ValueError:
            pass
        else:
            raise AssertionError("symlinked proposal was accepted")
        oversized = proposals / "large.json"
        oversized.write_bytes(b" " * (MAX_PROPOSAL_BYTES + 1))
        try:
            load_proposal(oversized)
        except ValueError:
            pass
        else:
            raise AssertionError("oversized proposal was accepted")


def test_proposal_loader_rejects_non_finite_json_numbers():
    with tempfile.TemporaryDirectory() as temp:
        path = Path(temp) / "policy-proposals" / "invalid.json"
        path.parent.mkdir()
        path.write_text('{"policy_id":"example","unsupported":NaN}', encoding="utf-8")
        try:
            load_proposal(path)
        except ValueError as exc:
            assert "non-finite" in str(exc)
        else:
            raise AssertionError("non-finite JSON number was accepted")


if __name__ == "__main__":
    tests = [test_proposal_validates_as_unsigned_proposal_only,
             test_proposal_cannot_remove_a_platform_protected_action,
             test_proposal_cannot_carry_a_signature_or_recovery_grant,
             test_proposal_loader_rejects_symlinks_and_oversized_files,
             test_proposal_loader_rejects_non_finite_json_numbers]
    for test in tests:
        test()
    print(f"{len(tests)} policy proposal checks passed")
