from pathlib import Path

from ruleproof.data.manifest import GitSource, load_manifest
from ruleproof.sigma.logsource import resolve, source_commit

REPO = Path(__file__).resolve().parents[1]


def test_process_creation_is_evaluated_in_sysmon_and_in_security() -> None:
    scopes = resolve("windows", "process_creation", None).scopes
    by_label = {s.label: s for s in scopes}
    sysmon = by_label["process_creation via sysmon"]
    security = by_label["process_creation via security"]
    assert sysmon.channels == ("Microsoft-Windows-Sysmon/Operational",)
    assert sysmon.event_ids == (1,) and sysmon.field_mapping == ()
    assert security.channels == ("Security",) and security.event_ids == (4688,)
    assert dict(security.field_mapping) == {
        "Image": "NewProcessName",
        "ParentImage": "ParentProcessName",
    }


def test_service_maps_to_its_channels() -> None:
    (scope,) = resolve("windows", None, "powershell").scopes
    assert "Microsoft-Windows-PowerShell/Operational" in (scope.channels or ())
    assert scope.event_ids is None


def test_rule_with_only_a_product_is_evaluated_everywhere_and_says_so() -> None:
    resolution = resolve("windows", None, None)
    assert resolution.scopes[0].channels is None
    assert resolution.notes


def test_unknown_sources_are_reported_not_guessed() -> None:
    assert resolve("windows", "no_such_category", None).unmapped_reason
    assert resolve("windows", None, "no_such_service").unmapped_reason
    assert resolve("linux", "process_creation", None).unmapped_reason
    assert resolve("linux", None, "auditd").unmapped_reason
    assert resolve(None, None, None).unmapped_reason


def test_mapping_was_generated_from_the_pinned_sigma_commit() -> None:
    sigma = load_manifest(REPO / "data" / "sources.yml").get("sigma")
    assert isinstance(sigma, GitSource)
    assert source_commit() == sigma.commit
