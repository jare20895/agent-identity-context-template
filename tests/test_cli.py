import json

from agent_identity_context_template.cli import main


def test_valid_example_exits_zero_and_reports_redacted_json(examples, capsys):
    assert main([str(examples / "valid-context.json")]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["valid"] is True
    assert report["findings"] == []


def test_invalid_example_fails_and_redacts_personal_data(examples, capsys):
    assert main([str(examples / "invalid-pii-and-wildcard.json")]) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["valid"] is False
    assert report["normalized"]["user"]["email"] == "[REDACTED]"
    assert "pat.example" not in json.dumps(report)
    assert "555 010" not in json.dumps(report)


def test_warning_only_example_passes_default_threshold_and_fails_at_warning(examples, capsys):
    assert main([str(examples / "edge-delegation-outlives-session.json")]) == 0
    capsys.readouterr()
    assert main([str(examples / "edge-delegation-outlives-session.json"), "--fail-on", "warning"]) == 1


def test_markdown_report_has_redacted_block(examples, capsys):
    main([str(examples / "invalid-pii-and-wildcard.json"), "--format", "md", "--fail-on", "never"])
    out = capsys.readouterr().out
    assert "## Redacted context" in out and "[REDACTED]" in out
    assert "pat.example" not in out


def test_unreadable_json_exits_two_and_still_reports_others(examples, tmp_path, capsys):
    broken = tmp_path / "broken.json"
    broken.write_text("{not json", encoding="utf-8")
    code = main([str(examples / "valid-context.json"), str(broken)])
    captured = capsys.readouterr()
    assert code == 2
    assert "broken.json" in captured.err
    assert json.loads(captured.out)["valid"] is True


def test_multiple_files_produce_a_json_array(examples, capsys):
    main(
        [
            str(examples / "valid-context.json"),
            str(examples / "invalid-pii-and-wildcard.json"),
            "--fail-on",
            "never",
        ]
    )
    reports = json.loads(capsys.readouterr().out)
    assert [r["valid"] for r in reports] == [True, False]


def test_output_is_deterministic(examples, tmp_path):
    first, second = tmp_path / "a.json", tmp_path / "b.json"
    main([str(examples / "invalid-pii-and-wildcard.json"), "--out", str(first), "--fail-on", "never"])
    main([str(examples / "invalid-pii-and-wildcard.json"), "--out", str(second), "--fail-on", "never"])
    assert first.read_text() == second.read_text()
