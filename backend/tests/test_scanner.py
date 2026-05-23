from app.scanner.rules import analyze_iam, analyze_security_groups, detect_exposed_secrets, detect_public_storage
from app.scanner.sample_data import AWS_DEMO_ASSETS


def test_demo_scan_rules_find_core_risks():
    scan_id = "scan_test"
    iam = analyze_iam("aws", scan_id, AWS_DEMO_ASSETS)
    storage = detect_public_storage("aws", scan_id, AWS_DEMO_ASSETS)
    network = analyze_security_groups("aws", scan_id, AWS_DEMO_ASSETS)
    secrets = detect_exposed_secrets(scan_id, AWS_DEMO_ASSETS)

    titles = {finding["title"] for finding in iam + storage + network}
    assert "Administrator-level wildcard permission" in titles
    assert "Public cloud storage exposes data" in titles
    assert "Administrative service exposed to the internet" in titles
    assert len(secrets) >= 2

