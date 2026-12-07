from sentinel.api10_scanner import generate_unsafe_consumption_payloads, inspect_downstream_payload


def test_api10_payload_generator_covers_deserialization_and_callbacks():
    payloads = generate_unsafe_consumption_payloads()
    vectors = {p["vector"] for p in payloads}
    assert "yaml_deserialization" in vectors
    assert "java_deserialization" in vectors
    assert "prototype_pollution" in vectors
    assert "metadata_ssrf_callback" in vectors


def test_api10_scanner_detects_all_unsafe_consumption_vectors():
    for entry in generate_unsafe_consumption_payloads():
        findings = inspect_downstream_payload(entry["payload"])
        assert findings, f"Expected finding for vector {entry['vector']}"
        assert all(f["rule"] == "API10:2023" for f in findings)


def test_api10_scanner_allows_benign_webhook_json():
    benign = {"event": "invoice.paid", "id": "inv_12345", "amount": 4900, "currency": "USD"}
    assert inspect_downstream_payload(benign) == []
