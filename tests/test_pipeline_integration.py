
import importlib.util
from pathlib import Path

import pandas as pd


def test_pipeline_with_mocked_enrichment(tmp_path, monkeypatch):
    project_root = Path(__file__).resolve().parents[1]
    pipeline_path = (
        project_root / "src" / "ingestion" / "run_pipeline.py"
    )

    raw_dir = tmp_path / "data" / "raw"
    processed_dir = tmp_path / "data" / "processed"
    raw_dir.mkdir(parents=True)
    processed_dir.mkdir(parents=True)

    input_file = raw_dir / "sample_iocs.csv"
    pd.DataFrame({
        "indicator": ["8.8.8.8", "example.com"],
        "source": ["demo", "demo"],
    }).to_csv(input_file, index=False)

    validated_file = processed_dir / "validated_iocs.csv"
    enriched_file = processed_dir / "enriched_iocs.csv"
    scored_file = processed_dir / "scored_iocs.csv"

    spec = importlib.util.spec_from_file_location(
        "aegis_pipeline", pipeline_path
    )
    pipeline = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(pipeline)

    monkeypatch.setattr(pipeline, "INPUT_FILE", input_file)
    monkeypatch.setattr(pipeline, "VALIDATED_FILE", validated_file)
    monkeypatch.setattr(pipeline, "ENRICHED_FILE", enriched_file)
    monkeypatch.setattr(pipeline, "OUTPUT_FILE", scored_file)

    def fake_ingest():
        pd.DataFrame({
            "normalized_indicator": ["8.8.8.8", "example.com"],
            "indicator_type": ["ip", "domain"],
            "is_valid": [True, True],
        }).to_csv(validated_file, index=False)

    def fake_enrich(input_path, output_path):
        data = pd.read_csv(input_path)
        data["abuse_confidence_score"] = [75, None]
        data["total_reports"] = [12, None]
        data["enrichment_status"] = ["success", "skipped"]
        data.to_csv(output_path, index=False)
        return data

    monkeypatch.setattr(
        "ingest_csv.main", fake_ingest
    )
    monkeypatch.setattr(
        pipeline, "enrich_iocs", fake_enrich
    )
    monkeypatch.setattr(
        pipeline, "ENABLE_ENRICHMENT", True
    )

    pipeline.main()

    assert enriched_file.exists()
    assert scored_file.exists()

    output = pd.read_csv(scored_file)
    assert len(output) == 2
    assert output.loc[0, "enrichment_status"] == "success"
    assert output.loc[0, "abuse_confidence_score"] == 75
    assert output.loc[1, "enrichment_status"] == "skipped"
