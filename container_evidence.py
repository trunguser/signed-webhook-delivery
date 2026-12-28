import argparse
import json
import re


DIGEST_PATTERN = re.compile(r"sha256:[0-9a-f]{64}\Z")
COMMIT_PATTERN = re.compile(r"[0-9a-f]{40}\Z")


def load_json(path):
    with open(path, encoding="utf-8") as stream:
        return json.load(stream)


def image_record(image_inspect):
    if not isinstance(image_inspect, list) or len(image_inspect) != 1:
        raise ValueError("image inspect evidence must contain exactly one image")
    record = image_inspect[0]
    if not isinstance(record, dict) or not DIGEST_PATTERN.fullmatch(record.get("Id", "")):
        raise ValueError("image inspect evidence must contain a sha256 image ID")
    return record


def record_subject(image_inspect, image_ref, source_commit):
    record = image_record(image_inspect)
    if not isinstance(image_ref, str) or not image_ref:
        raise ValueError("image reference must be non-empty")
    if not COMMIT_PATTERN.fullmatch(source_commit):
        raise ValueError("source commit must be a full Git commit SHA")
    return {
        "image_ref": image_ref,
        "image_id": record["Id"],
        "source_commit": source_commit,
    }


def validate_evidence(image_inspect, subject, sbom):
    record = image_record(image_inspect)
    if not isinstance(subject, dict):
        raise ValueError("subject evidence must be an object")
    if subject.get("image_id") != record["Id"]:
        raise ValueError("subject image ID does not match image inspect evidence")
    if subject.get("image_ref") not in record.get("RepoTags", []):
        raise ValueError("subject image reference is absent from image inspect evidence")
    if not COMMIT_PATTERN.fullmatch(subject.get("source_commit", "")):
        raise ValueError("subject source commit must be a full Git commit SHA")
    config = record.get("Config")
    labels = config.get("Labels") if isinstance(config, dict) else None
    revision = (
        labels.get("org.opencontainers.image.revision")
        if isinstance(labels, dict) else None
    )
    if revision != subject["source_commit"]:
        raise ValueError("subject source commit does not match image revision")
    if not isinstance(sbom, dict) or sbom.get("bomFormat") != "CycloneDX":
        raise ValueError("SBOM must use CycloneDX")
    components = sbom.get("components")
    if not isinstance(components, list) or not components:
        raise ValueError("SBOM must contain at least one component")
    metadata = sbom.get("metadata")
    if not isinstance(metadata, dict):
        raise ValueError("SBOM must contain metadata")
    component = metadata.get("component")
    if not isinstance(component, dict) or component.get("type") != "container":
        raise ValueError("SBOM must identify a container component")
    properties = component.get("properties")
    if not isinstance(properties, list):
        raise ValueError("SBOM image ID is missing or ambiguous")
    image_ids = [
        property.get("value")
        for property in properties
        if isinstance(property, dict)
        and property.get("name") == "aquasecurity:trivy:ImageID"
    ]
    if image_ids != [record["Id"]]:
        raise ValueError("SBOM image ID does not match image inspect evidence")
    return {
        "image_id": record["Id"],
        "image_ref": subject["image_ref"],
        "source_commit": subject["source_commit"],
        "component_count": len(components),
        "sbom_format": sbom["bomFormat"],
        "sbom_spec_version": sbom.get("specVersion"),
    }


def main():
    parser = argparse.ArgumentParser(description="Record and validate container supply-chain evidence")
    subparsers = parser.add_subparsers(dest="command", required=True)

    record_parser = subparsers.add_parser("record")
    record_parser.add_argument("image_inspect")
    record_parser.add_argument("output")
    record_parser.add_argument("--image-ref", required=True)
    record_parser.add_argument("--source-commit", required=True)

    validate_parser = subparsers.add_parser("validate")
    validate_parser.add_argument("image_inspect")
    validate_parser.add_argument("subject")
    validate_parser.add_argument("sbom")

    args = parser.parse_args()
    if args.command == "record":
        subject = record_subject(
            load_json(args.image_inspect),
            args.image_ref,
            args.source_commit,
        )
        with open(args.output, "w", encoding="utf-8") as stream:
            json.dump(subject, stream, indent=2, sort_keys=True)
            stream.write("\n")
        return
    result = validate_evidence(
        load_json(args.image_inspect),
        load_json(args.subject),
        load_json(args.sbom),
    )
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
