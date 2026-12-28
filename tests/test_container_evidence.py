import unittest

from container_evidence import record_subject, validate_evidence


IMAGE_ID = "sha256:" + "a" * 64
COMMIT = "b" * 40


class ContainerEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.inspect = [{
            "Id": IMAGE_ID,
            "RepoTags": ["signed-webhook-delivery:ci"],
            "Config": {"Labels": {"org.opencontainers.image.revision": COMMIT}},
        }]
        self.subject = record_subject(
            self.inspect,
            "signed-webhook-delivery:ci",
            COMMIT,
        )
        self.sbom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "metadata": {
                "component": {
                    "type": "container",
                    "name": "signed-webhook-delivery:ci",
                    "properties": [
                        {"name": "aquasecurity:trivy:ImageID", "value": IMAGE_ID}
                    ],
                }
            },
            "components": [{"name": "python", "version": "3.14"}],
        }

    def test_valid_evidence_is_summarized(self):
        result = validate_evidence(self.inspect, self.subject, self.sbom)
        self.assertEqual(result["image_id"], IMAGE_ID)
        self.assertEqual(result["source_commit"], COMMIT)
        self.assertEqual(result["component_count"], 1)

    def test_subject_cannot_name_a_different_image(self):
        self.subject["image_id"] = "sha256:" + "c" * 64
        with self.assertRaisesRegex(ValueError, "does not match"):
            validate_evidence(self.inspect, self.subject, self.sbom)

    def test_subject_reference_must_be_present_on_image(self):
        self.subject["image_ref"] = "different:tag"
        with self.assertRaisesRegex(ValueError, "reference"):
            validate_evidence(self.inspect, self.subject, self.sbom)

    def test_subject_source_commit_must_match_image_revision(self):
        self.subject["source_commit"] = "c" * 40
        with self.assertRaisesRegex(ValueError, "image revision"):
            validate_evidence(self.inspect, self.subject, self.sbom)

    def test_missing_image_revision_is_rejected(self):
        self.inspect[0]["Config"]["Labels"].clear()
        with self.assertRaisesRegex(ValueError, "image revision"):
            validate_evidence(self.inspect, self.subject, self.sbom)

    def test_empty_component_inventory_is_rejected(self):
        self.sbom["components"] = []
        with self.assertRaisesRegex(ValueError, "component"):
            validate_evidence(self.inspect, self.subject, self.sbom)

    def test_sbom_cannot_name_a_different_image(self):
        self.sbom["metadata"]["component"]["properties"][0]["value"] = (
            "sha256:" + "c" * 64
        )
        with self.assertRaisesRegex(ValueError, "SBOM image ID"):
            validate_evidence(self.inspect, self.subject, self.sbom)

    def test_sbom_without_image_id_is_rejected(self):
        self.sbom["metadata"]["component"]["properties"] = []
        with self.assertRaisesRegex(ValueError, "SBOM image ID"):
            validate_evidence(self.inspect, self.subject, self.sbom)

    def test_duplicate_sbom_image_id_is_rejected(self):
        properties = self.sbom["metadata"]["component"]["properties"]
        properties.append(properties[0].copy())
        with self.assertRaisesRegex(ValueError, "SBOM image ID"):
            validate_evidence(self.inspect, self.subject, self.sbom)


if __name__ == "__main__":
    unittest.main()
