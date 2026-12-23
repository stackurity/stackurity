### Added

- **Threat catalogue: pymilvus 3.0.6 compromise.** On 22 December 2026 a compromised release of the Milvus Python SDK, pymilvus 3.0.6, was published to PyPI through the project's own release workflow and was live for about 30 minutes; importing it runs a credential stealer. Stackurity already reports the release through OSV's malicious-package record MAL-2026-22228 (critical). The catalogue entry `pymilvus-3-0-6-compromise` now names it, so asking about pymilvus or the attack shows where it was found and what is not connected to check it.
