# CycloneDX fixtures

`python-requests-environment.cdx-{1.4,1.5,1.6}.json` are real, unmodified
outputs of the official CycloneDX Python generator
[`cyclonedx-bom` 7.2.1](https://pypi.org/project/cyclonedx-bom/7.2.1/)
(`cyclonedx-py`), generated on 2026-10-24 for a clean Python 3.13 virtual
environment containing only `requests==2.32.3` and its dependencies:

```text
cyclonedx-py environment --sv <1.4|1.5|1.6> --of JSON --output-reproducible \
  -o python-requests-environment.cdx-<version>.json <venv>/Scripts/python.exe
```

Each holds five `pkg:pypi` components (`requests`, `certifi`,
`charset-normalizer`, `idna`, `urllib3`) and a dependency graph in which
`requests` depends on the other four. They are the evidence for which
CycloneDX versions the adapter supports. Negative cases (duplicate
`bom-ref`s, cycles, unknown versions, missing identity, limits) are built in
the tests from these documents rather than stored as separate files.

`python-requests-site-packages.syft.cdx-1.6.json` is the CycloneDX output of
the Syft run documented in `../spdx/README.md`. Unlike `cyclonedx-py`, Syft
uses a `metadata.component` root (the scanned directory, `type: file`) and
lists every installed file as a `type: file` component next to the five
packages.
