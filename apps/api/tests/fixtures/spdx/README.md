# SPDX fixtures

`python-requests-site-packages.syft.spdx-{2.2,2.3}.json` are real, unmodified
outputs of [Anchore Syft](https://github.com/anchore/syft) 1.33.0, run from the
official container image `anchore/syft:v1.33.0`
(`sha256:f94e5d9fce1f2278491a8e3a63bd5f6ddb81fdfdbb8bf7a1637565c1d5344357`) on
2026-10-24 against the `site-packages` directory of a clean Python 3.13 virtual
environment containing only `requests==2.32.3` and its dependencies:

```text
docker run --rm -v <site-packages>:/scan:ro -v <out>:/out anchore/syft:v1.33.0 \
  dir:/scan -o spdx-json@<2.2|2.3>=/out/<file> -q
```

The same run produced `../cyclonedx/python-requests-site-packages.syft.cdx-1.6.json`
(`-o cyclonedx-json@1.6`). The three documents describe the same software:
five `pkg:pypi` packages, the scanned directory as the described root, and
`requests` depending on the other four (`DEPENDENCY_OF` in SPDX, `dependsOn` in
CycloneDX). Syft also lists 124 files; SPDX keeps them in `files`, CycloneDX as
`type: file` components. They are the evidence for which SPDX versions the
adapter supports and for the CycloneDX/SPDX equivalence tests.
