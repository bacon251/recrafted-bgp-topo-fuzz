# Project Guidance

- Follow `todo/00-development-contract.md` for every development task.
- Read `todo/01-architecture.md`, `todo/02-oracle-contract.md`, `todo/03-backlog.md`, and `.kimi-code/skills/recrafted-bgp-topo-fuzz-development/references/current-progress.md` before changing behavior.
- This repository is the only authority for new code. Do not modify the legacy repositories as part of normal development.
- Keep ExperimentSpec as the sole source of topology, policy, probe, and fuzzer identity. Never hard-code experiment ASNs, IPs, prefixes, NEXT_HOP, or AS_PATH in renderers.
- Do not treat Batfish output as runtime evidence, empty/failed observations as empty RIBs, route changes as violations, or cross-stack differences as bugs.
- Add or update focused `unittest` coverage for semantic changes, including negative and INCOMPLETE cases.
- Run the standard test suite and relevant CLI end-to-end before marking a backlog item done; update the backlog and current-progress files with actual evidence.
- Do not commit or push unless the user has authorized the delivery step. Do not stop unrelated experiments or delete historical evidence.
