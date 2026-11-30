# Agent Instructions

Before starting any task in this repository:

1. Run `make agents/sync`. It writes the shared Plus3 IT instructions for this repository's tardigrade-ci version to `.agents/plus3it/AGENTS.md`.
2. Read `.agents/plus3it/AGENTS.md` and follow it together with this file. If the sync fails, tell the user, and don't guess the conventions.

These rules always apply, even without the shared instructions:

- Don't push, open pull requests, publish releases, or apply infrastructure changes unless the user asks. List those steps for a person in your final report.
- Don't edit files under `.agents/plus3it/`; they are generated and overwritten by the sync.

@.agents/plus3it/AGENTS.md


## Repository-specific

### Purpose

Automated System Hardening - Windows (`ash-windows`) applies a security baseline to Windows systems through local group policy. The main baselines are `ash-windows.sct` (Microsoft Security Compliance Toolkit), `ash-windows.stig` (DISA STIG, which includes `sct`), `ash-windows.delta`, and `ash-windows.custom`. `ash-windows.mss`, `ash-windows.iavm`, and `ash-windows.cis_1_3_0` are smaller states; only `mss` is included by another state (`sct`). The top `ash-windows` state only prints the list of baselines. Settings live under `ash-windows:lookup`; `role` and `custom_policies` can also come from grains. `ash-windows/map.jinja` maps Windows Server 2012 R2, 2016, 2019, and 2022, and Windows 10 and 11. The OS and role (`_MS`, `_DC`, or none for workstations) select the policy directory, and Internet Explorer 11 policies are applied too.

### Formula-specific files

- `_modules/win_lgpo_ash.py` and `_states/win_lgpo_ash.py`: the `ash_lgpo` execution and state modules. Every baseline applies its policies with `ash_lgpo.present`. The module depends on `Apply_LGPO_Delta.exe` in `%SystemRoot%\System32\`.
- `ash-windows/<baseline>/<os_path>/`: per-OS policy data, for example `sct/Windows_2022Server_MS/`. Each holds YAML policy lists (`gpttmpl.yml`, `machine_registry.yml`, `user_registry.yml`, or `stig.yml`) and an audit CSV. Adding an OS or role means adding a directory with the name built in `ash-windows/map.jinja`.
- `ash-windows/Convert_SCT_Policies.md`, `Convert_STIG_Policies.md`, `Convert_SCM_Policies.md`, and `Convert_CIS_Policies.md`: the process for updating policy data from vendor GPO baselines. The policy YAML files are generated with `LGPO.exe` and `ash-windows/tools/convert-lgpo-policy.py`, as those documents describe.
- `ash-windows/stig/dodcerts.sls` and `ash-windows/stig/Update_DOD_CA_certs.md`: DoD root CA registry entries applied by `ash-windows.stig`, and how to update them.
- `ash-windows/mss/Templates/` and `ash-windows/sct/Templates/`: ADMX and ADML files for the MSS and Pass the Hash group policy extensions.
- `README.CustomBanners.md`: how to set custom login banners with `custom_policies`. Its images are in `docs/images/`, which are stored in Git LFS (`.gitattributes`).
- `.pydocstyle`: sets `ignore = D`, which turns off all pydocstyle checks.

### Deviations from the salt-formula profile

- The `test.yml` matrix applies only the top `ash-windows` state, which prints a notification and applies no policies. The baselines are not run in `test.yml`. `integration.yml` runs terrafirm builds for `win16`, `win19`, and `win22`.
