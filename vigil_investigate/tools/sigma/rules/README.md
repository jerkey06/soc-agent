# Reglas Sigma curadas

Estas reglas son copias sin cambios de [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma), tomadas
del commit [`06c6890`](https://github.com/SigmaHQ/sigma/tree/06c6890432a01ba6112b448642308ac0e52696d9).
Están bajo la [Detection Rule License (DRL) 1.1](https://github.com/SigmaHQ/Detection-Rule-License),
cuyo texto está en [LICENSE-DRL-1.1.md](LICENSE-DRL-1.1.md). Cada regla conserva su campo
`author`, y cada coincidencia que muestra VIGIL incluye ese autor y el enlace a la regla.

| Archivo | Regla | Autor | Origen |
| --- | --- | --- | --- |
| `proc_creation_win_powershell_base64_encoded_cmd.yml` | Suspicious Encoded PowerShell Command Line | Florian Roth (Nextron Systems), Markus Neis, Jonhnathan Ribeiro, Daniil Yugoslavskiy, Anton Kutepov, oscd.community | `rules/windows/process_creation/` |
| `proc_creation_win_powershell_download_iex.yml` | PowerShell Download and Execution Cradles | Florian Roth (Nextron Systems) | `rules/windows/process_creation/` |
| `proc_creation_win_certutil_download.yml` | Suspicious Download Via Certutil.EXE | Florian Roth (Nextron Systems), Jonhnathan Ribeiro, oscd.community, Nasreddine Bencherchali (Nextron Systems) | `rules/windows/process_creation/` |
| `proc_creation_win_whoami_all_execution.yml` | Enumerate All Information With Whoami.EXE | Florian Roth (Nextron Systems), Nasreddine Bencherchali (Nextron Systems) | `rules/windows/process_creation/` |
| `posh_ps_susp_download.yml` | Suspicious PowerShell Download - Powershell Script | Florian Roth (Nextron Systems) | `rules/windows/powershell/powershell_script/` |
| `posh_ps_malicious_keywords.yml` | Malicious PowerShell Keywords | Sean Metcalf (source), Florian Roth (Nextron Systems) | `rules/windows/powershell/powershell_script/` |
| `posh_ps_potential_invoke_mimikatz.yml` | Potential Invoke-Mimikatz PowerShell Script | Tim Rauch, Elastic (idea) | `rules/windows/powershell/powershell_script/` |

Para añadir una regla:

1. Cópiala sin cambios desde SigmaHQ.
2. Añade su fila a esta tabla.
3. Si viene de otro commit, actualiza `UPSTREAM_COMMIT` en `vigil_investigate/tools/sigma/__init__.py`.

Una regla que use algo que el evaluador no soporta hace fallar `tests/test_sigma.py`.
