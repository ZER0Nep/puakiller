# WPS Office file evidence for [issue #27](https://github.com/TOTH-INC/puakiller/issues/27)

Checked 2026-12-23 UTC. All eight SHA-256 values match the [original PowerShell rule](https://github.com/TOTH-INC/puakiller/blob/25f5592a3277aba37b3c134f8074bcbd7c8fe3f5/PUAKILLER-LOCAL.ps1). Each linked Hybrid Analysis report returned the same full hash. Names, byte counts, behavior scores and engine counts below come from those reports. No binaries were downloaded, executed or independently hashed.

Only the first report names the installer from the issue. The second reports another executable whose role remains unconfirmed. The remaining six are DLLs. A report score alone cannot establish that a file should be removed. No hashes in this report grant removal.

| File report | Bytes | Score | Engines flagging | SHA-256 |
| --- | ---: | ---: | ---: | --- |
| [wps_office_inst.exe](https://hybrid-analysis.com/sample/836456092e8ee030c623855118032b9b9680524de2d484500f3eadb8ec8ead2b) | 5,489,536 | 100/100 | 1/25 | `836456092e8ee030c623855118032b9b9680524de2d484500f3eadb8ec8ead2b` |
| [87b0b99ff0585a1f5b4a6835065b14a9_Personal_Office_i18n_Free.exe.601.1139.exe](https://hybrid-analysis.com/sample/16ca266dad461e8dd87a610ed438f6e330ef57c3b5826154a332d53256613854) | 5,246,976 | 0/100 | 0/27 | `16ca266dad461e8dd87a610ed438f6e330ef57c3b5826154a332d53256613854` |
| [Qt5CoreKso.dll](https://hybrid-analysis.com/sample/8b3d9f6a5f38e85afa7c278376da31dcb3d5205c0ff1b8a7b60c17a73817434d) | 5,246,976 | 0/100 | 0/27 | `8b3d9f6a5f38e85afa7c278376da31dcb3d5205c0ff1b8a7b60c17a73817434d` |
| [Qt5WidgetsKso.dll](https://hybrid-analysis.com/sample/c7d90ad8876fa0e4c4ba669fd04b9e6b62cf89614b127a5416f7c8bd1cbc84d0) | 5,246,976 | 0/100 | 0/27 | `c7d90ad8876fa0e4c4ba669fd04b9e6b62cf89614b127a5416f7c8bd1cbc84d0` |
| [Qt5GuiKso.dll](https://hybrid-analysis.com/sample/d3a314b5fcf363f67fb86c32d2d2ff547a663eacd44bf18e15d9d78593328c92) | 5,246,976 | 0/100 | 0/27 | `d3a314b5fcf363f67fb86c32d2d2ff547a663eacd44bf18e15d9d78593328c92` |
| [kbaseconfigcenter64.dll](https://hybrid-analysis.com/sample/ac55ce681bf71b8647ec778af8f1d1c70eb20d228ac280a0520d1cc62f16b1b1) | 2,314,624 | 0/100 | 0/25 | `ac55ce681bf71b8647ec778af8f1d1c70eb20d228ac280a0520d1cc62f16b1b1` |
| [qskia.dll](https://hybrid-analysis.com/sample/c5114ee341716213d33842ff69cffdb8415e758e22675a6c553fd22f8a1449b7) | 2,018,688 | 0/100 | 0/25 | `c5114ee341716213d33842ff69cffdb8415e758e22675a6c553fd22f8a1449b7` |
| [kbaseconfigcenter.dll](https://hybrid-analysis.com/sample/c44d9839740a1123366f0d05733e8a30fd5e5dc3be997c19ec56ecfa9ad3a8ff) | 1,834,368 | 0/100 | 0/25 | `c44d9839740a1123366f0d05733e8a30fd5e5dc3be997c19ec56ecfa9ad3a8ff` |

A second public [Triage file listing](https://tria.ge/261024-db9y3s11gt/behavioral2) also associates the final two hashes with the same DLL names.
