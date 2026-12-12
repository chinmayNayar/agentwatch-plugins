# Deploying AgentWatch with an MDM

Use this to install and keep AgentWatch on a fleet with no action from developers. It covers Jamf, Intune and Kandji, or any tool that can run a script as root/SYSTEM on a schedule.

## 1. Get an enrolment token

In the AgentWatch console, open **Devices**, then **Enrolment tokens**, and create one. You can also call the API: `POST /devices/enrollment-tokens` with `{"name": "fleet", "expires_in_days": 30, "max_uses": 500}`.

- The token (`awet_…`) is shown **once**.
- Push it to machines as a root-only file, for example `/Library/Application Support/AgentWatch/enroll.token` (mode 0600). Never put it in the script itself.
- Revoke it in the console when you're done. Devices that already enrolled keep their own token.

## 2. Run the script on a schedule

| OS | Script | Runs as |
|---|---|---|
| macOS, Linux | [`agentwatch-mdm.sh`](agentwatch-mdm.sh) | root |
| Windows | [`agentwatch-mdm.ps1`](agentwatch-mdm.ps1) | SYSTEM or elevated Administrator |

```sh
sudo sh agentwatch-mdm.sh --token-file "/Library/Application Support/AgentWatch/enroll.token"
```

```powershell
powershell -ExecutionPolicy Bypass -File agentwatch-mdm.ps1 -TokenFile "C:\ProgramData\AgentWatch\enroll.token"
```

**Each run does three things:**
1. **Places the binary.** It puts the pinned `agentwatch` binary at `/usr/local/agentwatch/bin/agentwatch` (`C:\Program Files\AgentWatch\agentwatch.exe`), checked against the SHA-256 inside the script. A wrong checksum is refused (exit code 3).
2. **Re-writes the managed hooks** for each agent, which repairs any that a user removed or edited. One agent failing doesn't stop the others.
3. **Enrols the machine** once. Running again on the same machine rotates its device token; it doesn't add another device.

**Schedule:** daily, or as often as every 4 hours. A run that changes nothing writes nothing.

**Flags:**
- `--agents claude-code,cursor` (default: all)
- `--mode dry_run|enforce`
- `--api-url` (for self-hosted)
- `--binary <path>` (a pre-staged binary, still checksum-checked)
- `--cacert <file>`, for TLS inspection
- `--dry-run`
- `--uninstall`

**Exit codes:**

| Code | Meaning |
|---|---|
| 0 | done |
| 1 | some agents failed |
| 2 | usage error |
| 3 | binary download or checksum failed |
| 4 | enrolment failed |
| 5 | not root or elevated |

### Jamf Pro

1. Add `agentwatch-mdm.sh` under **Settings → Scripts**, with parameter 4 set to `--token-file`.
2. Create a policy with the trigger **Recurring Check-in**, execution frequency **Once every day**, and add the script.
3. Push the token file with a separate policy or a configuration profile.

### Intune

- **macOS:** **Devices → macOS → Shell scripts**. Run as signed-in user: **No**; frequency: **every 1 day**.
- **Windows:** **Devices → Scripts and remediations → Platform scripts**, or a remediation with a detection script that runs `agentwatch.exe doctor`. Run as SYSTEM.

### Kandji

Use a **Custom Script** Library Item, with execution frequency **Every day**.

## What is not ready yet

- **Signed packages are not built.** A `.pkg` (macOS) and an `.msi` (Windows) need code-signing identities (an Apple Developer ID and a Windows signing certificate) that the project doesn't have yet. Until then, use the scripts above.
- **The Managed Login Items profile isn't provided.** The macOS `.mobileconfig` that allows the background item needs the signing Team ID.
- **Discovery isn't available:** `--modules discovery` is accepted and skipped, and the script says so.
- **Not yet tested on real MDM tenants.** The scripts are tested with a fake binary (`tests/mdm/mdm_test.sh`), and `agentwatch-mdm.sh` passes shellcheck. The PowerShell script hasn't been run through PSScriptAnalyzer yet.
- **An admin on the machine can still remove AgentWatch.** The next scheduled run puts it back.
