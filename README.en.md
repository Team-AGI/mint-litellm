<div align="center">

<img src="src/mint_litellm/console/static/mint-logo.svg" width="84" alt="MINT">

# MINT for LiteLLM

MCP governance plugin for LiteLLM

[한국어](README.md) · English

![Version](https://img.shields.io/badge/version-0.2.0-1f4287)
![LiteLLM](https://img.shields.io/badge/LiteLLM-1.106.6%20%C2%B7%201.108.5-1f4287)
![Install](https://img.shields.io/badge/install-Docker%20Compose-2496ED?logo=docker&logoColor=white)
![License](https://img.shields.io/badge/license-MIT-1f4287)

</div>

MINT for LiteLLM manages the Model Context Protocol (MCP) servers your organization's AI agents use, from the first request through retirement.
An employee submits the server address and intended use. An administrator reviews the automated checks and approves the request once. MINT then updates LiteLLM permissions and AI client settings on employee PCs.

LiteLLM authenticates users and handles remote MCP traffic. MINT checks approval and organizational policy before a tool runs. It records the reason for the decision separately from whether the tool returned a response.
The endpoint kit manages local MCP servers running on employee PCs.

## Architecture

<p align="center">
  <img src="docs/images/architecture.png" alt="Employee AI clients and endpoint kit, LiteLLM and the MINT plugin, policy engine, console, worker, storage and external integrations" width="100%">
</p>

- **The console and worker** receive and check requests. As access changes, the worker uses the LiteLLM management API to synchronize server registrations and permissions for keys and teams.
- **LiteLLM and the MINT plugin** handle tool calls that pass through the gateway. The plugin uses hooks before and after calls to check approvals and apply policy decisions from Open Policy Agent (OPA).
- **The endpoint kit** connects approved servers to AI clients. A relay on each device handles gateway authentication. Managed PCs report the local server execution contract and whether they applied the policy.
- **PostgreSQL** stores MINT approvals, contracts and decision records separately from the LiteLLM database of users, teams and keys. LiteLLM uses Redis to share cached data and request counters.

## Contents

- [Architecture](#architecture)
- [Key features](#key-features)
- [Supported environments](#supported-environments)
- [Getting started](#getting-started)
- [Operations](#operations)
- [Before you adopt MINT](#before-you-adopt-mint)
- [Documentation](#documentation)
- [License](#license)

## Key features

### 1. Request and verification

Employees submit an MCP server address, source repository URL or package name and their intended use in the console or with `mint server add` on their PC. Requests from a PC start the checks automatically. Administrators review the results under **Onboarding requests**.

| Source | Checks |
| --- | --- |
| Remote MCP server | Connectivity, tool names, descriptions and input schemas, and the expected action and risk of each tool. |
| Source repository | MINT looks for launch instructions at the requested revision and subdirectory. If it cannot resolve them immediately, it accepts the request and retries. Reviewers can compare tool declarations read from source before execution with the list observed at runtime. |
| Local servers and packages | Depending on the source, MINT checks the component inventory, dependency vulnerabilities, source code, secrets, known malicious packages and publisher reputation. Semgrep checks code patterns and Gitleaks scans source files for secrets. |

<p align="center">
  <img src="docs/images/screenshots/intake.jpg" alt="MCP server onboarding request in the console" width="90%">
</p>

### 2. Approval and deployment

An administrator reviews the risks and findings for each tool, then approves or rejects the request. The `root` administrator can approve a request while checks are running or a provider restriction is in place. Decisions made before checks finish appear in the override log.

Approval allows all tools on the server by default. During initial approval, under **Additional settings**, administrators can block selected tools for everyone using that server. Supported paths hide those tools from listings and reject calls to them. If a PC reports a different tool name from the declaration in source, the administrator can change which tool is blocked while keeping the approval.

For remote servers, MINT synchronizes registration and access permissions with LiteLLM. For local servers, managed PCs receive the approved launch settings and any applicable execution package at their next check-in. The request details distinguish delivery to the PC, startup, tool discovery and the first response.

<p align="center">
  <img src="docs/images/screenshots/approval.jpg" alt="Delivery of an approved request from PC receipt to the first response" width="90%">
</p>

### 3. Access by organization

Administrators can grant access to a user, key, team, the requester's organization, a specific organization or all organizations. New organizations inherit valid approvals granted to all organizations.
When an administrator links or moves a member under **People and devices › Organizations**, MINT recalculates access based on the new membership. It preserves server permissions granted directly in LiteLLM.

The **MCP access by organization** table lets administrators save changes across multiple servers and organizations at once.

| Action | Effect |
| --- | --- |
| Revoke organization access | Withdraws the organization grant. Separate grants to individuals and teams remain in place. |
| Suspend | Suspends access for the organization, including access through individual and team grants. |
| Resume | Restores access only where the approval is still valid. |

<p align="center">
  <img src="docs/images/screenshots/organizations.jpg" alt="MCP access by organization with individual and team grants" width="90%">
</p>

### 4. Call decisions and response protection

Before a tool runs, MINT checks membership, approval scope, explicit blocks, applicable contract changes, organizational policy and required consent. For actions that require separate approval or user confirmation, LiteLLM waits up to 120 seconds by default. If approval arrives in time, MINT repeats the checks and processes the same request. When an endpoint hook stops a call pending approval, the user retries it after approval.

With a LiteLLM result inspection hook, MINT can mask secrets and personal data or block a response, depending on the settings. Administrators can also limit result size and item count. **A tool may already have run when its response is blocked.** Check the outcome before repeating a write or delete operation.

<p align="center">
  <img src="docs/images/screenshots/protection.jpg" alt="Policies and controls for MCP tool calls" width="90%">
</p>

### 5. Audit records and monitoring

**Audit › Call history** shows why MINT allowed or blocked a call and whether a response arrived. Use the decision reference and LiteLLM call ID to correlate records across the two systems. Select a reporting period to print the audit report or download the data as CSV files.

MINT can send sealed events to a security information and event management (SIEM) system in OCSF 1.4 format. Decisions and call results map to API Activity, approvals and onboarding reviews to Entity Management, and alerts to Detection Finding. Register an HTTPS receiver and send a test event to check connectivity. Receivers can deduplicate retries using `metadata.uid`.

<p align="center">
  <img src="docs/images/screenshots/audit.jpg" alt="Audit view of MCP server use and call decisions" width="90%">
</p>

### 6. Version updates and retirement

Local servers installed from repositories, npm or PyPI keep running their current version while MINT checks a new one. Administrators can pilot the new version with selected users, review the checks and adopt or reject it. Adoption retains the existing access scope, tool blocks and expiry.

Retiring a server blocks calls and checks that LiteLLM has removed per-user OAuth tokens and API keys. To end only one organization's use of a server, revoke the associated approvals and record evidence of data deletion or return. Administrators separately revoke provider accounts and document sharing permissions.

<p align="center">
  <img src="docs/images/screenshots/lifecycle.jpg" alt="MCP server status and lifecycle controls" width="90%">
</p>

[Console screenshots and capture instructions](docs/images/screenshots/README.md)

## Supported environments

| Component | Support |
| --- | --- |
| Deployment host | Linux, Docker Engine and Docker Compose v2 |
| LiteLLM | 1.106.6 is the baseline. MINT also supports 1.108.5. |
| MINT plugin | Python 3.12 or later |
| Linux PCs | Isolation of local servers on managed installations requires bubblewrap and user namespaces. |
| Windows PCs | Managed installations use AppContainer to isolate local servers. Python execution packages require Windows builds of the dependencies for that version. |

| AI client | Endpoint kit coverage |
| --- | --- |
| Claude Code, Codex | Pre-call decisions and post-call reporting for MCP and supported built-in tools such as shell execution and file writes. MINT skips Claude Code's `Read`, `Glob` and `Grep` for both decisions and logging. |
| Cursor | A managed hook checks MCP calls. Users can remove server entries in their settings. Cursor Agent and Tab model requests bypass this hook. |
| Grok Build CLI | A user-level hook checks MCP calls. Users can remove the hook, and calls may proceed if the hook fails or times out. |
| Gemini CLI, Antigravity, Windsurf, Visual Studio Code, Cline, Claude Desktop, LM Studio | The kit checks only calls to approved local MCP servers launched through its runner. The client's remote connections and built-in tools bypass this runner. |

The kit propagates server approvals and revocations to Cursor and Grok Build CLI. Their hooks do not report results after a call. Verify behavior with the client versions deployed in your environment.

## Getting started

### 1. Install on the server

Run these commands on a Linux server with Docker Compose.

```sh
git clone --branch v0.2.0 https://github.com/Team-AGI/mint-litellm.git
cd mint-litellm/deploy
cp .env.example .env
```

Prepare HTTPS addresses reachable from employee PCs and set the following values in `.env`. The default internal ports are 8080 for the console and 4000 for LiteLLM. See [Deployment settings](docs/설정.md#8-배포-묶음) for TLS and proxy forwarding headers.

| Environment variable | Value |
| --- | --- |
| `MINT_CONSOLE_URL` | MINT console URL |
| `MINT_ENDPOINT_PUBLIC_URL` | LiteLLM base URL for employee PCs |
| `MINT_LITELLM_UI_URL` | Optional URL for linking to the LiteLLM admin UI |

```sh
./mint.sh up
./mint.sh status
```

### 2. Open the console and invite employees

1. On a fresh installation, sign in as `root` with the initial password `rootrootroot`. Change it in the console after signing in.
2. Create an organization under **People and devices › Organizations**. Open **Sign-up approvals and invitations** to invite employees or process sign-up requests.
3. Each employee opens **My devices › Generate installation command** and runs the command for their OS in a terminal or Windows PowerShell on that PC. The installation code is valid once for 15 minutes.

### 3. Submit a request and make the first call

Replace the example address and purpose with the server you want to use and what you will use it for.

```sh
mint status
mint server add https://mcp.example.com/mcp --purpose "Search public documentation"
mint request list
mint server list
```

After an administrator approves the request under **MCP servers › Onboarding requests**, check for the server with `mint server list`. If the tool list has not refreshed, start a new session in the AI client.
Call a read-only tool and check the response. An administrator can then verify the decision and response for that call under **Audit › Call history**. See the [Quick start](docs/QUICKSTART.md) for details.

## Operations

| Task | Console location or command to run in `deploy/` |
| --- | --- |
| Handle call approvals and alerts | Work queue › Approval center, Alerts |
| Manage server access and block tools | MCP servers › MCP servers, Access control |
| Change membership and check device authentication and policy status | People and devices › Organizations, Devices |
| Search calls, review reports and usage | Audit › Call history, Audit report, Usage |
| Edit, validate and apply organizational policy | Settings › Policy › Edit policy on the web |
| Configure SIEM receivers | Settings › Settings and operators › Backup and forwarding › SIEM forwarding |
| Check services and configuration | `./mint.sh status`, `./mint.sh cli check`, `./mint.sh cli doctor` |

Use `overlay` to add rules and data to the default policy, or `replace` to supply a complete organizational policy. See [Organization execution policy](policy/ORGANIZATION.md) for instructions.

### Backup and restore

`./mint.sh backup`, scheduled backups and **Back up now** in the console save both databases, the active policy bundle, LiteLLM configuration, organizational policy, execution packages, audit exports and unsent records.
Copy the entire backup directory from the server to separate storage. The two database dumps available for download in the console omit operational files. Store `.env` and the secrets directory (`MINT_SECRETS_DIR`) separately.

`./mint.sh restore <backup-directory>` verifies the instance, file list and hashes before replacing both databases and recovering operational files. Older database-only backups retain the current policy and configuration. After restoration, run `./mint.sh cli check`, `./mint.sh cli restore check` and `./mint.sh cli seal verify` to check policy, revocations and the chain of audit seals.

### Upgrade

Check out the target release tag and run the following commands in `deploy/`. Upgrading from 0.1.0 applies migration 116 for policy drafts and migrations 117 through 123 for event forwarding, intake, devices, and organizations. Fresh installations and database resets create only the default administrator `root`. Upgrades retain existing `admin1` through `admin3` accounts and any changed passwords.

```sh
./mint.sh upgrade --dry-run
./mint.sh upgrade
./mint.sh status
```

## Before you adopt MINT

| Area | Coverage and limitations |
| --- | --- |
| Call paths | MINT covers calls that pass through the LiteLLM pre-call hook or the kit's decision path. Direct connections, `prompts/*` and `resources/*` fall outside enforcement. Coverage of `/mcp/proxy` remains unverified. |
| Tool listings | LiteLLM skips its listing hook for tools with neither a description nor an input schema. The local runner can pass through a listing response unchanged if a line exceeds 2 MiB. Tools visible in a listing still undergo call-time checks. |
| LiteLLM compatibility | MINT checks the installed hooks at startup. Only grade A starts by default. With degraded operation explicitly enabled, grade B has limited tool hiding and grade C also lacks response masking and blocking. Grade D cannot start. |
| Devices and credentials | Users can change settings on user-level installations. Even managed installations cannot prevent every bypass involving arbitrary code running under the same account. Gateway credentials are stored separately from AI client settings in a file readable by that account. Device authentication requires a separately provisioned device key. |
| Revocation and outages | MINT cannot cancel work already dispatched. Disconnected PCs may miss new blocks. If the policy engine is unavailable, MINT applies built-in checks to approved calls. If a database query fails, the same worker can reuse a matching snapshot only while it is less than 30 seconds old. |
| Approval review | By default, administrators receive a request to reconfirm approvals every 90 days. MINT puts an approval on hold if nobody reconfirms it within 14 days of the request. |
| Logging and privacy | MINT records fingerprints and decision grounds in place of raw arguments and responses. Fields selected for user confirmation may be stored until the request closes. LiteLLM spend logs and external integrations may retain arguments. Response checks may miss obfuscated secrets and personal data in free text. |
| Recovery | The backup runs sequentially while services are active, so different parts can reflect different points in time. Verify revocations and blocks made since the last successful external export after restoration. |

See [Guarantees and limitations](docs/보장과-한계.md) for OAuth settings, tool listing exceptions and limits on endpoint enforcement and logging during outages.

## Documentation

The following guides and console screenshots are in Korean.

| Document | Contents |
| --- | --- |
| [Quick start](docs/QUICKSTART.md) | Installation, employee setup and first call |
| [Console screenshots](docs/images/screenshots/README.md) | Screens by feature and capture instructions |
| [Operations](docs/운영.md) | Administrator and employee workflows, alerts and monitoring |
| [Configuration](docs/설정.md) | Environment variables, LiteLLM and policy engine settings |
| [Command line](docs/CLI.md) | Operations, evidence and recovery checks |
| [Organization execution policy](policy/ORGANIZATION.md) | Default policy and organizational overrides |
| [Guarantees and limitations](docs/보장과-한계.md) | Coverage and exceptions by path |
| [Upgrade](docs/업그레이드.md) | Updates and backup restoration |
| [AI agent skills](skills/README.md) | Policy authoring and MCP onboarding |
| [Development](docs/개발.md) | Dependency management, image pinning and integration tests |
| [Changelog](CHANGELOG.md) | Changes by version |

## License

MINT for LiteLLM is available under the [MIT License](LICENSE). LiteLLM, PostgreSQL, Redis, Open Policy Agent and other third-party components retain their respective licenses.
