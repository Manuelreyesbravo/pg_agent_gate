# pg_agent_gate

[![verify](https://github.com/Manuelreyesbravo/pg_agent_gate/actions/workflows/verify.yml/badge.svg)](https://github.com/Manuelreyesbravo/pg_agent_gate/actions/workflows/verify.yml)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
![PostgreSQL 18 and 19](https://img.shields.io/badge/PostgreSQL-18%20%7C%2019-336791.svg)

**Agents propose, PostgreSQL decides.**

Teams are connecting AI agents to production PostgreSQL. The agent gets a role
and a connection, and from then on PostgreSQL cannot tell it from the
application: when the model hallucinates a `DELETE` without a `WHERE`, a
`DROP TABLE`, or a read of another customer's rows, the database runs it.

`pg_agent_gate` is an extension that makes the database tell the difference.
In a session that belongs to an agent, **SQL does not execute**. The agent may
only *propose* one statement; PostgreSQL verifies it against itself, shows its
exact effect, and keeps it only if every guard agrees. It is enforced by hooks
inside the server, so no client, driver or protocol gets around it, as long as
the library is loaded before the agent's first statement and the agent is not a
superuser (see [Threat model](docs/threat-model.md#threat-model)).

**No MCP server required.** The gate lives in the database, so an agent reaches it over
`psql`, a driver or direct SQL — there is nothing to put in front of it (see
[a client that only speaks MCP](docs/mcp.md#for-a-client-that-only-speaks-mcp-a-shim-with-no-power)).
For the model's side there is [ygg-agent](docs/mcp.md#the-loop-with-no-mcp-ygg-agent): the model writes
SQL over PostgreSQL's own protocol, and since 0.2.0 it can run in the same process, with no
HTTP anywhere.
A small, free model operating it live, verified end to end:
**[see the demo ▶](https://manuelreyesbravo.github.io/agent-gate-demo/)**.

**Contents:** [See it in one minute](docs/demo.md#see-it-in-one-minute) ·
[Verify it yourself](docs/testing.md#verify-it-yourself) · [How it works](docs/verification.md#how-it-works) ·
[The seven verbs](docs/verbs.md#the-seven-verbs) · [Setup](docs/install.md#setup) ·
[Run the two side by side](docs/demo.md#run-the-two-side-by-side) ·
[The pipe: what JSON costs](docs/mcp.md#the-pipe-what-json-costs) ·
[The loop with no MCP: ygg-agent](docs/mcp.md#the-loop-with-no-mcp-ygg-agent) ·
[A client that only speaks MCP](docs/mcp.md#for-a-client-that-only-speaks-mcp-a-shim-with-no-power) ·
[Measured](docs/measurements.md#measured) · [What it costs](docs/cost.md#what-it-costs) · [Threat model](docs/threat-model.md#threat-model) ·
[What it does not cover](docs/limits.md#what-it-does-not-cover)

## License
Apache License 2.0 -- see [LICENSE](LICENSE). Copyright 2026 Manuel Reyes Bravo.

The name is not licensed with the code: see [TRADEMARK.md](TRADEMARK.md).
Security reports: [SECURITY.md](SECURITY.md). Contributions:
[CONTRIBUTING.md](CONTRIBUTING.md).

