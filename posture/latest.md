# MCP server posture

Measured on 2026-12-03 against the official MCP registry (https://registry.modelcontextprotocol.io/v0/servers).

## The sample

The registry lists 1770 server(s) that publish a Streamable HTTP remote, at their
latest version. The measurement covers every 20 of them in the registry's order,
so it spreads over the whole name space instead of over the names that happen
to sort first, and it is reproducible: the same stride picks the same servers
tomorrow.

## What was measured

| | |
|---|---|
| servers measured | 89 |
| answered the handshake | 85 |
| unreachable | 4 |
| accepted a session with no credentials | 33 |
| refused a session with no credentials | 52 |
| of the open ones, returned a tool manifest | 32 |
| of the open ones, expose a shell, file, network or database tool | 17 |
| tools in the open servers | 553 |
| sensitive tools in the open servers | 71 |
| publish protected resource metadata | 61 |

Of the 85 servers that answered, 33 (38.8%) opened a session with no credentials
at all, and 17 of the 32 that returned a manifest expose a tool that reaches a
shell, a file, a URL or a database.

## Method

Per server, at most three requests: the `initialize` handshake, the
`notifications/initialized` notification and `tools/list`. No tool is ever
called, so no side effect can be caused on a server that is not ours.
Every request is well-formed traffic from the specification: no fuzzing, no
malformed payloads, no path probing. One connection per server, with a pause
in between.

The numbers describe what a client that trusts the registry's remote list
meets when it connects without credentials. They say nothing about the
operator's intent: a public server that exposes a read-only tool and asks
for no token may be exactly what it is for.

## Reproduce it

```sh
attest posture --stride 20 --delay 1.5 --out posture.md --json posture.json
```

## What this report does not contain

No host names. A server that accepts an unauthenticated session is a
disclosure, and disclosure is the operator's decision: the scan is shipped so
that anyone can reproduce it, and the per-server dataset stays with whoever
ran it.
