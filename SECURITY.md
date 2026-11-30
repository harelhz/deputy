# Security

## Reporting a vulnerability

Please open a [private security advisory](https://github.com/harelhz/deputy/security/advisories/new)
instead of a public issue. Include the deputy version, the command you ran and what happened.

deputy reads configs and tool metadata that may have been written by an attacker, so these count as
vulnerabilities:

- deputy **starting a server process** when you did not ask it to: without `--connect` on `--discover`, with
  `--no-connect`, or with `connect: "false"` in the GitHub Action.
- deputy **calling a tool, reading a resource or rendering a prompt** while enumerating a server. It should only
  list them.
- A config or server that makes deputy **run code, read or write files, or reach the network** beyond starting
  and talking to the server it was pointed at.
- **Secrets that appear unredacted** in any output: terminal, JSON, SARIF or Markdown.
- Server-controlled text that **injects terminal escapes or markup** into deputy's output, or that hides
  findings from it.
- A way to make the **lab servers** really touch the network, read real files or run commands. They are meant
  to be simulated and inert.

## Not vulnerabilities

- A poisoned tool that deputy misses, or a false positive. deputy is heuristic (see
  [Limitations](README.md#limitations)), so please open a regular issue, ideally with a sample for the test
  corpus.
- The lab servers being malicious. That is their purpose; do not deploy them anywhere real.

## Safe use

`--connect` executes the commands in the configs you scan, exactly as your MCP client would. Only connect to
configs you trust, or run deputy in a container or VM when auditing someone else's.
