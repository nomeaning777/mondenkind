# mondenkind - Network Gateway for Agents

mondenkind provides network isolation, mainly for LLM agents.

mondenkind provides:

- DNS
- HTTP(S) proxy
  - Transparent mode and proxy mode
  - Auth secret injection
- Identity server to identify agents and their callers
- Secret provider for LLM agents
  - Gives secrets directly to agents when injection is not possible.
    We recommend auth secret injection whenever possible.
- Centralized MCP authorization proxy
- Inbound access to isolated environments (SSH or other methods)

# Architecture

- "ProxyBox" is the main component of mondenkind. It runs as a VM or a container.
- An "Isolated Environment" is where agents run. Humans may also use it.
  It MUST NOT have direct internet access. It can reach only ProxyBox.

## PermissionSet

- PermissionSet defines accessable resources to environment.

Examples

- NodeJs development premissionset: allow access to npm / inject npm secret
- GitHub readonly permissionset: Only allow GET/HEAD access to github.com / inject github token
- Github permissionset:
  - mondenkind support generate short-time token for Agent.

## Environment

- Environment belongs to a user or a group.

## DNS

- Provides DNS to isolated environments.
- Resolves only pre-defined domains. Users/Agents can request access to
  additional domains through the API.
- Checks DNS responses and rejects private IP ranges.
- Works together with the transparent HTTP(S) proxy.
  - The proxy-mode HTTP(S) proxy also uses this component to resolve names.

## User Permission Request

If environements requests any permission, requests are sent by messaging client.
Support messagenger is Slack / Matrix.

## Environment Client

Cli to support use mondenkind.
This supports followings:

- Setup environment (Install CA / set environment variables)
- Install related skills.
- Request permission.
- Retrive secret.
