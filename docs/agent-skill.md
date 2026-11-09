# The skill for agents

What an agent in an environment needs to know about the network, how to ask for more and
how to use secrets and MCP servers through ProxyBox is written as a skill, in the Agent
Skills format (a directory with a `SKILL.md`): [`skills/mondenkind/SKILL.md`](../skills/mondenkind/SKILL.md).

ProxyBox carries the skills it was built with and hands them out over the environment API,
so an environment installs them from the gateway it is behind, matching the ProxyBox it talks
to:

```sh
mondenkind skill list                 # what ProxyBox offers
mondenkind skill install              # all of them, for Claude Code (~/.claude/skills), the
                                      # shared Agent Skills location (~/.agents/skills) and
                                      # Hermes Agent (~/.hermes/skills)
mondenkind skill install --into claude          # one location only
mondenkind skill install --dir .claude/skills   # into a project, or anywhere else
```

A skill is one directory per name under the target, `SKILL.md` first; the install
overwrites an older copy of the same skill and leaves other skills alone. `GET /v1/skills`
lists them and `GET /v1/skills/<name>/<file>` serves a file, for tools that install skills
their own way.
