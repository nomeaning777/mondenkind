# Network access in a mondenkind environment

Give this page to the agents that work inside an isolated environment, for example as a
skill or as part of their project instructions. It tells them what the network does and how
to ask for more.

---

You are working in an environment whose network goes through a gateway called ProxyBox. Only
the hosts your environment has been granted are reachable. Everything else fails like this:

- DNS: the name does not resolve (`SERVFAIL`, `REFUSED`, `ENOTFOUND`, `Could not resolve host`).
- HTTPS through the proxy: `CONNECT tunnel failed, response 403`, or a `403 Forbidden`
  from a request that never reached the site (npm reports `E403`).
- Connecting to an IP address directly: never works. Always use host names.

When that happens, do not retry blindly and do not look for a way around the proxy. Ask for
access with the `mondenkind` command:

1. See what you have and what you may ask for:

   ```sh
   mondenkind status
   ```

   `granted` lists permission sets you already hold. `requestable` lists sets you may ask
   for, with a description and the longest approval allowed.

2. Ask for the smallest thing that unblocks you, say why, and wait for the decision:

   ```sh
   mondenkind request --set nodejs --reason "npm install for the build" --for 2h --wait
   ```

   Use `--set NAME` for a requestable set. If no set covers the host, ask for the host
   itself: `--domain api.example.com` for one host, `--domain '*.example.com'` for a host
   and everything below it. Several `--set` and `--domain` may be combined in one request.
   Pick a duration (`--for`) that covers the task; the owner may shorten it.

   The reason is read by a person. Say what you are doing and why the access is needed.

3. Act on the exit status of `mondenkind request --wait`:

   | exit | meaning                                | what to do                                                                                            |
   | ---- | -------------------------------------- | ----------------------------------------------------------------------------------------------------- |
   | 0    | approved                               | retry the command that failed                                                                         |
   | 3    | denied or revoked                      | read the reason in the output, do not ask again for the same thing; find another way or tell the user |
   | 4    | expired undecided                      | nobody answered in time; tell the user                                                                |
   | 5    | still pending when `--timeout` ran out | the request is still open; check later with `mondenkind requests`                                     |
   | 1    | error                                  | read the message; `not_requestable` means that set is not available to this environment               |

   `mondenkind requests` lists your requests; `mondenkind requests <id>` shows one.

Keep requests specific: one task's worth of access, not everything you might ever need.
Approvals expire; if a host stops working after a while, check `mondenkind requests` and ask
again if needed.

If `mondenkind` cannot find ProxyBox, run `eval "$(mondenkind env --host <proxybox>)"` with
the gateway's name or address, or set `MONDENKIND_API`.
