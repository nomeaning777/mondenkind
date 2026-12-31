# What belongs in ProxyBox

A new integration raises the same question each time: does ProxyBox take the credential and
grow code for the service, or does the credential stay with a service of its own, which
ProxyBox only tells who is calling? This page is the rule for deciding.

## The rule

ProxyBox holds a credential itself, and grows code for it, only when it has to choose
among credentials:

1. **Several accounts.** Each person signs in with an account of their own, and ProxyBox
   keeps each sign-in and acts as that person. GitHub as a person is this case
   ([secrets.md](secrets.md#github-as-a-person-signing-in)): everyone signs in, and ProxyBox
   mints tokens for whoever owns the environment.
2. **Different credentials for different environments.** Which account or key an
   environment uses is decided by its permission sets. A GitHub App is this case
   ([secrets.md](secrets.md#github-apps)): ProxyBox mints each environment tokens for the
   installation, repositories and permissions its sets name.

Otherwise the credential stays with a service of its own, outside ProxyBox, and ProxyBox
only says who calls:

- a token it signs for the service ([jwt.md](jwt.md)), which says which environment calls,
  whose it is and what its sets add; or a key for the service it injects
  ([secrets.md](secrets.md#injecting-them-into-requests));
- with `http` rules narrowing which methods and paths reach the service.

What an environment may do there is told by the claims its sets add, and the service
enforces them. A permission set the environment requests adds claims for a while, so a
wider right, such as sending where it only reads, goes through the usual approval.

## Checks that choose no credential

ProxyBox also looks into what goes to some services without choosing a credential for them,
when what it checks is where its own boundary is: what an environment reaches through the
service. Request rules are this case ([request-rules.md](request-rules.md)): an AI service
can fetch pages and call servers on its own side when a request asks, and ProxyBox refuses
those requests to keep an environment to what its grants reach.

What each service's API looks like is then ProxyBox's to know, in a built-in inspector
(`builtin:openai`, `builtin:anthropic`) kept with its tests, rather than in conditions the
definitions would write. A tool can be declared in several places in one body, and a
condition written wrong would be a way around the check. The price is that ProxyBox must be
updated when an API or its clients change. Such a check only refuses, on top of the grants;
what a service lets a caller do once there is still the service's to enforce, as above.

## Two ends that need neither

- **A credential that fits in a request header** is a secret ([secrets.md](secrets.md)).
  ProxyBox puts it into the requests and the service is called directly. Nothing is built.
- **A credential that cannot leave its client** needs a client to keep it. Some protocols
  keep their keys at the client and encrypt what they send with them, so ProxyBox cannot
  put the credential into a request. Such a client runs as a service of its own, and the
  rule above says whether that service is part of ProxyBox: when there is one account, it is
  not.

## An example: a personal WhatsApp account

A person wants their environments to read and send WhatsApp messages from a command line.
A personal account is reached only as a linked device of WhatsApp Web, whose keys stay
with the client, so the second end above applies: something must run the client.

There is one account, the person's own, and every environment that uses it uses the same
one. Neither case of the rule holds, so the client is a small service of its own, holding
the session. ProxyBox signs tokens for it, with claims saying which chats an environment
may read and whether it may send, and its `http` rules let the environments reach that
service only.

Were the service to serve several people, each linking their own account, the first case
would hold, and ProxyBox would keep the sessions as it keeps GitHub sign-ins.
