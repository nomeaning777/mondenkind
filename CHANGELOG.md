# Changelog

## [0.4.0](https://github.com/nomeaning777/mondenkind/compare/v0.3.0...v0.4.0) (2026-12-14)


### Features

* an environment's tailnet node carries tags of its own, among those [tailscale] allows ([#58](https://github.com/nomeaning777/mondenkind/issues/58)) ([0127452](https://github.com/nomeaning777/mondenkind/commit/0127452262fd2efe4cae8d7a4b1910fe936a323b))


### Bug Fixes

* **deps:** update go toolchain to v1.27.5 [security] ([#66](https://github.com/nomeaning777/mondenkind/issues/66)) ([892c77e](https://github.com/nomeaning777/mondenkind/commit/892c77e0861d71babb2776ea32ab9fb9f3e5d9b9))
* **deps:** update module github.com/pkg/sftp to v1.13.13 [security] ([#60](https://github.com/nomeaning777/mondenkind/issues/60)) ([e01e49f](https://github.com/nomeaning777/mondenkind/commit/e01e49ffafb0f652e1c5612b730fc00948291881))
* **deps:** update module golang.org/x/net to v0.64.0 [security] ([#61](https://github.com/nomeaning777/mondenkind/issues/61)) ([d3dd1c1](https://github.com/nomeaning777/mondenkind/commit/d3dd1c190998cd2fa9828a9a675680f06a534dcf))

## [0.3.0](https://github.com/nomeaning777/mondenkind/compare/v0.2.0...v0.3.0) (2026-12-07)


### Features

* connections go out through a Tailscale exit node, as an egress, or fail ([#54](https://github.com/nomeaning777/mondenkind/issues/54)) ([12e7981](https://github.com/nomeaning777/mondenkind/commit/12e79815638368410eab756f2388ff510edc26c3))
* every service of the user's systemd has the sets' variables, from boot on ([#57](https://github.com/nomeaning777/mondenkind/issues/57)) ([938f768](https://github.com/nomeaning777/mondenkind/commit/938f7687d2243bf97556e248ae2708fbd7e48589))


### Bug Fixes

* **deps:** update rust crate serde_json to v1.0.157 [security] ([#56](https://github.com/nomeaning777/mondenkind/issues/56)) ([60b56fa](https://github.com/nomeaning777/mondenkind/commit/60b56faa2b660add3289b3cda5f06b738d4b084c))

## [0.2.0](https://github.com/nomeaning777/mondenkind/compare/v0.1.0...v0.2.0) (2026-12-01)


### Features

* a Google sign-in is ended on Google, and built-in sets for Google Workspace ([#12](https://github.com/nomeaning777/mondenkind/issues/12)) ([602ed0e](https://github.com/nomeaning777/mondenkind/commit/602ed0eead50a6c661da2152be1d920e8029f9d4))
* PagerDuty's Scoped OAuth Apps, the App's own tokens and a person's sign-in ([#15](https://github.com/nomeaning777/mondenkind/issues/15)) ([22c09a4](https://github.com/nomeaning777/mondenkind/commit/22c09a49abc2243da22a91a4d7709cbac130c5fa))
* requests are approved over Matrix, in end-to-end encrypted rooms ([#31](https://github.com/nomeaning777/mondenkind/issues/31)) ([1a8bd2c](https://github.com/nomeaning777/mondenkind/commit/1a8bd2c4126187261a7d0bbde0c6316a44bd9e48))


### Bug Fixes

* **deps:** update module github.com/klauspost/compress to v1.20.2 [security] ([#19](https://github.com/nomeaning777/mondenkind/issues/19)) ([83d0257](https://github.com/nomeaning777/mondenkind/commit/83d0257d51b598168e24c8f279d539d31fcd900f))
* **deps:** update module golang.org/x/crypto to v0.59.0 [security] ([#21](https://github.com/nomeaning777/mondenkind/issues/21)) ([4a324b4](https://github.com/nomeaning777/mondenkind/commit/4a324b44588dbb99d038d6262fbec9ca0daa93ef))
* **deps:** update module golang.org/x/net to v0.62.0 [security] ([#22](https://github.com/nomeaning777/mondenkind/issues/22)) ([d0f47a8](https://github.com/nomeaning777/mondenkind/commit/d0f47a8af3ac248e2332ecab090893774d5bbff2))
* **deps:** update rust crate url to v2.5.9 [security] ([#20](https://github.com/nomeaning777/mondenkind/issues/20)) ([5af0536](https://github.com/nomeaning777/mondenkind/commit/5af053643e7c614e2457280eee38415ad05c296e))
* the MCP relay tells a server of 2026-07-28 the method and name it checked ([#8](https://github.com/nomeaning777/mondenkind/issues/8)) ([2001b2e](https://github.com/nomeaning777/mondenkind/commit/2001b2e1f0b18586829c762c5e2c1d15006170b3))
* what ProxyBox says and logs when a PagerDuty sign-in renews or ends ([#18](https://github.com/nomeaning777/mondenkind/issues/18)) ([a06510d](https://github.com/nomeaning777/mondenkind/commit/a06510d97fdf920436f152a341af82445ab4b410))

## 0.1.0 (2026-11-26)


### Features

* releases publish the image on GHCR and attach the CLI to the GitHub Release ([#7](https://github.com/nomeaning777/mondenkind/issues/7)) ([2cd165e](https://github.com/nomeaning777/mondenkind/commit/2cd165e75425fabb639455d50485726fd3ad296f))
* temporary secrets, declared by an environment and approved by giving the value ([#5](https://github.com/nomeaning777/mondenkind/issues/5)) ([f8f96da](https://github.com/nomeaning777/mondenkind/commit/f8f96da4da9df1103b6dc13850cd214a23cb3e59))
