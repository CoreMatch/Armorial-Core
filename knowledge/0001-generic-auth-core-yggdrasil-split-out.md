# ADR-0001: Generic Auth Core — Yggdrasil and Skins Split Out

- **Status**: accepted

## Context

Armorial historically carried the Minecraft-specific Yggdrasil authentication
protocol and the skin/texture pipeline in addition to general-purpose account
and OAuth2 logic. That coupling made the core heavy and forced every deployment
to carry Minecraft concerns it may not need.

## Decision

Armorial is positioned as a **general-purpose authentication core** only:
accounts, login, multi-factor security, and OAuth2 issuance. The Yggdrasil
protocol and skin/texture features were **split out on 2026-10-06** into
dedicated microservices: HRPAuth-Yggdrasil-API, HASkinLib, and HASkinProxy.
They are not part of this repository.

## Consequences

- The route table exposes no Yggdrasil/texture endpoints.

## Evidence

- Positioning statement: `README.md:L7-L7 fp=487f7e9e ~ Armorial is a self-hosted identity and OAuth2 autho`
  ("a self-hosted identity and OAuth2 authorization center for server owners and
  services in the Armorial ecosystem") and `README.md:L9-L9 fp=20f6519e ~ It provides account security, client and token m`
  (it does not act as a Yggdrasil or skin service). The dated scope note with the
  split-out date 2026-10-06 and the target-service links stood at
  `README.md:L7-L7 @ 50589fd` until `c30fe89` rewrote the README opening.
- Current route table has no yggdrasil/texture/mojang endpoint:
  `main.go::main`.
