# ADR-0013: External microservices as a primary credential

**Status**: proposed implementation. Product scope confirmed 2026-12-20.

## Context

Extending the portal with an SDK button and authenticating a Core user are
separate responsibilities. A registered microservice needs an independently
authorized way to verify its own subject and hand the user back to Armorial.
The existing presence API accepts unauthenticated heartbeats. The old login
webhooks receive password flow context and can affect credential verification.
The Core login continuation already owns local factors and site sessions.

## Decision

Use the [external authentication v1 contract](https://github.com/CoreMatch/MC-Contract/blob/main/docs/api/armorial-external-auth-v1.md).
Use the provider proof to resolve a Core account or start standard site
registration. Continue through the portal login path after primary verification.
Expose a small, contextual account-link dialog. Keep this outside the existing
account security UI. A local password is required when creating an account
through a provider.

## Implementation sequence

### Provider and flow storage

1. Add Core-managed provider grants through the existing scoped service
   credential provisioning mechanism. Validate the credential audience and
   literal scope separately from general ops policy. Store provider ownership,
   capabilities, enabled state, exact redirect configuration, flow generation
   and session generation. Store service-supplied display metadata and the last
   authenticated lease expiry separately. Authenticated renewals never write
   operator fields. Re-read the current grant when authorizing a transition.
2. Add additive database migrations for provider metadata, external flows,
   external identity links and site-session provenance. Store deadlines as UTC.
   Version flows with their provider flow generation. Use foreign keys to
   durable account IDs where compatible with the legacy schema. A soft-deleted user is ineligible for external login. Hard deletion
   removes the association through the account foreign key. The external
   subject can then complete standard registration for a new account. Store subject material in a binary column and apply unique
   constraints on provider plus subject and provider plus Core account. Index
   expired flows for bounded cleanup and provider provenance for revocation.
   Clean up terminal flows and abandoned challenges after expiry.
3. Keep assertion, account creation/linking, and session authorization on
   transactional rows. Use the same lock order for provider, flow, and user
   records. Choose a shared database mechanism for registration uniqueness
   and UID allocation before wiring the new form. The current
   check-then-create path and `MAX(uid)+1` must not run independently in
   the two registration entrypoints. Preserve identity comparison rules used
   by standard registration. If unique constraints would conflict with
   existing data, use a coordinated allocator and uniqueness lock across all
   writers or resolve the migration with the owner. Cover migrated-account
   writers when selecting that mechanism.

### Continuation and session provenance

4. Extract common account creation from `AuthController.Register`. Keep
   request-specific proof checks at the controller boundary. The create
   operation receives validated local input and runs in the caller's
   transaction when adding an external association. For a retried request
   after account creation, distinguish the same completed flow from a new
   conflicting claimant. Recovery from an ambiguous session result starts
   a new sign-in and never creates another account.
5. Split the post-credential code in `OAuth2Controller.LoginTicket` into a
   common site-login continuation. It receives the resolved account and
   trusted transaction metadata. Password validation and pre-verify password
   hooks stay in that path's caller. Run the original post-verification policy
   with the Core account and its available factors. Preserve the same site
   factor prompts and final response. The external context has no password.
   Reserve an external transition before invoking post-verify hooks, which
   perform network I/O. Release DB locks while waiting and finalize only if
   the reservation, flow generation, account and deadline still match.
   Treat an interrupted network outcome as ambiguous and ask for a new flow.
6. Carry the external flow ID and provider generation on external-origin
   login tickets. Route all successful external factor completions through
   one finalization operation. Recheck current provider, association and
   eligible account before atomically completing the external flow and
   inserting the site access/refresh pair. This applies to TOTP, WebAuthn,
   email, and the existing recovery-key behavior. Retain existing public
   factor request schemas. If the ticket store and token database cannot
   commit together, serialize through the authoritative DB flow row and
   treat ticket cleanup as best effort after commit. A replayed ticket
   cannot create another token pair. Enforce any existing one-time
   factor consumption before the winning finalization.
7. Persist the site session's primary-authentication origin and completion
   time with the session. Preserve both through refresh. Store the provider
   and session generation on external sessions, enforce that generation on
   access and refresh, and propagate it on derived credentials where
   supported. Provider disable and incident revocation update separate
   counters under the same provider-row lock used by issuance.
   Local/password/Passkey sessions carry no provider. Never infer an origin
   for an existing session. For linking, ask an older session without known
   recent independent authentication to sign in again.
8. Implement the WebUI provider list, return page, registration continuation,
   and link confirmation as first-party pages/components. Reuse the
   form fields, validation messages, factor views, account-session guard and
   site token storage from the standard flows. Store one pending handle per
   flow in the initiating tab and clean it up after cancel or completion.
   Render provider names as text and resolve icon keys from a local map.
   A provider cannot supply a browser script, target redirect, or untrusted
   React login component through this integration.

## Consequences

A compromised provider can make assertions for its own identities. Core
limits that trust to the provider grant and namespace, retains control of
existing account associations, and keeps its secondary authentication
decisions. Direct provider registration adds an authenticated lease even
though Core already has a presence registry. Without the separate lease,
an unauthenticated heartbeat could extend provider availability.

Core and WebUI release together for first-party entry points. Existing
services need no new registration. Reference-service setup and production
acceptance occur during implementation. The published proposal does not
declare runtime support.

## Evidence

- Presence registration and authentication boundary
  (`controllers/presence_controller.go::Bonjour`).
- Password login and its post-credential policy
  (`controllers/oauth2_controller.go::LoginTicket`).
- Existing local account creation (`controllers/auth_controller.go::Register`).
- Existing site token response
  (`controllers/oauth2_token_helper.go::issueAndRespondFirstPartyUserTokens`).
- Existing factor ticket loader (`controllers/webauthn_controller.go::loadLoginTicket`).
