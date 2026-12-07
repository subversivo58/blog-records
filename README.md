# Subversivo58 — Blog Records

A Cloudflare Worker that provides the backend services for the [Subversivo58 blog](https://subversivo58.github.io).

The service receives, stores, and manages analytics, visitor feedback, user-submitted error reports, signed comments, and post likes. It uses Cloudflare D1 for persistent storage and exposes public submission and reading endpoints alongside JWT-protected administrative operations.

## About the Project

Blog Records is the backend records and community interaction service of the Subversivo58 blog. It is maintained independently from the static frontend and communicates with it through an HTTP API.

The Worker centralizes data persistence and administrative operations while keeping public submissions separate from administrative authentication. Comment submissions are integrated with the AuthChainJS federated network. The Worker resolves the author's identity through the federated node URL supplied by the frontend, retrieves the identity's registered public key from that node, and verifies the comment's digital signature before accepting it.

## Main Features

### Analytics

- Receives analytics payloads from the blog.
- Stores the submitted JSON content in Cloudflare D1.
- Provides paginated administrative listing, individual retrieval, and deletion.
- Supports deletion of all records or records within a date range.

### Visitor Feedback

- Receives visitor ratings from 1 to 5 and a text message.
- Limits feedback messages to 500 characters.
- Stores each submission in D1.
- Provides authenticated administrative listing, retrieval, and deletion.

### Error Reports

- Receives error reports submitted by visitors.
- Supports the report types `custom`, `css`, `javascript`, `language`, `plugin`, and `server`.
- Limits report messages to 280 characters.
- Provides authenticated administrative listing, retrieval, and deletion.

Error reports are submitted by users; they are not automatically detected or collected by this Worker.

### Signed Comments

- Integrates comment identity verification with the **AuthChainJS federated network**.
- Receives comments associated with a blog post and an AuthChainJS identity identifier.
- Resolves the identity through the federated network node URL supplied by the frontend.
- Retrieves the identity's registered public key from the selected node through the AuthChainJS public-key endpoint.
- Verifies the comment's ECDSA signature against that network-registered public key before saving anything.
- Uses the P-256 curve and SHA-256 for comment signature verification.
- Rejects submissions when the node cannot resolve the identity, the public key is unavailable or invalid, or the signature does not match the signed comment payload.
- Stores new comments with the `pending` moderation status.
- Supports public retrieval of approved comments only.
- Provides administrative filtering, review, approval, rejection, and deletion.
- Supports a public alias and WebP avatar associated with the identity profile.
- Reads the current profile information when returning comments, so profile changes are reflected in previously submitted comments.

The identity node URL is supplied with each comment submission by the frontend. This allows the blog to work with nodes in the AuthChainJS federated network instead of being bound to one hardcoded identity server. The Worker uses the selected node to resolve the identity's public key; it does not independently perform federation consensus or validate the network's ledger.

### Post Likes

- Accepts a like indication as part of a signed comment submission.
- Updates the like counter associated with the corresponding post.
- Returns the current post like total with the public comments response.

## API

All routes are served by the Cloudflare Worker. Requests must originate from the official blog origin:

`https://subversivo58.github.io`

### Public Routes

Public submission and comment-reading routes do not require an administrative JWT.

| Method | Endpoint | Description |
|---|---|---|
| POST | `/v1/analytics` | Submit an analytics payload |
| POST | `/v1/feedback` | Submit visitor feedback |
| POST | `/v1/errors` | Submit a user-reported error |
| POST | `/v1/comments` | Submit a digitally signed comment |
| GET | `/v1/comments?post_id={id}` | Retrieve approved comments and the post like total |

The public comments endpoint accepts the following query parameters:

| Parameter | Default | Description |
|---|---:|---|
| `post_id` | Required | Post identifier |
| `page` | `1` | Result page |
| `limit` | `20` | Results per page; maximum 50 |

The response includes the approved comments, pagination information, and the current like total for the post.

### Administrative Routes

Administrative routes require a valid JWT in the `Authorization: Bearer <token>` header.

| Method | Endpoint | Description |
|---|---|---|
| GET | `/v1/admin/analytics` | List analytics records |
| GET | `/v1/admin/analytics/{id}` | Retrieve one analytics record |
| DELETE | `/v1/admin/analytics/{id}` | Delete one analytics record |
| DELETE | `/v1/admin/analytics` | Delete all analytics records or records in a date range |
| GET | `/v1/admin/feedback` | List feedback records |
| GET | `/v1/admin/feedback/{id}` | Retrieve one feedback record |
| DELETE | `/v1/admin/feedback/{id}` | Delete one feedback record |
| DELETE | `/v1/admin/feedback` | Delete all feedback records or records in a date range |
| GET | `/v1/admin/errors` | List error reports |
| GET | `/v1/admin/errors/{id}` | Retrieve one error report |
| DELETE | `/v1/admin/errors/{id}` | Delete one error report |
| DELETE | `/v1/admin/errors` | Delete all error reports or records in a date range |
| GET | `/v1/admin/comments` | List comments for moderation |
| GET | `/v1/admin/comments/{id}` | Retrieve one comment |
| PATCH | `/v1/admin/comments/{id}` | Approve or reject a comment |
| DELETE | `/v1/admin/comments/{id}` | Delete a comment |

Record listing endpoints use pagination with 25 records per page.

For analytics, feedback, and errors, bulk deletion accepts the `from` and `to` query parameters. Both dates are required when a date range is supplied. The range includes both boundary dates. If neither parameter is supplied, the operation deletes all records for that resource.

The administrative comments endpoint accepts:

| Parameter | Default | Description |
|---|---|---|
| `page` | `1` | Result page |
| `limit` | `25` | Results per page; maximum 100 |
| `status` | `all` | Filter: `all`, `pending`, `approved`, or `rejected` |

The PATCH endpoint accepts a JSON body with `status` set to either `approved` or `rejected`.

## Authentication and Signature Verification

### Administrative API

Administrative operations are authenticated with JSON Web Tokens (JWT).

- Signature algorithm: EdDSA.
- Key algorithm: Ed25519.
- Audience: `blog-records`.
- The JWT header identifies the signing key through `kid`.
- The corresponding public key is configured as a Cloudflare Worker environment variable named `K_{kid}`, where `{kid}` is the key identifier.

The Worker verifies the JWT signature and audience before allowing administrative operations.

### Comment Identity

Comment submissions carry a signed payload and a signature generated by the comment author's identity key.

The Worker:

1. Validates the submitted comment fields and signed payload.
2. Checks that the signed values match the submitted post, identity, content, alias, and like indication.
3. Contacts the HTTPS node selected by the frontend within the AuthChainJS federated network.
4. Requests the registered public key for the submitted identity from the node's `/api/keys/{identity_id}` endpoint.
5. Checks that the node reports the identity as found and that the returned key is an EC P-256 public key.
6. Imports the network-resolved public key through `CryptoHandler.mjs`.
7. Verifies the ECDSA signature using SHA-256 against the exact signed payload.
8. Stores the comment as pending moderation only after successful identity-key resolution and signature verification.

The identity node URL is part of the submitted comment data, allowing the frontend to select a node in the AuthChainJS federated network. The Worker resolves the identity's registered public key through that node before validating the signature.

## Cryptography Library

`CryptoHandler.mjs` is a standalone utility module built on the browser and runtime-native Web Crypto API. It is imported by the Worker to perform cryptographic operations required by identity signature verification and is also organized as a reusable collection of cryptographic primitives.

The module provides utilities for:

- **Encoding and conversion:** UTF-8 string and byte conversion, hexadecimal conversion, and ArrayBuffer checks.
- **Hashing:** SHA-family digest operations.
- **Password-derived keys:** PBKDF2 key material import and key derivation.
- **Symmetric cryptography:** AES-GCM key generation, encryption, decryption, and key wrapping and unwrapping.
- **Asymmetric cryptography:** RSA-OAEP key generation, encryption, decryption, and key wrapping and unwrapping.
- **Digital signatures:** ECDSA key generation, signing, and verification.
- **Message authentication:** HMAC key generation, signing, and verification.
- **Key management:** cryptographic key derivation, import, and export.

The module delegates the underlying cryptographic primitives to `crypto.subtle` and `crypto.getRandomValues`; it does not introduce an external cryptography dependency.

## JWT Module

`JWToken.mjs` provides the JSON Web Token implementation used by the Worker. It supports:

- Ed25519 key-pair generation.
- Public and private key import and export.
- JWT creation and decoding.
- EdDSA signature generation and verification.
- Issuer and audience validation.
- Validation of issued-at, expiration, and not-before claims, with configurable clock skew.
- Token expiration checks.
- Token renewal through an HTTP endpoint.

## Database

Cloudflare D1 provides persistent storage through the `DB` binding.

The service uses the following data groups:

| Table | Purpose |
|---|---|
| `analytics` | Submitted analytics JSON payloads |
| `feedback` | Visitor ratings and messages |
| `errors` | User-submitted error reports |
| `comments` | Post comments and moderation status |
| `comment_profiles` | Public alias and avatar associated with an identity |
| `post_likes` | Like totals associated with posts |

Record creation timestamps are stored by the database. Comment profile updates also update the profile timestamp.

## Project Structure

| File | Description |
|---|---|
| `BlogRecords.mjs` | Cloudflare Worker entry point, HTTP routing, record handlers, comment signature verification, moderation, and post likes |
| `CryptoHandler.mjs` | Standalone Web Crypto utility library |
| `JWToken.mjs` | JWT creation, key management, decoding, verification, and renewal |
| `wrangler.toml` | Cloudflare Worker and D1 configuration |
| `.github/workflows/deploy.yml` | GitHub Actions deployment workflow |
| `LICENSE` | MIT License |
| `README.md` | Project documentation |

## Configuration and Deployment

The Worker is configured through `wrangler.toml`.

Current configuration:

- Worker name: `blog-records`.
- Entry point: `BlogRecords.mjs`.
- Cloudflare compatibility date: `2026-11-25`.
- D1 binding: `DB`.
- D1 database: `blog-records`.

The administrative JWT public keys are provided to the Worker as environment secrets or variables using the `K_{kid}` naming convention.

The repository includes a GitHub Actions workflow at `.github/workflows/deploy.yml` for deployment.

## CORS

The Worker accepts requests only from the configured blog origin, `https://subversivo58.github.io`.

The CORS policy allows the methods `GET`, `POST`, `PATCH`, `DELETE`, and `OPTIONS`, and the request headers `Authorization` and `Content-Type`.

## Architecture

Blog Records is an independently deployed backend component in the Subversivo58 ecosystem:

- **Frontend:** the static Subversivo58 blog hosted on GitHub Pages.
- **Backend:** Cloudflare Worker running the records and comments API.
- **Persistent storage:** Cloudflare D1.
- **Administrative authentication:** JWT with EdDSA / Ed25519.
- **Federated identity verification:** comment signatures are verified against identity public keys resolved through a node in the AuthChainJS federated network, selected by the frontend.
- **Cryptographic primitives:** native Web Crypto API through `CryptoHandler.mjs`.

This separation allows the blog frontend, record storage, and identity infrastructure to evolve independently while communicating through defined HTTP interfaces.

## Related Project

- **[Subversivo58 Blog](https://github.com/subversivo58/subversivo58.github.io)** — the frontend application that submits and manages records through this Worker.

## License

MIT License

Copyright (c) 2026 Lauro Moraes [[AKA Subversivo58]](https://github.com/subversivo58)

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
