# nginx_remote_address_example agent guidelines

## Project context

Example NGINX module in C that derives the requester's address from
`X-Forwarded-For` or a custom header as `$derived_address` (see `README.md`).

- `ngx_http_address_parser_module.[ch]`: source; `config`: NGINX build hook
- `nginx.conf`: local server on port 8888; `t/`: `Test::Nginx` tests
- `script/bootstrap`: builds a pinned NGINX into `vendor/` and `build/`

## Build and checks

Install the NGINX build dependencies first (see `README.md`).

- `make bootstrap`: first-time setup (needs network); `make clean` removes it
- `make compile`: rebuild after source changes
- `make test`: runs `prove t/*.t` with `Test::Nginx` v0.30, the release that
  works with NGINX 1.18.0 (v0.31+ passes `-e`). `make bootstrap` fetches it into
  `vendor/test-nginx`; running `prove` directly does not use it. Older checkouts
  need `make clean && make bootstrap`. Install the Perl modules it needs first:
  Test::Base, Text::Diff, Test::LongString, LWP::UserAgent, HTTP::Response,
  IPC::Run, URI::Escape, List::MoreUtils (Debian packages in `README.md`)
- `make start`, `make reload`, `make stop`: control the local server

## Pitfalls

- Tests use the last built binary: run `make compile` before `make test`.
- Rerunning `make bootstrap` over an existing `vendor/` should fail at the
  echo module clone; run `make clean` first.
- The custom header lookup in `extract_custom_header` compares only the
  incoming header name's length, so a prefix of the configured name matches
  (and the match is case-sensitive). Do not treat this code as hardened.

## Maintaining agent instructions

This file is the shared repository guidance. Keep tool-specific instruction
files focused on loading or referring to these guidelines so that assistants
receive consistent instructions.

The full set of AI rules files is:

- `AGENTS.md`
- `CLAUDE.md`
- `GEMINI.md`
- `.github/copilot-instructions.md`
- `.amazonq/rules/project.md`
- `.aider.conf.yml`

Whenever asked to add or update AI rules files, cover the full set.
