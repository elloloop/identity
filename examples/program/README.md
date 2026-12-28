# A program and a service

`program` acts for one person at a service: it finds where to ask, says who it is, asks, trades the answer for tokens,
calls, renews, asks for more where the service needs more, and leaves. `service` keeps notes, and asks the project what
each token is worth. Both use the standard library alone.

How it works is in two pages of the documentation:

- Programs: `docs-site/src/pages/docs/auth/programs.astro`
- Writing a program or a service: `docs-site/src/pages/docs/auth/writing-a-program.astro`

## Run them

Register the service in the project, with the scopes `notes:read` and `notes:write`. Then start each in its own shell:

```sh
go run ./examples/program -mode service
go run ./examples/program -mode program
```

## Settings

| Setting | Which of the two | What it says |
| --- | --- | --- |
| `DEMO_SERVICE` | Both | The address of the service, which is its resource too. |
| `DEMO_PROGRAM_ADDRESS` | Program, if it has one | The https address of the program's own document. |
| `DEMO_ISSUER` | Service | The project's own origin. |
| `DEMO_SERVICE_ID` | Service | The id the project gave the service. |
| `DEMO_SERVICE_SECRET` | Service | The secret the project gave the service. |
| `DEMO_LISTEN` | Service | The address the computer serves the service at. |

An address is https, or http on this computer.

## Another way

The page on writing marks what these two leave out:

- A program with no browser asks by a code that the person types.
- A service may also check a token's signature with the project's keys. It still asks within ten seconds.
- A program made for many servers chooses how to ask by what the server's document lists.
- Neither acts on most errors: it shows the server's word and stops.

A real program also keeps its refresh token where the system keeps secrets. This one keeps it in memory.
