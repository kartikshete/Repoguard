# RepoGuard

RepoGuard is an AI-assisted code review and security analysis platform. It connects to GitHub, scans public repositories with Semgrep, stores scan history, and can ask Gemini for guidance on scanner findings.

## Current features

- GitHub OAuth sign-in and public repository listing.
- Scans the verified default-branch commit of an owned public repository.
- Runs local Semgrep security rules in a restricted Docker container.
- Stores findings and paginated scan history in MongoDB.
- Optionally requests Gemini explanations and remediation guidance for up to 25 findings per scan.
- Preserves Semgrep results when Gemini is unconfigured or unavailable.

## Requirements

- Node.js 22.13 or newer and npm.
- Docker Engine available to the server process.
- A MongoDB connection string, such as a MongoDB Atlas URI.
- A GitHub OAuth app for user sign-in.
- A Gemini API key for optional AI review.

## Configure the server

Install the frontend and server dependencies from the repository root:

```bash
npm install
cd server
npm install
cd ..
```

Copy the server environment template and edit `server/.env`:

```bash
cp server/.env.example server/.env
```

Set these values in `server/.env`:

| Variable | Purpose |
| --- | --- |
| `MONGODB_URI` | MongoDB connection string. |
| `JWT_SECRET` | Random secret used to sign session tokens. |
| `GITHUB_CLIENT_ID` | GitHub OAuth app client ID. |
| `GITHUB_CLIENT_SECRET` | GitHub OAuth app client secret. |
| `GITHUB_CALLBACK_URL` | OAuth callback URL registered with GitHub; defaults to `http://localhost:5000/api/auth/github/callback`. |
| `CLIENT_ORIGIN` | Frontend origin; defaults to `http://localhost:5173`. |
| `GEMINI_API_KEY` | Optional Gemini key. Keep it in the server environment only. |
| `GEMINI_MODEL` | Optional Gemini model override. |

The repository ignores local `.env` files. Never commit real keys, OAuth secrets, database credentials, or JWT secrets.

## Run locally

Start the API in one terminal:

```bash
cd server
npm run dev
```

Start the Vite frontend in a second terminal from the repository root:

```bash
npm run dev
```

Open `http://localhost:5173`. Vite proxies `/api` requests to `http://localhost:5000`. Set `REPOGUARD_API_PROXY_TARGET` if the API uses another local address.

The first scan requires Docker to have access to the configured Semgrep image. The scanner does not fall back to fabricated findings if Docker or Semgrep is unavailable.

## Test and build

Run frontend tests and build from the repository root:

```bash
npm test -- --runInBand
npm run build
```

Run server tests from `server/`:

```bash
npm test -- --runInBand
```

## Scan and AI data handling

- RepoGuard scans public repositories and records the commit SHA used for each scan.
- Semgrep receives a bounded repository snapshot in a read-only container with network access disabled.
- Gemini review is optional. RepoGuard sends finding metadata (tool, rule ID, severity, title, and scanner message), not repository source, file paths, or line numbers.
- Gemini output is schema-validated before it is stored. Treat generated explanations and remediation as suggestions that require developer review.
- A scan records whether Gemini review completed, was not configured, or failed. Semgrep results remain available if Gemini review fails.

## Current scope

The current scanning pipeline uses the configured local Semgrep rules. ESLint, npm audit, pull request automation, and deployment workflows are not yet part of the active scan pipeline.
