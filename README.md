# ECDAT — Enterprise Cryptographic Discovery & Assessment Tool

Live dashboard: **https://20251414005-ui.github.io/ECDAT/**

A tool that scans a codebase (source, compiled binaries, and container images) for
outdated cryptography, scores each finding's real urgency using Mosca's theorem, maps
how far each weak algorithm's risk spreads through the codebase, and suggests concrete
code fixes.

Built for Smart India Hackathon 2026, Problem Statement **SIH26164**.

## Running locally

```bash
npm install
npm run dev
```

## Deployment

Pushes to `main` auto-deploy to GitHub Pages via the workflow in
`.github/workflows/deploy.yml`. No manual build/upload step needed.
