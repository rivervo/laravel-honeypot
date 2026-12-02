# Changelog

All notable changes to this package are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## Unreleased

## 0.1.1 — 2026-12-02

- Fixed: `protect_against_spam` checked only the body input; it now checks the query string and the body, as PHP's `$request->all()` does, so honeypot fields sent in the URL of a `POST` are caught.

## 0.1.0 — 2026-12-02

First release.
