# Contributing

Keep changes focused on the production `custom_components/vesync` integration. It overrides Home Assistant Core’s integration and delegates device platforms to Core. Preserve existing config entries, device and entity identities, and normal non-MFA login behaviour.

For a pull request:

1. Describe the problem and link relevant Home Assistant or `pyvesync` issues.
2. Add focused regression coverage for authentication, session restoration or reauthentication changes, including existing-entry identity where relevant.
3. Never commit credentials, authenticator codes, tokens, account or device identifiers, raw authentication responses or HAR files. Use sanitised fixtures.
4. Run `python scripts/validate.py` and `python -m compileall -q custom_components scripts`. Run the runtime smoke tests with the Home Assistant and pyvesync versions pinned in CI when those dependencies are available.
5. State precisely which behaviours were tested with a real account and which were only checked in tests.

The long-term upstream path is to implement MFA support in `pyvesync`, then integrate its public API into Home Assistant Core. See the upstream status in the README.
