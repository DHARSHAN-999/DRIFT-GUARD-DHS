# DriftGuard local testing checklist

- [ ] `GET http://localhost:5000/api/health` returns `success: true`.
- [ ] Register the first user; confirm role is `admin`.
- [ ] Log out/in; verify invalid credentials are rejected.
- [ ] Add a public domain you own or have permission to assess.
- [ ] Attempt localhost/private IP target; verify it is rejected.
- [ ] Run a scan; verify TLS metadata, HTTP status, score and findings are stored.
- [ ] Refresh the page; verify database persistence.
- [ ] Search the asset list.
- [ ] Open scan history and verify prior scan rows.
- [ ] Open alerts; resolve an alert and verify status changes.
- [ ] Delete a test asset and verify its dependent scan history is removed.
- [ ] Test on mobile-width browser viewport.
- [ ] Stop and restart backend; verify existing data remains.
