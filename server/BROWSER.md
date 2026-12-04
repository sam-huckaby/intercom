# Browser administration and LAN test messenger

Production messaging clients will be native apps. Browser passkey enrollment,
credential recovery, bearer client APIs and browser notification sockets have been
removed, together with their obsolete tests/dependency.

The administrator UI remains. HTTPS is optional on a trusted LAN; HTTP exposes
administrator passwords, cookies and message contents to interception. Browser
code served over HTTP cannot resist a LAN attacker rewriting its JavaScript.

## Opt-in test tool

Set `INTERCOM_TEST_MESSENGER=true` and the exact `INTERCOM_PUBLIC_ORIGIN`.
Open `/test-messenger`. Its gateway address is prefilled. Enter a device name and
tap **Request access**—no invitation or JSON paste. In the administrator's Devices
panel, tap **Refresh pending enrollments**, enter the six-digit code displayed on
the requesting page, and approve it. Only then tap **Connect after approval** on
the device page. Open two tabs/request approval separately to test local sends.

The browser tool stays on the same gateway origin (no cross-origin CORS exception).
To use another gateway, open that gateway's `/test-messenger` page first.
Native clients can instead enter its IP/domain directly. Optional QR invitations
and relay phone enrollment remain under the administrator's expandable invitation
section. Requests expire after ten minutes; administrators can reject them.

The test tool uses audited-library Ed25519 primitives through `@noble/curves`,
including on LAN HTTP where WebCrypto subtle/passkeys are unavailable.
It verifies signed responses and binds the provisional gateway through the
human-verified pairing code before connecting. The automatic signed nonce
commit/reveal exchange is described in [API](API.md#address-only-local-pairing-default).
Its keys live only in page memory. Closing/reloading the page requires fresh
enrollment; revoke the old entry. Received test messages are saved in localStorage
before acknowledgment. LocalStorage is not an encrypted archive.

Use **Check for messages** explicitly. There is no idle/background polling.
Failed sends retain the same ID/content for explicit retry while the page is open.

Restrictions are enforced by the server-held `lan-test` scope:
no remote directory, relay sends/reads, or messaging to/from phone peers.
Disabling the test-messenger flag invalidates its LAN session access.
Do not use this temporary tool as the finished phone client or a security audit.
