# Milestone 5 Privacy Audit

## Permission and collection audit

- Monitoring defaults off.
- Navigation monitoring requires explicit settings and optional all-site access.
- Download monitoring sends no file content or full local filename.
- Page text requires the explicit summary button and user action.
- Page text is not included in offline navigation queues.
- External content provider opt-in remains separate and is disabled by default.
- Threat providers remain disabled.
- ML activation remains disabled.

## Sensitive data handling

Backend URL and browser event payloads can contain full submitted URLs. User authentication and URL assessments are persisted behind user-scoped API records. Extension settings store a user-supplied backend JWT in Chrome local storage.

Passwords and arbitrary page text are not logged by HTTP middleware. The `postApi` implementation adds Authorization headers only to backend requests and does not queue page-text content.

## Isolation

Existing backend routes use authenticated user dependencies and user-scoped SQL conditions for history and assessment records. Automated tests cover WebSocket result delivery and user data behavior.

## Outstanding privacy blockers

- Actual Chrome permission prompts were unavailable.
- Consent persistence could not be exercised interactively.
- Chrome storage was not inspected inside an actual browser.
- Simultaneous real-browser users were not exercised.
- Live external certificate/provider calls were not completed.
