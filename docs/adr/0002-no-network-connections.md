# The app makes no network connections

Captures routinely contain live cookies, tokens and passwords, so HarScope never opens a network connection: no telemetry, no update checks, no remote content. This is why there is no equivalent of Fiddler's Composer or of "edit and resend": replaying a Session would send real credentials to a real server. "Copy as cURL" covers most of that need and leaves the decision to send with the user.
