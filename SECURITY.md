# Security note
**Controls**
- Student pages need an office IP address, a registered device and a login.
- Phone numbers are masked on every screen; numbers and emails typed into messages are hidden.
- No export feature. Lists show at most 20; each user can open 30 student pages per 10 minutes.
- Counsellors see their own students, team leads their team, managers all.
- List and student views, changes, logins and blocked attempts are logged in a hash chain that shows edits to past entries.
- Password hashing, login lockout, 15-minute idle timeout, CSRF checks.
- The public enquiry form and provider webhook are reachable from outside but never return student data.

**Limits of this prototype**
- No HTTPS yet: traffic, including cookies, could be read on the network. Add TLS before real use.
- The database file is not encrypted; anyone with server access can read it.
- Screenshots and phone photos cannot be blocked. A device cookie can be copied by a PC administrator.
- The audit chain does not detect removal of the newest entries or a full rewrite.
- The enquiry form has no spam limit.
- DPDP Act: only a consent tick box. Notices, consent records, retention, deletion and breach reporting are not built.
