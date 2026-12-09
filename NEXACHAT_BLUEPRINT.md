# NexaChat — Complete Product Blueprint

**Project:** NexaChat  
**Type:** LAN-first private messaging application  
**Repository:** https://github.com/shra1kumar25/NexaChat  
**Primary goal:** Build a reliable, secure, easy-to-use messaging application for devices connected to the same local network.

---

# 1. Product Vision

NexaChat is a private messaging application designed to let people communicate directly over a local network.

The goal is to provide a smooth messaging experience with text messages, file sharing, voice messages, and real-time one-to-one voice and video calls.

NexaChat should prioritize:

- Privacy and security.
- Fast communication over a local network.
- Simple and attractive user interface.
- Reliable messaging and calling.
- Support for laptops, desktops, and mobile browsers.
- Persistent message and account storage.
- Easy installation and maintenance.

The application should remain LAN-first. Internet-based access can be considered as a separate future capability.

**Important product decision:** NexaChat should support one-to-one voice and video calls. Group calling is not part of the planned scope.

# 2. Current Project Environment

The project is developed in WSL using VS Code.

| Component | Current environment |
|---|---|
| Project folder | `/home/hi/lan-messenger` |
| Backend | Python |
| Python version | 3.14.4 |
| Frontend | HTML, CSS, JavaScript |
| Runtime | Node.js 22.22.1 |
| Database | SQLite |
| Server | Python ThreadingHTTPServer |
| Messaging | HTTP-based API |
| Voice/video | WebRTC |
| Voice recording | MediaRecorder |
| Mobile access | Android Chrome |
| Secure access | HTTPS |
| Version control | Git |
| Repository | GitHub |

Main project files:

- `app.py` — Python backend and HTTP server.
- `index.html` — frontend interface and browser-side JavaScript.
- `nexachat.db` — SQLite database.
- `received_files/` — received and uploaded files.
- `certs/` — HTTPS certificate files.

The HTTPS server currently uses port `8443`. Preserve the existing HTTPS setup when modifying the application.

Never commit private keys, database files containing personal data, passwords, or sensitive credentials to a public Git repository.

# 3. Existing Features and Their Status

The following is the known project status. Features should be tested against the actual backend before being described as fully implemented.

## 3.1 Accounts and authentication

- User registration.
- User login.
- Individual user accounts.
- Private messaging between users.

## 3.2 Messaging

- Private text conversations.
- Online presence.
- Typing indicators.
- Message editing.
- Message hiding and deletion.
- Message reactions.
- Message replies.

## 3.3 Media and files

- File sharing.
- File uploads and downloads.
- Voice message recording and playback.

## 3.4 Calling

- One-to-one voice calls.
- One-to-one video calls.
- WebRTC-based communication.
- HTTPS support for browser microphone and camera permissions.

Voice and video calls have previously been tested on both laptop and Android phone.

## 3.5 Features requiring further implementation or verification

- Group text conversations.
- Read receipts.
- Message forwarding.
- Delivered status.
- End-to-end encryption.
- Multi-device encryption support.
- Advanced account and device management.

These should not be considered complete until implemented and tested.

# 4. Proposed Technology Stack

## Backend

**Python**

Continue using the existing Python backend initially.

The current backend uses Python's standard library and `ThreadingHTTPServer`.

Possible future improvements:

- Better API organization.
- Input validation.
- Authentication middleware.
- Database migration support.
- Automated testing.
- Optional migration to FastAPI if the application grows.

Do not rewrite the backend unnecessarily.

## Frontend

**HTML, CSS, and vanilla JavaScript**

The frontend should provide:

- Responsive layouts.
- Chat interface.
- Conversation list.
- Message bubbles.
- User search.
- File upload interface.
- Voice recording controls.
- Voice and video calling controls.
- Account and security settings.

Keep the frontend compatible with desktop and mobile browsers.

## Database

**SQLite**

Continue using SQLite for the initial application.

It stores:

- User accounts.
- Conversations.
- Messages.
- Message metadata.
- File references.
- Authentication-related data.

Use database migrations when adding or changing tables and columns.

Never delete or recreate the existing database as a shortcut for schema changes.

## Real-time communication

**WebRTC**

Continue using WebRTC for one-to-one voice and video calling.

Potential future improvements:

- Better call connection handling.
- ICE connection recovery.
- Clear call states.
- Microphone and camera controls.
- Connection diagnostics.
- Optional STUN/TURN configuration for networks where direct connectivity is difficult.

## Secure transport

**HTTPS**

HTTPS is important for browser microphone and camera permissions and for protecting communication with the server.

Keep certificate configuration intact.

For a LAN deployment, use a certificate trusted by the devices accessing NexaChat.

# 5. Target Application Architecture

The intended architecture is:

```text
Laptop / Desktop Browser
          |
          |
Android / Mobile Browser
          |
          v
     HTTPS Connection
          |
          v
   Python Web Server
          |
    +-----+------+
    |            |
    v            v
 API Routes   Static Frontend
    |
    v
 SQLite Database
    |
    v
 File Storage

Browser <---- WebRTC ----> Browser
       One-to-one calls
```

The backend should be responsible for:

- Authentication.
- User management.
- Conversation management.
- Message storage.
- Message authorization.
- File handling.
- Message status updates.
- Call signaling.

The frontend should be responsible for:

- Displaying conversations.
- Rendering messages.
- Sending API requests.
- Handling user interactions.
- Recording voice messages.
- Managing WebRTC calling interfaces.

WebRTC carries the actual real-time audio/video media between participants when a connection is established. The backend coordinates call signaling.

# 6. Planned Feature Enhancements

## 6.1 Group Text Chats

Add group messaging without introducing group calling.

Expected capabilities:

- Create a group.
- Give the group a name.
- Select multiple existing users.
- Add and remove members.
- Display group members.
- Send and receive group messages.
- Show group conversation history.
- Identify the sender of every message.
- Support replies and reactions.
- Support group message notifications.
- Allow appropriate group administration.

Suggested database concepts:

**conversations**

- id
- type
- name
- created_by
- created_at

**conversation_members**

- id
- conversation_id
- user_id
- role
- joined_at
- left_at

A group conversation should have a type that distinguishes it from a private conversation.

Authorization must be checked on the server. A user must not be able to read or send messages to a group they do not belong to.

## 6.2 Message Delivery and Read Receipts

Add clear message status indicators.

Suggested states:

- Sending.
- Sent.
- Delivered.
- Read.
- Failed.

Definitions:

**Sent:** The server has accepted and stored the message.

**Delivered:** The receiving user's client has acknowledged receiving the message.

**Read:** The receiving user has opened or viewed the conversation according to the application's read-receipt rules.

Suggested data model:

**message_receipts**

- id
- message_id
- user_id
- delivered_at
- read_at

For group chats, receipts should be tracked separately for each recipient.

Privacy settings should allow users to control read receipts where appropriate.

Do not treat a successful HTTP request as proof that a recipient has read a message.

## 6.3 Message Forwarding

Add the ability to forward a message to another conversation.

Expected workflow:

1. User selects a message.
2. User chooses Forward.
3. User selects a destination conversation.
4. The backend validates the user's permissions.
5. A new message is created in the destination conversation.
6. The message can show that it was forwarded.

Suggested metadata:

- forwarded_from_message_id
- forwarded_by
- forwarded_at

Forwarding should create a new message rather than moving the original message.

Respect deleted messages, privacy restrictions, and attachment permissions.

## 6.4 Search

Introduce message and conversation search.

Potential capabilities:

- Search users.
- Search conversations.
- Search message text.
- Filter by sender.
- Filter by date.
- Find shared files.

Search must only return information the requesting user is authorized to access.

## 6.5 Notifications

Improve notifications for:

- Incoming messages.
- New group messages.
- Incoming calls.
- Missed calls.
- File sharing events.

Notifications should avoid exposing sensitive message content when privacy settings require it.

## 6.6 Improved User Experience

Potential UI improvements:

- Better mobile layout.
- Clear online/offline indicators.
- Message timestamps.
- Unread message indicators.
- Improved conversation navigation.
- Image and document previews.
- Better upload progress.
- Call connection status.
- Clear error messages.
- Dark and light themes.
- Accessible controls and keyboard navigation.

# 7. End-to-End Encryption (E2EE)

End-to-end encryption is a major future security goal.

The objective is to ensure that message contents are encrypted on the sender's device and decrypted only on authorized recipient devices.

The server should not need access to plaintext message content.

## 7.1 Encryption requirements

- Use established cryptographic protocols and audited libraries.
- Generate keys securely on client devices.
- Verify recipient identity and public keys.
- Encrypt messages before sending them to the server.
- Decrypt messages on authorized recipient devices.
- Support key rotation.
- Plan for multiple devices per account.
- Protect attachments using encryption.
- Define how encrypted backups work.
- Handle lost devices and key recovery carefully.

## 7.2 Important security rules

Never:

- Invent a custom encryption algorithm.
- Store private encryption keys in plaintext.
- Hardcode encryption keys in frontend source code.
- Assume HTTPS alone provides end-to-end encryption.
- Silently fall back to plaintext messaging when encryption fails.

E2EE must be designed before implementation because it affects message storage, device registration, backups, attachments, group messaging, and account recovery.

For group encryption, use a suitable established group messaging protocol rather than inventing one.

# 8. Security Improvements

Security should be considered throughout development.

## Authentication

- Hash passwords using an established password-hashing algorithm.
- Use secure session tokens.
- Expire sessions appropriately.
- Provide logout functionality.
- Protect account endpoints.

## Authorization

- Verify the authenticated user on every protected endpoint.
- Verify conversation membership before returning messages.
- Verify file ownership and access rights.
- Prevent users from modifying another user's messages or account.

## Web security

- Validate all incoming data.
- Escape user-generated content.
- Prevent cross-site scripting (XSS).
- Protect state-changing requests against CSRF.
- Configure suitable security headers.
- Apply rate limits to sensitive endpoints.
- Avoid exposing internal errors or secrets.

## File security

- Validate file size.
- Validate file types.
- Generate safe server-side filenames.
- Prevent directory traversal.
- Restrict file access to authorized users.
- Avoid executing uploaded files.
- Apply storage limits where appropriate.

## Database security

- Use parameterized SQL queries.
- Keep database backups.
- Apply schema changes safely.
- Protect database files from unauthorized access.

# 9. One-to-One Voice and Video Calling

Keep the existing one-to-one calling experience.

Do not add group calls.

Expected improvements:

- Incoming call screen.
- Outgoing call screen.
- Accept and reject controls.
- End-call control.
- Microphone mute/unmute.
- Camera on/off.
- Clear connection status.
- Handle rejected and missed calls.
- Handle disconnected connections.
- Clean up media tracks after calls.
- Prevent duplicate call sessions.
- Handle browser permission errors.

Call signaling should validate that both users are authorized to communicate.

WebRTC connection setup may use STUN and, where needed, TURN infrastructure.

# 10. Suggested API Organization

The following is a proposed API design, not a claim that every endpoint already exists.

## Authentication

```text
POST /api/register
POST /api/login
POST /api/logout
GET  /api/me
```

## Users

```text
GET /api/users
GET /api/users/search
GET /api/users/{id}
```

## Conversations

```text
GET  /api/conversations
POST /api/conversations
GET  /api/conversations/{id}
POST /api/conversations/{id}/members
DELETE /api/conversations/{id}/members/{user_id}
```

## Messages

```text
GET    /api/conversations/{id}/messages
POST   /api/conversations/{id}/messages
PATCH  /api/messages/{id}
DELETE /api/messages/{id}
POST   /api/messages/{id}/reactions
POST   /api/messages/{id}/forward
POST   /api/messages/{id}/read
```

## Files

```text
POST /api/files/upload
GET  /api/files/{id}
```

## Calls

```text
POST /api/calls/start
POST /api/calls/accept
POST /api/calls/reject
POST /api/calls/end
POST /api/calls/signal
```

API routes should use consistent request formats, response formats, authentication, authorization, and error handling.

The actual route names should be reconciled with the existing application before implementation.

# 11. Database Design Direction

Potential tables for the future application:

| Table | Purpose |
|---|---|
| users | Account information |
| sessions | Login sessions |
| conversations | Private and group conversations |
| conversation_members | Conversation membership |
| messages | Message records |
| message_receipts | Delivery and read status |
| message_reactions | Message reactions |
| files | File metadata |
| user_devices | Registered user devices |
| device_prekeys | Public key material for E2EE |

This is a target design, not an instruction to recreate the existing database.

Before adding tables or columns:

1. Inspect the current SQLite schema.
2. Identify existing tables and relationships.
3. Plan a migration.
4. Back up the database.
5. Apply the migration.
6. Test existing features.
7. Verify that old messages and accounts still work.

# 12. Testing Strategy

Every major change should be tested before being considered complete.

## Authentication tests

- Register a new account.
- Log in.
- Log out.
- Reject incorrect credentials.
- Verify session expiration.

## Messaging tests

- Send a private message.
- Receive a private message.
- Edit a message.
- Delete or hide a message.
- Reply to a message.
- React to a message.
- Verify message history after restarting the server.

## Group chat tests

- Create a group.
- Add members.
- Remove members.
- Send group messages.
- Confirm non-members cannot access the group.

## File tests

- Upload a permitted file.
- Download an authorized file.
- Reject unauthorized file access.
- Reject invalid or oversized uploads.

## Calling tests

- Make a one-to-one voice call.
- Make a one-to-one video call.
- Accept and reject calls.
- Mute and unmute the microphone.
- Enable and disable the camera.
- End calls.
- Test on laptop and Android Chrome.

## Security tests

- Attempt unauthorized API access.
- Test malformed input.
- Test XSS protection.
- Test file access restrictions.
- Test session handling.

## Regression tests

After every backend or frontend change, confirm that existing features still work.

A change should not be considered complete just because the code runs or passes a syntax check.

# 13. Development Roadmap

## Phase 1 — Preserve and document the existing application

- Keep the working application intact.
- Document existing functionality.
- Inspect the current database schema.
- Document API routes.
- Add safe backup and restore procedures.
- Keep Git history clean.

## Phase 2 — Improve reliability

- Improve error handling.
- Improve session management.
- Improve authorization.
- Improve file validation.
- Improve mobile usability.
- Add automated tests.

## Phase 3 — Group text messaging

- Add group conversation support.
- Add group membership.
- Add group administration.
- Add group message history.
- Test permissions.

## Phase 4 — Message status and forwarding

- Add delivered status.
- Add read receipts.
- Add forwarding.
- Add privacy controls.

## Phase 5 — Search and notifications

- Add user search.
- Add message search.
- Add unread indicators.
- Improve notifications.

## Phase 6 — Security architecture

- Review authentication.
- Review authorization.
- Review session security.
- Design E2EE.
- Plan key management.
- Test the encryption architecture before deployment.

## Phase 7 — Release preparation

- Test laptop and mobile clients.
- Test backup and recovery.
- Document installation.
- Document certificate setup.
- Document troubleshooting.
- Tag a stable release.

# 14. Expected Final Product

The intended NexaChat application should provide:

- Secure user registration and login.
- Private conversations.
- Group text conversations.
- Message editing and deletion.
- Replies and reactions.
- Message forwarding.
- Delivery and read receipts.
- File sharing.
- Voice messages.
- One-to-one voice calls.
- One-to-one video calls.
- Search.
- Notifications.
- Responsive desktop and mobile interface.
- Reliable database persistence.
- Strong security controls.
- A planned and properly implemented E2EE system.

Group voice and video calling are explicitly excluded.

# 15. Glossary

| Term | Meaning |
|---|---|
| LAN | Local Area Network; devices connected to the same local network. |
| API | Application Programming Interface; a way for frontend and backend components to communicate. |
| HTTPS | Encrypted HTTP communication. |
| SQLite | A lightweight relational database stored in a file. |
| Backend | Server-side application logic. |
| Frontend | The user-facing browser interface. |
| WebRTC | Technology for real-time audio and video communication. |
| SDP | Session Description Protocol; describes media connection parameters. |
| ICE | Interactive Connectivity Establishment; helps WebRTC find a network path. |
| STUN | Helps discover network connectivity information. |
| TURN | Relays media when a direct WebRTC connection cannot be established. |
| E2EE | End-to-end encryption; only authorized endpoints can decrypt message contents. |
| XSS | Cross-site scripting; injection of malicious browser-side code. |
| CSRF | Cross-site request forgery; tricks a browser into making an unwanted request. |
| CSP | Content Security Policy; helps restrict browser resource execution. |
| Migration | A controlled change to the database structure. |
| WebSocket | A persistent connection useful for real-time application updates. |
| Authentication | Verifying who a user is. |
| Authorization | Checking what an authenticated user is allowed to do. |
| Idempotency | Ensuring repeated requests do not accidentally duplicate an operation. |

# 16. Project Development Rules

All future development should follow these rules:

1. Preserve existing working features.
2. Do not replace the whole backend without a clear reason.
3. Avoid unnecessary changes to `app.py`.
4. Make frontend changes carefully in `index.html`.
5. Back up important files before risky modifications.
6. Never delete or recreate the production database to solve a migration problem.
7. Test changes on both laptop and mobile.
8. Keep HTTPS working.
9. Never expose private keys or passwords.
10. Do not commit certificates, private keys, personal databases, or sensitive backups.
11. Use Git commits to track meaningful changes.
12. Verify the result before declaring a feature complete.
13. Keep voice and video calling one-to-one only.
14. Do not implement group calling.

# 17. Immediate Next Steps

1. Verify that this complete blueprint is saved in `NEXACHAT_BLUEPRINT.md`.
2. Review the file to ensure the content is complete.
3. Save the document to Git.
4. Inspect the existing database schema before planning migrations.
5. Document the existing API routes.
6. Create a prioritized implementation plan.
7. Implement and test enhancements one at a time.

---

**NexaChat's guiding principle:**

Build a private, reliable, secure, LAN-first messaging application while preserving the features that already work. Improve the product incrementally, test every change, and introduce advanced security features such as end-to-end encryption through a carefully designed architecture.
