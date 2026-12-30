# NexaChat – LAN-Based Messaging Application

NexaChat is a secure, LAN-based messaging application that allows users connected to the same local network to communicate through private and group conversations. It supports real-time messaging features, file sharing, voice messages, and voice/video calls.

## Features

### Authentication and User Management
- User registration and login
- Secure password hashing using Argon2
- Session-based authentication
- User profiles

### Messaging
- Private and group chats
- Message history
- Reply to messages
- Edit and delete messages
- Forward and hide messages
- Emoji reactions
- Read receipts
- Message search

### Communication
- Voice messages
- WebRTC voice calls
- WebRTC video calls
- Online/offline presence
- Typing indicators
- Last seen status

### File Sharing and Security
- File uploads and downloads
- Nexa Shield file security scanning
- File signature validation using magic bytes
- SHA-256 file hashing
- Dangerous and double-extension detection
- 100 MB upload size limit

### Additional Features
- HTTPS communication
- Centralized application logging
- Rotating log files
- Dark mode
- Backend support for disappearing messages

## Technology Stack

| Component | Technologies |
|---|---|
| Backend | Python, ThreadingHTTPServer |
| Frontend | HTML, CSS, JavaScript |
| Database | SQLite |
| Communication | REST APIs, WebRTC |
| Authentication | Argon2, Session Cookies |
| Security | HTTPS, SHA-256, File Signature Validation |
| Testing | Pytest |
| Version Control | Git, GitHub |

## Project Structure

```text
lan-messenger/
│
├── app.py
├── index.html
├── nexachat.db
├── tests/
│   ├── test_exception_handling.py
│   ├── test_file_scanner.py
│   ├── test_fraud_detection.py
│   └── test_spam_detection.py
│
├── logs/
├── venv/
└── README.md
```

*The structure above shows the main project components; actual files may vary.*

## Installation and Setup

### 1. Clone the Repository

```bash
git clone https://github.com/shra1kumar25/NexaChat.git
```

### 2. Navigate to the Project

```bash
cd NexaChat
```

### 3. Create a Virtual Environment

```bash
python -m venv venv
```

### 4. Activate the Virtual Environment

```bash
source venv/bin/activate
```

### 5. Install Dependencies

```bash
pip install -r requirements.txt
```

### 6. Start the Application

```bash
python app.py
```

### 7. Open NexaChat

Open the following address in your browser:

```text
https://localhost:8444
```

To access NexaChat from another device on the same network, use the host computer's accessible local IP address:

```text
https://YOUR_LOCAL_IP:8444
```

HTTPS certificate configuration and firewall access may be required.

## Exception Handling and Testing

Implemented exception handling for:

- Invalid JSON and UTF-8 data
- Missing files and permission errors
- Invalid session cookies
- Password verification failures
- SQLite database errors
- Type errors and key errors
- File upload failures
- Application shutdown

### Run Tests

```bash
pytest -q
```

**Latest recorded test result:** 38 tests passed.

## Future Enhancements

- Pin and star messages
- Block and unblock users
- Complete disappearing-message functionality
- Additional security and performance improvements

## Repository

GitHub: https://github.com/shra1kumar25/NexaChat

## Author

Developed as a practical Python-based LAN messaging application to explore backend development, database management, authentication, application security, real-time communication, and automated testing.
