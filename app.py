import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import time
import uuid
import ssl

from webauthn.helpers import base64url_to_bytes
from webauthn import (
    generate_registration_options,
    verify_registration_response,
    generate_authentication_options,
    verify_authentication_response,
)
from webauthn.helpers import (
    options_to_json,
    parse_registration_credential_json,
    parse_authentication_credential_json,
)
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)
from webauthn.helpers import bytes_to_base64url

from logging_config import app_logger, auth_logger, message_logger
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from email import policy
from email.parser import BytesParser
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from http.cookies import SimpleCookie, CookieError
from urllib.parse import urlparse, parse_qs, unquote
from io import BytesIO

from security.security_engine import SecurityEngine
from PIL import Image, UnidentifiedImageError

security_engine = SecurityEngine()

HOST = "0.0.0.0"
PORT = 8080
WEBAUTHN_RP_ID = "localhost"
WEBAUTHN_RP_NAME = "NexaChat"
WEBAUTHN_ORIGIN = "https://localhost:8444"

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "nexachat.db")
UPLOAD_DIR = os.path.join(BASE_DIR, "received_files")
PROFILE_PHOTO_DIR = os.path.join(BASE_DIR, "profile_photos")
MAX_PROFILE_PHOTO_SIZE = 5 * 1024 * 1024

os.makedirs(PROFILE_PHOTO_DIR, exist_ok=True)
HTML_PATH = os.path.join(BASE_DIR, "index.html")

MAX_FILE_SIZE = 100 * 1024 * 1024
SESSION_SECONDS = 60 * 60 * 24 * 30
CALL_RING_SECONDS = 45
CALL_HISTORY_SECONDS = 120
MAX_SIGNAL_SIZE = 64 * 1024

ALLOWED_REACTIONS = {"👍", "❤️", "😂", "😮", "😢", "🙏"}
ALLOWED_SIGNAL_TYPES = {"offer", "answer", "candidate"}

os.makedirs(UPLOAD_DIR, exist_ok=True)


def get_connection():
    try:
        connection = sqlite3.connect(DB_PATH)
        connection.row_factory = sqlite3.Row
        return connection
    except sqlite3.OperationalError:
        app_logger.exception("Database connection failed")
        raise


def password_hash(password, salt):
    return hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        bytes.fromhex(salt),
        310000
    ).hex()
argon2_hasher = PasswordHasher()


def argon2_password_hash(password):
    return argon2_hasher.hash(password)


def verify_argon2_password(password, hashed_password):
    try:
        return argon2_hasher.verify(hashed_password, password)
    except VerifyMismatchError:
        return False

def hash_token(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def scan_message_with_shield(message):
    """Scan chat messages and embedded URLs using Nexa Shield."""

    message_result = security_engine.scan_message(message)

    urls = re.findall(
        r'https?://[^\s<>"\']+',
        message,
        re.IGNORECASE
    )

    url_results = []

    for url in urls:
        url = url.rstrip(".,!?;:)")
        if url:
            url_results.append(security_engine.scan_url(url))

    blocked = (
        message_result.get("risk_level") == "HIGH"
        or any(
            result.get("risk_level") == "HIGH"
            for result in url_results
        )
    )

    return {
        "blocked": blocked,
        "message_scan": message_result,
        "url_scans": url_results
    }


def initialize_database():
    connection = get_connection()
    cursor = connection.cursor()

    tables = {
        row["name"] for row in cursor.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        ).fetchall()
    }

    if "messages" in tables:
        columns = {
            row["name"] for row in cursor.execute(
                "PRAGMA table_info(messages)"
            ).fetchall()
        }

        if "conversation_id" not in columns:
            cursor.execute(
                "ALTER TABLE messages RENAME TO legacy_messages"
            )

    tables = {
        row["name"] for row in cursor.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        ).fetchall()
    }

    if "hidden_messages" in tables:
        columns = {
            row["name"] for row in cursor.execute(
                "PRAGMA table_info(hidden_messages)"
            ).fetchall()
        }

        if "user_id" not in columns:
            cursor.execute(
                "ALTER TABLE hidden_messages RENAME TO legacy_hidden_messages"
            )

    tables = {
        row["name"] for row in cursor.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        ).fetchall()
    }

    if "message_reactions" in tables:
        columns = {
            row["name"] for row in cursor.execute(
                "PRAGMA table_info(message_reactions)"
            ).fetchall()
        }

        if "user_id" not in columns:
            cursor.execute(
                "ALTER TABLE message_reactions RENAME TO legacy_message_reactions"
       );

    cursor.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            salt TEXT NOT NULL,
            created_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS sessions (
            token_hash TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL,
            expires_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS passkeys (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            credential_id TEXT UNIQUE NOT NULL,
            public_key BLOB NOT NULL,
            sign_count INTEGER NOT NULL DEFAULT 0,
            created_at INTEGER NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id)
        );
                CREATE TABLE IF NOT EXISTS webauthn_challenges (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            challenge TEXT NOT NULL,
            purpose TEXT NOT NULL,
            expires_at INTEGER NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id)
        );
            CREATE TABLE IF NOT EXISTS user_profiles (
            user_id INTEGER PRIMARY KEY,
            email TEXT UNIQUE,
            first_name TEXT,
            last_name TEXT,
            FOREIGN KEY (user_id) REFERENCES users(id)
        );

        CREATE TABLE IF NOT EXISTS security_questions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            question TEXT UNIQUE NOT NULL,
            is_active INTEGER NOT NULL DEFAULT 1
        );

        CREATE TABLE IF NOT EXISTS user_security_answers (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            question_id INTEGER NOT NULL,
            hashed_answer TEXT NOT NULL,
            UNIQUE(user_id, question_id),
            FOREIGN KEY (user_id) REFERENCES users(id),
            FOREIGN KEY (question_id) REFERENCES security_questions(id)
        );

        CREATE TABLE IF NOT EXISTS conversations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS conversation_members (
            conversation_id INTEGER NOT NULL,
            user_id INTEGER NOT NULL,
            UNIQUE(conversation_id, user_id)
        );

        CREATE TABLE IF NOT EXISTS conversation_settings (
            conversation_id INTEGER PRIMARY KEY,
            disappearing_seconds INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS hidden_conversations (
            conversation_id INTEGER NOT NULL,
            user_id INTEGER NOT NULL,
            UNIQUE(conversation_id, user_id)
        );

        CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            conversation_id INTEGER NOT NULL,
            sender_id INTEGER NOT NULL,
            message TEXT NOT NULL,
            file_id TEXT,
            time TEXT NOT NULL,
            edited INTEGER DEFAULT 0,
            reply_to INTEGER
        );

        CREATE TABLE IF NOT EXISTS hidden_messages (
            message_id INTEGER NOT NULL,
            user_id INTEGER NOT NULL,
            UNIQUE(message_id, user_id)
        );
        
        CREATE TABLE IF NOT EXISTS pinned_messages (
            message_id INTEGER PRIMARY KEY,
            conversation_id INTEGER NOT NULL,
            pinned_by INTEGER NOT NULL,
            pinned_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS starred_messages (
            message_id INTEGER NOT NULL,
            user_id INTEGER NOT NULL,
            starred_at INTEGER NOT NULL,
            PRIMARY KEY (message_id, user_id)
        );
        
        CREATE TABLE IF NOT EXISTS message_reactions (
            message_id INTEGER NOT NULL,
            user_id INTEGER NOT NULL,
            emoji TEXT NOT NULL,
            UNIQUE(message_id, user_id, emoji)
        );

        CREATE TABLE IF NOT EXISTS user_presence (
            user_id INTEGER PRIMARY KEY,
            last_seen INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS typing_status (
            conversation_id INTEGER NOT NULL,
            user_id INTEGER NOT NULL,
            updated_at INTEGER NOT NULL,
            PRIMARY KEY (conversation_id, user_id)
        );

        CREATE TABLE IF NOT EXISTS voice_calls (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            conversation_id INTEGER NOT NULL,
            caller_id INTEGER NOT NULL,
            receiver_id INTEGER NOT NULL,
            status TEXT NOT NULL DEFAULT 'ringing',
            created_at INTEGER NOT NULL,
            updated_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS voice_signals (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            call_id INTEGER NOT NULL,
            sender_id INTEGER NOT NULL,
            receiver_id INTEGER NOT NULL,
            signal TEXT NOT NULL,
            created_at INTEGER NOT NULL
        );

                 CREATE TABLE IF NOT EXISTS group_calls (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            conversation_id INTEGER NOT NULL,
            initiator_id INTEGER NOT NULL,
            media_type TEXT NOT NULL DEFAULT 'video',
            status TEXT NOT NULL DEFAULT 'active',
            created_at INTEGER NOT NULL,
            updated_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS group_call_participants (
            call_id INTEGER NOT NULL,
            user_id INTEGER NOT NULL,
            status TEXT NOT NULL DEFAULT 'invited',
            joined_at INTEGER,
            updated_at INTEGER NOT NULL,
            PRIMARY KEY (call_id, user_id)
        );

        CREATE TABLE IF NOT EXISTS group_call_signals (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            call_id INTEGER NOT NULL,
            sender_id INTEGER NOT NULL,
            receiver_id INTEGER NOT NULL,
            signal TEXT NOT NULL,
            created_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS message_reads (
            message_id INTEGER NOT NULL,
            user_id INTEGER NOT NULL,
            read_at INTEGER NOT NULL,
            UNIQUE(message_id, user_id)
        );

        CREATE INDEX IF NOT EXISTS idx_messages_conversation
        ON messages(conversation_id, id);

        CREATE INDEX IF NOT EXISTS idx_sessions_user
        ON sessions(user_id);

        CREATE INDEX IF NOT EXISTS idx_typing_conversation
        ON typing_status(conversation_id);

        CREATE INDEX IF NOT EXISTS idx_voice_calls_receiver
        ON voice_calls(receiver_id, status);

        CREATE INDEX IF NOT EXISTS idx_voice_calls_caller
        ON voice_calls(caller_id, status);

        CREATE INDEX IF NOT EXISTS idx_voice_signals_receiver
        ON voice_signals(receiver_id, id);

        CREATE INDEX IF NOT EXISTS idx_group_calls_conversation
        ON group_calls(conversation_id, status);

        CREATE INDEX IF NOT EXISTS idx_group_call_participants_user
        ON group_call_participants(user_id, status);

        CREATE INDEX IF NOT EXISTS idx_group_call_signals_receiver
        ON group_call_signals(receiver_id, id);

        CREATE INDEX IF NOT EXISTS idx_message_reads_message
        ON message_reads(message_id);

        CREATE INDEX IF NOT EXISTS idx_conversation_members_user
        ON conversation_members(user_id);
    """)
    # Add group-chat information without changing old conversations.
    conversation_columns = {
        row["name"] for row in cursor.execute(
            "PRAGMA table_info(conversations)"
        ).fetchall()
    }

    if "name" not in conversation_columns:
        cursor.execute(
            "ALTER TABLE conversations ADD COLUMN name TEXT"
        )

    if "is_group" not in conversation_columns:
        cursor.execute("""
            ALTER TABLE conversations
            ADD COLUMN is_group INTEGER NOT NULL DEFAULT 0
        """)

    # Add forwarding reference without changing old messages.
    message_columns = {
        row["name"] for row in cursor.execute(
            "PRAGMA table_info(messages)"
        ).fetchall()
    }

    if "forwarded_from_id" not in message_columns:
        cursor.execute("""
            ALTER TABLE messages
            ADD COLUMN forwarded_from_id INTEGER
        """)
    if "security_json" not in message_columns:
        cursor.execute("""
            ALTER TABLE messages
            ADD COLUMN security_json TEXT
        """)

    if "expires_at" not in message_columns:
        cursor.execute("""
            ALTER TABLE messages
            ADD COLUMN expires_at INTEGER
        """)

    voice_call_columns = {
        row["name"] for row in cursor.execute(
            "PRAGMA table_info(voice_calls)"
        ).fetchall()
    }

    if "media_type" not in voice_call_columns:
        cursor.execute("""
            ALTER TABLE voice_calls
            ADD COLUMN media_type TEXT NOT NULL DEFAULT 'audio'
        """)

    security_questions = [
        "What was the name of your first school?",
        "What city were you born in?",
        "What was your childhood nickname?",
        "What is the name of your first pet?",
        "What was your favourite childhood subject?",
        "What was the first concert you attended?",
        "What is the name of your childhood best friend?",
        "What was your favourite childhood game?"
    ]

    for question in security_questions:
        cursor.execute(
            "INSERT OR IGNORE INTO security_questions (question) VALUES (?)",
            (question,)
        )

    # Add profile photo support to existing profiles.
    profile_columns = {
        row["name"] for row in cursor.execute(
            "PRAGMA table_info(user_profiles)"
        ).fetchall()
    }

    if "profile_photo" not in profile_columns:
        cursor.execute("""
            ALTER TABLE user_profiles
            ADD COLUMN profile_photo TEXT
        """)

    connection.commit()
    connection.close()

class ChatHandler(BaseHTTPRequestHandler):

    def send_json(self, data, status=200, extra_headers=None):
        body = json.dumps(data).encode("utf-8")

        self.send_response(status)
        self.send_header(
            "Content-Type",
            "application/json; charset=utf-8"
        )
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")

        if extra_headers:
            for name, value in extra_headers.items():
                self.send_header(name, value)

        self.end_headers()
        self.wfile.write(body)

    def read_json(self):
        length = int(self.headers.get("Content-Length", "0"))

        if length > 2 * 1024 * 1024:
            raise ValueError("Request too large")

        raw = self.rfile.read(length)
        return json.loads(raw.decode("utf-8") or "{}")

    def current_user(self):
        cookie = SimpleCookie()

        try:
            cookie.load(self.headers.get("Cookie", ""))
            token = cookie["nexa_session"].value
        except (CookieError, KeyError):
            return None

        connection = get_connection()

        row = connection.execute("""
            SELECT users.id, users.username
            FROM sessions
            JOIN users ON users.id = sessions.user_id
            WHERE sessions.token_hash = ?
            AND sessions.expires_at > ?
        """, (hash_token(token), int(time.time()))).fetchone()

        connection.close()
        return dict(row) if row else None

    def is_member(self, conversation_id, user_id):
        connection = get_connection()

        row = connection.execute("""
            SELECT 1 FROM conversation_members
            WHERE conversation_id = ? AND user_id = ?
        """, (conversation_id, user_id)).fetchone()

        connection.close()
        return bool(row)

    def serve_page(self):
        try:
            with open(HTML_PATH, "rb") as file:
                content = file.read()

            self.send_response(200)
            self.send_header(
                "Content-Type",
                "text/html; charset=utf-8"
            )
            self.send_header("Content-Length", str(len(content)))
            self.end_headers()
            self.wfile.write(content)

        except FileNotFoundError:
            self.send_error(404, "index.html not found")
        except PermissionError:
            self.send_error(403, "Permission denied")

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/":
            self.serve_page()
            return

        if path == "/api/me":
            self.send_json({"user": self.current_user()})
            return

        user = self.current_user()

        if not user:
            self.send_json({
                "success": False,
                "error": "Please log in"
            }, 401)
            return

        if path.startswith("/api/profile-photo/"):
            try:
                photo_user_id = int(path.rsplit("/", 1)[-1])
            except ValueError:
                self.send_json({"error": "Invalid user"}, 400)
                return

            connection = get_connection()
            row = connection.execute("""
                SELECT profile_photo
                FROM user_profiles
                WHERE user_id = ?
            """, (photo_user_id,)).fetchone()
            connection.close()

            if not row or not row["profile_photo"]:
                self.send_json({"error": "Photo not found"}, 404)
                return

            photo_name = os.path.basename(row["profile_photo"])
            photo_path = os.path.join(PROFILE_PHOTO_DIR, photo_name)

            if not os.path.isfile(photo_path):
                self.send_json({"error": "Photo not found"}, 404)
                return

            with open(photo_path, "rb") as photo:
                photo_data = photo.read()

            self.send_response(200)
            self.send_header("Content-Type", "image/jpeg")
            self.send_header("Content-Length", str(len(photo_data)))
            self.send_header("Cache-Control", "private, no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(photo_data)
            return

        if path == "/api/calls/poll":
            self.poll_calls(user, parsed)
            return

        if path == "/api/group-calls/poll":
            self.poll_group_calls(user, parsed)
            return

        if path == "/api/users":
            term = parse_qs(parsed.query).get("q", [""])[0]
            term = term.strip().lower()

            connection = get_connection()

            rows = connection.execute("""
                SELECT id, username FROM users
                WHERE username LIKE ? AND id != ?
                ORDER BY username LIMIT 30
            """, ("%" + term + "%", user["id"])).fetchall()

            connection.close()

            self.send_json({
                "users": [dict(row) for row in rows]
            })
            return

        if path == "/api/conversations":
            connection = get_connection()

            rows = connection.execute("""
                SELECT
                    cv.id,
                    cv.name,
                    cv.is_group,
                    (
                        SELECT message FROM messages
                        WHERE conversation_id = cv.id
                        ORDER BY id DESC LIMIT 1
                    ) AS last_message,
                    (
                        SELECT time FROM messages
                        WHERE conversation_id = cv.id
                        ORDER BY id DESC LIMIT 1
                    ) AS last_time
                FROM conversations cv
                JOIN conversation_members mine
                    ON mine.conversation_id = cv.id
                    AND mine.user_id = ?
                WHERE NOT EXISTS (
                SELECT 1
                FROM hidden_conversations hc
                WHERE hc.conversation_id = cv.id
                AND hc.user_id = ?
                )
                ORDER BY COALESCE(last_time, '') DESC, cv.id DESC
                """, (user["id"], user["id"])).fetchall()
            conversations = []

            for row in rows:
                item = dict(row)
                security_json = item.pop("security_json", None)
                item["security"] = json.loads(security_json) if security_json else None

                members = connection.execute("""
                    SELECT
                        u.id,
                        u.username,
                        up.first_name,
                        up.last_name,
                        up.profile_photo
                    FROM conversation_members cm
                    JOIN users u ON u.id = cm.user_id
                    LEFT JOIN user_profiles up ON up.user_id = u.id
                    WHERE cm.conversation_id = ?
                    ORDER BY u.username
                """, (item["id"],)).fetchall()

                item["members"] = [dict(member) for member in members]
                item["member_count"] = len(members)

                others = [
                    member for member in item["members"]
                    if member["id"] != user["id"]
                ]

                item["other_id"] = (
                    others[0]["id"] if len(others) == 1 else None
                )
                item["other_username"] = (
                    others[0]["username"] if len(others) == 1 else None
                )

                if not item["name"] and not item["is_group"]:
                    item["name"] = (
                        others[0]["username"] if others else "Chat"
                    )

                conversations.append(item)

            connection.close()

            self.send_json({"conversations": conversations})
            return

        if path == "/api/presence":
            params = parse_qs(parsed.query)

            try:
                conversation_id = int(
                    params.get("conversation_id", ["0"])[0]
                )
            except ValueError:
                self.send_json({"error": "Invalid conversation"}, 400)
                return

            if not self.is_member(conversation_id, user["id"]):
                self.send_json({
                    "error": "Conversation not found"
                }, 404)
                return

            connection = get_connection()
            now = int(time.time())

            rows = connection.execute("""
                SELECT
                    u.id,
                    u.username,
                    COALESCE(p.last_seen, 0) AS last_seen,
                    CASE
                        WHEN p.last_seen >= ? THEN 1
                        ELSE 0
                    END AS online,
                    CASE
                        WHEN t.updated_at >= ? THEN 1
                        ELSE 0
                    END AS typing
                FROM conversation_members cm
                JOIN users u ON u.id = cm.user_id
                LEFT JOIN user_presence p ON p.user_id = u.id
                LEFT JOIN typing_status t
                    ON t.user_id = u.id
                    AND t.conversation_id = cm.conversation_id
                WHERE cm.conversation_id = ?
                AND u.id != ?
            """, (
                now - 15,
                now - 4,
                conversation_id,
                user["id"]
            )).fetchall()

            connection.close()

            self.send_json({
                "users": [dict(row) for row in rows]
            })
            return
            

        if path == "/api/conversations/disappearing":
            params = parse_qs(parsed.query)

            try:
                conversation_id = int(
                    params.get("conversation_id", ["0"])[0]
                )
            except ValueError:
                self.send_json({"error": "Invalid conversation"}, 400)
                return

            if not self.is_member(conversation_id, user["id"]):
                self.send_json({"error": "Conversation not found"}, 404)
                return

            connection = get_connection()
            setting = connection.execute("""
                SELECT disappearing_seconds
                FROM conversation_settings
                WHERE conversation_id = ?
            """, (conversation_id,)).fetchone()
            connection.close()

            seconds = setting["disappearing_seconds"] if setting else 0
            self.send_json({"seconds": seconds})
            return
        if path == "/api/messages/search":
            params = parse_qs(parsed.query)

            try:
                conversation_id = int(
                    params.get("conversation_id", ["0"])[0]
                )
            except ValueError:
                self.send_json({"error": "Invalid conversation"}, 400)
                return

            query = params.get("q", [""])[0].strip()

            if not query or len(query) > 200:
                self.send_json({"error": "Invalid search query"}, 400)
                return

            if not self.is_member(conversation_id, user["id"]):
                self.send_json({"error": "Conversation not found"}, 404)
                return

            connection = get_connection()

            rows = connection.execute("""
                SELECT m.id, m.sender_id,
                       u.username AS sender,
                       m.message, m.time, m.edited
                FROM messages m
                JOIN users u ON u.id = m.sender_id
                WHERE m.conversation_id = ?
                AND m.message LIKE ?
                AND (m.expires_at IS NULL OR m.expires_at > ?)
                AND NOT EXISTS (
                    SELECT 1 FROM hidden_messages h
                    WHERE h.message_id = m.id
                    AND h.user_id = ?
                )
                ORDER BY m.id DESC
                LIMIT 100
            """, (
                conversation_id,
                "%" + query + "%",
                int(time.time()),
                user["id"]
            )).fetchall()

            connection.close()

            self.send_json({
                "results": [dict(row) for row in rows]
            })
            return
        
        if path == "/api/messages":
            params = parse_qs(parsed.query)

            try:
                conversation_id = int(
                    params.get("conversation_id", ["0"])[0]
                )
                after = int(params.get("after", ["0"])[0])
            except ValueError:
                self.send_json({"error": "Invalid conversation"}, 400)
                return

            if not self.is_member(conversation_id, user["id"]):
                self.send_json({
                    "error": "Conversation not found"
                }, 404)
                return

            connection = get_connection()

            now = int(time.time())

            connection.execute("""
                DELETE FROM message_reads
                WHERE message_id IN (
                    SELECT id FROM messages
                    WHERE conversation_id = ?
                    AND expires_at IS NOT NULL
                    AND expires_at <= ?
                )
            """, (conversation_id, now))

            connection.execute("""
                DELETE FROM message_reactions
                WHERE message_id IN (
                    SELECT id FROM messages
                    WHERE conversation_id = ?
                    AND expires_at IS NOT NULL
                    AND expires_at <= ?
                )
            """, (conversation_id, now))

            connection.execute("""
                DELETE FROM hidden_messages
                WHERE message_id IN (
                    SELECT id FROM messages
                    WHERE conversation_id = ?
                    AND expires_at IS NOT NULL
                    AND expires_at <= ?
                )
            """, (conversation_id, now))

            connection.execute("""
                DELETE FROM messages
                WHERE conversation_id = ?
                AND expires_at IS NOT NULL
                AND expires_at <= ?
            """, (conversation_id, now))

            connection.commit()

            rows = connection.execute("""
                SELECT
                    m.id,
                    m.sender_id,
                    u.username AS sender,
                    up.profile_photo AS sender_photo,
                    m.message,
                    m.file_id,
                    m.security_json,
                    m.time,
                    m.edited,
                    m.reply_to,
                    m.forwarded_from_id,
                    EXISTS (
                    SELECT 1 FROM pinned_messages pm
                    WHERE pm.message_id = m.id
                    ) AS is_pinned,
                    EXISTS (
                    SELECT 1 FROM starred_messages sm
                    WHERE sm.message_id = m.id
                    AND sm.user_id = ?
                    ) AS is_starred,
                    r.message AS reply_message,
                    ru.username AS reply_sender,
                    r.file_id AS reply_file_id
                FROM messages m
                JOIN users u ON u.id = m.sender_id
                LEFT JOIN user_profiles up ON up.user_id = u.id
                LEFT JOIN messages r ON r.id = m.reply_to
                LEFT JOIN users ru ON ru.id = r.sender_id
                WHERE m.conversation_id = ?
                AND m.id > ?
                AND NOT EXISTS (
                    SELECT 1 FROM hidden_messages h
                    WHERE h.message_id = m.id
                    AND h.user_id = ?
                )
                ORDER BY m.id ASC
            """, (
                user["id"],
                conversation_id,
                after,
                user["id"]
            )).fetchall()

            result = []

            for row in rows:
                item = dict(row)

                read_rows = connection.execute("""
                    SELECT u.id, u.username, mr.read_at
                    FROM message_reads mr
                    JOIN users u ON u.id = mr.user_id
                    WHERE mr.message_id = ?
                    ORDER BY mr.read_at
                """, (item["id"],)).fetchall()

                item["read_by"] = [
                    dict(read_row) for read_row in read_rows
                ]

                reactions = connection.execute("""
                    SELECT
                        emoji,
                        COUNT(*) AS count,
                        SUM(
                            CASE WHEN user_id = ? THEN 1 ELSE 0 END
                        ) AS reacted
                    FROM message_reactions
                    WHERE message_id = ?
                    GROUP BY emoji
                """, (user["id"], item["id"])).fetchall()

                item["reactions"] = [
                    {
                        "emoji": reaction["emoji"],
                        "count": reaction["count"],
                        "reacted": bool(reaction["reacted"])
                    }
                    for reaction in reactions
                ]

                result.append(item)

            connection.close()
            self.send_json({"messages": result})
            return

        if (
            path.startswith("/api/audio/")
            or path.startswith("/api/download/")
        ):
            file_id = unquote(path.rsplit("/", 1)[-1])

            if not re.fullmatch(r"[a-f0-9-]{36}", file_id):
                self.send_error(400, "Invalid file ID")
                return

            connection = get_connection()

            row = connection.execute("""
                SELECT conversation_id FROM messages
                WHERE file_id = ? LIMIT 1
            """, (file_id,)).fetchone()

            connection.close()

            if not row or not self.is_member(
                row["conversation_id"], user["id"]
            ):
                self.send_error(404, "File not found")
                return

            file_path = os.path.join(UPLOAD_DIR, file_id)

            if not os.path.isfile(file_path):
                self.send_error(404, "File not found")
                return

            inline = path.startswith("/api/audio/")
            size = os.path.getsize(file_path)

            self.send_response(200)
            self.send_header(
                "Content-Type",
                "audio/webm" if inline else "application/octet-stream"
            )
            self.send_header(
                "Content-Disposition",
                ("inline" if inline else "attachment")
                + f'; filename="{file_id}"'
            )
            self.send_header("Content-Length", str(size))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()

            with open(file_path, "rb") as file:
                while True:
                    chunk = file.read(65536)
                    if not chunk:
                        break
                    self.wfile.write(chunk)
            return

        self.send_error(404, "Not found")

    def do_POST(self):
        path = urlparse(self.path).path

        if path == "/api/register":
            self.register()
            return

        if path == "/api/login":
            self.login()
            return

        if path == "/api/passkey/login/begin":
            self.passkey_login_begin()
            return

        if path == "/api/passkey/login/finish":
            self.passkey_login_finish()
            return

        if path == "/api/logout":
            self.logout()
            return

        user = self.current_user()

        if not user:
            self.send_json({
                "success": False,
                "error": "Please log in"
            }, 401)
            return
        
        if path == "/api/passkey/register/begin":
            self.passkey_register_begin(user)
            return

        if path == "/api/passkey/register/finish":
            self.passkey_register_finish(user)
            return

        if path == "/api/presence":
            connection = get_connection()

            connection.execute("""
                INSERT INTO user_presence (user_id, last_seen)
                VALUES (?, ?)
                ON CONFLICT(user_id)
                DO UPDATE SET last_seen = excluded.last_seen
            """, (user["id"], int(time.time())))

            connection.commit()
            connection.close()

            self.send_json({"success": True})
            return

        if path == "/api/upload":
            self.upload(user)
            return
        
        if path == "/api/profile/photo":
            self.upload_profile_photo(user)
            return

        try:
            data = self.read_json()
        except ValueError:
            self.send_json({"error": "Invalid request"}, 400)
            return

        if path == "/api/profile":
            first_name = str(data.get("first_name", "")).strip()
            last_name = str(data.get("last_name", "")).strip()

            if len(first_name) > 50 or len(last_name) > 50:
                self.send_json({"error": "Names must be 50 characters or less"}, 400)
                return

            connection = get_connection()
            connection.execute("""
                INSERT INTO user_profiles (user_id, first_name, last_name)
                VALUES (?, ?, ?)
                ON CONFLICT(user_id)
                DO UPDATE SET
                    first_name = excluded.first_name,
                    last_name = excluded.last_name
            """, (user["id"], first_name, last_name))

            connection.commit()
            connection.close()

            self.send_json({"success": True})
            return
        
        if path == "/api/conversations/hide":
            try:
                conversation_id = int(data.get("conversation_id"))
            except (TypeError, ValueError):
                self.send_json({"error": "Invalid conversation"}, 400)
                return

            if not self.is_member(conversation_id, user["id"]):
                self.send_json({"error": "Conversation not found"}, 404)
                return

            connection = get_connection()

            connection.execute("""
                INSERT OR IGNORE INTO hidden_conversations
                (conversation_id, user_id)
                VALUES (?, ?)
            """, (conversation_id, user["id"]))

            connection.execute("""
                DELETE FROM typing_status
                WHERE conversation_id = ? AND user_id = ?
            """, (conversation_id, user["id"]))

            connection.commit()
            connection.close()

            self.send_json({"success": True})
            return

        if path == "/api/conversations/disappearing":
            try:
                conversation_id = int(data.get("conversation_id"))
                seconds = int(data.get("seconds"))
            except (TypeError, ValueError):
                self.send_json({"error": "Invalid settings"}, 400)
                return

            if seconds not in (0, 30, 60, 3600, 86400):
                self.send_json({"error": "Invalid expiry duration"}, 400)
                return

            if not self.is_member(conversation_id, user["id"]):
                self.send_json({"error": "Conversation not found"}, 404)
                return

            connection = get_connection()

            connection.execute("""
                INSERT INTO conversation_settings
                (conversation_id, disappearing_seconds)
                VALUES (?, ?)
                ON CONFLICT(conversation_id)
                DO UPDATE SET
                    disappearing_seconds = excluded.disappearing_seconds
            """, (conversation_id, seconds))

            connection.commit()
            connection.close()

            self.send_json({"success": True, "seconds": seconds})
            return

        if path == "/api/calls/start":
            self.start_call(user, data)
            return

        if path == "/api/calls/respond":
            self.respond_call(user, data)
            return

        if path == "/api/calls/signal":
            self.send_call_signal(user, data)
            return

        if path == "/api/group-calls/start":
            self.start_group_call(user, data)
            return

        if path == "/api/group-calls/respond":
            self.respond_group_call(user, data)
            return

        if path == "/api/group-calls/signal":
            self.send_group_call_signal(user, data)
            return
        
        if path == "/api/typing":
            try:
                conversation_id = int(data.get("conversation_id"))
            except (TypeError, ValueError):
                self.send_json({
                    "error": "Invalid conversation"
                }, 400)
                return

            if not self.is_member(conversation_id, user["id"]):
                self.send_json({
                    "error": "Conversation not found"
                }, 404)
                return

            connection = get_connection()

            if data.get("typing"):
                connection.execute("""
                    INSERT INTO typing_status
                    (conversation_id, user_id, updated_at)
                    VALUES (?, ?, ?)
                    ON CONFLICT(conversation_id, user_id)
                    DO UPDATE SET updated_at = excluded.updated_at
                """, (
                    conversation_id,
                    user["id"],
                    int(time.time())
                ))
            else:
                connection.execute("""
                    DELETE FROM typing_status
                    WHERE conversation_id = ? AND user_id = ?
                """, (conversation_id, user["id"]))

            connection.commit()
            connection.close()

            self.send_json({"success": True})
            return

        if path == "/api/conversations":
            self.create_conversation(user, data)
            return

        if path == "/api/messages":
            self.create_message(user, data)
            return

        if path == "/api/messages/read":
            self.mark_messages_read(user, data)
            return

        if path == "/api/messages/forward":
            self.forward_message(user, data)
            return

        if path in (
            "/api/messages/edit",
            "/api/messages/delete-everyone",
            "/api/messages/hide",
            "/api/messages/react",
            "/api/messages/pin",
            "/api/messages/unpin",
            "/api/messages/star",
            "/api/messages/unstar"
        ):
            self.message_action(user, path, data)
            return

        self.send_error(404, "Not found")

    def register(self):
        try:
            data = self.read_json()
        except ValueError:
            self.send_json({"error": "Invalid request"}, 400)
            return

        username = str(data.get("username", "")).strip().lower()
        password = str(data.get("password", ""))

        if not re.fullmatch(r"[a-z0-9_]{3,24}", username):
            self.send_json({
                "error": "Username must be 3–24 characters using letters, numbers or underscores"
            }, 400)
            return

        if len(password) < 8 or len(password) > 200:
            self.send_json({
                "error": "Password must be at least 8 characters"
            }, 400)
            return

        salt = secrets.token_bytes(16).hex()

        connection = get_connection()

        try:
            cursor = connection.execute("""
                INSERT INTO users
                (username, password_hash, salt, created_at)
                VALUES (?, ?, ?, ?)
            """, (
                username,
                argon2_password_hash(password),
                salt,
                int(time.time())
            ))

            user_id = cursor.lastrowid
            connection.commit()

        except sqlite3.IntegrityError:
            connection.close()
            self.send_json({
                "error": "That username is already taken"
            }, 409)
            return

        connection.close()

    
    def passkey_register_begin(self, user):
        connection = get_connection()

        try:
            connection.execute("""
                DELETE FROM webauthn_challenges
                WHERE expires_at <= ?
            """, (int(time.time()),))

            options = generate_registration_options(
                rp_id=WEBAUTHN_RP_ID,
                rp_name=WEBAUTHN_RP_NAME,
                user_id=str(user["id"]).encode("utf-8"),
                user_name=user["username"],
                user_display_name=user["username"],
                authenticator_selection=AuthenticatorSelectionCriteria(
                    resident_key=ResidentKeyRequirement.REQUIRED,
                    user_verification=UserVerificationRequirement.PREFERRED
                )
            )

            challenge = bytes_to_base64url(options.challenge)

            connection.execute("""
                DELETE FROM webauthn_challenges
                WHERE user_id = ? AND purpose = ?
            """, (user["id"], "registration"))

            connection.execute("""
                INSERT INTO webauthn_challenges
                (user_id, challenge, purpose, expires_at)
                VALUES (?, ?, ?, ?)
            """, (
                user["id"],
                challenge,
                "registration",
                int(time.time()) + 300
            ))

            connection.commit()

            self.send_json({
                "success": True,
                "options": json.loads(options_to_json(options))
            })

        finally:
            connection.close()

    def passkey_register_finish(self, user):
        try:
            data = self.read_json()
            credential_data = data.get("credential")

            if not isinstance(credential_data, dict):
                self.send_json({"error": "Invalid credential"}, 400)
                return

            connection = get_connection()

            try:
                challenge_row = connection.execute("""
                    SELECT id, challenge
                    FROM webauthn_challenges
                    WHERE user_id = ?
                    AND purpose = ?
                    AND expires_at > ?
                    ORDER BY id DESC
                    LIMIT 1
                """, (
                    user["id"],
                    "registration",
                    int(time.time())
                )).fetchone()

                if not challenge_row:
                    self.send_json({
                        "error": "Registration challenge expired"
                    }, 400)
                    return

                connection.execute(
                    "DELETE FROM webauthn_challenges WHERE id = ?",
                    (challenge_row["id"],)
                )
                connection.commit()

                credential = parse_registration_credential_json(
                    credential_data
                )

                verification = verify_registration_response(
                    credential=credential,
                    expected_challenge=base64url_to_bytes(
                        challenge_row["challenge"]
                    ),
                    expected_rp_id=WEBAUTHN_RP_ID,
                    expected_origin=WEBAUTHN_ORIGIN
                )

                credential_id = bytes_to_base64url(
                    verification.credential_id
                )

                connection.execute("""
                    INSERT INTO passkeys
                    (user_id, credential_id, public_key,
                     sign_count, created_at)
                    VALUES (?, ?, ?, ?, ?)
                """, (
                    user["id"],
                    credential_id,
                    verification.credential_public_key,
                    verification.sign_count,
                    int(time.time())
                ))

                connection.commit()

                self.send_json({
                    "success": True,
                    "message": "Passkey registered successfully"
                })

            finally:
                connection.close()

        except sqlite3.IntegrityError:
            self.send_json({
                "error": "This passkey is already registered"
            }, 409)

        except Exception:
            self.send_json({
                "error": "Passkey registration verification failed"
            }, 400)


    
        self.create_session(user_id, username)

    def passkey_login_begin(self):
        connection = get_connection()

        try:
            now = int(time.time())

            connection.execute("""
                DELETE FROM webauthn_challenges
                WHERE expires_at <= ?
            """, (now,))

            options = generate_authentication_options(
                rp_id=WEBAUTHN_RP_ID,
                user_verification=UserVerificationRequirement.PREFERRED
            )

            challenge = bytes_to_base64url(options.challenge)

            cursor = connection.execute("""
                INSERT INTO webauthn_challenges
                (user_id, challenge, purpose, expires_at)
                VALUES (NULL, ?, ?, ?)
            """, (
                challenge,
                "login",
                now + 300
            ))

            connection.commit()

            self.send_json({
                "success": True,
                "challenge_id": cursor.lastrowid,
                "options": json.loads(options_to_json(options))
            })

        finally:
            connection.close()

    def passkey_login_finish(self):
        try:
            data = self.read_json()
            credential_data = data.get("credential")
            challenge_id = data.get("challenge_id")

            if (
                not isinstance(credential_data, dict)
                or not isinstance(challenge_id, int)
                or isinstance(challenge_id, bool)
            ):
                self.send_json({"error": "Invalid request"}, 400)
                return

            credential = parse_authentication_credential_json(
                credential_data
            )

            credential_id = bytes_to_base64url(credential.raw_id)

            connection = get_connection()

            try:
                challenge_row = connection.execute("""
                    SELECT id, challenge
                    FROM webauthn_challenges
                    WHERE id = ?
                    AND purpose = ?
                    AND user_id IS NULL
                    AND expires_at > ?
                """, (
                    challenge_id,
                    "login",
                    int(time.time())
                )).fetchone()

                if not challenge_row:
                    self.send_json({
                        "error": "Login challenge expired or invalid"
                    }, 400)
                    return

                connection.execute("""
                    DELETE FROM webauthn_challenges
                    WHERE id = ?
                """, (challenge_id,))
                connection.commit()

                passkey = connection.execute("""
                    SELECT
                        passkeys.user_id,
                        passkeys.public_key,
                        passkeys.sign_count,
                        users.username
                    FROM passkeys
                    JOIN users ON users.id = passkeys.user_id
                    WHERE passkeys.credential_id = ?
                """, (credential_id,)).fetchone()

                if not passkey:
                    self.send_json({
                        "error": "Passkey not recognized"
                    }, 401)
                    return

                verification = verify_authentication_response(
                    credential=credential,
                    expected_challenge=base64url_to_bytes(
                        challenge_row["challenge"]
                    ),
                    expected_rp_id=WEBAUTHN_RP_ID,
                    expected_origin=WEBAUTHN_ORIGIN,
                    credential_public_key=passkey["public_key"],
                    credential_current_sign_count=passkey["sign_count"]
                )

                connection.execute("""
                    UPDATE passkeys
                    SET sign_count = ?
                    WHERE credential_id = ?
                """, (
                    verification.new_sign_count,
                    credential_id
                ))

                connection.commit()

                user_id = passkey["user_id"]
                username = passkey["username"]

            finally:
                connection.close()

            self.create_session(user_id, username)

        except Exception:
            self.send_json({
                "error": "Passkey authentication failed"
            }, 401)

    def login(self):
        try:
            data = self.read_json()
        except ValueError:
            self.send_json({"error": "Invalid request"}, 400)
            return

        username = str(data.get("username", "")).strip().lower()
        password = str(data.get("password", ""))

        connection = get_connection()

        row = connection.execute("""
            SELECT * FROM users WHERE username = ?
        """, (username,)).fetchone()

        connection.close()

        if not row:
            self.send_json({
                "error": "Incorrect username or password"
            }, 401)
            return

        stored_hash = row["password_hash"]

        if stored_hash.startswith("$argon2"):
            password_valid = verify_argon2_password(
                password, stored_hash
            )
        else:
            password_valid = hmac.compare_digest(
                password_hash(password, row["salt"]),
                stored_hash
            )

            if password_valid:
                new_hash = argon2_password_hash(password)

                connection = get_connection()
                connection.execute(
                    "UPDATE users SET password_hash = ? WHERE id = ?",
                    (new_hash, row["id"])
                )
                connection.commit()
                connection.close()

        if not password_valid:
            self.send_json({
                "error": "Incorrect username or password"
            }, 401)
            return

        self.create_session(row["id"], row["username"])

    def create_session(self, user_id, username):
        token = secrets.token_urlsafe(32)
        expires = int(time.time()) + SESSION_SECONDS

        connection = get_connection()

        connection.execute("""
            INSERT INTO sessions(token_hash, user_id, expires_at)
            VALUES (?, ?, ?)
        """, (hash_token(token), user_id, expires))

        connection.commit()
        connection.close()

        self.send_json({
            "success": True,
            "user": {
                "id": user_id,
                "username": username
            }
        }, extra_headers={
            "Set-Cookie": (
                f"nexa_session={token}; HttpOnly; "
                f"SameSite=Strict; Path=/; Max-Age={SESSION_SECONDS}"
            )
        })

    def logout(self):
        cookie = SimpleCookie()

        try:
            cookie.load(self.headers.get("Cookie", ""))
            token = cookie["nexa_session"].value
        except (CookieError, KeyError):
            token = ""

        if token:
            connection = get_connection()

            session = connection.execute("""
                SELECT user_id FROM sessions
                WHERE token_hash = ?
            """, (hash_token(token),)).fetchone()

            connection.execute(
                "DELETE FROM sessions WHERE token_hash = ?",
                (hash_token(token),)
            )

            if session:
                connection.execute(
                    "DELETE FROM user_presence WHERE user_id = ?",
                    (session["user_id"],)
                )

                connection.execute(
                    "DELETE FROM typing_status WHERE user_id = ?",
                    (session["user_id"],)
                )

            connection.commit()
            connection.close()

        self.send_json({"success": True}, extra_headers={
            "Set-Cookie": (
                "nexa_session=; HttpOnly; SameSite=Strict; "
                "Path=/; Max-Age=0"
            )
        })

    def poll_calls(self, user, parsed):
        try:
            after = int(parse_qs(parsed.query).get("after", ["0"])[0])
            after = max(0, after)
        except (TypeError, ValueError):
            self.send_json({"error": "Invalid signal cursor"}, 400)
            return

        now = int(time.time())
        connection = get_connection()

        connection.execute("""
            UPDATE voice_calls
            SET status = 'missed', updated_at = ?
            WHERE status = 'ringing' AND created_at < ?
        """, (now, now - CALL_RING_SECONDS))

        calls = connection.execute("""
            SELECT id, conversation_id, caller_id, receiver_id,
            status, created_at, updated_at, media_type
            FROM voice_calls
            WHERE (caller_id = ? OR receiver_id = ?)
            AND (
                status IN ('ringing', 'accepted')
                OR updated_at >= ?
            )
            ORDER BY id DESC
            LIMIT 30
        """, (
            user["id"], user["id"],
            now - CALL_HISTORY_SECONDS
        )).fetchall()

        signals = connection.execute("""
            SELECT id, call_id, sender_id, signal
            FROM voice_signals
            WHERE receiver_id = ? AND id > ?
            ORDER BY id ASC
            LIMIT 100
        """, (user["id"], after)).fetchall()

        connection.commit()
        connection.close()

        signal_list = []

        for row in signals:
            item = dict(row)

            try:
                item["signal"] = json.loads(item["signal"])
            except (ValueError, TypeError):
                continue

            signal_list.append(item)

        self.send_json({
            "success": True,
            "calls": [dict(row) for row in calls],
            "signals": signal_list,
            "next_signal_id": (
                signal_list[-1]["id"] if signal_list else after
            )
        })

    def poll_group_calls(self, user, parsed):
        try:
            after = int(parse_qs(parsed.query).get("after", ["0"])[0])
            after = max(0, after)
        except (TypeError, ValueError):
            self.send_json({"error": "Invalid signal cursor"}, 400)
            return

        now = int(time.time())
        connection = get_connection()

        calls = connection.execute("""
            SELECT gc.*
            FROM group_calls gc
            JOIN group_call_participants gp
                ON gp.call_id = gc.id
            WHERE gp.user_id = ?
            AND (
                gc.status = 'active'
                OR gc.updated_at >= ?
            )
            ORDER BY gc.id DESC
            LIMIT 30
        """, (
            user["id"],
            now - CALL_HISTORY_SECONDS
        )).fetchall()

        call_list = []

        for call in calls:
            participants = connection.execute("""
                SELECT user_id, status, joined_at
                FROM group_call_participants
                WHERE call_id = ?
            """, (call["id"],)).fetchall()

            item = dict(call)
            item["participants"] = [
                dict(participant) for participant in participants
            ]
            call_list.append(item)

        signals = connection.execute("""
            SELECT id, call_id, sender_id, signal
            FROM group_call_signals
            WHERE receiver_id = ? AND id > ?
            ORDER BY id ASC
            LIMIT 100
        """, (user["id"], after)).fetchall()

        connection.close()

        signal_list = []

        for row in signals:
            item = dict(row)

            try:
                item["signal"] = json.loads(item["signal"])
            except (ValueError, TypeError):
                continue

            signal_list.append(item)

        self.send_json({
            "success": True,
            "calls": call_list,
            "signals": signal_list,
            "next_signal_id": (
                signal_list[-1]["id"] if signal_list else after
            )
        })

    def start_call(self, user, data):
        try:
            conversation_id = int(data.get("conversation_id"))
        except (TypeError, ValueError):
            self.send_json({"error": "Invalid conversation"}, 400)
            return

        media_type = data.get("media_type", "audio")

        if media_type not in ("audio", "video"):
            self.send_json({"error": "Invalid call type"}, 400)
            return

        connection = get_connection()

        members = connection.execute("""
            SELECT user_id FROM conversation_members
            WHERE conversation_id = ?
        """, (conversation_id,)).fetchall()

        member_ids = [row["user_id"] for row in members]

        # Keep calls strictly one-to-one. Group calls are not supported.
        if len(member_ids) != 2 or user["id"] not in member_ids:
            connection.close()
            self.send_json({"error": "Conversation not found"}, 404)
            return

        receiver_id = next(
            member_id for member_id in member_ids
            if member_id != user["id"]
        )

        now = int(time.time())

        connection.execute("""
            UPDATE voice_calls
            SET status = 'missed', updated_at = ?
            WHERE status = 'ringing' AND created_at < ?
        """, (now, now - CALL_RING_SECONDS))

        existing = connection.execute("""
            SELECT id FROM voice_calls
            WHERE conversation_id = ?
            AND status IN ('ringing', 'accepted')
            LIMIT 1
        """, (conversation_id,)).fetchone()

        if existing:
            connection.close()
            self.send_json({
                "error": "A call is already in progress",
                "call_id": existing["id"]
            }, 409)
            return

        cursor = connection.execute("""
            INSERT INTO voice_calls
            (conversation_id, caller_id, receiver_id, status,
            created_at, updated_at, media_type)
            VALUES (?, ?, ?, 'ringing', ?, ?, ?)
        """, (
            conversation_id, user["id"], receiver_id,
            now, now, media_type
        ))

        call_id = cursor.lastrowid
        connection.commit()
        connection.close()

        self.send_json({
            "success": True,
            "call_id": call_id,
            "status": "ringing",
            "receiver_id": receiver_id,
            "media_type": media_type
        })

    def respond_call(self, user, data):
        try:
            call_id = int(data.get("call_id"))
        except (TypeError, ValueError):
            self.send_json({"error": "Invalid call"}, 400)
            return

        action = str(data.get("action", "")).lower()

        if action not in ("accept", "reject", "end"):
            self.send_json({"error": "Invalid call action"}, 400)
            return

        connection = get_connection()

        call = connection.execute("""
            SELECT * FROM voice_calls WHERE id = ?
        """, (call_id,)).fetchone()

        if not call or user["id"] not in (
            call["caller_id"], call["receiver_id"]
        ):
            connection.close()
            self.send_json({"error": "Call not found"}, 404)
            return

        if action in ("accept", "reject"):
            if user["id"] != call["receiver_id"]:
                connection.close()
                self.send_json({
                    "error": "Only the receiver can answer this call"
                }, 403)
                return

            if call["status"] != "ringing":
                connection.close()
                self.send_json({
                    "error": "This call is no longer ringing"
                }, 409)
                return

            new_status = (
                "accepted" if action == "accept" else "rejected"
            )
        else:
            if call["status"] not in ("ringing", "accepted"):
                connection.close()
                self.send_json({
                    "error": "This call has already ended"
                }, 409)
                return

            new_status = "ended"

        connection.execute("""
            UPDATE voice_calls
            SET status = ?, updated_at = ?
            WHERE id = ?
        """, (new_status, int(time.time()), call_id))

        connection.commit()
        connection.close()

        self.send_json({
            "success": True,
            "call_id": call_id,
            "status": new_status
        })

    def send_call_signal(self, user, data):
        try:
            call_id = int(data.get("call_id"))
        except (TypeError, ValueError):
            self.send_json({"error": "Invalid call"}, 400)
            return

        signal = data.get("signal")

        if not isinstance(signal, dict):
            self.send_json({"error": "Invalid signal"}, 400)
            return

        signal_type = signal.get("type")

        if signal_type not in ALLOWED_SIGNAL_TYPES:
            self.send_json({"error": "Unsupported signal type"}, 400)
            return

        try:
            signal_json = json.dumps(signal, separators=(",", ":"))
        except (TypeError, ValueError):
            self.send_json({"error": "Invalid signal data"}, 400)
            return

        if len(signal_json.encode("utf-8")) > MAX_SIGNAL_SIZE:
            self.send_json({"error": "Signal is too large"}, 413)
            return

        connection = get_connection()

        call = connection.execute("""
            SELECT caller_id, receiver_id, status
            FROM voice_calls WHERE id = ?
        """, (call_id,)).fetchone()

        if not call or user["id"] not in (
            call["caller_id"], call["receiver_id"]
        ):
            connection.close()
            self.send_json({"error": "Call not found"}, 404)
            return

        if call["status"] != "accepted":
            connection.close()
            self.send_json({
                "error": "Call has not been accepted"
            }, 409)
            return

        receiver_id = (
            call["receiver_id"]
            if user["id"] == call["caller_id"]
            else call["caller_id"]
        )

        connection.execute("""
            INSERT INTO voice_signals
            (call_id, sender_id, receiver_id, signal, created_at)
            VALUES (?, ?, ?, ?, ?)
        """, (
            call_id, user["id"], receiver_id,
            signal_json, int(time.time())
        ))

        connection.commit()
        connection.close()

        self.send_json({"success": True})

    def send_group_call_signal(self, user, data):
        try:
            call_id = int(data.get("call_id"))
            receiver_id = int(data.get("receiver_id"))
        except (TypeError, ValueError):
            self.send_json({"error": "Invalid call or receiver"}, 400)
            return

        signal = data.get("signal")

        if not isinstance(signal, dict):
            self.send_json({"error": "Invalid signal"}, 400)
            return

        if signal.get("type") not in ALLOWED_SIGNAL_TYPES:
            self.send_json({"error": "Unsupported signal type"}, 400)
            return

        try:
            signal_json = json.dumps(signal, separators=(",", ":"))
        except (TypeError, ValueError):
            self.send_json({"error": "Invalid signal data"}, 400)
            return

        if len(signal_json.encode("utf-8")) > MAX_SIGNAL_SIZE:
            self.send_json({"error": "Signal is too large"}, 413)
            return

        connection = get_connection()

        call = connection.execute("""
            SELECT status FROM group_calls WHERE id = ?
        """, (call_id,)).fetchone()

        if not call or call["status"] != "active":
            connection.close()
            self.send_json({"error": "Group call is not active"}, 404)
            return

        participants = connection.execute("""
            SELECT user_id
            FROM group_call_participants
            WHERE call_id = ?
            AND user_id IN (?, ?)
            AND status = 'joined'
        """, (call_id, user["id"], receiver_id)).fetchall()

        participant_ids = {row["user_id"] for row in participants}

        if user["id"] not in participant_ids or receiver_id not in participant_ids:
            connection.close()
            self.send_json({
                "error": "Both users must be active call participants"
            }, 403)
            return

        if receiver_id == user["id"]:
            connection.close()
            self.send_json({"error": "Invalid receiver"}, 400)
            return

        connection.execute("""
            INSERT INTO group_call_signals (
                call_id, sender_id, receiver_id, signal, created_at
            )
            VALUES (?, ?, ?, ?, ?)
        """, (
            call_id, user["id"], receiver_id,
            signal_json, int(time.time())
        ))

        connection.commit()
        connection.close()

        self.send_json({"success": True})

    def start_group_call(self, user, data):
        try:
            conversation_id = int(data.get("conversation_id"))
        except (TypeError, ValueError):
            self.send_json({"error": "Invalid conversation"}, 400)
            return

        connection = get_connection()

        conversation = connection.execute("""
            SELECT id, is_group
            FROM conversations
            WHERE id = ?
        """, (conversation_id,)).fetchone()

        if not conversation or not conversation["is_group"]:
            connection.close()
            self.send_json({"error": "Group not found"}, 404)
            return

        members = connection.execute("""
            SELECT user_id
            FROM conversation_members
            WHERE conversation_id = ?
        """, (conversation_id,)).fetchall()

        member_ids = [row["user_id"] for row in members]

        if user["id"] not in member_ids:
            connection.close()
            self.send_json({"error": "Not a group member"}, 403)
            return

        existing = connection.execute("""
            SELECT id FROM group_calls
            WHERE conversation_id = ?
            AND status = 'active'
            LIMIT 1
        """, (conversation_id,)).fetchone()

        if existing:
            connection.close()
            self.send_json({
                "error": "A group call is already active",
                "call_id": existing["id"]
            }, 409)
            return

        now = int(time.time())

        cursor = connection.execute("""
            INSERT INTO group_calls (
                conversation_id, initiator_id, media_type,
                status, created_at, updated_at
            )
            VALUES (?, ?, 'video', 'active', ?, ?)
        """, (conversation_id, user["id"], now, now))

        call_id = cursor.lastrowid

        for member_id in member_ids:
            connection.execute("""
                INSERT INTO group_call_participants (
                    call_id, user_id, status, joined_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?)
            """, (
                call_id,
                member_id,
                "joined" if member_id == user["id"] else "invited",
                now if member_id == user["id"] else None,
                now
            ))

        connection.commit()
        connection.close()

        self.send_json({
            "success": True,
            "call_id": call_id,
            "conversation_id": conversation_id,
            "status": "active",
            "max_participants": 5
        })

    def respond_group_call(self, user, data):
        try:
            call_id = int(data.get("call_id"))
        except (TypeError, ValueError):
            self.send_json({"error": "Invalid call"}, 400)
            return

        action = str(data.get("action", "")).lower()

        if action not in ("accept", "reject", "leave", "end"):
            self.send_json({"error": "Invalid call action"}, 400)
            return

        connection = get_connection()

        connection.execute("BEGIN IMMEDIATE")

        call = connection.execute("""
            SELECT * FROM group_calls WHERE id = ?
        """, (call_id,)).fetchone()

        if not call:
            connection.close()
            self.send_json({"error": "Group call not found"}, 404)
            return

        participant = connection.execute("""
            SELECT status, joined_at FROM group_call_participants
            WHERE call_id = ? AND user_id = ?
        """, (call_id, user["id"])).fetchone()

        if not participant:
            connection.close()
            self.send_json({"error": "Not invited to this call"}, 403)
            return

        if call["status"] != "active":
            connection.close()
            self.send_json({"error": "Group call has ended"}, 409)
            return

        now = int(time.time())

        if action == "accept":
            if participant["status"] != "invited":
                connection.close()
                self.send_json({"error": "Invitation is no longer active"}, 409)
                return

            count = connection.execute("""
                SELECT COUNT(*) AS total
                FROM group_call_participants
                WHERE call_id = ? AND status = 'joined'
            """, (call_id,)).fetchone()["total"]

            if count >= 5:
                connection.close()
                self.send_json({"error": "Group call is full"}, 409)
                return

            new_status = "joined"

        elif action == "reject":
            if participant["status"] != "invited":
                connection.close()
                self.send_json({"error": "Invitation is no longer active"}, 409)
                return

            new_status = "declined"

        elif action == "leave":
            if participant["status"] != "joined":
                connection.close()
                self.send_json({"error": "You are not in this call"}, 409)
                return

            new_status = "left"

        else:
            if user["id"] != call["initiator_id"]:
                connection.close()
                self.send_json({
                    "error": "Only the call initiator can end the group call"
                }, 403)
                return

            connection.execute("""
                UPDATE group_calls
                SET status = 'ended', updated_at = ?
                WHERE id = ?
            """, (now, call_id))

            connection.execute("""
                UPDATE group_call_participants
                SET status = 'left', updated_at = ?
                WHERE call_id = ?
            """, (now, call_id))

            new_status = "ended"

        if action != "end":
            connection.execute("""
                UPDATE group_call_participants
                SET status = ?, joined_at = ?, updated_at = ?
                WHERE call_id = ? AND user_id = ?
            """, (
                new_status,
                now if action == "accept" else participant["joined_at"],
                now,
                call_id,
                user["id"]
            ))

        connection.commit()
        connection.close()

        self.send_json({
            "success": True,
            "call_id": call_id,
            "status": new_status
        })

    def create_conversation(self, user, data):
        raw_ids = data.get("user_ids")

        if raw_ids is None:
            raw_ids = [data.get("user_id")]

        if not isinstance(raw_ids, list) or not raw_ids:
            self.send_json({
                "error": "Choose at least one user"
            }, 400)
            return

        try:
            member_ids = sorted(set(int(value) for value in raw_ids))
        except (TypeError, ValueError):
            self.send_json({"error": "Invalid member list"}, 400)
            return

        if user["id"] in member_ids:
            member_ids.remove(user["id"])

        if not member_ids:
            self.send_json({
                "error": "Choose another user"
            }, 400)
            return

        if len(member_ids) > 49:
            self.send_json({
                "error": "A group can have at most 50 members"
            }, 400)
            return

        is_group = len(member_ids) > 1
        group_name = str(data.get("name", "")).strip()

        if is_group and not group_name:
            self.send_json({
                "error": "Enter a group name"
            }, 400)
            return

        if len(group_name) > 60:
            self.send_json({
                "error": "Group name is too long"
            }, 400)
            return

        connection = get_connection()

        placeholders = ",".join("?" for _ in member_ids)

        found = connection.execute(
            f"SELECT id FROM users WHERE id IN ({placeholders})",
            member_ids
        ).fetchall()

        if len(found) != len(member_ids):
            connection.close()
            self.send_json({
                "error": "One or more users were not found"
            }, 404)
            return

        all_member_ids = sorted([user["id"]] + member_ids)

        if not is_group:
            existing = connection.execute("""
                SELECT a.conversation_id
                FROM conversation_members a
                JOIN conversation_members b
                    ON b.conversation_id = a.conversation_id
                WHERE a.user_id = ? AND b.user_id = ?
                AND (
                    SELECT COUNT(*) FROM conversation_members x
                    WHERE x.conversation_id = a.conversation_id
                ) = 2
                LIMIT 1
            """, (
                all_member_ids[0],
                all_member_ids[1]
            )).fetchone()

            if existing:
                conversation_id = existing["conversation_id"]
                connection.close()

                self.send_json({
                    "success": True,
                    "conversation_id": conversation_id,
                    "is_group": False
                })
                return

        cursor = connection.execute("""
            INSERT INTO conversations (created_at, name, is_group)
            VALUES (?, ?, ?)
        """, (
            int(time.time()),
            group_name if is_group else None,
            1 if is_group else 0
        ))

        conversation_id = cursor.lastrowid

        connection.executemany("""
            INSERT INTO conversation_members (conversation_id, user_id)
            VALUES (?, ?)
        """, [
            (conversation_id, member_id)
            for member_id in all_member_ids
        ])

        connection.commit()
        connection.close()

        self.send_json({
            "success": True,
            "conversation_id": conversation_id,
            "is_group": is_group
        })


    def create_message(self, user, data):
        try:
            conversation_id = int(data.get("conversation_id"))
            reply_to = data.get("reply_to")
            reply_to = int(reply_to) if reply_to is not None else None
        except (TypeError, ValueError):
            self.send_json({
                "error": "Invalid conversation or reply"
            }, 400)
            return

        message = str(data.get("message", "")).strip()
        scan_result = scan_message_with_shield(message)
        security_json = json.dumps(scan_result)

        if not message or len(message) > 10000:
            self.send_json({
                "error": "Message is empty or too long"
            }, 400)
            return

        if not self.is_member(conversation_id, user["id"]):
            self.send_json({
                "error": "Conversation not found"
            }, 404)
            return

        connection = get_connection()

        if reply_to is not None:
            original = connection.execute("""
                SELECT id FROM messages
                WHERE id = ? AND conversation_id = ?
            """, (reply_to, conversation_id)).fetchone()

            if not original:
                connection.close()
                self.send_json({
                    "error": "Original message not found"
                }, 404)
                return

        setting = connection.execute("""
            SELECT disappearing_seconds
            FROM conversation_settings
            WHERE conversation_id = ?
        """, (conversation_id,)).fetchone()

        disappearing_seconds = (
            setting["disappearing_seconds"] if setting else 0
        )

        expires_at = (
            int(time.time()) + disappearing_seconds
            if disappearing_seconds > 0 else None
        )

        cursor = connection.execute("""
            INSERT INTO messages
            (conversation_id, sender_id, message, time,
            reply_to, security_json, expires_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (
            conversation_id,
            user["id"],
            message,
            time.strftime("%Y-%m-%d %H:%M:%S"),
            reply_to,
            security_json,
            expires_at
        ))

        message_id = cursor.lastrowid
        connection.commit()
        connection.close()

        message_logger.info("Message stored successfully")

        self.send_json({
            "success": True,
            "id": message_id
        })

    def mark_messages_read(self, user, data):
        try:
            conversation_id = int(data.get("conversation_id"))
        except (TypeError, ValueError):
            self.send_json({"error": "Invalid conversation"}, 400)
            return

        connection = get_connection()

        member = connection.execute("""
            SELECT 1 FROM conversation_members
            WHERE conversation_id = ? AND user_id = ?
        """, (conversation_id, user["id"])).fetchone()

        if not member:
            connection.close()
            self.send_json({
                "error": "Conversation not found"
            }, 404)
            return

        now = int(time.time())

        connection.execute("""
            INSERT OR IGNORE INTO message_reads
                (message_id, user_id, read_at)
            SELECT id, ?, ?
            FROM messages
            WHERE conversation_id = ?
            AND sender_id != ?
        """, (
            user["id"],
            now,
            conversation_id,
            user["id"]
        ))

        connection.commit()
        connection.close()

        self.send_json({"success": True})

    def forward_message(self, user, data):
        try:
            message_id = int(data.get("message_id"))
            target_id = int(data.get("conversation_id"))
        except (TypeError, ValueError):
            self.send_json({
                "error": "Invalid message or conversation"
            }, 400)
            return

        connection = get_connection()
            
        

        original = connection.execute("""
            SELECT id, conversation_id, message, file_id
            FROM messages
            WHERE id = ?
        """, (message_id,)).fetchone()

        target = connection.execute("""
            SELECT 1 FROM conversation_members
            WHERE conversation_id = ? AND user_id = ?
        """, (target_id, user["id"])).fetchone()

        source = None

        if original:
            source = connection.execute("""
                SELECT 1 FROM conversation_members
                WHERE conversation_id = ? AND user_id = ?
            """, (
                original["conversation_id"],
                user["id"]
            )).fetchone()

        if not original or not source or not target:
            connection.close()
            self.send_json({
                "error": "Message or conversation not found"
            }, 404)
            return

        if original["file_id"]:
            connection.close()
            self.send_json({
                "error": "File forwarding is not enabled yet"
            }, 400)
            return

        cursor = connection.execute("""
            INSERT INTO messages (
                conversation_id,
                sender_id,
                message,
                time,
                forwarded_from_id
            )
            VALUES (?, ?, ?, ?, ?)
        """, (
            target_id,
            user["id"],
            original["message"],
            time.strftime("%Y-%m-%d %H:%M:%S"),
            original["id"]
        ))

        new_id = cursor.lastrowid

        connection.commit()
        connection.close()

        message_logger.info("Message forwarded successfully")
            
        self.send_json({
            "success": True,
            "id": new_id
        })



    def message_action(self, user, path, data):
        try:
            message_id = int(data.get("id", data.get("message_id")))
        except (TypeError, ValueError):
            self.send_json({"error": "Invalid message ID"}, 400)
            return

        connection = get_connection()

        row = connection.execute("""
            SELECT * FROM messages WHERE id = ?
        """, (message_id,)).fetchone()

        if not row or not self.is_member(
            row["conversation_id"], user["id"]
        ):
            connection.close()
            self.send_json({"error": "Message not found"}, 404)
            return

        if path == "/api/messages/edit":
            message = str(data.get("message", "")).strip()

            if (
                row["sender_id"] != user["id"]
                or row["file_id"]
                or not message
                or len(message) > 10000
            ):
                connection.close()
                self.send_json({
                    "error": "You cannot edit this message"
                }, 403)
                return

            security_result = scan_message_with_shield(message)

            if security_result["blocked"]:
                connection.close()
                self.send_json({
                    "error": "Message blocked by Nexa Shield",
                    "security": security_result
                }, 403)
                return

            security_json = json.dumps(security_result)

            connection.execute("""
                UPDATE messages
                SET message = ?, edited = 1, security_json = ?
                WHERE id = ?
            """, (message, security_json, message_id))

            message_logger.info("Message edited successfully")

        elif path == "/api/messages/delete-everyone":
            if row["sender_id"] != user["id"]:
                connection.close()
                self.send_json({
                    "error": "Only the sender can delete this message"
                }, 403)
                return

            connection.execute("""
                UPDATE messages
                SET message = 'This message was deleted',
                    file_id = NULL,
                    edited = 0
                WHERE id = ?
            """, (message_id,))

            connection.execute(
                "DELETE FROM message_reactions WHERE message_id = ?",
                (message_id,)
            )

            connection.execute(
                "DELETE FROM message_reads WHERE message_id = ?",
                (message_id,)
            )

            file_id = row["file_id"]

            if file_id:
                file_path = os.path.join(UPLOAD_DIR, file_id)

                if os.path.isfile(file_path):
                    os.remove(file_path)

            message_logger.info("Message deleted successfully")

        elif path == "/api/messages/hide":
            connection.execute("""
                INSERT OR IGNORE INTO hidden_messages
                (message_id, user_id) VALUES (?, ?)
            """, (message_id, user["id"]))

            message_logger.info("Message hidden successfully")

        elif path == "/api/messages/pin":
            connection.execute("""
                INSERT OR IGNORE INTO pinned_messages
                (message_id, conversation_id, pinned_by, pinned_at)
                VALUES (?, ?, ?, ?)
            """, (
                message_id,
                row["conversation_id"],
                user["id"],
                int(time.time())
            ))

            message_logger.info("Message pinned successfully")

        elif path == "/api/messages/unpin":
            connection.execute("""
                DELETE FROM pinned_messages
                WHERE message_id = ?
            """, (message_id,))

            message_logger.info("Message unpinned successfully")

        elif path == "/api/messages/star":
            connection.execute("""
                INSERT OR IGNORE INTO starred_messages
                (message_id, user_id, starred_at)
                VALUES (?, ?, ?)
            """, (
                message_id,
                user["id"],
                int(time.time())
            ))

            message_logger.info("Message starred successfully")

        elif path == "/api/messages/unstar":
            connection.execute("""
                DELETE FROM starred_messages
                WHERE message_id = ? AND user_id = ?
            """, (message_id, user["id"]))

            message_logger.info("Message unstarred successfully")
            emoji = str(data.get("emoji", ""))

            if emoji not in ALLOWED_REACTIONS:
                connection.close()
                self.send_json({"error": "Invalid reaction"}, 400)
                return

            existing = connection.execute("""
                SELECT 1 FROM message_reactions
                WHERE message_id = ? AND user_id = ? AND emoji = ?
            """, (message_id, user["id"], emoji)).fetchone()

            if existing:
                connection.execute("""
                    DELETE FROM message_reactions
                    WHERE message_id = ? AND user_id = ? AND emoji = ?
                """, (message_id, user["id"], emoji))

                message_logger.info("Message reaction removed")
            else:
                connection.execute("""
                    INSERT INTO message_reactions
                    (message_id, user_id, emoji)
                    VALUES (?, ?, ?)
                """, (message_id, user["id"], emoji))

                message_logger.info("Message reaction added")

        else:
            connection.close()
            self.send_json({"error": "Invalid message action"}, 400)
            return

        connection.commit()
        connection.close()

        self.send_json({"success": True})

    def upload(self, user):
        content_type = self.headers.get("Content-Type", "")

        if "multipart/form-data" not in content_type:
            self.send_json({
                "error": "Expected a file upload"
            }, 400)
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self.send_json({"error": "Invalid upload"}, 400)
            return

        if length <= 0 or length > MAX_FILE_SIZE + 1024 * 1024:
            self.send_json({
                "error": "File is too large or empty"
            }, 400)
            return

        body = self.rfile.read(length)

        try:
            form = BytesParser(policy=policy.default).parsebytes(
                b"Content-Type: " + content_type.encode("utf-8")
                + b"\r\nMIME-Version: 1.0\r\n\r\n" + body
            )
        except Exception:
            app_logger.exception("File upload parsing failed")
            self.send_json({"error": "Invalid upload"}, 400)
            return

        uploaded_file = None
        caption = ""
        conversation_id = None

        for part in form.iter_parts():
            name = part.get_param(
                "name",
                header="content-disposition"
            )

            if name == "file":
                uploaded_file = part
            elif name == "message":
                caption = part.get_content().strip()
            elif name == "conversation_id":
                try:
                    conversation_id = int(part.get_content().strip())
                except ValueError:
                    pass

        if (
            uploaded_file is None
            or conversation_id is None
            or not self.is_member(conversation_id, user["id"])
        ):
            self.send_json({
                "error": "Choose a valid chat and file"
            }, 400)
            return

        file_data = uploaded_file.get_payload(decode=True) or b""

        if not file_data or len(file_data) > MAX_FILE_SIZE:
            self.send_json({
                "error": "File is empty or too large"
            }, 400)
            return

        file_id = str(uuid.uuid4())
        file_path = os.path.join(UPLOAD_DIR, file_id)

        try:
            with open(file_path, "wb") as file:
                file.write(file_data)

            filename = os.path.basename(
                uploaded_file.get_filename() or "uploaded_file"
            )

            message_text = caption or filename

            # Nexa Shield file scanning
            if filename.lower().endswith(".apk"):
                security_result = security_engine.scan_apk(file_path)
            else:
                security_result = security_engine.scan_file(file_path)

            if security_result.get("risk_level") == "HIGH":
                if os.path.isfile(file_path):
                    os.remove(file_path)

                self.send_json({
                    "error": "File blocked by Nexa Shield",
                    "security": security_result
                }, 400)
                return

            connection = get_connection()

            cursor = connection.execute("""
                INSERT INTO messages
                (conversation_id, sender_id, message, file_id, time)
                VALUES (?, ?, ?, ?, ?)
            """, (
                conversation_id,
                user["id"],
                message_text,
                file_id,
                time.strftime("%Y-%m-%d %H:%M:%S")
            ))

            message_id = cursor.lastrowid

            connection.commit()
            connection.close()

            message_logger.info("File message stored successfully")

        except Exception:
            app_logger.exception("Failed to save uploaded file")
            if os.path.isfile(file_path):
                os.remove(file_path)

            self.send_json({
                "error": "Could not save uploaded file"
            }, 500)
            return
                    
        self.send_json({
            "success": True,
            "file_id": file_id,
            "filename": filename,
            "message_id": message_id
        })
    def upload_profile_photo(self, user):
        content_type = self.headers.get("Content-Type", "")

        if "multipart/form-data" not in content_type:
            self.send_json({"error": "Expected an image upload"}, 400)
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self.send_json({"error": "Invalid upload"}, 400)
            return

        if length <= 0 or length > MAX_PROFILE_PHOTO_SIZE + 1024 * 1024:
            self.send_json({
                "error": "Image must be smaller than 5 MB"
            }, 400)
            return

        body = self.rfile.read(length)

        try:
            form = BytesParser(policy=policy.default).parsebytes(
                b"Content-Type: " + content_type.encode("utf-8")
                + b"\r\nMIME-Version: 1.0\r\n\r\n" + body
            )
        except Exception:
            self.send_json({"error": "Invalid upload"}, 400)
            return

        uploaded_file = None

        for part in form.iter_parts():
            name = part.get_param(
                "name",
                header="content-disposition"
            )

            if name == "photo":
                uploaded_file = part
                break

        if uploaded_file is None:
            self.send_json({"error": "Select a profile photo"}, 400)
            return

        file_data = uploaded_file.get_payload(decode=True) or b""

        if not file_data or len(file_data) > MAX_PROFILE_PHOTO_SIZE:
            self.send_json({
                "error": "Image must be smaller than 5 MB"
            }, 400)
            return

        try:
            image = Image.open(BytesIO(file_data))

            if image.format not in ("JPEG", "PNG", "WEBP"):
                self.send_json({
                    "error": "Only JPEG, PNG and WebP images are allowed"
                }, 400)
                return

            if image.width * image.height > 20_000_000:
                self.send_json({"error": "Image dimensions are too large"}, 400)
                return

            image.verify()

            image = Image.open(BytesIO(file_data))
            image = image.convert("RGB")
            image.thumbnail((512, 512), Image.Resampling.LANCZOS)

            photo_name = f"{uuid.uuid4()}.jpg"
            photo_path = os.path.join(PROFILE_PHOTO_DIR, photo_name)

            image.save(photo_path, "JPEG", quality=85, optimize=True)

        except (UnidentifiedImageError, OSError, ValueError, Image.DecompressionBombError):
            self.send_json({"error": "Invalid or unsupported image"}, 400)
            return

        try:
            connection = get_connection()

            old_photo = connection.execute(
                "SELECT profile_photo FROM user_profiles WHERE user_id = ?",
                (user["id"],)
            ).fetchone()

            connection.execute("""
                INSERT INTO user_profiles (user_id, profile_photo)
                VALUES (?, ?)
                ON CONFLICT(user_id)
                DO UPDATE SET profile_photo = excluded.profile_photo
            """, (user["id"], photo_name))

            connection.commit()
            connection.close()

            if old_photo and old_photo["profile_photo"]:
                old_path = os.path.join(
                    PROFILE_PHOTO_DIR,
                    os.path.basename(old_photo["profile_photo"])
                )

                if os.path.isfile(old_path):
                    os.remove(old_path)

            self.send_json({"success": True})

        except Exception:
            app_logger.exception("Profile photo upload failed")

            if os.path.isfile(photo_path):
                os.remove(photo_path)

            self.send_json({"error": "Could not save profile photo"}, 500)

    def log_message(self, format, *args):
        print("%s - %s" % (
            self.address_string(),
            format % args
        ))


if __name__ == "__main__":
    initialize_database()

    HTTPS_PORT = 8444

    server = ThreadingHTTPServer((HOST, HTTPS_PORT), ChatHandler)

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(
        os.path.join(BASE_DIR, "certs", "nexachat.pem"),
        os.path.join(BASE_DIR, "certs", "nexachat-key.pem")
    )

    server.socket = context.wrap_socket(
        server.socket,
        server_side=True
    )

    print("NexaChat HTTPS server is running")
    print(f"Open on this computer: https://localhost:{HTTPS_PORT}")
    print(f"Listening on HTTPS port {HTTPS_PORT}")
    print("Press Ctrl+C to stop the server")

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping NexaChat...")
    finally:
        server.server_close()
