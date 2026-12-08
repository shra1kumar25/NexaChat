
import json
import os
import re
import sqlite3
import time
import uuid

from email import policy
from email.parser import BytesParser
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs, unquote


HOST = "0.0.0.0"
PORT = 8080

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "nexachat.db")
UPLOAD_DIR = os.path.join(BASE_DIR, "received_files")
HTML_PATH = os.path.join(BASE_DIR, "index.html")

MAX_FILE_SIZE = 100 * 1024 * 1024

ALLOWED_REACTIONS = {"👍", "❤️", "😂", "😮", "😢", "🙏"}


os.makedirs(UPLOAD_DIR, exist_ok=True)


def get_connection():
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_database():
    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sender TEXT NOT NULL,
            message TEXT NOT NULL,
            file_id TEXT,
            time TEXT NOT NULL,
            edited INTEGER DEFAULT 0,
            reply_to INTEGER
        )
    """)

    columns = [
        row["name"]
        for row in cursor.execute("PRAGMA table_info(messages)").fetchall()
    ]

    if "edited" not in columns:
        cursor.execute(
            "ALTER TABLE messages ADD COLUMN edited INTEGER DEFAULT 0"
        )

    if "reply_to" not in columns:
        cursor.execute(
            "ALTER TABLE messages ADD COLUMN reply_to INTEGER"
        )

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS hidden_messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            message_id INTEGER NOT NULL,
            device_id TEXT NOT NULL,
            UNIQUE(message_id, device_id)
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS message_reactions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            message_id INTEGER NOT NULL,
            device_id TEXT NOT NULL,
            emoji TEXT NOT NULL,
            UNIQUE(message_id, device_id, emoji)
        )
    """)

    connection.commit()
    connection.close()


def save_message(sender, message, file_id=None, reply_to=None):
    connection = get_connection()
    cursor = connection.cursor()

    if reply_to is not None:
        cursor.execute(
            "SELECT id FROM messages WHERE id = ?",
            (reply_to,)
        )

        if not cursor.fetchone():
            connection.close()
            return None

    current_time = time.strftime("%Y-%m-%d %H:%M:%S")

    cursor.execute("""
        INSERT INTO messages
        (sender, message, file_id, time, reply_to)
        VALUES (?, ?, ?, ?, ?)
    """, (sender, message, file_id, current_time, reply_to))

    message_id = cursor.lastrowid

    connection.commit()
    connection.close()

    return message_id


def get_messages(after=0, device_id=None):
    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        SELECT
            m.id,
            m.sender,
            m.message,
            m.file_id,
            m.time,
            m.edited,
            m.reply_to,
            r.sender AS reply_sender,
            r.message AS reply_message,
            r.file_id AS reply_file_id
        FROM messages m
        LEFT JOIN messages r ON m.reply_to = r.id
        WHERE m.id > ?
        AND NOT EXISTS (
            SELECT 1
            FROM hidden_messages h
            WHERE h.message_id = m.id
            AND h.device_id = ?
        )
        ORDER BY m.id ASC
    """, (after, device_id or ""))

    messages = [dict(row) for row in cursor.fetchall()]

    for message in messages:
        if message["reply_to"] is not None and message["reply_sender"] is None:
            message["reply_sender"] = "Original message"
            message["reply_message"] = "This message is no longer available"

        message["reactions"] = []

        cursor.execute("""
            SELECT emoji, COUNT(*) AS count,
                SUM(CASE WHEN device_id = ? THEN 1 ELSE 0 END) AS reacted
            FROM message_reactions
            WHERE message_id = ?
            GROUP BY emoji
            ORDER BY emoji
        """, (device_id or "", message["id"]))

        for reaction in cursor.fetchall():
            message["reactions"].append({
                "emoji": reaction["emoji"],
                "count": reaction["count"],
                "reacted": bool(reaction["reacted"])
            })

    connection.close()
    return messages


def edit_message(message_id, sender, new_message):
    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        UPDATE messages
        SET message = ?, edited = 1
        WHERE id = ? AND sender = ? AND file_id IS NULL
    """, (new_message, message_id, sender))

    changed = cursor.rowcount > 0

    connection.commit()
    connection.close()

    return changed


def hide_message(message_id, device_id):
    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        INSERT OR IGNORE INTO hidden_messages (message_id, device_id)
        VALUES (?, ?)
    """, (message_id, device_id))

    connection.commit()
    connection.close()

    return True


def delete_message_everyone(message_id, sender):
    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        SELECT file_id FROM messages
        WHERE id = ? AND sender = ?
    """, (message_id, sender))

    row = cursor.fetchone()

    if not row:
        connection.close()
        return False

    file_id = row["file_id"]

    cursor.execute("""
        UPDATE messages
        SET message = 'This message was deleted',
            file_id = NULL,
            edited = 0
        WHERE id = ? AND sender = ?
    """, (message_id, sender))

    cursor.execute(
        "DELETE FROM message_reactions WHERE message_id = ?",
        (message_id,)
    )

    connection.commit()
    connection.close()

    if file_id:
        file_path = os.path.join(UPLOAD_DIR, file_id)
        if os.path.isfile(file_path):
            os.remove(file_path)

    return True


def toggle_reaction(message_id, device_id, emoji):
    if emoji not in ALLOWED_REACTIONS:
        return False, "Invalid reaction"

    if not device_id:
        return False, "Device ID is required"

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute(
        "SELECT id FROM messages WHERE id = ?",
        (message_id,)
    )

    if not cursor.fetchone():
        connection.close()
        return False, "Message not found"

    cursor.execute("""
        SELECT id FROM message_reactions
        WHERE message_id = ? AND device_id = ? AND emoji = ?
    """, (message_id, device_id, emoji))

    existing = cursor.fetchone()

    if existing:
        cursor.execute(
            "DELETE FROM message_reactions WHERE id = ?",
            (existing["id"],)
        )
    else:
        cursor.execute("""
            INSERT INTO message_reactions
            (message_id, device_id, emoji)
            VALUES (?, ?, ?)
        """, (message_id, device_id, emoji))

    connection.commit()
    connection.close()

    return True, "Reaction updated"


class ChatHandler(BaseHTTPRequestHandler):

    def send_json(self, data, status=200):
        response = json.dumps(data).encode("utf-8")

        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(response)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(response)

    def read_json(self):
        length = int(self.headers.get("Content-Length", 0))

        if length > 2 * 1024 * 1024:
            raise ValueError("Request is too large")

        raw_data = self.rfile.read(length)
        return json.loads(raw_data.decode("utf-8"))

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/":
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

            return

        if path == "/api/messages":
            params = parse_qs(parsed.query)

            try:
                after = int(params.get("after", ["0"])[0])
            except ValueError:
                after = 0

            device_id = params.get("device_id", [""])[0]

            messages = get_messages(after, device_id)
            self.send_json({"messages": messages})
            return

        if path.startswith("/api/download/"):
            file_id = unquote(path.split("/")[-1])

            if not re.fullmatch(r"[a-f0-9-]{36}", file_id):
                self.send_error(400, "Invalid file ID")
                return

            file_path = os.path.join(UPLOAD_DIR, file_id)

            if not os.path.isfile(file_path):
                self.send_error(404, "File not found")
                return

            file_size = os.path.getsize(file_path)

            self.send_response(200)
            self.send_header(
                "Content-Type",
                "application/octet-stream"
            )
            self.send_header(
                "Content-Disposition",
                f'attachment; filename="{file_id}"'
            )
            self.send_header("Content-Length", str(file_size))
            self.end_headers()

            with open(file_path, "rb") as file:
                while True:
                    chunk = file.read(64 * 1024)
                    if not chunk:
                        break
                    self.wfile.write(chunk)

            return

        self.send_error(404, "Not found")

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/api/upload":
            self.handle_upload()
            return

        try:
            data = self.read_json()
        except (ValueError, json.JSONDecodeError, UnicodeDecodeError):
            self.send_json({"success": False, "error": "Invalid request"}, 400)
            return

        if path == "/api/messages":
            sender = str(data.get("sender", "")).strip()
            message = str(data.get("message", "")).strip()
            reply_to = data.get("reply_to")

            if not sender or not message:
                self.send_json({
                    "success": False,
                    "error": "Sender and message are required"
                }, 400)
                return

            try:
                if reply_to is not None:
                    reply_to = int(reply_to)
            except (ValueError, TypeError):
                self.send_json({
                    "success": False,
                    "error": "Invalid reply ID"
                }, 400)
                return

            message_id = save_message(sender, message, reply_to=reply_to)

            if message_id is None:
                self.send_json({
                    "success": False,
                    "error": "Original message not found"
                }, 404)
                return

            self.send_json({
                "success": True,
                "id": message_id
            })
            return

        if path == "/api/messages/edit":
            try:
                message_id = int(data.get("id"))
            except (ValueError, TypeError):
                self.send_json({"success": False}, 400)
                return

            success = edit_message(
                message_id,
                str(data.get("sender", "")),
                str(data.get("message", "")).strip()
            )

            self.send_json({"success": success})
            return

        if path == "/api/messages/hide":
            try:
                message_id = int(data.get("id"))
            except (ValueError, TypeError):
                self.send_json({"success": False}, 400)
                return

            device_id = str(data.get("device_id", ""))

            if not device_id:
                self.send_json({"success": False}, 400)
                return

            hide_message(message_id, device_id)
            self.send_json({"success": True})
            return

        if path == "/api/messages/delete-everyone":
            try:
                message_id = int(data.get("id"))
            except (ValueError, TypeError):
                self.send_json({"success": False}, 400)
                return

            success = delete_message_everyone(
                message_id,
                str(data.get("sender", ""))
            )

            self.send_json({"success": success})
            return

        if path == "/api/messages/react":
            try:
                message_id = int(data.get("message_id"))
            except (ValueError, TypeError):
                self.send_json({
                    "success": False,
                    "error": "Invalid message ID"
                }, 400)
                return

            device_id = str(data.get("device_id", ""))
            emoji = str(data.get("emoji", ""))

            success, message = toggle_reaction(
                message_id,
                device_id,
                emoji
            )

            self.send_json({
                "success": success,
                "message": message
            }, 200 if success else 400)
            return

        self.send_error(404, "Not found")

    def handle_upload(self):
        content_type = self.headers.get("Content-Type", "")

        if "multipart/form-data" not in content_type:
            self.send_json({
                "success": False,
                "error": "Expected a file upload"
            }, 400)
            return

        try:
            length = int(self.headers.get("Content-Length", 0))
        except ValueError:
            self.send_json({"success": False}, 400)
            return

        if length <= 0 or length > MAX_FILE_SIZE + 1024 * 1024:
            self.send_json({
                "success": False,
                "error": "File is too large or empty"
            }, 400)
            return

        body = self.rfile.read(length)

        try:
            message = BytesParser(policy=policy.default).parsebytes(
                b"Content-Type: " + content_type.encode("utf-8") +
                b"\r\nMIME-Version: 1.0\r\n\r\n" + body
            )
        except Exception:
            self.send_json({"success": False}, 400)
            return

        uploaded_file = None
        sender = ""
        caption = ""

        for part in message.iter_parts():
            name = part.get_param(
                "name",
                header="content-disposition"
            )

            if name == "file":
                uploaded_file = part

            elif name == "sender":
                sender = part.get_content().strip()

            elif name == "message":
                caption = part.get_content().strip()

        if uploaded_file is None:
            self.send_json({
                "success": False,
                "error": "No file provided"
            }, 400)
            return

        original_name = uploaded_file.get_filename() or "uploaded_file"
        original_name = os.path.basename(original_name)
        file_data = uploaded_file.get_payload(decode=True) or b""

        if not file_data or len(file_data) > MAX_FILE_SIZE:
            self.send_json({
                "success": False,
                "error": "File is empty or too large"
            }, 400)
            return

        file_id = str(uuid.uuid4())
        file_path = os.path.join(UPLOAD_DIR, file_id)

        with open(file_path, "wb") as file:
            file.write(file_data)

        if sender:
            message_text = caption or original_name
            message_id = save_message(
                sender,
                message_text,
                file_id=file_id
            )
        else:
            message_id = None

        self.send_json({
            "success": True,
            "file_id": file_id,
            "filename": original_name,
            "message_id": message_id
        })

    def log_message(self, format, *args):
        print(
            "%s - %s" % (self.address_string(), format % args)
        )


if __name__ == "__main__":
    initialize_database()

    server = ThreadingHTTPServer((HOST, PORT), ChatHandler)

    print("NexaChat server is running")
    print(f"Open on this computer: http://localhost:{PORT}")
    print(f"Listening on port {PORT}")
    print("Press Ctrl+C to stop the server")

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping NexaChat...")
    finally:
        server.server_close()
