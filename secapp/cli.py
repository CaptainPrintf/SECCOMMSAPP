import argparse
import getpass
import hashlib
import hmac
import os
import secrets
import sys
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional

# Requires mysql-connector-python (`pip install mysql-connector-python`)
import mysql.connector

from Crypto_rachet import DoubleRatchetCrypto
from network import TcpMessageClient, TcpMessageServer
from storage import SessionStorage

STATE_DIR = Path("sessions")
PBKDF2_ITERATIONS = 200_000


def _make_pbkdf2_record(password: str, iterations: int = PBKDF2_ITERATIONS) -> str:
    # Generate a fresh 16-byte random salt per user so identical passwords hash differently
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return f"pbkdf2_sha256${iterations}${salt.hex()}${digest.hex()}"


def _verify_stored_password(password: str, stored_value: str) -> bool:
    # Verify salted PBKDF2 hashes created by the app
    if stored_value.startswith("pbkdf2_sha256$"):
        parts = stored_value.split("$", 3)
        if len(parts) != 4:
            return False
        _, iter_str, salt_hex, expected_hex = parts
        try:
            iterations = int(iter_str)
            salt = bytes.fromhex(salt_hex)
        except ValueError:
            return False
        computed_hex = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt, iterations
        ).hex()
        # Use constant-time comparison to avoid timing side channels
        return hmac.compare_digest(computed_hex, expected_hex)

    # Allow plain test passwords inserted directly into password_hash during early testing
    return hmac.compare_digest(password, stored_value)


class MySqlAuthAndChatStore:
    """MySQL-backed store for accounts, user lookup, chat list/deletion, and account deletion."""

    def __init__(self, db_config: Dict[str, Any]):
        self.db_config = db_config

    def _connect(self):
        # Open a new MySQL connection using the configured host, port, database, and user
        return mysql.connector.connect(**self.db_config)

    def ensure_ready(self) -> None:
        # Make sure both users and chats tables exist before running app queries
        conn = None
        cursor = None
        try:
            conn = self._connect()
            cursor = conn.cursor()
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    username VARCHAR(64) NOT NULL UNIQUE,
                    password_hash VARCHAR(255) NOT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
                """
            )
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS chats (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    owner_username VARCHAR(64) NOT NULL,
                    peer_username VARCHAR(64) NOT NULL,
                    state_path VARCHAR(255) NOT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    UNIQUE KEY uq_owner_peer (owner_username, peer_username)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
                """
            )
            conn.commit()
        finally:
            if cursor is not None:
                cursor.close()
            if conn is not None and conn.is_connected():
                conn.close()

    def create_account(self, username: str, password: str) -> bool:
        # Hash the password before inserting; IntegrityError means username is already taken
        encoded_hash = _make_pbkdf2_record(password)
        conn = None
        cursor = None
        try:
            conn = self._connect()
            cursor = conn.cursor()
            cursor.execute(
                "INSERT INTO users (username, password_hash) VALUES (%s, %s)",
                (username, encoded_hash),
            )
            conn.commit()
            return True
        except mysql.connector.IntegrityError:
            return False
        finally:
            if cursor is not None:
                cursor.close()
            if conn is not None and conn.is_connected():
                conn.close()

    def verify_credentials(self, username: str, password: str) -> bool:
        # Look up the user record and verify the entered password against password_hash
        conn = None
        cursor = None
        try:
            conn = self._connect()
            cursor = conn.cursor()
            cursor.execute(
                "SELECT password_hash FROM users WHERE username = %s",
                (username,),
            )
            row = cursor.fetchone()
            if row is None:
                return False
            stored_hash = row[0]
            if not _verify_stored_password(password, stored_hash):
                return False

            # Upgrade plain test rows into a salted PBKDF2 hash after a successful login
            if not stored_hash.startswith("pbkdf2_sha256$"):
                upgraded_hash = _make_pbkdf2_record(password)
                cursor.execute(
                    "UPDATE users SET password_hash = %s WHERE username = %s",
                    (upgraded_hash, username),
                )
                conn.commit()
            return True
        finally:
            if cursor is not None:
                cursor.close()
            if conn is not None and conn.is_connected():
                conn.close()

    def user_exists(self, username: str) -> bool:
        # Check if a peer username exists in users before starting a chat
        conn = None
        cursor = None
        try:
            conn = self._connect()
            cursor = conn.cursor()
            cursor.execute("SELECT 1 FROM users WHERE username = %s LIMIT 1", (username,))
            return cursor.fetchone() is not None
        finally:
            if cursor is not None:
                cursor.close()
            if conn is not None and conn.is_connected():
                conn.close()

    def get_or_create_chat(self, owner_username: str, peer_username: str) -> str:
        # Ensure the sessions directory exists and return an existing or new state file path
        STATE_DIR.mkdir(parents=True, exist_ok=True)
        default_state_path = str(STATE_DIR / f"{owner_username}__with__{peer_username}.json")
        conn = None
        cursor = None
        try:
            conn = self._connect()
            cursor = conn.cursor()
            cursor.execute(
                "SELECT state_path FROM chats WHERE owner_username = %s AND peer_username = %s",
                (owner_username, peer_username),
            )
            row = cursor.fetchone()
            if row is not None:
                return row[0]
            cursor.execute(
                "INSERT INTO chats (owner_username, peer_username, state_path) VALUES (%s, %s, %s)",
                (owner_username, peer_username, default_state_path),
            )
            conn.commit()
            return default_state_path
        finally:
            if cursor is not None:
                cursor.close()
            if conn is not None and conn.is_connected():
                conn.close()

    def list_chats(self, owner_username: str) -> List[Dict[str, str]]:
        # Return all saved chat entries for the signed-in user in alphabetical peer order
        conn = None
        cursor = None
        try:
            conn = self._connect()
            cursor = conn.cursor()
            cursor.execute(
                "SELECT peer_username, state_path FROM chats WHERE owner_username = %s ORDER BY peer_username ASC",
                (owner_username,),
            )
            rows = cursor.fetchall()
            return [{"peer_username": r[0], "state_path": r[1]} for r in rows]
        finally:
            if cursor is not None:
                cursor.close()
            if conn is not None and conn.is_connected():
                conn.close()

    def delete_chat(self, owner_username: str, peer_username: str) -> Optional[str]:
        # Remove the chat row from MySQL and return its state file path so the caller can delete it
        conn = None
        cursor = None
        try:
            conn = self._connect()
            cursor = conn.cursor()
            cursor.execute(
                "SELECT state_path FROM chats WHERE owner_username = %s AND peer_username = %s",
                (owner_username, peer_username),
            )
            row = cursor.fetchone()
            state_path = row[0] if row else None
            cursor.execute(
                "DELETE FROM chats WHERE owner_username = %s AND peer_username = %s",
                (owner_username, peer_username),
            )
            conn.commit()
            return state_path
        finally:
            if cursor is not None:
                cursor.close()
            if conn is not None and conn.is_connected():
                conn.close()

    def delete_account(self, username: str) -> List[str]:
        # Delete the user's chats and account row, returning session file paths to clean up on disk
        conn = None
        cursor = None
        try:
            conn = self._connect()
            cursor = conn.cursor()
            cursor.execute("SELECT state_path FROM chats WHERE owner_username = %s", (username,))
            state_paths = [r[0] for r in cursor.fetchall()]
            cursor.execute("DELETE FROM chats WHERE owner_username = %s", (username,))
            cursor.execute("DELETE FROM users WHERE username = %s", (username,))
            conn.commit()
            return state_paths
        finally:
            if cursor is not None:
                cursor.close()
            if conn is not None and conn.is_connected():
                conn.close()


def _remove_file_if_exists(path_str: Optional[str]) -> None:
    # Delete a local session JSON file if it exists, ignoring OS cleanup errors
    if not path_str:
        return
    try:
        Path(path_str).unlink(missing_ok=True)
    except OSError:
        pass


class SecureCliApp:
    def __init__(
        self,
        store: MySqlAuthAndChatStore,
        crypto: DoubleRatchetCrypto,
        storage: SessionStorage,
        client: TcpMessageClient,
        server: TcpMessageServer,
    ):
        self.store = store
        self.crypto = crypto
        self.storage = storage
        self.client = client
        self.server = server
        # Lock coordinates shared crypto/storage access between the receive thread and CLI input
        self._io_lock = threading.Lock()
        self._stop_event = threading.Event()

        self.current_user: Optional[str] = None
        self.active_peer: Optional[str] = None
        self.active_storage: Optional[SessionStorage] = None

    def _on_packet_received(self, packet: Dict[str, Any]) -> None:
        # Decrypt incoming network packets, persist updated ratchet state, and display the message
        sender = packet.get("from") or self.active_peer or "unknown"
        try:
            print(f"[rx] packet arrived from {sender}, decrypting...", flush=True)
            with self._io_lock:
                plaintext = self.crypto.decrypt(packet)
            print(f"[rx] decrypted message from {sender}: {plaintext}", flush=True)
        except Exception as exc:
            print(f"[rx] decrypt failed: {type(exc).__name__}: {exc}", flush=True)
            raise

        try:
            with self._io_lock:
                target_storage = self.active_storage or self.storage
                target_storage.save(self.crypto.export_state())
                print("[rx] session state saved after incoming packet", flush=True)

                if self.active_peer is not None:
                    print(
                        f"[{sender}]: {plaintext}\n{self.current_user} -> {self.active_peer}> ",
                        end="",
                        flush=True,
                    )
                else:
                    print(f"[incoming from {sender}]: {plaintext}", flush=True)
        except Exception as exc:
            print(f"[rx] state save failed: {type(exc).__name__}: {exc}", flush=True)
            raise

    def _login_flow(self) -> Optional[str]:
        # Prompt for credentials and return the username once verified against MySQL
        while not self._stop_event.is_set():
            print("=== Login Page ===")
            username = input("Username: ").strip()
            password = getpass.getpass("Password: ")
            if not username or not password:
                print("Failure: Username and password are required.")
                return None
            if self.store.verify_credentials(username, password):
                return username
            print("Failure: Invalid username or password.")
            retry = input("Try again? (y/n): ").strip().lower()
            if retry != "y":
                return None
        return None

    def _create_account_flow(self) -> None:
        # Register a new user in MySQL and report whether it succeeded or hit a duplicate
        print("=== Create a New Account ===")
        username = input("Username: ").strip()
        password = getpass.getpass("Password: ")
        if not username or not password:
            print("Username and password cannot be empty.")
            return
        if self.store.create_account(username, password):
            print("Account stored in MySQL.")
        else:
            print("Username already exists.")

    def _entry_screen(self) -> Optional[str]:
        # Gate the app behind login or account creation before opening the main menu
        while not self._stop_event.is_set():
            print("--- Start ---")
            print("1. Login Page")
            print("2. Create a new account")
            print("3. Exit program")
            choice = input("Select an option: ").strip()

            if choice == "1":
                user = self._login_flow()
                if user:
                    return user
            elif choice == "2":
                self._create_account_flow()
            elif choice == "3":
                self._stop_event.set()
                return None
            else:
                print("Invalid option. Enter 1, 2, or 3.")
        return None

    @staticmethod
    def _deterministic_x25519_keypair(seed_label: str) -> tuple[str, str]:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

        priv_bytes = hashlib.sha256(seed_label.encode("utf-8")).digest()
        priv_key = X25519PrivateKey.from_private_bytes(priv_bytes)
        priv_hex = priv_key.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        ).hex()
        pub_hex = priv_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        ).hex()
        return priv_hex, pub_hex

    def _ensure_session_initialized(self, owner_username: str, peer_username: str) -> None:
        if self.crypto.state.get("root_key") and (
            self.crypto.state.get("send_chain_key") or self.crypto.state.get("recv_chain_key")
        ):
            return

        ordered_peers = sorted([owner_username, peer_username])
        pair_key = ":".join(ordered_peers)
        shared_secret = hashlib.sha256(f"ratchet-rk:{pair_key}".encode("utf-8")).digest()

        a0_priv, a0_pub = self._deterministic_x25519_keypair(f"ratchet-dh:{pair_key}:a0")
        b0_priv, b0_pub = self._deterministic_x25519_keypair(f"ratchet-dh:{pair_key}:b0")

        is_initiator = owner_username == ordered_peers[0]
        if is_initiator:
            from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

            self.crypto.state = self.crypto.default_state()
            self.crypto.state["dh_private"] = a0_priv
            self.crypto.state["dh_remote"] = b0_pub
            dh_out = X25519PrivateKey.from_private_bytes(bytes.fromhex(a0_priv)).exchange(
                X25519PublicKey.from_public_bytes(bytes.fromhex(b0_pub))
            )
            next_rk, ck_s = self.crypto._kdf_rk(shared_secret, dh_out)
            self.crypto.state["root_key"] = next_rk.hex()
            self.crypto.state["send_chain_key"] = ck_s.hex()
            self.crypto.state["recv_chain_key"] = None
        else:
            # Leave dh_remote empty so the first incoming header triggers dh_ratchet(remote_dh)
            # and establishes recv_chain_key and send_chain_key cleanly.
            self.crypto.initialize(shared_secret, peer_pub_hex="", is_initiator=False)
            self.crypto.state["dh_private"] = b0_priv

        if self.active_storage is not None:
            self.active_storage.save(self.crypto.export_state())

    def _load_chat_session(self, owner_username: str, peer_username: str, state_path: str) -> None:
        # Load saved Double Ratchet session state for the chosen peer if a file exists
        with self._io_lock:
            self.active_peer = peer_username
            self.active_storage = SessionStorage(state_path)
            saved_state = self.active_storage.load()
            if saved_state is not None:
                self.crypto.load_state(saved_state)
            self._ensure_session_initialized(owner_username, peer_username)

    def _open_chat_session(self, owner_username: str, peer_username: str, state_path: str) -> None:
        # Run the interactive send loop for a chat until the user types '/back' or exits
        self._load_chat_session(owner_username, peer_username, state_path)
        print(f"=== Chat with {peer_username} ===")
        print("Type a message and press Enter. Type '/back' to return.")

        try:
            while not self._stop_event.is_set():
                line = input(f"{owner_username} -> {peer_username}> ").strip()
                if not line:
                    continue
                if line == "/back":
                    break

                # Encrypt, send over TCP, and save updated ratchet state only after send succeeds
                with self._io_lock:
                    packet = self.crypto.encrypt(line)
                    packet["from"] = owner_username
                    packet["to"] = peer_username
                    sent = self.client.send_with_retry(packet)
                    if sent:
                        assert self.active_storage is not None
                        self.active_storage.save(self.crypto.export_state())
                        print(f"[{owner_username}]: {line}")
                    else:
                        print("[error]: Message delivery failed after retries.")
        finally:
            # Clear active peer state when leaving the chat screen
            with self._io_lock:
                self.active_peer = None
                self.active_storage = None

    def _start_new_chat_flow(self, owner_username: str) -> None:
        # Look up a registered peer in MySQL and open a chat session with them
        print("=== Start a New Chat ===")
        target_user = input("Enter a username to search: ").strip()
        if not target_user or not self.store.user_exists(target_user):
            print("No user found in database")
            return
        if target_user == owner_username:
            print("Cannot start a chat with your own username.")
            return

        print("Username found. Starting new chat...")
        state_path = self.store.get_or_create_chat(owner_username, target_user)
        self._open_chat_session(owner_username, target_user, state_path)

    def _chats_flow(self, owner_username: str) -> None:
        # List existing chats for the current user and support opening or deleting a chat
        while not self._stop_event.is_set():
            chats = self.store.list_chats(owner_username)
            print("=== Chats ===")
            if not chats:
                print("No chats found.")
                return

            for idx, chat in enumerate(chats, start=1):
                print(f"{idx}. {chat['peer_username']}")
            print("0. Back to Menu")

            sel = input("Select a chat: ").strip()
            if sel == "0":
                return
            if not sel.isdigit() or not (1 <= int(sel) <= len(chats)):
                print("Invalid selection.")
                continue

            chosen = chats[int(sel) - 1]
            peer_name = chosen["peer_username"]
            state_path = chosen["state_path"]

            print(f"--- Chat options ({peer_name}) ---")
            print("1. Open Chat")
            print("2. Delete Chat")
            print("3. Cancel")
            opt = input("Select an option: ").strip()

            if opt == "1":
                self._open_chat_session(owner_username, peer_name, state_path)
            elif opt == "2":
                removed_path = self.store.delete_chat(owner_username, peer_name)
                _remove_file_if_exists(removed_path)
                print(f"Deleted chat with {peer_name}.")
            elif opt == "3":
                continue
            else:
                print("Invalid option.")

    def _options_flow(self, owner_username: str) -> bool:
        # Handle account-level actions such as deleting the current account
        while not self._stop_event.is_set():
            print("=== Options ===")
            print("1. Delete Account")
            print("2. Back to Menu")
            choice = input("Select an option: ").strip()

            if choice == "1":
                confirm = input("Confirm Delete Account? (yes/no): ").strip().lower()
                if confirm == "yes":
                    removed_paths = self.store.delete_account(owner_username)
                    for path_str in removed_paths:
                        _remove_file_if_exists(path_str)
                    print("Account deleted.")
                    return True
            elif choice == "2":
                return False
            else:
                print("Invalid option.")
        return False

    def _menu_flow(self, username: str) -> bool:
        # Main authenticated menu; returning True sends the user back to the entry screen
        print("=== Welcome Page ===")
        print(f"Welcome, {username}!")

        while not self._stop_event.is_set():
            print("=== Menu ===")
            print("1. Start a new chat")
            print("2. Chats")
            print("3. Options")
            print("4. Exit/SignOut")
            choice = input("Select an option: ").strip()

            if choice == "1":
                self._start_new_chat_flow(username)
            elif choice == "2":
                self._chats_flow(username)
            elif choice == "3":
                if self._options_flow(username):
                    return True
            elif choice == "4":
                return False
            else:
                print("Invalid option. Enter 1, 2, 3, or 4.")
        return False

    def run(self) -> None:
        # Start the TCP listener in a background daemon thread so messages can arrive anytime
        listener_thread = threading.Thread(
            target=self.server.serve_forever,
            args=(self._on_packet_received,),
            daemon=True,
        )
        listener_thread.start()

        try:
            while not self._stop_event.is_set():
                user = self._entry_screen()
                if not user:
                    break
                with self._io_lock:
                    self.current_user = user
                should_return_to_entry = self._menu_flow(user)
                with self._io_lock:
                    self.current_user = None
                    self.active_peer = None
                    self.active_storage = None
                if not should_return_to_entry:
                    break
        except (KeyboardInterrupt, EOFError):
            self._stop_event.set()
        finally:
            # Stop the server and wait briefly for the background listener thread to exit
            self._stop_event.set()
            self.server.stop()
            listener_thread.join(timeout=2.0)
            print("Exit.")


def build_parser() -> argparse.ArgumentParser:
    # Parse P2P socket flags and MySQL connection settings (defaulting to ratchet_messenger)
    parser = argparse.ArgumentParser(description="Double Ratchet CLI Client (MySQL Store)")
    parser.add_argument("--bind-host", default="127.0.0.1")
    parser.add_argument("--bind-port", type=int, required=True)
    parser.add_argument("--peer-host", default="127.0.0.1")
    parser.add_argument("--peer-port", type=int, required=True)
    parser.add_argument("--db-host", default=os.getenv("MYSQL_HOST", "127.0.0.1"))
    parser.add_argument("--db-port", type=int, default=int(os.getenv("MYSQL_PORT", "3306")))
    parser.add_argument("--db-name", default=os.getenv("MYSQL_DATABASE", "ratchet_messenger"))
    parser.add_argument("--db-user", default=os.getenv("MYSQL_USER", "ratchet_user"))
    parser.add_argument("--db-password", default=os.getenv("MYSQL_PASSWORD", ""))
    return parser


def main() -> int:
    args = build_parser().parse_args()
    db_config = {
        "host": args.db_host,
        "port": args.db_port,
        "database": args.db_name,
        "user": args.db_user,
        "password": args.db_password,
    }
    store = MySqlAuthAndChatStore(db_config)

    # Verify database connectivity and ensure required tables exist before starting the CLI
    try:
        store.ensure_ready()
    except mysql.connector.Error as exc:
        print(f"MySQL connection error: {exc}", file=sys.stderr)
        return 1

    default_storage = SessionStorage(str(STATE_DIR / "default_session.json"))
    crypto = DoubleRatchetCrypto()
    client = TcpMessageClient(args.peer_host, args.peer_port)
    server = TcpMessageServer(args.bind_host, args.bind_port)

    app = SecureCliApp(
        store=store,
        crypto=crypto,
        storage=default_storage,
        client=client,
        server=server,
    )
    app.run()
    return 0


if __name__ == "__main__":
    sys.exit(main())