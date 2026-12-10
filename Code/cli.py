import argparse
import copy
import getpass
import hashlib
import hmac
import json
import os
import secrets
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

import mysql.connector
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

from crypto_ratchet import DoubleRatchetCrypto
from network import TcpMessageClient, TcpMessageServer
from storage import SessionStorage

STATE_DIR = Path("sessions")
PBKDF2_ITERATIONS = 200_000
MAX_CLOCK_SKEW_SEC = 30.0


def _make_pbkdf2_record(password: str, iterations: int = PBKDF2_ITERATIONS) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return f"pbkdf2_sha256${iterations}${salt.hex()}${digest.hex()}"


def _verify_stored_password(password: str, stored_value: str) -> bool:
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
        return hmac.compare_digest(computed_hex, expected_hex)
    return hmac.compare_digest(password, stored_value)


def _get_or_create_local_identity(username: str) -> str:
    """Persist a local X25519 identity private key per user and return its public key hex."""
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    id_file = STATE_DIR / f"{username}_identity.json"
    if id_file.exists():
        data = json.loads(id_file.read_text(encoding="utf-8"))
        priv = X25519PrivateKey.from_private_bytes(bytes.fromhex(data["priv_hex"]))
    else:
        priv = X25519PrivateKey.generate()
        priv_hex = priv.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
        ).hex()
        id_file.write_text(json.dumps({"priv_hex": priv_hex}, indent=2), encoding="utf-8")

    return priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    ).hex()


def _derive_pair_shared_secret(local_username: str, peer_pub_hex: str) -> bytes:
    """Compute a 32-byte X25519 shared secret between local identity private key and peer's public key."""
    id_file = STATE_DIR / f"{local_username}_identity.json"
    data = json.loads(id_file.read_text(encoding="utf-8"))
    priv = X25519PrivateKey.from_private_bytes(bytes.fromhex(data["priv_hex"]))
    peer_pub = X25519PublicKey.from_public_bytes(bytes.fromhex(peer_pub_hex))
    raw_shared = priv.exchange(peer_pub)
    return hashlib.sha256(raw_shared).digest()


class MySqlAuthAndChatStore:
    """MySQL-backed store for accounts, X25519 public key directory, and chat metadata."""

    def __init__(self, db_config: Dict[str, Any]):
        self.db_config = db_config

    def _connect(self):
        return mysql.connector.connect(**self.db_config)

    def ensure_ready(self) -> None:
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
                    identity_pub_hex VARCHAR(64) DEFAULT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
                """
            )
            # Upgrade existing users table if created before identity_pub_hex was added
            cursor.execute("SHOW COLUMNS FROM users LIKE 'identity_pub_hex'")
            if cursor.fetchone() is None:
                cursor.execute("ALTER TABLE users ADD COLUMN identity_pub_hex VARCHAR(64) DEFAULT NULL")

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

    def create_account(self, username: str, password: str, identity_pub_hex: str) -> bool:
        encoded_hash = _make_pbkdf2_record(password)
        conn = None
        cursor = None
        try:
            conn = self._connect()
            cursor = conn.cursor()
            cursor.execute(
                "INSERT INTO users (username, password_hash, identity_pub_hex) VALUES (%s, %s, %s)",
                (username, encoded_hash, identity_pub_hex),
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

    def sync_identity_pub(self, username: str, identity_pub_hex: str) -> None:
        conn = None
        cursor = None
        try:
            conn = self._connect()
            cursor = conn.cursor()
            cursor.execute(
                "UPDATE users SET identity_pub_hex = %s WHERE username = %s",
                (identity_pub_hex, username),
            )
            conn.commit()
        finally:
            if cursor is not None:
                cursor.close()
            if conn is not None and conn.is_connected():
                conn.close()

    def get_peer_identity_pub(self, username: str) -> Optional[str]:
        conn = None
        cursor = None
        try:
            conn = self._connect()
            cursor = conn.cursor()
            cursor.execute(
                "SELECT identity_pub_hex FROM users WHERE username = %s LIMIT 1",
                (username,),
            )
            row = cursor.fetchone()
            return row[0] if row and row[0] else None
        finally:
            if cursor is not None:
                cursor.close()
            if conn is not None and conn.is_connected():
                conn.close()

    def verify_credentials(self, username: str, password: str) -> bool:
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
        self._io_lock = threading.RLock()
        self._stop_event = threading.Event()

        self.current_user: Optional[str] = None
        self.active_peer: Optional[str] = None
        self.active_storage: Optional[SessionStorage] = None

        self._last_sent_packet: Optional[Dict[str, Any]] = None
        self._held_packet: Optional[Dict[str, Any]] = None

    def _ensure_session_initialized(self, peer_username: str, peer_storage: SessionStorage, is_initiator: bool) -> None:
        """Load existing ratchet state or bootstrap a fresh X25519 Double Ratchet session via MySQL."""
        saved_state = peer_storage.load(DoubleRatchetCrypto.default_state())
        if saved_state and saved_state.get("root_key"):
            self.crypto.load_state(saved_state)
            return

        if not self.current_user:
            raise ValueError("Must be signed in to initialize a ratchet session.")

        peer_id_pub = self.store.get_peer_identity_pub(peer_username)
        if not peer_id_pub:
            raise ValueError(f"Peer '{peer_username}' has no published X25519 identity key in MySQL.")

        shared_secret = _derive_pair_shared_secret(self.current_user, peer_id_pub)
        # Use peer's identity_pub_hex as initial ratchet public key for initiator bootstrap
        self.crypto.load_state(DoubleRatchetCrypto.default_state())
        self.crypto.initialize(
            shared_secret=shared_secret,
            peer_pub_hex=peer_id_pub if is_initiator else None,
            is_initiator=is_initiator,
        )
        peer_storage.save(self.crypto.export_state())

    def _handle_incoming_packet(self, packet: Dict[str, Any]) -> None:
        with self._io_lock:
            if not self.current_user:
                raise ValueError("Client not logged in yet; rejecting incoming packet.")

            sender = packet.get("from") or self.active_peer
            if not sender:
                raise ValueError("Missing sender identifier in packet.")

            # Resolve the exact per-peer storage even if receiver hasn't opened the chat screen yet
            if self.active_peer == sender and self.active_storage is not None:
                target_storage = self.active_storage
            else:
                state_path = self.store.get_or_create_chat(self.current_user, sender)
                target_storage = SessionStorage(state_path)
                self._ensure_session_initialized(sender, target_storage, is_initiator=False)

            snapshot = self.crypto.export_state()
            try:
                sent_ts = float(packet.get("sent_ts", 0.0))
                skew = abs(time.time() - sent_ts)
                if skew > MAX_CLOCK_SKEW_SEC:
                    raise ValueError(f"Time-consistency violation: skew {skew:.2f}s > {MAX_CLOCK_SKEW_SEC}s")

                plaintext = self.crypto.decrypt(packet)
                target_storage.save(self.crypto.export_state())

                hdr = packet["header"]
                if self.active_peer == sender:
                    print(
                        f"\n[{sender} | n={hdr['n']}, pn={hdr['pn']}, skew={skew*1000:.1f}ms]: {plaintext}\n"
                        f"{self.current_user} -> {self.active_peer}> ",
                        end="",
                        flush=True,
                    )
                else:
                    print(
                        f"\n[incoming from {sender} | n={hdr['n']}]: {plaintext}",
                        flush=True,
                    )
            except Exception as exc:
                self.crypto.load_state(snapshot)
                print(f"\n[SECURITY ALERT - REJECTED & ROLLED BACK]: {exc}", flush=True)
                raise

    def _login_flow(self) -> Optional[str]:
        while not self._stop_event.is_set():
            print("\n=== Login Page ===")
            username = input("Username: ").strip()
            password = getpass.getpass("Password: ")
            if not username or not password:
                print("Failure: Username and password are required.")
                return None
            if self.store.verify_credentials(username, password):
                pub_hex = _get_or_create_local_identity(username)
                self.store.sync_identity_pub(username, pub_hex)
                return username
            print("Failure: Invalid username or password.")
            retry = input("Try again? (y/n): ").strip().lower()
            if retry != "y":
                return None
        return None

    def _create_account_flow(self) -> None:
        print("\n=== Create a New Account ===")
        username = input("Username: ").strip()
        password = getpass.getpass("Password: ")
        if not username or not password:
            print("Username and password cannot be empty.")
            return
        pub_hex = _get_or_create_local_identity(username)
        if self.store.create_account(username, password, pub_hex):
            print("Account and X25519 identity public key stored in MySQL.")
        else:
            print("Username already exists.")

    def _entry_screen(self) -> Optional[str]:
        while not self._stop_event.is_set():
            print("\n--- Start ---")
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

    def _load_chat_session(self, peer_username: str, state_path: str) -> None:
        with self._io_lock:
            self.active_peer = peer_username
            self.active_storage = SessionStorage(state_path)
            self._ensure_session_initialized(peer_username, self.active_storage, is_initiator=True)

    def _open_chat_session(self, owner_username: str, peer_username: str, state_path: str) -> None:
        self._load_chat_session(peer_username, state_path)
        print(f"\n=== Chat with {peer_username} ===")
        print("Commands: /back | /state | /hold <msg> | /flush | /replay | /tamper | /stale")

        try:
            while not self._stop_event.is_set():
                line = input(f"{owner_username} -> {peer_username}> ").strip()
                if not line:
                    continue
                if line == "/back":
                    break
                if line == "/state":
                    with self._io_lock:
                        st = self.crypto.state
                        print(
                            f"Ns={st['Ns']} | Nr={st['Nr']} | PN={st['PN']} | "
                            f"SkippedKeys={len(st['skipped_keys'])} | "
                            f"RootKey={str(st['root_key'])[:12]}..."
                        )
                    continue
                if line.startswith("/hold "):
                    with self._io_lock:
                        pkt = self.crypto.encrypt(line[6:])
                        pkt["from"] = owner_username
                        pkt["to"] = peer_username
                        pkt["sent_ts"] = time.time()
                        assert self.active_storage is not None
                        self.active_storage.save(self.crypto.export_state())
                        self._held_packet = pkt
                        print(f"[DEMO] Held packet n={pkt['header']['n']} locally. Send another message, then type /flush.")
                    continue
                if line == "/flush":
                    if not self._held_packet:
                        print("[DEMO] No held packet buffered.")
                        continue
                    pkt = self._held_packet
                    self._held_packet = None
                    ok = self.client.send_with_retry(pkt)
                    print(f"[DEMO] Flushed delayed packet n={pkt['header']['n']}: {'ACK' if ok else 'NACK'}")
                    continue
                if line == "/replay":
                    if not self._last_sent_packet:
                        print("[ATTACK SIM] Send at least one message first.")
                        continue
                    replayed = copy.deepcopy(self._last_sent_packet)
                    replayed["sent_ts"] = time.time()
                    ok = self.client.send_packet(replayed)
                    print(f"[ATTACK SIM - REPLAY] Peer response: {'ACCEPTED' if ok else 'NACK / REJECTED'}")
                    continue
                if line == "/tamper":
                    if not self._last_sent_packet:
                        print("[ATTACK SIM] Send at least one message first.")
                        continue
                    tampered = copy.deepcopy(self._last_sent_packet)
                    ct = bytearray.fromhex(tampered["ciphertext"])
                    ct[0] ^= 0xFF
                    tampered["ciphertext"] = bytes(ct).hex()
                    tampered["sent_ts"] = time.time()
                    ok = self.client.send_packet(tampered)
                    print(f"[ATTACK SIM - TAMPER] Peer response: {'ACCEPTED' if ok else 'NACK / REJECTED'}")
                    continue
                if line == "/stale":
                    with self._io_lock:
                        pkt = self.crypto.encrypt("Stale packet outside time window")
                        pkt["from"] = owner_username
                        pkt["to"] = peer_username
                        pkt["sent_ts"] = time.time() - 120.0
                        assert self.active_storage is not None
                        self.active_storage.save(self.crypto.export_state())
                    ok = self.client.send_packet(pkt)
                    print(f"[ATTACK SIM - STALE TS] Peer response: {'ACCEPTED' if ok else 'NACK / REJECTED'}")
                    continue

                with self._io_lock:
                    snapshot = self.crypto.export_state()
                    packet = self.crypto.encrypt(line)
                    packet["from"] = owner_username
                    packet["to"] = peer_username
                    packet["sent_ts"] = time.time()
                    sent = self.client.send_with_retry(packet)
                    if sent:
                        assert self.active_storage is not None
                        self.active_storage.save(self.crypto.export_state())
                        self._last_sent_packet = copy.deepcopy(packet)
                        print(f"[{owner_username}]: {line}")
                    else:
                        # Roll back sender chain if peer is offline or rejected the frame
                        self.crypto.load_state(snapshot)
                        print("[error]: Message delivery failed (peer offline or NACK returned).")
        finally:
            with self._io_lock:
                self.active_peer = None
                self.active_storage = None

    def _start_new_chat_flow(self, owner_username: str) -> None:
        print("\n=== Start a New Chat ===")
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
        while not self._stop_event.is_set():
            chats = self.store.list_chats(owner_username)
            print("\n=== Chats ===")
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

            print(f"\n--- Chat options ({peer_name}) ---")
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
        while not self._stop_event.is_set():
            print("\n=== Options ===")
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
        print("\n=== Welcome Page ===")
        print(f"Welcome, {username}!")

        while not self._stop_event.is_set():
            print("\n=== Menu ===")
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
        listener_thread = threading.Thread(
            target=self.server.serve_forever,
            args=(self._handle_incoming_packet,),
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
            self._stop_event.set()
            self.server.stop()
            listener_thread.join(timeout=2.0)
            print("\nExit.")


def build_parser() -> argparse.ArgumentParser:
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
