import argparse
import copy
import hashlib
import json
import sys
import threading
import time
from typing import Any, Dict, Optional

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

from Crypto_rachet import DoubleRatchetCrypto
from network import TcpMessageClient, TcpMessageServer
from storage import SessionStorage

MAX_CLOCK_SKEW_SEC = 30.0  # Reject messages outside +/- 30s real-time window


class SecureChatNode:
    def __init__(
        self,
        role: str,
        listen_host: str,
        listen_port: int,
        peer_host: str,
        peer_port: int,
        state_path: str,
        room_secret: str = "CSEC5323-DEMO-PSK",
    ):
        self.role = role.lower()
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.peer_host = peer_host
        self.peer_port = peer_port
        self.room_secret = room_secret

        self.storage = SessionStorage(state_path)
        self.lock = threading.RLock()
        self.ratchet = DoubleRatchetCrypto()
        self.client = TcpMessageClient(peer_host, peer_port, timeout=3.0)
        self.server = TcpMessageServer(listen_host, listen_port)

        self._handshake_event = threading.Event()
        self._last_sent_packet: Optional[Dict[str, Any]] = None
        self._buffered_packet: Optional[Dict[str, Any]] = None

        # Bootstrap identity keypair used only for initial session agreement
        self._bootstrap_priv = X25519PrivateKey.generate()
        self._bootstrap_pub_hex = self._bootstrap_priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        ).hex()

        if self.storage.exists():
            saved = self.storage.load(DoubleRatchetCrypto.default_state())
            if saved.get("root_key"):
                self.ratchet = DoubleRatchetCrypto(saved)
                self._handshake_event.set()
                print(f"[{self.role.upper()}] Loaded existing Double Ratchet session from {state_path}")

    def _derive_initial_root_key(self, peer_bootstrap_pub_hex: str) -> bytes:
        peer_pub = X25519PublicKey.from_public_bytes(bytes.fromhex(peer_bootstrap_pub_hex))
        dh_shared = self._bootstrap_priv.exchange(peer_pub)
        return hashlib.sha256(dh_shared + self.room_secret.encode("utf-8")).digest()

    def _handle_incoming_packet(self, packet: Dict[str, Any]) -> None:
        pkt_type = packet.get("type", "MSG")

        # 1. Initial Handshake Control Frames
        if pkt_type == "HANDSHAKE_INIT":
            with self.lock:
                peer_boot_pub = packet["bootstrap_pub"]
                peer_ratchet_pub = packet["ratchet_pub"]
                root_key = self._derive_initial_root_key(peer_boot_pub)

                # Responder initializes without peer_pub_hex; first message triggers dh_ratchet
                self.ratchet.initialize(shared_secret=root_key, peer_pub_hex=None, is_initiator=False)
                self.storage.save(self.ratchet.state)
                self._handshake_event.set()

            ack_payload = {
                "type": "HANDSHAKE_ACK",
                "bootstrap_pub": self._bootstrap_pub_hex,
                "ratchet_pub": self.ratchet.get_public_key_hex(),
            }
            self.client.send_with_retry(ack_payload)
            print(f"\r[{self.role.upper()}] Handshake completed with initiator.\n> ", end="", flush=True)
            return

        if pkt_type == "HANDSHAKE_ACK":
            with self.lock:
                peer_boot_pub = packet["bootstrap_pub"]
                peer_ratchet_pub = packet["ratchet_pub"]
                root_key = self._derive_initial_root_key(peer_boot_pub)

                self.ratchet.initialize(
                    shared_secret=root_key,
                    peer_pub_hex=peer_ratchet_pub,
                    is_initiator=True,
                )
                self.storage.save(self.ratchet.state)
                self._handshake_event.set()
            print(f"\r[{self.role.upper()}] Handshake ACK received. Session ready.\n> ", end="", flush=True)
            return

        # 2. Encrypted Double Ratchet Message Frame (with Transactional Rollback)
        with self.lock:
            snapshot = copy.deepcopy(self.ratchet.state)
            try:
                sent_ts = float(packet.get("sent_ts", 0.0))
                now = time.time()
                skew = abs(now - sent_ts)
                if skew > MAX_CLOCK_SKEW_SEC:
                    raise ValueError(f"Time-consistency violation: packet timestamp skew {skew:.2f}s > {MAX_CLOCK_SKEW_SEC}s")

                plaintext = self.ratchet.decrypt(packet)
                self.storage.save(self.ratchet.state)

                hdr = packet["header"]
                print(
                    f"\r[PEER | n={hdr['n']}, pn={hdr['pn']}, skew={skew*1000:.1f}ms]: {plaintext}\n> ",
                    end="",
                    flush=True,
                )
            except Exception as exc:
                # Roll back ratchet state so invalid/replayed/tampered packets never corrupt chains
                self.ratchet.state = snapshot
                print(
                    f"\r[SECURITY ALERT - REJECTED & ROLLED BACK]: {exc}\n> ",
                    end="",
                    flush=True,
                )
                raise

    def perform_handshake_if_needed(self) -> None:
        if self._handshake_event.is_set():
            return

        if self.role == "alice":
            print(f"[ALICE] Initiating X25519 handshake with {self.peer_host}:{self.peer_port}...")
            init_payload = {
                "type": "HANDSHAKE_INIT",
                "bootstrap_pub": self._bootstrap_pub_hex,
                "ratchet_pub": "",
            }
            while not self._handshake_event.is_set():
                if self.client.send_packet(init_payload):
                    self._handshake_event.wait(timeout=2.0)
                else:
                    time.sleep(1.0)
        else:
            print(f"[BOB] Listening on {self.listen_host}:{self.listen_port} for Alice's handshake...")
            self._handshake_event.wait()

    def send_text(self, text: str, delay_buffer: bool = False) -> None:
        with self.lock:
            packet = self.ratchet.encrypt(text)
            packet["type"] = "MSG"
            packet["sent_ts"] = time.time()
            self.storage.save(self.ratchet.state)
            self._last_sent_packet = copy.deepcopy(packet)

        if delay_buffer:
            self._buffered_packet = packet
            print("[DEMO] Packet #1 encrypted and HELD locally (simulating network delay). Send another message, then type /flush.")
            return

        ok = self.client.send_with_retry(packet)
        if not ok:
            print("[ERROR] Failed to deliver packet (peer offline or NACK returned).")

    def flush_buffered(self) -> None:
        if not self._buffered_packet:
            print("[DEMO] No delayed packet buffered.")
            return
        pkt = self._buffered_packet
        self._buffered_packet = None
        ok = self.client.send_with_retry(pkt)
        print(f"[DEMO] Flushed delayed out-of-order packet (n={pkt['header']['n']}): {'ACK' if ok else 'NACK'}")

    def simulate_replay(self) -> None:
        if not self._last_sent_packet:
            print("[ATTACK SIM] Send at least one message first.")
            return
        replayed = copy.deepcopy(self._last_sent_packet)
        replayed["sent_ts"] = time.time()  # Even with fresh outer timestamp, ratchet rejects reused key/n
        ok = self.client.send_packet(replayed)
        print(f"[ATTACK SIM - REPLAY] Peer response: {'ACCEPTED (UNEXPECTED)' if ok else 'NACK / REJECTED'}")

    def simulate_tamper(self) -> None:
        if not self._last_sent_packet:
            print("[ATTACK SIM] Send at least one message first.")
            return
        tampered = copy.deepcopy(self._last_sent_packet)
        ct_bytes = bytearray.fromhex(tampered["ciphertext"])
        ct_bytes[0] ^= 0xFF  # Flip bits in ciphertext
        tampered["ciphertext"] = bytes(ct_bytes).hex()
        tampered["sent_ts"] = time.time()
        ok = self.client.send_packet(tampered)
        print(f"[ATTACK SIM - BIT-FLIP TAMPER] Peer response: {'ACCEPTED (UNEXPECTED)' if ok else 'NACK / REJECTED'}")

    def simulate_stale_timestamp(self) -> None:
        with self.lock:
            pkt = self.ratchet.encrypt("Delayed packet outside time window")
            pkt["type"] = "MSG"
            pkt["sent_ts"] = time.time() - 120.0  # 2 minutes old
            self.storage.save(self.ratchet.state)
        ok = self.client.send_packet(pkt)
        print(f"[ATTACK SIM - STALE TIMESTAMP] Peer response: {'ACCEPTED (UNEXPECTED)' if ok else 'NACK / REJECTED'}")

    def print_state(self) -> None:
        with self.lock:
            st = self.ratchet.state
            print(
                f"Ns={st['Ns']} | Nr={st['Nr']} | PN={st['PN']} | "
                f"SkippedKeys={len(st['skipped_keys'])} | "
                f"RootKey={str(st['root_key'])[:12]}..."
            )

    def run(self) -> None:
        srv_thread = threading.Thread(
            target=self.server.serve_forever,
            args=(self._handle_incoming_packet,),
            daemon=True,
        )
        srv_thread.start()

        self.perform_handshake_if_needed()

        print("\nCommands: /hold <msg> | /flush | /replay | /tamper | /stale | /state | /quit")
        try:
            while True:
                line = input("> ").strip()
                if not line:
                    continue
                if line == "/quit":
                    break
                elif line == "/state":
                    self.print_state()
                elif line.startswith("/hold "):
                    self.send_text(line[6:], delay_buffer=True)
                elif line == "/flush":
                    self.flush_buffered()
                elif line == "/replay":
                    self.simulate_replay()
                elif line == "/tamper":
                    self.simulate_tamper()
                elif line == "/stale":
                    self.simulate_stale_timestamp()
                else:
                    self.send_text(line)
        except (KeyboardInterrupt, EOFError):
            pass
        finally:
            self.server.stop()
            print("\nSession closed.")


def main() -> None:
    parser = argparse.ArgumentParser(description="CSEC 5323 Double Ratchet Secure CLI Chat")
    parser.add_argument("--role", choices=["alice", "bob"], required=True, help="Peer role (alice=initiator, bob=responder)")
    parser.add_argument("--listen-host", default="127.0.0.1")
    parser.add_argument("--listen-port", type=int, required=True)
    parser.add_argument("--peer-host", default="127.0.0.1")
    parser.add_argument("--peer-port", type=int, required=True)
    parser.add_argument("--state-file", default=None, help="Path to JSON state file")
    args = parser.parse_args()

    state_file = args.state_file or f".state_{args.role}.json"
    node = SecureChatNode(
        role=args.role,
        listen_host=args.listen_host,
        listen_port=args.listen_port,
        peer_host=args.peer_host,
        peer_port=args.peer_port,
        state_path=state_file,
    )
    node.run()


if __name__ == "__main__":
    main()
