#Standard Library modules for JSON and OS level operations

import copy
import json
import os
from typing import Any, Dict, Optional, Tuple #Documens expected inputs and return shapes across different methods
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF 
#cryptography library for secure key exchange and encryption and decryption operations
#hahses SHA-256 x25519Private key - EEC DFH key exhcange AESGCM - AES Galois Counter Mode for symmetric encryption and decryption
MAX_SKIP = 100 #Upper bound on how many missed message keys can be derived and portect against DOS loops

class DoubleRatchetCrypto:
    def __init__(self, state: Optional[Dict[str, Any]] = None):
        self.state: Dict[str, Any] = self.default_state()
        if isinstance(state, dict) and state:
            self.load_state(state)

    def load_state(self, state: Optional[Dict[str, Any]]) -> None:
        base_state = self.default_state()
        if isinstance(state, dict) and state:
            base_state.update(state)
        self.state = base_state

    def export_state(self) -> Dict[str, Any]:
        return copy.deepcopy(self.state)

    @staticmethod
    def default_state() -> Dict[str, Any]:
        return {
            "dh_private": None,
            "dh_remote": None,
            "root_key": None,
            "send_chain_key": None,
            "recv_chain_key": None,
            "Ns": 0,
            "Nr": 0,
            "PN": 0,
            "skipped_keys": {},
        }
# Derive a new 32-byte root key and 32-byte chain key from the current root key (salt)
# and the X25519 Diffie-Hellman output using HKDF-SHA256 with domain separation.
    @staticmethod
    def _kdf_rk(rk: bytes, dh_out: bytes) -> Tuple[bytes, bytes]:
        derived = HKDF(
            algorithm=hashes.SHA256(),
            length=64,
            salt=rk,
            info=b"RootChainStep",
        ).derive(dh_out)
        return derived[:32], derived[32:]
# Advance a sending or receiving chain key forward by one step and derive a single-use
# message key so each message uses fresh key material.
    @staticmethod
    def _kdf_ck(ck: bytes) -> Tuple[bytes, bytes]:
        next_ck = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=b"ChainStep",
        ).derive(ck)
        msg_key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=b"MessageKey",
        ).derive(ck)
        return next_ck, msg_key
# Update the peer public key, compute a new X25519 shared secret, and ratchet the root/chain
# keys when a new remote ephemeral/identity key arrives.
    @staticmethod
    def _generate_x25519_keypair() -> Tuple[str, str]:
        private_key = X25519PrivateKey.generate()
        private_hex = private_key.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        ).hex()
        public_hex = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        ).hex()
        return private_hex, public_hex
# Generate a fresh X25519 private key and derive its raw hex private and public keys.
# Ensure a local X25519 private key exists, then return its raw public key as hex.
    def get_public_key_hex(self) -> str:
        if not self.state.get("dh_private"):
            priv_hex, _ = self._generate_x25519_keypair()
            self.state["dh_private"] = priv_hex
        private_key = X25519PrivateKey.from_private_bytes(bytes.fromhex(self.state["dh_private"]))
        return private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        ).hex()

    def initialize(
        self,
        shared_secret: bytes,
        peer_pub_hex: Optional[str] = None,
        is_initiator: bool = True,
    ) -> Dict[str, Any]: # Reset session state with a new local DH keypair and the initial shared root key.
        priv_hex, _ = self._generate_x25519_keypair()
        rk_bytes = (
            shared_secret
            if isinstance(shared_secret, (bytes, bytearray))
            else bytes.fromhex(str(shared_secret))
        )
        self.state = self.default_state()
        self.state["dh_private"] = priv_hex
        self.state["dh_remote"] = peer_pub_hex
        self.state["root_key"] = rk_bytes.hex()
# Initiator immediately derives its first sending chain key from the peer's public key
        if is_initiator and peer_pub_hex:
            private_key = X25519PrivateKey.from_private_bytes(bytes.fromhex(priv_hex))
            peer_public_key = X25519PublicKey.from_public_bytes(bytes.fromhex(peer_pub_hex))
            dh_out = private_key.exchange(peer_public_key)
            next_rk, ck_s = self._kdf_rk(rk_bytes, dh_out)
            self.state["root_key"] = next_rk.hex()
            self.state["send_chain_key"] = ck_s.hex()
            self.state["recv_chain_key"] = None
        else: # Responder waits for the first incoming packet to trigger DH ratcheting.
            self.state["send_chain_key"] = None
            self.state["recv_chain_key"] = None

        return self.state
# Advance the DH ratchet when receiving a new remote public key: save prior send count
# (PN), reset message counters, update remote DH key, and derive new recv/send chains.
    def dh_ratchet(self, peer_pub_hex: str) -> None:
        if not self.state.get("dh_private") or not self.state.get("root_key"):
            raise ValueError("Ratchet root key or local DH key missing.")
        self.state["PN"] = self.state["Ns"]
        self.state["Ns"] = 0
        self.state["Nr"] = 0
        self.state["dh_remote"] = peer_pub_hex
# Derive the new receiving chain key using current local private key and new remote public key.
        priv_key = X25519PrivateKey.from_private_bytes(bytes.fromhex(self.state["dh_private"]))
        remote_pub_key = X25519PublicKey.from_public_bytes(bytes.fromhex(peer_pub_hex))
        rk = bytes.fromhex(self.state["root_key"])
        dh_recv = priv_key.exchange(remote_pub_key)
        rk, ck_r = self._kdf_rk(rk, dh_recv)
        self.state["recv_chain_key"] = ck_r.hex()
# Generate a fresh local DH keypair and derive the next root key and sending chain key.
        new_priv_hex, _ = self._generate_x25519_keypair()
        self.state["dh_private"] = new_priv_hex
        new_priv_key = X25519PrivateKey.from_private_bytes(bytes.fromhex(new_priv_hex))
        dh_send = new_priv_key.exchange(remote_pub_key)
        rk, ck_s = self._kdf_rk(rk, dh_send)
        self.state["root_key"] = rk.hex()
        self.state["send_chain_key"] = ck_s.hex()
# Precompute and cache message keys up to `until` so delayed or out-of-order packets
# can still be decrypted later without losing synchronization.
    def _skip_message_keys(self, until: int) -> None:
        if until - self.state["Nr"] > MAX_SKIP:
            raise ValueError("Exceeded maximum skipped message keys.")
        if not self.state.get("recv_chain_key"):
            return
        ck_r = bytes.fromhex(self.state["recv_chain_key"])
        remote_dh = self.state.get("dh_remote") or ""
        while self.state["Nr"] < until:
            ck_r, msg_key = self._kdf_ck(ck_r)
            skipped_id = f"{remote_dh}:{self.state['Nr']}"
            self.state["skipped_keys"][skipped_id] = msg_key.hex()
            self.state["Nr"] += 1
        self.state["recv_chain_key"] = ck_r.hex()
# Step the sending chain key forward to get a one-time message key and increment Ns.
    def encrypt(self, plaintext: str) -> Dict[str, Any]:
        if not self.state.get("send_chain_key"):
            raise ValueError("Sending chain key is not established.")
        ck_s = bytes.fromhex(self.state["send_chain_key"])
        next_ck_s, msg_key = self._kdf_ck(ck_s)
        self.state["send_chain_key"] = next_ck_s.hex()
# Build the unencrypted ratchet header and bind it as AES-GCM associated data (AAD).
        header = {
            "dh_pub": self.get_public_key_hex(),
            "pn": self.state["PN"],
            "n": self.state["Ns"],
        }
        self.state["Ns"] += 1

        nonce = os.urandom(12)
        aad = json.dumps(header, sort_keys=True).encode("utf-8")
        ciphertext = AESGCM(msg_key).encrypt(nonce, plaintext.encode("utf-8"), aad)
        return {
            "header": header,
            "nonce": nonce.hex(),
            "ciphertext": ciphertext.hex(),
        }
# Extract header metadata and canonical AAD bytes for authenticated decryption.
    def decrypt(self, packet: Dict[str, Any]) -> str:
        header = packet["header"]
        remote_dh = header["dh_pub"]
        pn = int(header["pn"])
        n = int(header["n"])
        aad = json.dumps(header, sort_keys=True).encode("utf-8")
        skipped_id = f"{remote_dh}:{n}"
# Use a cached skipped key if available; otherwise ratchet DH/receive chain as needed.
        if skipped_id in self.state["skipped_keys"]:
            msg_key = bytes.fromhex(self.state["skipped_keys"].pop(skipped_id))
        else:
            if remote_dh != self.state.get("dh_remote"):
                self._skip_message_keys(pn)
                self.dh_ratchet(remote_dh)
            if n > self.state["Nr"]:
                self._skip_message_keys(n)
            if not self.state.get("recv_chain_key"):
                raise ValueError("Receiving chain key is not established.")
            ck_r = bytes.fromhex(self.state["recv_chain_key"])
            next_ck_r, msg_key = self._kdf_ck(ck_r)
            self.state["recv_chain_key"] = next_ck_r.hex()
            self.state["Nr"] += 1
# Verify authentication tag and decrypt ciphertext into UTF-8 plaintext.
        plaintext_bytes = AESGCM(msg_key).decrypt(
            bytes.fromhex(packet["nonce"]),
            bytes.fromhex(packet["ciphertext"]),
            aad,
        )
        return plaintext_bytes.decode("utf-8")


        
