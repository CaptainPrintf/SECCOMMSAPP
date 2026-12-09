#Standard Library modules for JSON and OS level operations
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

class DoubleRatchetCrypto: # main class for the algorithim 
    def __init__(self, state: Optional[Dict[str, Any]] = None): #initilaize egnine with existing state dict
        self.state: Dict[str, Any] = state if state  is not None else self.default_state()
    @staticmethod
    def default_state() -> Dict[str, Any]: # default old 
        return{
            "dhex_private": None,      # Hex-encoded local X25519 private key
            "dhex_remote": None,       # Hex-encoded peer X25519 public key
            "root_key": None,        # Hex-encoded root key used to derive new chain keys
            "send_chain_key": None,  # Hex-encoded symmetric chain key for outgoing messages
            "recv_chain_key": None,  # Hex-encoded symmetric chain key for incoming messages
            "NmsgCurrent": 0,        # Number of messages sent in the current sending chain
            "Nexrecive": 0,                 # Next expected message number in the current receiving chain
            "PrevChLen": 0,                 # Previous sending chain length prior to a DH ratchet step
            "skipped_keys": {},      # Cached message keys for out-of-order packets
        }
    @staticmethod # Chain Key KDF: advances a symmetric chain one step forward, returning the
    # next 32-byte chain key and a single-use 32-byte message key for one payload
    def _kdf_rk(rk: bytes, dh_out: bytes) -> Tuple[bytes, bytes]:
        next_ck = HKDF( algorithm=hashes.SHA256(),length=64,salt=rk,info=b"ChainStep",).derive(ck)
        msg_key = HKDF(algorithm=hashes.SHA256(), length=32,salt=None,info=b"MessageKey",).derive(ck)
        return next_ck, msg_key
    @staticmethod
    def _kdf_ck(ck: bytes) -> Tuple[bytes, bytes]:
        next_ck = HKDF(algorithm=hashes.SHA256(),length=32,salt=None,info=b"ChainStep",).derive(ck)
        msg_key = HKDF(algorithm=hashes.SHA256(), length=32,salt=None,info=b"MessageKey",).derive(ck)
        return next_ck, msg_key
    # Generate a fresh X25519 keypair and return both private and public keys
    # as hex strings for easy storage in state dicts and JSON headers
    @staticmethod
    def _generate_x25519_keypair() -> Tuple[str, str]:
        private_key = X25519PrivateKey.generate()
        private_hex = private_key.private_bytes(encoding=serialization.Encoding.Raw,format=serialization.PrivateFormat.Raw).hex()
        public_key = private_key.public_key().public_bytes(encoding=serialization.Encoding.Raw,format=serialization.PublicFormat.Raw).hex()
        return private_hex, public_key
    def get_public_key_hex(self) -> str:
        if not self.state["dhex_private"]:
            raise ValueError("Local private key is not set.")
        private_key = X25519PrivateKey.from_private_bytes(bytes.fromhex(self.state["dhex_private"]))
        return private_key.public_key().public_bytes(encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw).hex()
    def initialize(self,shared_secret: bytes,peer_pub_hex: Optional[str] = None,is_initiator: bool = True,) -> Dict[str, Any]:
        priv_hex, _ = self._generate_x25519_pair()
        self.state["dh_private"] = priv_hex
        self.state["dh_remote"] = peer_pub_hex
        self.state["Ns"] = 0
        self.state["Nr"] = 0
        self.state["PN"] = 0
        self.state["skipped_keys"] = {}
        if is_initiator and peer_pub_hex: #initiator in x255519 key exchange, derive root key and sending chain key
            private_key = X25519PrivateKey.from_private_bytes(bytes.fromhex(priv_hex))
            peer_public_key = X25519PublicKey.from_public_bytes(bytes.fromhex(peer_pub_hex))
            dh_out = private_key.exchange(peer_public_key)
            self.state["root_key"] = rk.hex()
            self.state["send_chain_key"] = ck_s.hex()
            self.state["recv_chain_key"] = ck_r.hex()
            self.state["recv_chain_key"] = None
        else: #without peer public key, just set root key and leave chain keys for later
            self.state["root_key"] = shared_secret
            self.state["send_chain_key"] = None
            self.state["recv_chain_key"] = None
        return self.state
    # Perform a full Diffie-Hellman ratchet step when a new remote X25519 public key arrives, rotating both receiving and sending symmetric chains and refreshing the local keypair
    def dh_ratchet(self, peer_pub_hex: str) -> None:
        if not self.state["dh_private"]: #Ensure keys exuist before the exchange, if not raise error
            raise ValueError("Ratchet root key or local Dh key missing .")
        self.state["PN"] = self.state["Ns"]
        self.state["Ns"] = 0
        self.state["Nr"] = 0
        self.state["dh_remote"] = remote_pub_hex # records how many messages were sent in the previous sending chain before the ratchet step
        # Reconstruct keys and derive a new receiving chain key from the current local private key
        priv_key=x25519PrivateKey.from_private_bytes(bytes.fromhex(self.state["dh_private"]))
        remote_pub_key = X25519PublicKey.from_public_bytes(bytes.fromhex(peer_pub_hex))
        rk= bytes.fromhex(self.state["root_key"])
        dh_recv = priv_key.exchange(remote_pub_key)
        rk,ck_r = self._kdf_rk(rk, dh_recv)
        self.state["root_key"] = ck_r.hex()
        new_priv_hex, _ = self._generate_x25519_keypair()
        self.state["dh_private"] = new_priv_hex
        newprov_key = X25519PrivateKey.from_private_bytes(bytes.fromhex(new_priv_hex))
        dh_send = newprov_key.exchange(remote_pub_key)
        rk, ck_s = self._kdf_rk(rk, dh_send)
        self.state["root_key"] = rk.hex()
        self.state["send_chain_key"] = ck_s.hex()
    
        
