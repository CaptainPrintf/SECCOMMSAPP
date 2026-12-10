import json
import socket
import struct
import time
from typing import Any, Dict, Optional
# Standard library modules for JSON framing, TCP sockets, binary length headers,
# timing/timeouts, and type annotations
LENGTH_PREFIX_STRUCT = struct.Struct("!I")
#
class TransportError(Exception):
    """Raised when a network send or receive operation fails."""

#serialize a ductionary payload as UTF-8 JSON, prefix it with a 4 byte byte length 
# translate the complete frame over the connected tcp socket
def _send_framed_json(sock: socket.socket, payload: Dict[str, Any]) -> None:
    raw = json.dumps(payload).encode("utf-8") # convert python dic into UTF-8 encoded JSON bytes
    frame = LENGTH_PREFIX_STRUCT.pack(len(raw)) + raw # prepend 4 bye unisgned int inidctaor for payload byte
    sock.sendall(frame) # send the full neght prefix + JSON body over the stream 

#reads exact numbeer of byrtes from TCP socket, looping across partial reads and 
# raises transport error  if peer diconnected before expected bytes were received
def _recv_exact(sock: socket.socket, num_bytes: int) -> bytes:
    buf = bytearray()
    while len(buf) < num_bytes: # keep reading remaing bytes til requests byte count is met
        chunk = sock.recv(num_bytes - len(buf)) 
        if not chunk: #if an empty chunk indicates EOF / peer disconnect before full frame arrival
            raise TransportError("Connection closed before expected bytes were received.")
        buf.extend(chunk)
    return bytes(buf)

## Read one length-prefixed frame from the TCP stream, decode UTF-8 JSON, and
# verify that the resulting payload is a JSON object (dictionary)
def _recv_framed_json(sock: socket.socket) -> Dict[str, Any]:
    # read the 4 byte lenght prefix and unpack exat jspn payload size 
    header = _recv_exact(sock, LENGTH_PREFIX_STRUCT.size)
    (msg_len,) = LENGTH_PREFIX_STRUCT.unpack(header)
    raw = _recv_exact(sock, msg_len) # readds full json payload body and parse it inot dict
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict): # raise rtrnapsort error if json not in dict 
        raise TransportError("Decoded network frame is not a JSON object.")
    return data

# Function to handle tcp client wrapper and awaits explicit ack frame from peer, and
#  retries transient failures
class TcpMessageClient:
    def __init__(self, host: str, port: int, timeout: float = 3.0): # initial function for client
        self.host = host
        self.port = port
        self.timeout = timeout
#short lived tcp connection and sends 1 packet to wait ACK packet from peer 
    def send_packet(self, packet: dict) -> bool:
        try:
            print(f"[net] connecting to {self.host}:{self.port}...")
            with socket.create_connection((self.host, self.port), timeout=self.timeout) as sock:
                sock.settimeout(self.timeout)
                _send_framed_json(sock, packet)
                print(f"[net] packet sent to {self.host}:{self.port}, waiting for ACK...")
                resp = _recv_framed_json(sock)
                print(f"[net] received response from {self.host}:{self.port}: {resp}")
                return isinstance(resp, dict) and resp.get("status") == "ACK"
        except Exception as exc:
            print(f"[net] send_packet error for {self.host}:{self.port}: {type(exc).__name__}: {exc}")
            return False

    def send_with_retry(self, packet: dict, retries: int = 3, delay: float = 0.25) -> bool:
        for attempt in range(1, retries + 1):
            print(f"[net] attempt {attempt}/{retries} to {self.host}:{self.port}")
            if self.send_packet(packet):
                return True
            if attempt < retries:
                time.sleep(delay)
        return False

# the tcp server lsitern that wil accpet json packets from peer and 
# invoke a callback handler to respond with "ACK" or "NACK" based on the callback result
class TcpMessageServer:
    #initialize the socket server with bind host, port, and backlog for pending connections
    def __init__(self, bind_host: str, bind_port: int, backlog: int = 16):
        self.bind_host = bind_host
        self.bind_port = bind_port
        self.backlog = backlog
        self._sock: Optional[socket.socket] = None
        self._running = False
# creates configure bind socket, listen on tcop server socket 
    def start(self) -> None:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM) # allows immediate reuse of the address after the server is stopped and restarted
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((self.bind_host, self.bind_port))
        srv.listen(self.backlog) # short accpet timeout lets server_forvevr re-chec self running 
        srv.settimeout(0.5)
        self._sock = srv
        self._running = True
# Marks the server stopped and closes listening socket if open
    def stop(self) -> None:
        self._running = False
        sock = self._sock
        self._sock = None
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

    # Run the accept/receive/acknowledge loop until stopped or an unrecoverable error occurs
    def serve_forever(self, on_packet_received) -> None:
        self.start()
        try:
            while self._running and self._sock is not None:
                try:
                    # Wait up to listening socket's timeout for a client connection
                    conn, _ = self._sock.accept()
                except socket.timeout:
                    continue
                except OSError:
                    if not self._running or self._sock is None:
                        break
                    raise

                with conn:
                    conn.settimeout(3.0)
                    try:
                        # Read one framed JSON packet, pass to handler, and acknowledge
                        packet = _recv_framed_json(conn)
                        on_packet_received(packet)
                        _send_framed_json(conn, {"status": "ACK"})
                    except Exception:
                        # Attempt to return a NACK frame on failure, ignoring socket errors
                        try:
                            _send_framed_json(conn, {"status": "NACK"})
                        except OSError:
                            pass
        finally:
            # Close listening socket and clear running state on loop exit
            self._running = False
            if self._sock is not None:
                try:
                    self._sock.close()
                except OSError:
                    pass
                finally:
                    self._sock = None