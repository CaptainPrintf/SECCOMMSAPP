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
    def send_packet(self, packet: Dict[str, Any]) -> bool:
        try: # Establishes tcp connection, with a certyain connection timenout, awaits ack frame
            with socket.create_connection((self.host, self.port), timeout=self.timeout) as sock:
                sock.settimeout(self.timeout)
                _send_framed_json(sock, packet)
                ack = _recv_framed_json(sock) # right here is where client waits fro peer ack frame
                return ack.get("status") == "ACK"
        except (OSError, json.JSONDecodeError, TransportError): # treats socket erros
            return False
# function for resending a packet with rety=ry logic for max_retiresd times with + sleep intervals between each 
    def send_with_retry( self, packet: Dict[str, Any],max_retries: int = 3,backoff_sec: float = 0.5,) -> bool:
        for attempt in range(1, max_retries + 1): # loop to send packet for max_retries 
            if self.send_packet(packet):
                return True
            if attempt < max_retries: # sleep interval between retries
                time.sleep(backoff_sec * attempt)  #increasing with each attempt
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
# Marks the server stopped and close loistening socket  if open 
    def stop(self) -> None:
        self._running = False
        if self._sock is not None:
            try:
                self._sock.close()
            finally:
                self._sock = None
# run the simple accpet/recieve/aknowldege loop until stopped or an unrecoverable error occurs 
    def serve_forever(self, on_packet_received) -> None:
        self.start()
        try:
            while self._running and self._sock is not None:
                try:  # wait up too listening socket's timeout (0.5s) for a client coonenection ;
                    conn, _ = self._sock.accept() 
                except socket.timeout:
                    continue # loop arouynf so it does not hang in accept 
                with conn:#when leaving this block closes per-slient connection when leaving this block
                    conn.settimeout(3.0)
                    try: # reads one frame JSOn packet, passes it to higher leve handler 
                        packet = _recv_framed_json(conn)
                        on_packet_received(packet)
                        _send_framed_json(conn, {"status": "ACK"})
                    except Exception: # attmepts to return a "NACK" frame on failure ignoring socket 
                        try: # write error sif remote client disconnnected alrerady 
                            _send_framed_json(conn, {"status": "NACK"})
                        except OSError:
                            pass
        finally: # close listening socket and clear running state on loop exits
            self.stop()