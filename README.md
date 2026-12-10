# SECCOMMSAPP

SECCOMMSAPP is a Python command-line demonstration of secure two-person messaging. It combines X25519 identity exchange, an educational Double Ratchet implementation, AES-GCM message encryption, TCP transport, and MySQL-backed account/chat storage.

## Features

- Create accounts and sign in from an interactive menu
- Publish and retrieve X25519 public identity keys through MySQL
- Establish peer sessions with a derived shared secret
- Encrypt every message with a unique ratchet message key
- AES-GCM authenticated encryption with associated message-header data
- Persistent ratchet state in per-chat JSON files
- Length-prefixed JSON messages over TCP
- Delivery acknowledgements and bounded retry/backoff
- Out-of-order message keys for delayed-message handling
- Replay, tampering, stale-timestamp, and delayed-delivery demonstrations
- Chat and account deletion

## Project Structure

```text
Code/
├── cli.py            # Interactive application and MySQL
|                       account/chat management
├── Crypto_rachet.py  # X25519 and Double Ratchet
|                       implementation
├── network.py        # TCP framing, client, and server
└── storage.py        # Atomic JSON session-state storage
README.md
App Outline
```

## Requirements

- Python 3.10 or newer
- MySQL or MariaDB
- Python packages:
  - `cryptography`
  - `mysql-connector-python`

Install the packages with:

```powershell
python -m pip install cryptography mysql-connector-python
```

## MySQL Setup

The application creates the `users` and `chats` tables automatically, but the database and login account must exist first.

For example, in MySQL:

```sql
CREATE DATABASE ratchet_messenger
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

CREATE USER 'ratchet_user'@'localhost' IDENTIFIED BY 'change-this-password';
GRANT ALL PRIVILEGES ON ratchet_messenger.* TO 'ratchet_user'@'localhost';
FLUSH PRIVILEGES;
```

Pass database settings through command-line arguments or environment variables:

| Argument | Environment variable | Default |
|---|---|---|
| `--db-host` | `MYSQL_HOST` | `127.0.0.1` |
| `--db-port` | `MYSQL_PORT` | `3306` |
| `--db-name` | `MYSQL_DATABASE` | `ratchet_messenger` |
| `--db-user` | `MYSQL_USER` | `ratchet_user` |
| `--db-password` | `MYSQL_PASSWORD` | empty |

The application will refuse to start if it cannot connect to MySQL.

## Running Two Users on One Computer

Open two PowerShell terminals in the project root. Each process needs a unique listen port and must point to the other process's port.

Terminal 1:

```powershell
python Code/cli.py --bind-port 5001 --peer-host 127.0.0.1 --peer-port 5002 --db-password "change-this-password"
```

Terminal 2:

```powershell
python Code/cli.py --bind-port 5002 --peer-host 127.0.0.1 --peer-port 5001 --db-password "change-this-password"
```

Optional database arguments can replace the defaults:

```powershell
python Code/cli.py `
  --bind-host 127.0.0.1 `
  --bind-port 5001 `
  --peer-host 127.0.0.1 `
  --peer-port 5002 `
  --db-host 127.0.0.1 `
  --db-port 3306 `
  --db-name ratchet_messenger `
  --db-user ratchet_user `
  --db-password "change-this-password"
```

The processes must be running before they exchange messages. A TCP ACK is required for a message to be treated as successfully sent.

## Using the Application

1. Create a different account in each terminal.
2. Sign in to each account.
3. Start a new chat and enter the other username.
4. Type a normal message to send it.
5. Use `/back` to leave the chat.

Inside a chat, the following commands are available:

| Command | Purpose |
|---|---|
| `/back` | Leave the current chat |
| `/state` | Show ratchet counters and keys summary |
| `/hold <message>` | Buffer an encrypted packet locally |
| `/flush` | Send the held packet |
| `/replay` | Resend a copy of the last sent packet |
| `/tamper` | Modify ciphertext and send the modified packet |
| `/stale` | Send a packet with an old timestamp |

## Storage

- Local X25519 identity private keys: `sessions/<username>_identity.json`
- Per-chat Double Ratchet state: `sessions/<owner>__with__<peer>.json`
- Session state is atomically written through a temporary file and `os.replace`.
- Account credentials, public identity keys, and chat metadata are stored in MySQL.

Passwords are stored as PBKDF2-HMAC-SHA256 records with a random 16-byte salt and 200,000 iterations.

## Security Design

- X25519 performs identity-key key agreement.
- HKDF-SHA256 derives root and chain keys.
- AES-256-GCM encrypts message content and authenticates the ratchet header as associated data.
- 12-byte random nonces are generated for encrypted messages.
- The ratchet advances chain keys and creates unique message keys.
- Out-of-order keys are cached up to a configured limit.
- Replay and stale packets are rejected or reported as security alerts.
- Sender ratchet state is rolled back if delivery or authentication fails.

This project is for a cryptography course demonstration. Before using it for real private communication, have its cryptographic and networking design professionally reviewed and add features such as authenticated discovery, forward-secrecy guarantees appropriate to your threat model, secure key storage, and transport/server hardening.