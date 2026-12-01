# CSC 154 Secure Chat Server and Client App

Authors: Carl B. and Madison H.

This project is a terminal-based, end-to-end encrypted chat application. The
server relays encrypted messages and users' public keys, while each client
decrypts and verifies messages with RSA and AES-GCM.

## Requirements

- Python 3
- The `cryptography` package

Install the dependency from the project directory:

```powershell
python -m pip install cryptography
```

## Start the Server

Open a terminal in the project directory and run:

```powershell
python chat_server.py <port>
```

On successful startup, the server prints:

```text
Secure chat server started.
Listening on port ####; logs: secure_logs
```

Use a port between 1 and 65535. The server listens on all network interfaces,
so clients on the same computer can use the same host and clients on another
computer can use the server computer's IP address.

Stop the server with `Ctrl+C`.

## Start a Client

Open a second terminal and connect to a server on the same computer:

```powershell
python chat_client.py <host> <port>
```

For a server on another computer, replace <host> with the server computer's
IP address.

Repeat this in additional terminals to create multiple users.

## Use the Chat

At the client prompt, join with a unique username:

```text
JOIN Alice
```

Available commands:

| Command | Description |
| --- | --- |
| `JOIN <username>` | Create or load the user's private key and register the user |
| `LIST` | Show currently online users |
| `MESG <recipient> <message>` | Send an encrypted message to an online user |
| `QUIT` | Disconnect from the server |

Example:

```text
LIST
MESG Bob Hello from Alice
QUIT
```

Usernames must contain 1 to 32 characters from letters, digits, underscores,
or hyphens. On first use, the client asks for a passphrase and generates an
RSA-2048 key pair. The private key is encrypted with that passphrase. Subsequent
sessions ask for the passphrase again.

## Malicious-Mode Demo

Malicious mode is for controlled demonstrations of tampering, replay, recipient,
number, and misrouting attacks. It is not required for normal chat use.

Start the server in malicious mode:

```powershell
python chat_server.py <port> --malicious
```

The server terminal supports these commands:

| Command | Effect |
| --- | --- |
| `tamper [sender]` | Flip one ciphertext byte in the next matching message |
| `recipient <USER> [sender]` | Change the recipient field in the next matching message |
| `number [sender]` | Increment the signed message number in the next matching message |
| `misroute <USER> [sender]` | Relay the next matching message to another online user |
| `replay [sender]` | Immediately replay the sender's most recently relayed original message |
| `clear` | Cancel a pending attack |
| `help` | Display the command list |

If `[sender]` is omitted, the attack applies to the next message from any
sender. `recipient` and `misroute` require the target user to be online.

## Generated Files

- Client keys and public-key files are stored in `%USERPROFILE%\.csc154_secure_chat`.
- Server delivery records are written to `secure_logs` in the directory where
  `chat_server.py` was started.
- The standalone demo writes `userA_private.pem`, `userA_public.pem`,
  `userB_private.pem`, `userB_public.pem`, `userC_attacker_private.pem`, and
  `userC_attacker_public.pem` to the current directory.
