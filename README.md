# Minecraft Bedrock Websocket API

An API that utilizes Minecraft Bedrock Edition's (and Minecraft Education Edition's) websocket capabilities to administer commands and listen to in-game events.

## About

This API is a wrapper for Minecraft Bedrock Edition's (and Minecraft Education Edition's) websocket capabilities. It allows you to send commands to the server and listen to events that happen in-game. I'm going further with this and implementing a REST API into the websocket server. This will abstract the websocket protocol and allow you to use the API as if it were a REST API. REST API event callbacks require a callback URL and a listening webserver.

The websocket connects through your client, and the program will share your in-game permissions. This means that you can't use this API to send commands in a game that you're not an admin in.

## Encrypted websockets

`Settings` -> `General` -> `Require Encrypted Websockets` works. When the game offers the
`com.microsoft.minecraft.wsencrypt` subprotocol, the server accepts it, runs the key exchange
(`/enableencryption` with an ECDH P-384 key and a salt, then AES-256-CFB8) and transparently
encrypts/decrypts everything after that. Clients that don't ask for encryption keep using plain
websockets, so nothing changes for existing setups. The implementation lives in
`src/protocol/wsencrypt`.

Set `WS_ENCRYPTION_MODE=mcwss` to copy how [mcwss](https://github.com/Sandertv/mcwss) does it, which
is known to work with the game: it opens with a minimal `getlocalplayername` command and only sends
`/enableencryption` after the client's first reply (minimal packets, no `origin`/`messageType`), and
it hashes the ECDH secret without leading zero bytes. The default `standard` mode sends
`/enableencryption` immediately and hashes the full 48-byte secret.

Set `DISABLE_WS_ENCRYPTION=true` to never offer the subprotocol (e.g. if you hit a client that
misbehaves and want the old behaviour).

## Usage

### Connecting to the Websocket from in-game or in a server's console

Note: for some reason on servers you can't run the command from the console, or from in-game. Feel free to submit a PR if you know a workaround.

```
/connect ws://localhost:8080/ws/someid
```

### REST API

#### Send Command

```http
POST /cmd/{id}
```

JSON body:

```json
{
    "cmd": "say Hello World"
}
```

#### Subscribe to an Event

```http
POST /api/event/{id}/{eventName}
```

#### Unsubscribe from an Event

```http
DELETE /api/event/{id}/{eventName}
```

## Resources

### Events

<https://gist.github.com/jocopa3/5f718f4198f1ea91a37e3a9da468675c>

<https://github.com/MisteFr/minecraft-bedrock-documentation/blob/master/release/1.12.0.28/1.12.0.28_wssEvents.md>

<https://gist.github.com/jocopa3/54b42fb6361952997c4a6e38945e306f>

### Misc

<https://gist.github.com/pirosuke/1ca2aa4d8920f41dfbabcbc7dc2a669f>

<https://github.com/Sandertv/mcwss/>

<https://github.com/Nathan-Nesbitt/Minecraft_API>

<https://github.com/askvictor/mineclass>

<https://github.com/jocopa3/PEWS-API>

<https://github.com/railsbob/minecraft-wss>

## Debugging against mcwss

`tools/mcwss-reference` is a tiny server built on the unmodified
[mcwss](https://github.com/Sandertv/mcwss) library (its own Go module). If a game can't connect to
this project, run the reference server instead to tell game/tunnel/firewall problems apart from
code problems:

```bash
cd tools/mcwss-reference && ADDRESS=:8099 go run .
# in game: /connect ws://<host>/ws      (note: path is /ws, no id)
```


## Encrypted websockets (Require Encrypted Websockets)

Encryption is on by default and works with the game setting "Require Encrypted Websockets" turned on. The server
opens the way the real game was captured accepting it: `getlocalplayername` first, then `/enableencryption`.

| Variable | Effect |
| --- | --- |
| `DISABLE_WS_ENCRYPTION=true` | Never offer encryption, plain websockets only. |
| `WS_HANDSHAKE=direct` | Send `/enableencryption` immediately instead of asking for the player name first. |
| `WS_ENCRYPTION_MODE=mcwss` | Hash the ECDH secret without leading zero bytes, like mcwss (differs in ~1 of 256 handshakes). |

`tools/wscapture` is a raw capture server that prints everything the game sends during the handshake.
