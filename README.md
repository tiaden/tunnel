# Tunnel

Reach private services through the host that sits in front of them: each service becomes available on a local port of your machine.

The client, **tunnel-client**, opens one of two types of tunnel:

- **ssh**: an ssh tunnel to a bastion.
- **wireguard**: a WireGuard-encrypted tunnel to **tunnel-server**, the server of this project. Each user has a key of their own, and their ip does not have to be known in advance.

# Client

To open a tunnel: get the client, put its files beside it, create your key, then start it.

## Getting the Client

- **From a release**: one zip per system and processor, for Linux, macOS and Windows. **tunnel-client-macos-arm64.zip** holds **tunnel-client-macos-arm64**. The commands on this page use the name **tunnel-client**.
- **From the sources**: `./build.sh` builds the client for the machine that the script is run on. It needs Go, and puts the file, **tunnel-client**, in the **build** directory.

GitHub builds a release for each tag that starts with **v**, such as **v1.2.3**.

`./tunnel-client version` prints the version of the client and the system that it was built for.

## Client Files

The client reads its files from the directory that it is run from:

- **tunnel_config.yml**: the type of tunnel and the services to reach (see **Configuration**).
- **auth_secret**: what identifies the user. The client can create it when it is a key (see **Creating a Key**).
  - **ssh**: the private ssh key (without a passphrase) or the login password of the user to be sshed as.
  - **wireguard**: the private key of the user.
- **host_secret**, for a **wireguard** tunnel only: the address of the server, as provided by its administrator.

The files can also be built into the client (see **Embedding Files**).

## Configuration

**tunnel_config.yml** has a `client` section with the `tunnel_type`, either `ssh` or `wireguard`, and the `bindings`. A program that connects to the `local` address of a binding, on your machine, reaches its `remote` service.

For an **ssh** tunnel:

```
client:
  tunnel_type: ssh
  ssh:
    host_sha256_fingerprint: <sha256 fingerprint of the bastion's public key>
    host_url: <bastion ip:bastion ssh port>
    host_user: <bastion user to ssh as>
    auth_method: key|password
  bindings:
    - local: <local ip to bind service 1 on>:<local port to bind service 1 on>
      remote: <Remote ip on the bastion's network where service 1 is reachable>:<Remote port that service 1 can be reached at>
    - local: <local ip to bind service 2 on>:<local port to bind service 2 on>
      remote: <Remote ip on the bastion's network where service 2 is reachable>:<Remote port that service 2 can be reached at>
    ...
```

`auth_method` tells what **auth_secret** holds. The fingerprint is written with its `SHA256:` prefix.

For a **wireguard** tunnel:

```
client:
  tunnel_type: wireguard
  bindings:
    - local: <local ip to bind service 1 on>:<local port to bind service 1 on>
      remote: <Remote ip on the server's network where service 1 is reachable>:<Remote port that service 1 can be reached at>
    - local: <local ip to bind service 2 on>:<local port to bind service 2 on>
      remote: <Port that the server offers service 2 on>
    ...
```

The `remote` of a binding is either an ip and a port on the server's network, or a port that the server offers. The server decides which of those it permits. An IPv6 address is written in brackets and quoted, as in `"[fd00::20]:5432"`.

A name that the client does not know is an error, except in the `server` section, which the client does not read.

## Creating a Key

A user creates a key of their own with the client:

```
./tunnel-client keygen
```

The type of the key is the `tunnel_type` of **tunnel_config.yml**, so the client needs that file first. For an **ssh** tunnel, the `auth_method` has to be `key`.

Two files are created in the running directory:

- **auth_secret**: the private key. It stays where it is and is never sent to anyone.
- **auth_secret.pub**: the public key. It is the only file to send to the administrator of the host.

The administrator adds the public key to the **authorized_keys** file of the user to be sshed as on the bastion (**ssh**), or to the user's entry in the access file of the server (**wireguard**, see **Access File**).

A file that is already there is never replaced: remove **auth_secret** and **auth_secret.pub** first to create a new key.

Do not create a key in the **client** directory of the sources: an **auth_secret** file there is embedded in the binaries that are built afterwards.

## Opening the Tunnel

```
./tunnel-client
```

The client prints a line for each binding, such as `forwarding 127.0.0.1:5432 -> remote 10.0.0.20:5432`, and runs until Ctrl-C.

When it can no longer reach the bastion or the server, it stops with an error (exit status 1) and has to be started again.

## Embedding Files

**auth_secret**, **host_secret** and **tunnel_config.yml** can be built into the client, so that its users do not have to provide them: put the files in the **client** directory of the sources before building.

- A file in the running directory takes precedence over the one in the binary.
- A binary that holds **auth_secret** or **host_secret** should be considered a secret.
- `./build.sh` creates the files that are missing, empty: an empty file embeds nothing. To build without the script, run `go generate ./...` first.

# Server

**tunnel-server** is the server of the **wireguard** tunnel: a regular WireGuard endpoint cannot take its place. It admits each user by their key and lets them reach only the services that an access file permits.

To set it up: create its key, write the access file, then start it.

## Getting the Server

`./build.sh` builds it too, next to the client. A release holds it for **linux-amd64** and **macos-amd64**. `./tunnel-server version` prints its version, as the client does.

## Server Files

The server reads its files from the directory that it is run from:

- **server_secret**: the key of the server (see **Creating the Server Key**). It should never leave the host.
- **tunnel_access.yml**: the access file (see **Access File**).
- **tunnel_config.yml**, optional: the relay that the server is reached through (see **Relay**).

## Creating the Server Key

```
./tunnel-server keygen
```

Run it once, on the host that the server runs on: the relay that the server is reached through is chosen from there (see **Relay**). Two files are created in the running directory:

- **server_secret**: the key of the server.
- **host_secret**: the address of the server. It is the **host_secret** file that every user of a wireguard tunnel needs, and it should be treated as a secret.

A file that is already there is never replaced. A new key gives a new address, which every user then needs.

## Running the Server

```
./tunnel-server
```

The server writes its log to the standard error. Users can connect once the log says `ready`.

## Access File

**tunnel_access.yml** lists the services and who may reach them:

```yaml
tunnel_services:             # name -> exact ip:port
  dev_db: "10.0.0.20:5432"
tunnel_ports_services:       # port offered by the server -> service
  5432: "dev_db"
tunnel_roles:                # role -> services
  dev: [dev_db]
tunnel_keys:
  - name: alice
    roles: [dev]
    expires: "2027-03-31T17:00:00Z"
    ssh:
      key: "ssh-ed25519 ..."
      public_ips: ["203.0.113.10/32"]
    wireguard:
      key: "nodekey:..."     # the content of the user's auth_secret.pub
  - name: backend_service
    roles: [dev]
    wireguard:
      key: "nodekey:..."     # a different key, with permanent access
```

A user reaches a service when one of their roles lists it: by its ip and port, or by a port that the server offers for it.

- A service is an ip and a port: a host name is not accepted. An IPv6 address is written in brackets and quoted, as in `"[fd00::20]:5432"`. A service on the host of the server itself is written with its loopback address, as in `"127.0.0.1:8080"`.
- A user is an entry with a `wireguard` key. A key that is in two entries is refused.
- The server does not read the `ssh` part of an entry (see **SSH Part**).

The server reads the file again a few seconds after it changes, without a restart. It closes the connections that the file no longer permits, and the client of a user whose key is no longer permitted stops by itself.

A mistake in the file only removes what it touches, and the server reports it in its log: a name that does not exist gives nothing, and a key whose roles lead to no service is not admitted. A file that cannot be read at all changes nothing, and the server says so in its log every minute until the file is corrected.

Each time the server applies the file, it writes the rules in effect in its log: which user reaches which service, and until when.

```
rules in effect: keys admitted: 2, services: 1, tunnel ports: 1
  alice (until 2027-03-31T17:00:00Z): dev_db 10.0.0.20:5432 (tunnel port 5432)
  backend_service: dev_db 10.0.0.20:5432 (tunnel port 5432)
```

### Access Expiration

`expires`, written once beside `roles`, ends the access of the entire entry. Without it, the access is permanent, as for `backend_service` above.

It is a quoted UTC time with whole seconds and a final `Z`: `"2027-03-31T17:00:00Z"` ends Alice's access on March 31 at 17:00 UTC. For access through the end of March 31, write `"2027-04-01T00:00:00Z"`. An offset such as `+00:00` and a fraction of a second are refused.

At the deadline:

- **WireGuard**: within a few seconds, the server refuses the user's new connections, closes all their tunnels and disconnects their client, as it does for a key removed from the file. It goes by its own clock, even if the file stays unchanged or cannot be read. The log says which key expired.
- **OpenSSH**: `expiry-time` in `authorized_keys` prevents new authentication. Existing SSH connections and their tunnels stay open. A changed deadline counts once `authorized_keys` is written again (see **SSH Part**).

To shorten, extend or remove a deadline, edit the entry itself: a second entry with the same key does not extend the first. The server applies the change within a few seconds, so allow for that time before the old deadline. Extending an expired entry into the future, or removing its `expires`, lets the user connect again.

A mistake in `expires` goes one of two ways:

- An entry whose `expires` is empty, is not a date in this form, or is written inside `ssh` or `wireguard` is not admitted, and the server says so in its log. The other entries are not affected.
- A misspelled `expires`, or one outside the entry, is ignored, which leaves the access **permanent**: check that the log shows the user with `(until ...)`.

### SSH Part

The `ssh` part of an entry is for **ssh** tunnels: `key` is the ssh public key of the user, and `public_ips` are the only addresses that the key may connect from.

**tunnel-server** does not apply it. The sshd of the bastion does, from the **authorized_keys** file of the user to be sshed as. Writing that file from **tunnel_access.yml** is left to a tool of your choice, such as an Ansible role or a script. Each entry with an `ssh` part gives one line. For alice above:

```
restrict,from="203.0.113.10/32",expiry-time="20270331170000Z",port-forwarding,permitopen="10.0.0.20:5432" ssh-ed25519 ... alice
```

The line has one `permitopen` for each service that the roles of the entry list, and the `expires` of the entry as its `expiry-time`. A port that the server offers is for wireguard tunnels only.

The line limits tunnels, not commands: the account also has to be kept from running any, for example with `ForceCommand` set to the system's `nologin` in the configuration of sshd.

## Relay

Users reach the server through a relay. `./tunnel-server keygen` picks the public relay that is nearest to the host, and makes it part of the address of the server.

To use a relay of your own, write it in the `server` section of a **tunnel_config.yml** file in the running directory, before creating the key:

```yaml
server:
  wireguard:
    region:
      RegionID: 900
      RegionCode: own
      Nodes:
        - Name: 900a
          HostName: relay.example.org
```

The `region` is written as a relay map lists it. To change it afterwards, a new key has to be created.

A name that the server does not know is an error, except in the `client` section, which the server does not read.

## Socket Buffers

On Linux, the server asks for 7 MiB of buffer on its UDP sockets, and the host limits what it gets: to 4 MiB on a recent kernel, to 208 KB on an older one. The limit can be raised to what the server asks for, in a file such as **/etc/sysctl.d/90-tunnel-server.conf**:

```
net.core.rmem_max = 7340032
net.core.wmem_max = 7340032
```

It is applied with `sysctl --system`, and should be in place before the server is started: a running server keeps the buffers that it has. It only matters on fast links, from about 1 Gbit/s.
