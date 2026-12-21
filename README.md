# About

This project provides a convenience for users to open a tunnel to a host sitting in front of private services.

Two types of tunnel are supported:
- **ssh**: An ssh tunnel to a bastion.
- **wireguard**: A WireGuard-encrypted tunnel to a server that the client reaches through a relay. The ip of the client does not have to be known in advance and each user is identified by a key of their own. It only works with the corresponding server and is **not** compatible with a regular WireGuard endpoint.

The project holds both ends of the **wireguard** tunnel: the client, **tunnel-client**, and its server, **tunnel-server** (see **Server**).

It allows for some configurability in connection parameters and the bindings to the services offered on the host's network.

When the client can no longer reach the bastion or the server, it stops with an error (exit status 1) and has to be started again.

# Usage

Run `./build.sh` to build the client for the machine that the script is run on. The client file, **tunnel-client**, will be in the **build** directory.

A release, which GitHub builds for each tag that starts with **v**, such as **v1.2.3**, holds the client for Linux, macOS and Windows: one zip per system and processor. The name of a zip, and of the file in it, tells the program, the system and the processor: **tunnel-client-macos-arm64.zip** holds **tunnel-client-macos-arm64**. The commands on this page use the name **tunnel-client**.

`./tunnel-client version` prints the version of the client and the system that it was built for.

## Requisite Files

The client requires an **auth_secret** file, either embedded in the binary at build time or present in the running directory.

For an **ssh** tunnel, this file should contain either the private ssh key or login password of the user to be sshed as.

For a **wireguard** tunnel, this file should contain the private key of the user.

A private key for either type of tunnel can be created with the client itself (see **Creating a Key**).

A **wireguard** tunnel also requires a **host_secret** file, either embedded in the binary at build time or present in the running directory. This file should contain the address of the server, as provided by its administrator.

The client also requires a **tunnel_config.yml** file, either embedded in the binary at build time or present in the running directory. The client reads the **client** section of that file: its **tunnel_type** selects the type of tunnel and has to be either **ssh** or **wireguard**. A name that the client does not know in the **client** section, or beside the two sections, is an error; the **server** section is not read.

For an **ssh** tunnel, the file should have the following format:

```
client:
  tunnel_type: ssh
  ssh:
    host_sha256_fingerprint: <sha256 fingerprint of the bastions public key>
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

For a **wireguard** tunnel, the file should have the following format:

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

The **remote** of a binding is either an ip and a port on the server's network, or a port offered by the server itself. The server decides which of those it permits. An IPv6 address is written in brackets and quoted, as in `"[fd00::20]:5432"`.

### Embedding Files

The **auth_secret**, the **host_secret** and/or the **tunnel_config.yml** files with proper content can be included in the **client** directory prior to building the binary in which case they'll be embedded in the binary. Otherwise, empty ones should be generated with `go generate ./...`.

If the files with proper content are embedded in the binary, end-users will not have to define them (though the binary should be considered a secret in this case).

Those files can also be put in the running directory of the program after the binary is built.

If the files were embedded in the binary **AND** are also provided in the running directory of the program, the files in the running directory of the program will take precedence.

## Creating a Key

A user can create a key of their own with the client, from the directory that the client is run from:

```
./tunnel-client keygen
```

The type of the key is the **tunnel_type** of the **tunnel_config.yml** file, which has to be embedded in the binary or present in the running directory. Two files are created in the running directory:
- **auth_secret**: The private key of the user. It should stay where it is and never be sent to anyone.
- **auth_secret.pub**: The public key of the user. It is the only file that the user has to send to the administrator of the host.

For an **ssh** tunnel, the **auth_method** has to be **key**. The public key is a line to add to the **authorized_keys** file of the user to be sshed as on the bastion.

For a **wireguard** tunnel, the public key is a line to add to the keys that the server permits.

An **auth_secret** or **auth_secret.pub** file that is already present in the running directory is never replaced. It has to be removed first for a new key to be created.

A key should not be created in the **client** directory of the sources: an **auth_secret** file in that directory is embedded in the binaries that are built afterwards.

# Server

The **wireguard** tunnel has a server of its own, **tunnel-server**. It admits each user by their key and lets them reach only the services that an access file permits.

`./build.sh` builds it too, next to the client. A release holds it for **linux-amd64** and **macos-amd64**, and `./tunnel-server version` prints its version as the client does.

## Requisite Files

The server requires two files in its running directory:
- **server_secret**: The key of the server (see **Creating the Server Key**). It should never leave the host.
- **tunnel.yml**: The access file (see **Access File**).

The **server** section of **tunnel_config.yml** is optional (see **Configuration File**).

## Configuration File

The server reads the **server** section of the **tunnel_config.yml** file of its running directory. It should be left out of a file that is embedded in clients.

```
server:
  wireguard:
    region:
      RegionID: 900
      RegionCode: own
      Nodes:
        - Name: 900a
          HostName: relay.example.org
```

The **region** is the relay that the server is reached through, written as a relay map lists it. It is read when the key of the server is created and is then part of the address of the server: to change it, a new key has to be created. Without it, the nearest public relay is chosen when the key is created.

A name that the server does not know in the **server** section, or beside the two sections, is an error; the **client** section is not read.

## Creating the Server Key

```
./tunnel-server keygen
```

It should be run once, on the host that the server runs on: unless a **region** is configured, the relay that the server is reached through is chosen from there. Two files are created in the running directory:
- **server_secret**: The key of the server.
- **host_secret**: The address of the server. It is the **host_secret** file that every user of a wireguard tunnel needs, and it should be treated as a secret.

A file that is already present is never replaced. A new key gives a new address, which every user then needs.

## Access File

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

A user reaches a service by its ip and port, or by a port that the server offers, when one of their roles lists the service. An IPv6 address is written in brackets and quoted, as in `"[fd00::20]:5432"`.

A service on the host of the server itself is written with its loopback address, as in `"127.0.0.1:8080"`. The file holds addresses only: a name is not a service.

The server reads the file again a few seconds after it changes, without a restart. Connections that the file no longer permits are closed, and the client of a user whose key is no longer permitted stops by itself.

A mistake in the file only removes what it touches, and the server reports it: a name that does not exist gives nothing, and a key whose roles lead to no service is not admitted. A file that cannot be read at all changes nothing, and the server says so in its log every minute until the file is corrected.

Each time the server applies the file, it writes the rules in effect in its log: which user reaches which service, and until when if the entry has an expiration.

### Access expiration

Set `expires` once beside `roles` to limit the entire entry. Omit it for permanent access, as for `backend_service` above. An entry whose `expires` is empty, is not a date, or is written inside `ssh` or `wireguard` is not admitted, and the server says so in its log. The other entries are not affected. A misspelled `expires`, or one outside the entry, is ignored, which leaves the access permanent: check that the log shows the user with `(until ...)`.

Write a quoted UTC time with whole seconds and a final `Z`, as in `"2027-03-31T17:00:00Z"`: Alice's access above expires on March 31 at 17:00 UTC. For access through the end of March 31, write `"2027-04-01T00:00:00Z"`. The seconds and the `Z` are required. An offset such as `+00:00` and a fraction of a second are refused.

Upgrade **tunnel-server** before writing the first deadline in this form: a server that only knows the compact dates below leaves the entry out.

The compact dates of earlier files are still read: a quoted `YYYYMMDD`, `YYYYMMDDHHMM` or `YYYYMMDDHHMMSS`, with or without a final `Z`. A date alone expires at midnight at the **start** of that day: `"20270331Z"` expires at 00:00 UTC on March 31. Without the `Z`, each server uses its local time, and OpenSSH reads it as winter time, so that in summer SSH access ends one hour late.

- **OpenSSH** uses `expiry-time` in `authorized_keys` to prevent new authentication. Existing SSH connections and their tunnels stay open. Deploy changes to `authorized_keys` through the SSH playbook.
- **WireGuard** uses the server clock. Within a few seconds of the deadline, the server refuses new connections, closes all of that user's tunnels and disconnects their client, as it does for a key removed from the file. This happens even if the file stays unchanged or cannot be read. The log says which key expired, then shows the rules in effect.

To shorten, extend or remove a deadline, edit the entry in `tunnel.yml`. WireGuard applies the change after two matching reads, normally within two to four seconds. Allow time for the reload before the old deadline. Extending an expired entry into the future or removing `expires` lets the user reconnect. Closed tunnels stay closed. A second entry with the same key does not extend the first: the server refuses a key that is in two entries, even when one of them has expired.

## Socket Buffers

On Linux, the server asks for 7 MiB of buffer on its UDP sockets, and the host limits what it gets: to 4 MiB on a recent kernel, to 208 KB on an older one. The limit can be raised to what the server asks for, in a file such as **/etc/sysctl.d/90-tunnel-server.conf**:

```
net.core.rmem_max = 7340032
net.core.wmem_max = 7340032
```

It is applied with `sysctl --system`, and should be in place before the server is started: a running server keeps the buffers that it has. It only matters on fast links, from about 1 Gbit/s.
