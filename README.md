# About

This project provides a convenience for users to open a tunnel to a host sitting in front of private services.

Two types of tunnel are supported:
- **ssh**: An ssh tunnel to a bastion.
- **wireguard**: A WireGuard-encrypted tunnel to a server that the client reaches through a relay. The ip of the client does not have to be known in advance and each user is identified by a key of their own. It only works with the corresponding server and is **not** compatible with a regular WireGuard endpoint.

It allows for some configurability in connection parameters and the bindings to the services offered on the host's network.

When the client can no longer reach the bastion or the server, it stops with an error (exit status 1) and has to be started again.

# Usage

Run `./build.sh` to build the client for **linux-amd64**, **macos-amd64** and **windows-amd64**. The client files will be in the **build** directory.

## Requisite Files

The client requires an **auth_secret** file, either embedded in the binary at build time or present in the running directory.

For an **ssh** tunnel, this file should contain either the private ssh key or login password of the user to be sshed as.

For a **wireguard** tunnel, this file should contain the private key of the user.

A private key for either type of tunnel can be created with the client itself (see **Creating a Key**).

A **wireguard** tunnel also requires a **host_secret** file, either embedded in the binary at build time or present in the running directory. This file should contain the address of the server, as provided by its administrator.

The client also requires a **tunnel_config.json** file, either embbeded in the binary at build time or present in the running directory. Its **tunnel_type** selects the type of tunnel and has to be either **ssh** or **wireguard**.

For an **ssh** tunnel, the file should have the following format:

```
{
    "tunnel_type": "ssh",
    "ssh": {
        "host_sha256_fingerprint": "<sha256 fingerprint of the bastions public key>",
        "host_url": "<bastion ip:bastion ssh port>",
        "host_user": "<bastion user to ssh as>",
        "auth_method": "key"|"password"
    },
    "bindings": [
        {
            "local": "<local ip to bind service 1 on>:<local port to bind service 1 on>",
            "remote": "<Remote ip on the bastion's network where service 1 is reachable>:<Remote port that service 1 can be reached at>"
        },
        {
            "local": "<local ip to bind service 2 on>:<local port to bind service 2 on>",
            "remote": "<Remote ip on the bastion's network where service 2 is reachable>:<Remote port that service 2 can be reached at>"
        },
        ...
    ]
}
```

For a **wireguard** tunnel, the file should have the following format:

```
{
    "tunnel_type": "wireguard",
    "bindings": [
        {
            "local": "<local ip to bind service 1 on>:<local port to bind service 1 on>",
            "remote": "<Remote ip on the server's network where service 1 is reachable>:<Remote port that service 1 can be reached at>"
        },
        {
            "local": "<local ip to bind service 2 on>:<local port to bind service 2 on>",
            "remote": "<Port that the server offers service 2 on>"
        },
        ...
    ]
}
```

The **remote** of a binding is either an ip and a port on the server's network, or a port offered by the server itself. The server decides which of those it permits.

### Embedding Files

The **auth_secret**, the **host_secret** and/or the **tunnel_config.json** files with proper content can be included in this directory prior to building the binary in which case they'll be embedded in the binary. Otherwise, empty ones should be generated with `go generate`.

If the files with proper content are embedded in the binary, end-users will not have to define them (though the binary should be considered a secret in this case).

Those files can also be put in the running directory of the program after the binary is built.

If the files were embedded in the binary **AND** are also provided in the running directory of the program, the files in the running directory of the program will take precedence.

## Creating a Key

A user can create a key of their own with the client, from the directory that the client is run from:

```
./tunnel-client keygen
```

The type of the key is the **tunnel_type** of the **tunnel_config.json** file, which has to be embedded in the binary or present in the running directory. Two files are created in the running directory:
- **auth_secret**: The private key of the user. It should stay where it is and never be sent to anyone.
- **auth_secret.pub**: The public key of the user. It is the only file that the user has to send to the administrator of the host.

For an **ssh** tunnel, the **auth_method** has to be **key**. The public key is a line to add to the **authorized_keys** file of the user to be sshed as on the bastion.

For a **wireguard** tunnel, the public key is a line to add to the keys that the server permits.

An **auth_secret** or **auth_secret.pub** file that is already present in the running directory is never replaced. It has to be removed first for a new key to be created.

A key should not be created in the directory that the client is built from: an **auth_secret** file in that directory is embedded in the binaries that are built afterwards.
