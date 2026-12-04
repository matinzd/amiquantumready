# SSH_MSG_KEXINIT captures

Raw server packets, captured on 2026-12-04 with a plain TCP socket to port 22.
The client sent `SSH-2.0-amiquantumready_spike\r\n`, then read the server's
identification line and the first binary packet.

Each `.bin` file is one whole unencrypted packet, exactly as sent: `uint32`
packet length, `byte` padding length, payload (message number 20, 16-byte
cookie, ten name-lists, `boolean` first_kex_packet_follows, `uint32` 0),
random padding. There is no MAC before the first key exchange.

| File | Host | Identification line | Packet length |
| --- | --- | --- | --- |
| `github.com.bin` | github.com | `SSH-2.0-91c8027f` | 820 |
| `gitlab.com.bin` | gitlab.com | `SSH-2.0-GitLab-SSHD` | 796 |

Key exchange lists at capture time:

- github.com: `mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group-exchange-sha256,kex-strict-s-v00@openssh.com`
- gitlab.com: `mlkem768x25519-sha256,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group14-sha256,diffie-hellman-group14-sha1,kex-strict-s-v00@openssh.com`

Host key lists:

- github.com: `ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512,rsa-sha2-256,ssh-rsa`
- gitlab.com: `ssh-dss,ecdsa-sha2-nistp256,ssh-ed25519,rsa-sha2-256,rsa-sha2-512,ssh-rsa`
