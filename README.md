# Tailscale SDK for Workshop

The Tailscale SDK connects a workshop to a tailnet, providing access to
tailnet hosts, internal services, and MagicDNS names from the workshop.

## Reference workshop

Once `tailscale` is available on the Store's `latest/stable` channel:

```yaml
name: dev
base: ubuntu@24.04
sdks:
  - name: system
    slots:
      tailscale-key:
        interface: secret
        attributes:
          service: tailscale
          account: workshop
  - name: tailscale
    channel: latest/stable
```

The system slot identifies the host keyring entry; it does not contain the key.

## Using the SDK

### Prerequisites

Create a [Tailscale auth key](https://tailscale.com/docs/features/access-control/auth-keys)
(enable **Reusable** if you want workshops to re-authenticate automatically
after `workshop stop` → `workshop start`) and store it on the host with
`secret-tool` (`libsecret-tools`):

```bash
secret-tool store --label="Tailscale auth key" --collection=default service tailscale account workshop
```

Enter the key at the prompt. The attributes must uniquely match this entry.

### Connect to the tailnet

From the project directory on the host, launch the workshop and connect the
secret plug:

```bash
workshop launch
workshop connect dev/tailscale:auth-key dev/system:tailscale-key
workshop exec dev -- tailscale status
```

- **Authentication (`tailscale-auth.timer`):** On `launch`, `start`, `refresh`,
  or `restore`, `tailscale-auth.timer` checks every 10 seconds and authenticates
  with the connected `auth-key` (if present). Once Tailscale is authenticated
  (via the auth key or manually with `sudo tailscale up`), the timer stops so a
  manual `tailscale logout` stays logged out. Tailnet approval may also be
  required depending on your tailnet settings.
- **Shutdown logout (`tailscale-logout.service`):** When a workshop stops or is
  removed, `tailscale-logout.service` runs `tailscale logout` before the
  network is torn down (when Tailscale is logged in). Single-use keys or
  interactive `sudo tailscale up` logins will require re-authenticating on
  `workshop start`.
- **State persistence (`state` mount):** `/var/lib/tailscale` persists across
  `workshop refresh` and `workshop restore`, and the secret connection survives
  refreshes unless its lookup changes.

The connected key is accessible to **all processes in the workshop**. Disconnect
it when not needed, including before running an autonomous agent that should
not have access.

## Plugs (resources this SDK consumes)

### `auth-key`

- Interface: `secret`
- Purpose: A Tailscale auth key for joining the tailnet.
- Connection: Manual, using `workshop connect` as shown above; it never
  connects automatically.

### `state`

- Interface: `mount`
- Workshop target: `/var/lib/tailscale`
- Purpose: Persists `tailscaled` node state across workshop refreshes and
  restores.
- Connection: Managed automatically by Workshop.

## Slots (resources this SDK provides)

This SDK doesn't define any slots.

## Documentation and guidance

- [Tailscale documentation](https://tailscale.com/docs/)
- [Workshop secrets](https://ubuntu.com/workshop/docs/how-to/develop-with-workshops/provide-secrets/)

## Community and support

- [Tailscale community](https://forum.tailscale.com/)
- [Ubuntu Code of Conduct](https://ubuntu.com/community/ethos/code-of-conduct)

## Contributions

Issues and pull requests are welcome in the
[SDK repository](https://github.com/canonical/tailscale-sdk).

## License and copyright

Copyright 2026 Canonical Ltd.

This program is free software: you can redistribute it and/or modify it under
the terms of the [GNU Lesser General Public License version 2.1
(LGPLv2.1)](https://www.gnu.org/licenses/old-licenses/lgpl-2.1.html) as
published by the Free Software Foundation.

This program is distributed in the hope that it will be useful, but WITHOUT ANY
WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A
PARTICULAR PURPOSE. See the GNU Lesser General Public License for more details.

Tailscale is distributed under the
[BSD 3-Clause License](https://github.com/tailscale/tailscale/blob/main/LICENSE).
