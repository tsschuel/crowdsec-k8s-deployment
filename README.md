# CrowdSec WAF on Kubernetes


Traefik terminates TLS, asks CrowdSec AppSec (OWASP CRS, virtual patching and your custom rules) to
inspect each request, and forwards clean requests over TLS to a single REST or WebSocket upstream.

```
client --TLS--> Traefik + bouncer plugin --> AppSec pods (OWASP CRS) --> LAPI
                       | TLS (re-encrypted)
                 upstream service (REST / WebSocket)
```

Optionally, the proxy also forwards extra ports as raw TCP to their own upstreams (no WAF), and any port can take the client
address from a PROXY header, for example behind Cloudflare Spectrum.

| Path | Contents |
|---|---|
| `images/traefik` | Traefik with the CrowdSec bouncer plugin baked in |
| `images/crowdsec` | CrowdSec with the CRS and virtual patching collections preselected, and the Traefik/HTTP scenarios for the optional agent |
| `charts/crowdsec-waf` | Umbrella Helm chart (proxy + official `crowdsec` chart for LAPI and AppSec) |
| `examples/values-example.yaml` | Starting point for your own values |
| `docs/alloy.md` | Alloy config for logs (Loki) and metrics (Mimir) |

## 1. Prerequisites

- Kubernetes 1.25+ and `kubectl` access to the target cluster
- Helm 3.8+ (OCI support), Docker with buildx (only needed to build images)
- Access to the Harbor registry (`harbor.monitor.c8y.io`) and a robot account for pulling images
- A TLS certificate for the public hostname, as `tls.crt` and `tls.key`
- The cluster must be able to pull images from Harbor and reach `crowdsecurity.github.io` only at chart build time

## 2. Build and publish (once per version)

Defaults follow the other projects: `harbor.monitor.c8y.io/test1` for images and
`harbor.monitor.c8y.io/charts` for charts. Override with `repo=` and `helmrepo=`.

```sh
docker login harbor.monitor.c8y.io
helm registry login harbor.monitor.c8y.io

make help                 # list targets
make release version=0.3.0
```

`make release` lints the chart, pushes multi-arch images, and pushes the chart as an OCI artifact.
Building the CrowdSec image installs the Traefik/HTTP scenarios and downloads their data files from the CrowdSec Hub, so the
build needs internet access. The running pods don't.
Upstream versions are pinned in `versions.env`; keep `CROWDSEC_VERSION` equal to the appVersion of the
`crowdsec` chart dependency (the subchart pulls the image by that tag).

## 3. Prepare the namespace

Deploy **one release per namespace**: the subchart mounts ConfigMaps and the bouncer Secret by fixed names.

```sh
kubectl create namespace waf

# Pull secret for Harbor (use your robot account)
kubectl -n waf create secret docker-registry harbor-pull \
  --docker-server=harbor.monitor.c8y.io --docker-username='<robot>' --docker-password='<token>'

# Incoming TLS certificate (kubernetes.io/tls)
kubectl -n waf create secret tls waf-frontend-tls --cert=tls.crt --key=tls.key

# CA that signed the upstream certificate (optional, otherwise the system trust store is used)
kubectl -n waf create secret generic upstream-ca --from-file=ca.crt=upstream-ca.pem
```

With cert-manager, create the `waf-frontend-tls` Secret through a `Certificate` instead.
After renewing a certificate Secret, restart the proxy (`kubectl -n waf rollout restart deploy/waf-crowdsec-waf-proxy`) so it is certain to load it; automatic reload of mounted certificates has not been verified.

## 4. Configure

```sh
cp examples/values-example.yaml my-values.yaml
```

Start from the example below (also in `examples/values-example.yaml`):

```yaml
# Example values for a REST/WebSocket API behind the WAF.
# Copy, adjust, and pass with: helm install waf <chart> -n waf -f my-values.yaml

# --- WAF behaviour -----------------------------------------------------------
waf:
  mode: detect            # detect = log and alert only; switch to "block" after reviewing alerts
  failOpen: false         # block mode: reject requests when AppSec is unreachable

# OWASP CRS tuning (restart the AppSec pods after changing)
crs:
  paranoiaLevel: 1        # 1-4, higher = more rules and more false positives
  anomalyScoreThreshold: 5
  disabledRuleIds: []     # e.g. [942100] to disable a rule that causes false positives

# --- Incoming TLS and routing ------------------------------------------------
tls:
  secretName: waf-frontend-tls       # kubernetes.io/tls Secret in the release namespace
  # minVersion: VersionTLS13         # TLS 1.2 and 1.3 by default; post-quantum hybrid key exchange is on by default

route:
  rule: "Host(`api.example.com`)"

# --- Upstream (single backend, re-encrypted) ---------------------------------
upstream:
  host: my-api.my-namespace.svc.cluster.local
  port: 8443
  scheme: https
  caSecret:
    name: upstream-ca                # Secret with key ca.crt
    key: ca.crt
  # serverName: my-api.internal       # if the certificate name differs from host
  # clientCertSecret: upstream-client # kubernetes.io/tls Secret, for mTLS to the backend

# --- Raw TCP passthrough (optional, NOT inspected by the WAF) ----------------
# Extra public ports whose bytes are forwarded unchanged to their own upstream.
tcpPassthrough:
  ports: []
  # - name: mqtt
  #   port: 1883
  #   upstream: {host: mqtt.my-namespace.svc.cluster.local, port: 1883}
  # - name: mqtts
  #   port: 8883
  #   upstream: {host: mqtt.my-namespace.svc.cluster.local, port: 8883}
  #   proxyProtocol: true              # optional: accept PROXY headers, e.g. from Cloudflare Spectrum

# --- PROXY protocol, e.g. behind Cloudflare Spectrum (optional) --------------
# Switched on per port (proxy.service.proxyProtocol, tcpPassthrough.ports[].proxyProtocol). The header is
# read only from trustedIPs; direct clients keep using the same ports.
proxyProtocol:
  # Required when a port has it on. For Cloudflare, replace [] with the list below (https://www.cloudflare.com/ips).
  trustedIPs: []
  #   - 173.245.48.0/20
  #   - 103.21.244.0/22
  #   - 103.22.200.0/22
  #   - 103.31.4.0/22
  #   - 141.101.64.0/18
  #   - 108.162.192.0/18
  #   - 190.93.240.0/20
  #   - 188.114.96.0/20
  #   - 197.234.240.0/22
  #   - 198.41.128.0/17
  #   - 162.158.0.0/15
  #   - 104.16.0.0/13
  #   - 104.24.0.0/14
  #   - 172.64.0.0/13
  #   - 131.0.72.0/22
  #   - 2400:cb00::/32
  #   - 2606:4700::/32
  #   - 2803:f800::/32
  #   - 2405:b500::/32
  #   - 2405:8100::/32
  #   - 2a06:98c0::/29
  #   - 2c0f:f248::/32

# --- Proxy -------------------------------------------------------------------
proxy:
  replicas: 2
  trustedIPs: ["10.0.0.0/8"]         # source ranges of your load balancer / ingress
  service:
    type: LoadBalancer
    port: 443                        # public HTTPS port (containerPort: 8443 = port in the pod)
    # AWS: without this annotation Kubernetes creates a Classic ELB, which hides the client IP.
    annotations:
      service.beta.kubernetes.io/aws-load-balancer-type: nlb
    proxyProtocol: false             # true = the HTTPS port also accepts PROXY headers from proxyProtocol.trustedIPs
  autoscaling:
    enabled: false
    minReplicas: 2
    maxReplicas: 10
  timeouts:
    shutdownGrace: 120s              # time WebSocket connections get to finish on rollout

# --- CrowdSec Central API (CAPI) ---------------------------------------------
capi:
  enabled: false          # false = standalone, no traffic to CrowdSec servers; true = full CAPI integration
  # console:              # optional, only with enabled: true
  #   enrollKey: ""       # or create Secret crowdsec-waf-capi-enroll (key ENROLL_KEY) yourself
  #   instanceName: waf-prod
  #   tags: [prod]

# Prometheus Operator (leave off if Alloy scrapes pods directly, see docs/alloy.md)
metrics:
  podMonitor:
    enabled: false

# --- Registry pull secrets (Harbor) ------------------------------------------
imagePullSecrets: [{name: harbor-pull}]

# --- CrowdSec subchart (LAPI + AppSec) ---------------------------------------
crowdsec:
  image:
    pullSecrets: [{name: harbor-pull}]
  # Behavioral detection from the proxy access logs (independent of capi.enabled).
  agent:
    enabled: false        # true = run the agent DaemonSet with the Traefik/HTTP scenarios
  lapi:
    # Storage for the LAPI database and config. Empty storageClassName = cluster default class.
    persistentVolume:
      data:   {storageClassName: "", size: 1Gi}
      config: {storageClassName: "", size: 100Mi}
  appsec:
    replicas: 2
    # Custom AppSec rules. The rule name must start with "custom/".
    rules:
      block-debug.yaml: |
        name: custom/block-debug
        description: "Block access to /debug"
        rules:
          - zones: [URI]
            transform: [lowercase]
            match: {type: startsWith, value: /debug}
        labels:
          type: exploit
          service: http
          behavior: "http:exploit"
          confidence: 3
          spoofable: 0
          label: "Debug endpoint access"
```

Minimum required: `tls.secretName` and `upstream.host`. Important settings:

| Value | Purpose |
|---|---|
| `waf.mode` | `detect` (default, log and alert only) or `block` |
| `waf.failOpen` | Block mode only: allow traffic when AppSec is unreachable |
| `tls.*` | Protocol versions, TLS 1.2 cipher suites, key exchange groups (post-quantum hybrids by default). See [TLS protocols, ciphers and post-quantum key exchange](#tls-protocols-ciphers-and-post-quantum-key-exchange) |
| `route.rule` | Traefik router rule, e.g. ``Host(`api.example.com`)`` |
| `upstream.*` | Host, port, scheme, CA Secret, optional client certificate Secret for mTLS |
| `proxy.trustedIPs` | Source ranges of your load balancer. Without this the WAF sees the LB as the client |
| `proxy.service.port` / `proxy.service.containerPort` | Public HTTPS port on the Service (`443`) and the port the proxy listens on in the pod (`8443`, `>= 1024`) |
| `proxy.replicas` / `proxy.autoscaling` | Proxy scaling |
| `crowdsec.appsec.replicas` | AppSec scaling |
| `crowdsec.lapi.persistentVolume.{data,config}.storageClassName` / `.size` | StorageClass and size of the LAPI volumes. Empty class = cluster default; set it if the cluster has no default class |
| `crowdsec.appsec.rules` | Custom rules (rule `name` must start with `custom/`) |
| `crowdsec.agent.enabled` | `false` (default): WAF rules only. `true`: behavioral detection from the proxy access logs. See [Behavioral detection (agent)](#behavioral-detection-agent) |
| `capi.enabled` | `false` (default): standalone, no traffic to CrowdSec servers. `true`: register with the CrowdSec Central API. See [Central API (CAPI)](#central-api-capi) |
| `tcpPassthrough.ports` | Extra public ports forwarded as raw TCP to their own upstream, not inspected by the WAF. See [Raw TCP passthrough](#raw-tcp-passthrough) |
| `proxy.service.proxyProtocol`, `tcpPassthrough.ports[].proxyProtocol`, `proxyProtocol.trustedIPs` | Ports that also take the client address from a PROXY header, for example behind Cloudflare Spectrum. See [PROXY protocol (Cloudflare Spectrum)](#proxy-protocol-cloudflare-spectrum) |
| `crs.*` | CRS paranoia level, anomaly threshold, disabled rule IDs, extra SecLang |

### TLS protocols, ciphers and post-quantum key exchange

The proxy terminates client TLS with the settings under `tls.*`. The defaults accept TLS 1.2 and 1.3, enable hybrid
post-quantum key exchange, and allow only forward-secret AEAD cipher suites:

```yaml
tls:
  minVersion: VersionTLS12            # VersionTLS12 or VersionTLS13
  maxVersion: ""                      # empty = TLS 1.3
  cipherSuites:                       # TLS 1.2 only, see below
    - TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
    - TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
    - TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
    - TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
    - TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
    - TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
  curvePreferences:                   # enabled key exchange groups (order is ignored)
    - X25519MLKEM768                  # hybrid post-quantum (ML-KEM-768 + X25519)
    - SecP256r1MLKEM768               # hybrid post-quantum (ML-KEM-768 + P-256)
    - SecP384r1MLKEM1024              # hybrid post-quantum (ML-KEM-1024 + P-384)
    - X25519
    - CurveP256
    - CurveP384
  sniStrict: false
  alpnProtocols: []                   # empty = h2, http/1.1
```

**Post-quantum key exchange.** The hybrid groups combine ML-KEM (FIPS 203) with a classical curve. That protects recorded
traffic against later decryption by a quantum computer ("harvest now, decrypt later"), and stays as strong as the classical
curve if ML-KEM were broken. They work with TLS 1.3 only. Clients that support them use them automatically: current Chrome,
Edge, Firefox and Safari, Go 1.24+, and anything built on OpenSSL 3.5+ (check other runtimes, for example Java, individually). Other clients fall back to X25519 or P-256.

- **Require post-quantum key exchange:** list only the hybrid groups and set `minVersion: VersionTLS13`. Clients without
  ML-KEM support can no longer connect, so check your device and client inventory first.
- **You choose the set, not the order.** Go ignores the order of `cipherSuites` and `curvePreferences` and picks from the
  enabled entries by its own preference, which favors the hybrid post-quantum groups and AEAD suites.
- **Only the listed groups are offered.** If you set your own `curvePreferences`, keep the hybrid groups in it, or post-quantum
  key exchange is off.

**Cipher suites.** `cipherSuites` applies to TLS 1.2 only. The TLS 1.3 suites (AES-128-GCM, AES-256-GCM,
ChaCha20-Poly1305) are fixed by Go and cannot be restricted; all three are AEAD ciphers. AES-256 and ChaCha20 keep a large
security margin against quantum attacks on symmetric keys, so no "post-quantum cipher" is needed. The quantum risk lies in key
exchange and signatures.

**Certificates and signatures stay classical.** The certificate in `tls.secretName` is RSA or ECDSA. Post-quantum (ML-DSA)
certificates are not an option yet: public CAs don't issue them and clients don't accept them. Signatures only need to resist an attacker during the
handshake, so they are less urgent than key exchange.

**Scope:**

- These settings apply to client connections on the HTTPS port (`proxy.service.port`, default 443). TLS 1.0 and 1.1 are not allowed. RC4, 3DES and unknown suite or group
  names are rejected by `helm install`.
- The hop to the upstream (`upstream.scheme: https`) uses Go's client defaults, which also offer X25519MLKEM768 first. It's
  used if the upstream supports it.
- Raw TCP passthrough ports are not affected: TLS on them is negotiated between the client and its upstream.
- A load balancer that terminates TLS in front of the proxy (for example an ALB, or an NLB with a TLS listener) applies its
  own policy instead. With the recommended NLB in TCP mode, the proxy's settings are what clients see.

**Check** with OpenSSL 3.5 or newer:

```sh
openssl s_client -connect api.example.com:443 -groups X25519MLKEM768 </dev/null 2>/dev/null | grep "Negotiated TLS1.3 group"
# Negotiated TLS1.3 group: X25519MLKEM768
```

### Client IP behind a load balancer

CrowdSec decisions, rate limits and the access log use the address the proxy sees. The chart sets `externalTrafficPolicy: Local` on a `LoadBalancer` Service, but that is not enough if the load balancer itself replaces the source address.

- **AWS:** a plain `LoadBalancer` Service becomes a Classic ELB, which does not preserve the client IP for TCP/TLS passthrough (its hostname looks like `<name>-<digits>.<region>.elb.amazonaws.com`). Use a Network Load Balancer:
  ```yaml
  proxy:
    service:
      type: LoadBalancer
      annotations:
        service.beta.kubernetes.io/aws-load-balancer-type: nlb
  ```
  Put all `proxy.service` settings under **one** `service:` key. A second `service:` key silently replaces the first. If the cluster runs the AWS Load Balancer Controller, use `aws-load-balancer-type: external` with `aws-load-balancer-nlb-target-type: instance` and `aws-load-balancer-scheme: internet-facing` instead.
- **Changing the annotation on an existing Service** may not replace the cloud load balancer. Delete the Service and run `helm upgrade` again; the load balancer hostname changes, so update DNS.
- **L7 load balancer or ingress in front** (it sends `X-Forwarded-For`): set `proxy.trustedIPs` to its source ranges. With an NLB the client IP is the TCP source address and `trustedIPs` is not needed.
- Check: `kubectl -n waf logs deploy/<release>-crowdsec-waf-proxy | grep ClientAddr` from a client outside the VPC.

### Configuring the upstream

The chart protects **one upstream** (a single backend address). Every request that matches `route.rule` and passes the WAF
is forwarded there; the connection from the proxy to the upstream is a separate hop from the client connection.

| Value | Default | Meaning |
|---|---|---|
| `upstream.host` | required | DNS name of the backend. For a Kubernetes Service use `<service>.<namespace>.svc.cluster.local` |
| `upstream.port` | `443` | Port of the Service (not the pod's target port) |
| `upstream.scheme` | `https` | `https` re-encrypts to the backend, `http` sends plain text |
| `upstream.serverName` | `upstream.host` | Name used for SNI and certificate verification. Set it when the certificate name differs from `host` |
| `upstream.caSecret.name` / `.key` | empty / `ca.crt` | Secret holding the CA that signed the backend certificate. Empty means the system trust store is used |
| `upstream.clientCertSecret` | empty | `kubernetes.io/tls` Secret with a client certificate, for backends that require mTLS |
| `upstream.insecureSkipVerify` | `false` | Skip certificate verification. For testing only |
| `route.rule` | ``PathPrefix(`/`)`` | Which requests are routed to the upstream, e.g. ``Host(`api.example.com`)`` |

**Backend in the same cluster, HTTPS with a private CA** (the usual case):

```sh
kubectl -n waf create secret generic upstream-ca --from-file=ca.crt=upstream-ca.pem
```

```yaml
upstream:
  host: my-api.my-namespace.svc.cluster.local
  port: 8443
  scheme: https
  caSecret: {name: upstream-ca, key: ca.crt}
```

The backend certificate must contain `host` (or `serverName`) as a DNS SAN. If it only has a name such as `my-api.internal`,
keep `host` as the Service name and set `serverName: my-api.internal`.

**Backend with a publicly trusted certificate** (for example an external API): omit `caSecret`, and set `host` to its public name.
The cluster must be able to resolve it and reach it.

**Backend that requires mTLS:**

```sh
kubectl -n waf create secret tls upstream-client --cert=client.crt --key=client.key
```

```yaml
upstream:
  clientCertSecret: upstream-client
```

**Plain HTTP backend** (for example inside a mesh that already encrypts traffic): `scheme: http` and the Service port, e.g. `port: 8080`.
`caSecret`, `serverName` and `clientCertSecret` are ignored.

**Notes**

- The `Host` header of the client request is passed to the backend unchanged. If the backend expects a different host name,
  that needs a header rewrite, which the chart doesn't provide yet.
- Backends in other namespaces work with the full Service name. Secrets (`upstream-ca`, `upstream-client`) must be in the
  release namespace.
- The WAF does not load-balance across different backends. To protect several services, install one release per namespace,
  or put them behind one Service. Traffic to a multi-replica Service is balanced by Kubernetes, not Traefik.
- After changing certificate Secrets (including the upstream CA or client certificate), restart the proxy. After changing `upstream.*` values,
  run `helm upgrade`; the proxy pods restart on their own.

**Check the connection** from inside the cluster, before debugging the WAF:

```sh
kubectl -n waf run curl --rm -it --image=curlimages/curl --restart=Never -- \
  curl -v --cacert /dev/null -k https://my-api.my-namespace.svc.cluster.local:8443/
```

If this works but requests through the proxy return `502` or `503`, check `kubectl -n waf logs deploy/waf-crowdsec-waf-proxy`
for the TLS error, most often `x509: certificate is valid for ...` (wrong `serverName`) or `unknown authority` (missing or wrong CA).

## 5. Install

```sh
helm install waf oci://harbor.monitor.c8y.io/charts/crowdsec-waf --version 0.3.0 \
  -n waf -f my-values.yaml
kubectl -n waf get pods -w
```

The proxy becomes ready once its config and certificates are mounted; AppSec registers itself with the LAPI on first start
(allow a minute).

### Expected pods

With the release name `waf` and default values, a healthy installation looks like this (`kubectl -n waf get pods`):

```
NAME                                      READY   STATUS    RESTARTS   AGE
waf-crowdsec-waf-proxy-7c9d8f6b5-2xkqp    1/1     Running   0          5m
waf-crowdsec-waf-proxy-7c9d8f6b5-h8mzn    1/1     Running   0          5m
waf-appsec-6b7f9c8d4-9tqwl                1/1     Running   0          5m
waf-appsec-6b7f9c8d4-xr2vd                1/1     Running   0          5m
waf-lapi-5d8c7b9f6-kp4zs                  1/1     Running   0          5m
```

| Pod | Kind | Count | Role |
|---|---|---|---|
| `waf-crowdsec-waf-proxy-*` | Deployment | `proxy.replicas` (2), or between `proxy.autoscaling.minReplicas` and `maxReplicas` | Traefik with the bouncer plugin: terminates TLS, asks AppSec, forwards to the upstream |
| `waf-appsec-*` | Deployment | `crowdsec.appsec.replicas` (2) | CrowdSec AppSec: evaluates each request against the CRS, virtual patching and custom rules |
| `waf-lapi-*` | Deployment | 1 | CrowdSec Local API: stores alerts and decisions (SQLite on a PVC), holds the bouncer key |
| `waf-agent-*` | DaemonSet | one per node, only with `crowdsec.agent.enabled: true` | Reads the proxy access logs and raises behavioral alerts |

What "working" means:

- Every pod is `1/1 Running`. Each pod has a single container. AppSec and agent pods first run the init container
  `wait-for-lapi-and-register` and show `Init:0/1` until the LAPI answers and registers them. That is normal for the first minute.
- `RESTARTS` stays at 0. A count that keeps rising points to a crash loop: check `kubectl -n waf logs <pod> --previous`.
- No `Job` pods are left over. With the default LAPI config volume the subchart creates no registration jobs. With
  `crowdsec.lapi.persistentVolume.config.enabled: false` it runs `waf-capi-register-job` and `waf-lapi-cscli-register-job`
  as install hooks; they are deleted when they succeed.
- The LAPI PVCs are `Bound`: `kubectl -n waf get pvc` shows the data and config volumes of `waf-lapi`.
- With the agent enabled, `kubectl -n waf get ds waf-agent` shows `DESIRED` equal to `READY`. Nodes that the agent cannot be
  scheduled on (taints) are left out of `DESIRED`, so make sure every node that runs a proxy pod is covered.

With a different release name, replace the `waf-` prefix. The proxy name follows `nameOverride` / `fullnameOverride`.

Find the address of the proxy:

```sh
kubectl -n waf get svc waf-crowdsec-waf-proxy
```

Point your DNS name at the LoadBalancer address, or expose the ClusterIP service through your existing ingress.
If the cluster has no LoadBalancer, use `kubectl -n waf port-forward svc/waf-crowdsec-waf-proxy 8443:443` for a test.

## 6. Verify

```sh
HOST=api.example.com   # or localhost:8443 with port-forward and curl -k

# Clean request: reaches the upstream
curl -i https://$HOST/

# Attack patterns (SQL injection, path traversal)
curl -i "https://$HOST/?id=1%27%20OR%20%271%27=%271"
curl -i "https://$HOST/../../etc/passwd" --path-as-is

# Detect mode: both pass through, but alerts are recorded
kubectl -n waf exec deploy/waf-lapi -- cscli alerts list
kubectl -n waf logs deploy/waf-appsec | tail
```

In `block` mode the attack requests return `403`.

## 7. Roll out to blocking

1. Run in `detect` mode and watch alerts for a few days with real traffic.
2. Fix false positives with `crs.disabledRuleIds`, `crs.extraSecLang` or by raising `crs.anomalyScoreThreshold`.
3. Switch:

   ```sh
   helm upgrade waf oci://harbor.monitor.c8y.io/charts/crowdsec-waf --version 0.3.0 \
     -n waf -f my-values.yaml --set waf.mode=block
   kubectl -n waf rollout restart deploy/waf-appsec
   ```

Changes to custom rules or CRS tuning also need `kubectl -n waf rollout restart deploy/waf-appsec`.

## WebSocket support

WebSocket upgrades (`Connection: Upgrade`, `Upgrade: websocket`) pass through Traefik to the upstream, including
the re-encrypted hop, with no extra configuration. Things to know:

- **Only the handshake is inspected.** The WAF checks the HTTP upgrade request (path, headers, query, cookies). WebSocket frames
  after the upgrade are not inspected.
- **Timeouts.** `proxy.timeouts.write` is `0s` (unlimited) so streams are not cut. Hijacked WebSocket connections are not
  subject to `idle`. If connections drop at a regular interval, a load balancer in front is the usual cause: raise its idle timeout
  (for example `service.beta.kubernetes.io/aws-load-balancer-...` or Azure/GCP equivalents via `proxy.service.annotations`) or send
  application-level ping frames.
- **Rollouts.** On shutdown the proxy stops accepting new requests and gives open connections `proxy.timeouts.shutdownGrace`
  (default 60s) to finish; `terminationGracePeriodSeconds` follows automatically. Clients should reconnect.
- **Scaling.** Connections stay on the pod that accepted them. Scale-down closes the connections of removed pods.
- **Test it:**

  ```sh
  websocat wss://$HOST/ws          # or: npx wscat -c wss://$HOST/ws
  ```

  In detect mode, check `kubectl -n waf logs deploy/waf-crowdsec-waf-proxy` for a `101` status on the access log line.

This has not been verified against a live cluster yet: run the test above before relying on it, and confirm the bouncer plugin
does not interfere with the upgrade in your environment.

## Central API (CAPI)

`capi.enabled` decides whether the installation talks to CrowdSec's servers.

| | `capi.enabled: false` (default) | `capi.enabled: true` |
|---|---|---|
| CAPI registration | No | The LAPI registers once; credentials are kept on the LAPI config volume |
| Signals (alerts) shared with CrowdSec | No | Yes |
| Community blocklist | No | Pulled into the LAPI, enforced in `block` mode only |
| CrowdSec Console | No | Optional, with `capi.console.enrollKey` |
| Outbound traffic to CrowdSec | None | HTTPS from the LAPI pod to CrowdSec (`*.crowdsec.net`) |

In both modes, the WAF rules come from the image (OWASP CRS, virtual patching) and AppSec pods never contact CrowdSec.
Standalone mode keeps working without internet access; rule updates come with new image versions (`make release`).

```yaml
capi:
  enabled: true
  console:                     # optional
    enrollKey: "<key from app.crowdsec.net>"
    instanceName: waf-prod
    tags: [prod]
```

To keep the enrollment key out of the values, leave `enrollKey` empty and create the Secret yourself:
`kubectl -n waf create secret generic crowdsec-waf-capi-enroll --from-literal=ENROLL_KEY=<key>`.
Console sharing and management options go into `crowdsec.config."console.yaml"` (see the CrowdSec Console documentation).

**Switching** in either direction: run `helm upgrade`, then `kubectl -n waf rollout restart deploy/waf-lapi`. The LAPI reads the
setting on start. On every start in standalone mode it removes the CAPI client from its config, so turning it off takes effect
even if the instance was registered before. Turning it back on reuses the stored credentials. Check with
`kubectl -n waf exec deploy/waf-lapi -- cscli capi status`.

How it works: the chart renders ConfigMap `crowdsec-waf-capi` with `DISABLE_ONLINE_API`, and the LAPI loads it through
`crowdsec.lapi.envFrom`. Keep that entry if you override `crowdsec.lapi.envFrom`, and don't set `DISABLE_ONLINE_API` in
`crowdsec.lapi.env`; the chart refuses to install if you do. One exception: if you turn off the LAPI config volume
(`crowdsec.lapi.persistentVolume.config.enabled: false`) in standalone mode, the crowdsec chart would register with CAPI in an
install hook. In that case add `{name: DISABLE_ONLINE_API, value: "true"}` to `crowdsec.lapi.env`; the chart tells you so.

## Behavioral detection (agent)

The WAF judges each request on its own. The agent adds detection across requests: it reads the proxy access logs and
recognizes patterns such as scanning for many paths, crawling, brute force on login endpoints, requests for sensitive files,
bad user agents and probes for known CVEs. A source IP that triggers a scenario gets a ban decision in the LAPI (4 hours with
the default CrowdSec profile). In `block` mode the proxy then rejects all requests from that IP; in `detect` mode the decision is
only recorded.

```yaml
crowdsec:
  agent:
    enabled: true
```

The switch is independent of `capi.enabled`. In standalone mode the agent works fully offline: the scenarios
(`crowdsecurity/traefik`, which brings `crowdsecurity/base-http-scenarios` and `crowdsecurity/http-cve`) and their data files are
installed in the image at build time, and agent pods always run with CAPI disabled.

| Value | Default | Meaning |
|---|---|---|
| `crowdsec.agent.enabled` | `false` | Run the agent |
| `crowdsec.container_runtime` | `containerd` | Log format of the nodes: `containerd` (EKS, AKS, GKE, kind) or `docker` |
| `crowdsec.agent.acquisition` | proxy pods in any namespace | Which pod logs to read. The chart checks that an entry matches this release's proxy pods |
| `crowdsec.agent.resources`, `.tolerations`, `.nodeSelector` | | Scheduling of the agent pods |

Things to know:

- **Deployment shape.** The agent runs as a DaemonSet on every node and reads `/var/log/containers` through a read-only
  hostPath. The namespace must allow hostPath volumes (Pod Security `baseline` or `privileged`, not `restricted`). Tainted nodes
  that run proxy pods need matching `crowdsec.agent.tolerations`.
- **Access log format.** With the agent on, `proxy.accessLog.format` is forced to `common`, the format the Traefik parser is
  known to read in the pinned CrowdSec version. Adjust log pipelines that expect JSON (see `docs/alloy.md`).
- **Client IP.** Scenarios group by the client address in the access log, which is the TCP source address. Behind an NLB
  that preserves it (see [Client IP behind a load balancer](#client-ip-behind-a-load-balancer)) this is the real client.
  Private addresses (10/8, 172.16/12, 192.168/16, 127/8) are whitelisted by the image and never banned, so with an L7 load
  balancer in front the agent bans nobody.
- **Several releases on the same nodes.** The default acquisition reads the proxy logs of every release. Set
  `crowdsec.agent.acquisition[0].namespace` to the release namespace so each agent only reads its own proxy.
- **Also in AppSec pods.** The scenarios are part of the shared image, so AppSec pods load them too. They have no access log
  input there and stay idle.
- **Check:** `kubectl -n waf exec ds/waf-agent -- cscli metrics show acquisition` lists the proxy log files with parsed lines,
  and `kubectl -n waf exec deploy/waf-lapi -- cscli decisions list` shows the bans.
- **Unban an IP:** `kubectl -n waf exec deploy/waf-lapi -- cscli decisions delete --ip <ip>`.

## Raw TCP passthrough

The proxy can expose extra ports next to the HTTPS port and forward them as plain TCP to an upstream of your choice. Use this for
protocols other than HTTP, for example MQTT on 1883 and 8883. The bytes are passed through unchanged:

- **No WAF and no CrowdSec.** Traffic on these ports is not inspected, and CrowdSec IP decisions do not apply to it.
- **No protocol handling.** The proxy does not terminate TLS or parse anything. On a TLS port (for example 8883) the TLS
  session, including client certificates, runs between the client and the upstream. The proxy needs no certificate for it.
- **Client IP.** The upstream sees the proxy pod as the source address, not the client, unless the upstream accepts a PROXY
  header (`upstream.proxyProtocol`). See [PROXY protocol (Cloudflare Spectrum)](#proxy-protocol-cloudflare-spectrum).

```yaml
tcpPassthrough:
  ports:
    - name: mqtt                 # lowercase, max 15 chars, unique
      port: 1883                 # public port on the proxy Service
      upstream: {host: mqtt.my-namespace.svc.cluster.local, port: 1883}
    - name: mqtts
      port: 8883
      upstream: {host: mqtt.my-namespace.svc.cluster.local}   # port defaults to the public port
    - name: p2883
      port: 2883
      upstream: {host: other.my-namespace.svc.cluster.local, port: 2883}
    - name: p9883
      port: 9883
      upstream: {host: other.my-namespace.svc.cluster.local, port: 9883}
```

| Value | Default | Meaning |
|---|---|---|
| `tcpPassthrough.ports[].name` | required | Name of the entry point and of the Service and container port |
| `tcpPassthrough.ports[].port` | required | Public port on the proxy Service |
| `tcpPassthrough.ports[].containerPort` | `port` | Port the proxy listens on. Must be `>= 1024` (the proxy runs as non-root): set it when `port` is below 1024 |
| `tcpPassthrough.ports[].upstream.host` | required | DNS name of the upstream, e.g. `<service>.<namespace>.svc.cluster.local` |
| `tcpPassthrough.ports[].upstream.port` | `port` | Port of the upstream |
| `tcpPassthrough.ports[].upstream.proxyProtocol.version` | empty | `1` or `2`: send a PROXY header with the client address to the upstream |
| `tcpPassthrough.ports[].proxyProtocol` | `false` | Accept a PROXY header on this port from `proxyProtocol.trustedIPs` |
| `tcpPassthrough.timeouts.read` / `.write` | `0s` | Timeouts on the TCP entry points. `0s` keeps idle long-lived connections open |

**Exposure.** All ports share the proxy Service, so with `proxy.service.type: LoadBalancer` the cloud load balancer gets one
listener per port and clients use the same host name with a different port. On AWS, the NLB gets one listener and target group
per port, forwarding the public `port` to the entry's `containerPort`. `helm upgrade` adds or removes listeners as entries change.

- With the default `ClusterIP`, nothing outside the cluster can reach the ports.
- An ingress controller in front of a `ClusterIP` Service forwards HTTP and HTTPS only. The passthrough ports need their own TCP
  forwarding in that controller, which the chart doesn't configure.
- Open every port in the security groups and firewalls in front, and check the node security groups after the first `helm upgrade`.
- Behind Cloudflare Spectrum, each port needs its own Spectrum application (see
  [PROXY protocol (Cloudflare Spectrum)](#proxy-protocol-cloudflare-spectrum)).

Things to know:

- **Rollouts and scaling.** Connections stay on the pod that accepted them. On rollout or scale-down, the proxy gives them
  `proxy.timeouts.shutdownGrace` to finish and then closes them. Clients must reconnect.
- **Idle timeouts.** Keep `tcpPassthrough.timeouts.read` at `0s` unless you want idle connections cut. A load balancer in front
  has its own idle timeout (350s on an AWS NLB), so clients should send keepalives more often than that.
- **Monitoring.** Traefik writes no access log for TCP routers. Its metrics show open connections per entry point
  (`entrypoint="tcp-<name>"`).
- **Check** from inside the cluster that the upstream is reachable, for example
  `kubectl -n waf run nc --rm -it --image=busybox --restart=Never -- nc -zv mqtt.my-namespace.svc.cluster.local 1883`.

## PROXY protocol (Cloudflare Spectrum)

A TCP proxy in front of the WAF, such as Cloudflare Spectrum, opens its own connections, so the WAF would see the proxy's
address as the client. With PROXY protocol the TCP proxy sends the client address in a header at the start of each connection.
PROXY protocol is switched on per port: on the HTTPS port (`proxy.service.port`, default 443) with `proxy.service.proxyProtocol`,
and on a TCP passthrough port with `tcpPassthrough.ports[].proxyProtocol`. Direct clients and the TCP proxy use the same port: Traefik reads the header only from
`proxyProtocol.trustedIPs` and handles every other connection as before. It accepts PROXY protocol v1 and v2.

```yaml
proxyProtocol:
  trustedIPs: [173.245.48.0/20, 103.21.244.0/22, ...]   # Cloudflare ranges, see examples/values-example.yaml

proxy:
  service:
    proxyProtocol: true          # HTTPS port: header from trustedIPs, direct clients as before

tcpPassthrough:
  ports:
    - name: mqtt
      port: 1883
      proxyProtocol: true        # 1883: header from trustedIPs, direct clients as before
      upstream:
        host: mqtt.my-namespace.svc.cluster.local
        port: 1883
        proxyProtocol: {version: 2}   # optional: send the client address on to the upstream
```

| Value | Default | Meaning |
|---|---|---|
| `proxyProtocol.trustedIPs` | empty | Source addresses (IP or CIDR) whose PROXY header is used. Required when a port has PROXY protocol on |
| `proxy.service.proxyProtocol` | `false` | Accept a PROXY header on the HTTPS port |
| `tcpPassthrough.ports[].proxyProtocol` | `false` | Accept a PROXY header on this TCP port |
| `tcpPassthrough.ports[].upstream.proxyProtocol.version` | empty | `1` or `2`: send a PROXY header to the TCP upstream |

**Where the client address ends up**

| Traffic | Client address |
|---|---|
| HTTPS with a PROXY header | Used by the WAF, CrowdSec decisions, the agent and the access log, as for direct clients. The upstream gets it in `X-Forwarded-For` and `X-Real-Ip` |
| TCP with a PROXY header, without `upstream.proxyProtocol` | Header is removed; the upstream sees the proxy pod as the source |
| TCP with `upstream.proxyProtocol` | The proxy sends its own PROXY header with the client address, so the upstream can use it, for example for hashing. This applies to every connection on the port: without an incoming header the address is the TCP source. The upstream port must expect the header on every connection |

The HTTPS upstream (`upstream.*`) cannot receive a PROXY header: Traefik sends PROXY protocol only to TCP upstreams. It gets the
client address in `X-Forwarded-For` and `X-Real-Ip`, and the chart refuses `upstream.proxyProtocol`. An upstream that needs the
header can be put behind a TCP passthrough port with `upstream.proxyProtocol`, without WAF inspection.

CrowdSec decisions still don't apply to TCP passthrough traffic.

**Trusted sources.** Whoever can send a PROXY header can choose the client address, which would let them get around bans or get other
addresses banned. `trustedIPs` must therefore list only the TCP proxy's addresses. The chart refuses `0.0.0.0/0` and `::/0`.

- The list is matched against the TCP source address the proxy sees. Behind the recommended NLB, which keeps the source address
  (see [Client IP behind a load balancer](#client-ip-behind-a-load-balancer)), that is the Cloudflare address. If the load balancer
  replaces the source address, the PROXY header cannot be trusted safely.
- From other sources the header is not read. On the HTTPS port the TLS handshake then fails; on a TCP port the header bytes are
  forwarded as data. A connection without a header is handled with its own source address, so direct clients are not affected.
- A trusted source may also connect without a header, for example a Cloudflare health check. It then appears as the client, as
  without PROXY protocol.
- Cloudflare publishes its ranges at `https://www.cloudflare.com/ips-v4` and `/ips-v6`. They rarely change, but your values do
  not follow automatically.

**Load balancer.** The PROXY header is part of the TCP stream, so the existing Service and its NLB carry it unchanged. Don't set
`service.beta.kubernetes.io/aws-load-balancer-proxy-protocol`: the NLB would add its own header in front of Spectrum's, so the proxy
would see the Cloudflare address as the client, and ports without PROXY protocol would break. The chart refuses that combination.

**Cloudflare Spectrum application** (one per port):

- Protocol TCP, origin the proxy's load balancer hostname and the public port (the HTTPS port, 1883, ...), which must have PROXY
  protocol on.
- Proxy Protocol v1 or v2.
- Edge TLS Termination off, so TLS runs end to end and clients get the proxy's certificate and TLS settings, including post-quantum
  key exchange.
- Spectrum applications of type HTTP/HTTPS go through Cloudflare's HTTP pipeline and pass the client address in headers, not in a
  PROXY header. Use the TCP type with this setup. Arbitrary TCP ports need a Cloudflare Enterprise plan.

**Check:**

```sh
# The access log shows the Spectrum client addresses, not Cloudflare's
kubectl -n waf logs deploy/<release>-crowdsec-waf-proxy | tail
# Without Spectrum, with curl 8.2+ from an address in trustedIPs (for example via port-forward with 127.0.0.1/32 trusted):
curl -k --haproxy-protocol --haproxy-clientip 203.0.113.10 https://<host>/
```

## Operations

**Upgrade**

```sh
helm upgrade waf oci://harbor.monitor.c8y.io/charts/crowdsec-waf --version <new> -n waf -f my-values.yaml
```

**Scale**: set `proxy.replicas` (or `proxy.autoscaling.enabled=true`) and `crowdsec.appsec.replicas`. The LAPI runs as a single
replica with SQLite. For a replicated LAPI, configure an external database through the `crowdsec` chart values.

**Secrets**: the bouncer API key is generated into Secret `crowdsec-waf-secrets` and registered in the LAPI on startup, and is kept
across upgrades. To manage it yourself (External Secrets, Sealed Secrets) set `secrets.create=false` and provide a Secret with the
same name and key.

**Logs and metrics**: JSON access logs go to stdout, Prometheus metrics are on `:9100` (proxy) and `:6060` (CrowdSec). See
`docs/alloy.md` for Alloy shipping logs to Loki and metrics to Mimir. With the Prometheus Operator use
`metrics.serviceMonitor.enabled` or `metrics.podMonitor.enabled`.

**Uninstall**

```sh
helm uninstall waf -n waf
kubectl delete namespace waf   # also removes the Secrets created above
```

## Troubleshooting

| Symptom | Check |
|---|---|
| `helm install` fails with `tls.secretName is required` | Set `tls.secretName` and `upstream.host` |
| Proxy pod stuck in `ContainerCreating` | A referenced Secret is missing: `kubectl -n waf describe pod` |
| `ImagePullBackOff` | `imagePullSecrets` and `crowdsec.image.pullSecrets` both need the Harbor secret |
| `waf-lapi-*` pod `Pending` with `unbound immediate PersistentVolumeClaims` | The cluster has no default StorageClass. Set `crowdsec.lapi.persistentVolume.*.storageClassName` (`kubectl get storageclass`), delete the Pending PVCs and the pod, then upgrade. A PVC's class cannot be changed in place |
| AppSec pod waits for LAPI | `kubectl -n waf logs deploy/waf-lapi`, then restart AppSec |
| Everything allowed in block mode | `kubectl -n waf rollout restart deploy/waf-appsec`; confirm `waf.mode=block` was applied: `helm get values waf -n waf` |
| All requests blocked with 403 or 5xx | AppSec unreachable with `waf.failOpen=false`: `kubectl -n waf get pods`. Set `waf.mode=detect` to stop blocking |
| Client IP in logs is the load balancer or a node IP (for example `192.168.x.x`) | See [Client IP behind a load balancer](#client-ip-behind-a-load-balancer) |
| Client IP in logs is a Cloudflare address | The port has PROXY protocol off, Proxy Protocol is off in the Spectrum application, or the source is not in `proxyProtocol.trustedIPs` |
| TLS errors or `400` with Spectrum | The header arrives on a port with PROXY protocol off, or from a source that is not trusted. Check the port's `proxyProtocol` flag and `proxyProtocol.trustedIPs` |
| Agent pods `Pending` or rejected | The agent reads node log files through hostPath: the namespace must allow it (Pod Security `privileged` or `baseline`), and nodes with taints need `crowdsec.agent.tolerations` |
| Agent sees no proxy logs | `kubectl -n waf exec ds/waf-agent -- cscli metrics show acquisition` shows no file for the proxy: check `crowdsec.container_runtime` and `crowdsec.agent.acquisition` |
| `cscli capi status` fails with `capi.enabled=true` | Restart the LAPI after the upgrade; check its logs for the registration and that the pod can reach CrowdSec over HTTPS |
| Legitimate request blocked | `kubectl -n waf logs deploy/waf-appsec` shows the CRS rule ID; exclude it with `crs.disabledRuleIds` or `crs.extraSecLang` |

## Testing on kind

```sh
make test          # needs docker, kind, kubectl, helm, curl, openssl
KEEP=1 make test   # keep the cluster afterwards for debugging
make test-clean    # delete the kind cluster
```

`make test` builds both images locally (`local/...:e2e`), creates a kind cluster, deploys an echo backend and the chart
in detect mode, then checks: clean requests pass, SQL injection, path traversal and a custom `/debug` rule are allowed but
raise alerts, a WebSocket upgrade returns `101`, the LAPI has no CAPI client (standalone), the agent parses the proxy access logs, and the proxy negotiates X25519MLKEM768 (needs OpenSSL 3.5+ locally, otherwise skipped) and still accepts classical X25519. It then upgrades to block mode and checks that the attacks and the custom
rule return `403` while clean requests and the WebSocket upgrade still succeed. Finally it sends the same attacks as plain
HTTP over a raw TCP passthrough port (2883, forwarded to the echo backend) and checks that they are not blocked. With curl 8.2+
it also checks PROXY protocol: the client address from the header on port 443 reaches the access log and the upstream, 443 still
answers requests without a header, the TCP port 2884 removes the header, the TCP port 2883 (PROXY protocol off) forwards it as
data, the TCP port 2885 sends the address on to its upstream, and in block mode a decision for the header's address returns `403`
while other addresses pass. On failure it prints proxy and AppSec logs.
The backend is plain HTTP, so TLS to the upstream (`upstream.scheme=https`) is not covered.
