# Site-specific LAN deployment

This directory describes the live Raspberry Pi K3s deployment. Apply with the intended kubeconfig; do not apply the generic parent manifest alongside it.

- MetalLB Helm release `metallb` in `metallb-system`, chart `metallb/metallb` version 0.16.2.
- `metallb-addresses.yaml` reserves 10.1.2.4 for DNS (no automatic assignment) and 10.1.2.50–99 for other services. Both are advertised via L2.
- `traefik-metallb.yaml` is the persistent K3s HelmChartConfig for Traefik's 10.1.2.50 VIP. Existing ingress DNS must point there.
- `tedd-dns-cluster.yaml` provides one web UI pod; `tedd-dns-servers.yaml` provides four spread DNS pods and 10.1.2.4 TCP/UDP 53.
- `tedd-dns-web-lan.yaml` exposes the web UI at 10.1.2.51 on ports 80 and 443, with load-balancer traffic restricted to 10.1.1.0/24 and no application NodePorts. HTTP is unencrypted; HTTPS currently uses the app's self-signed certificate, which is not trusted or valid for this IP by default. The source-range restriction does not secure other paths such as in-cluster access or kubectl port-forwarding.
- Each control-plane server has `/etc/rancher/k3s/config.yaml.d/90-tedd-metallb.yaml` with `disable: [servicelb]`; keep this setting consistent on all K3s servers. Do not restart all control-plane nodes without planning for disruption and quorum.
- The `tedd-dns-storage` Kubernetes Secret has key `connection` containing the SQL Server connection string; `tedd-dns-setup` has key `key`. They are intentionally not included here. Back them up securely, and replace the database password and `TrustServerCertificate=True` with a trusted certificate when practical.
- To access the web UI, port-forward service `tedd-dns-web` port 5380, then open `/setup`. Retrieve the setup key privately from the `tedd-dns-setup` Secret. Never commit the connection string or setup key.
- These resources depend on the SQL Server at 10.1.2.36. The VIP failover and four replicas do not eliminate this dependency or the K3s etcd quorum requirement. A single web replica means active web sessions interrupt on failover.
