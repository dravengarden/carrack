resource "aws_lightsail_instance" "worker" {
  name              = var.instance_name
  availability_zone = var.availability_zone
  blueprint_id      = var.blueprint_id
  bundle_id         = var.bundle_id
  ip_address_type   = "dualstack"

  # A reusable transfer worker must spend its bounded network allowance only on
  # controller-pushed finite jobs. Package refreshes are performed explicitly
  # during a hawk-owned maintenance window, never as unattended background I/O.
  user_data = <<-EOT
    #!/usr/bin/env bash
    set -eu
    systemctl mask --now apt-daily.timer apt-daily-upgrade.timer \
      snapd.snap-repair.timer snapd.service snapd.socket 2>/dev/null || true
    if ! id -u carrack >/dev/null 2>&1; then
      useradd --system --home-dir /var/lib/carrack --create-home \
        --shell /usr/sbin/nologin carrack
    fi
    install -d -m 0755 /etc/carrack /etc/carrack/jobs
    install -d -m 0700 -o carrack -g carrack \
      /var/lib/carrack /var/lib/carrack/jobs
  EOT

  tags = {
    Project   = "carrack-bootstrap"
    ManagedBy = "opentofu"
    ExpiresAt = var.expires_at
  }
}
