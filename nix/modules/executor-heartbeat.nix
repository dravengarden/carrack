{ self }:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.carrack-executor-heartbeat;
  inherit (lib)
    mkEnableOption
    mkIf
    mkOption
    types
    ;
in
{
  options.services.carrack-executor-heartbeat = {
    enable = mkEnableOption "Carrack signed executor heartbeat";

    package = mkOption {
      type = types.package;
      default = self.packages.${pkgs.system}.carrack-agent;
      description = "Carrack executor agent package.";
    };

    controlEndpoint = mkOption {
      type = types.str;
      description = "Carrack control-plane HTTPS origin.";
    };

    executorId = mkOption {
      type = types.str;
      description = "Enrolled executor identity.";
    };

    executorGeneration = mkOption {
      type = types.ints.positive;
      description = "Active enrolled executor generation.";
    };

    privateKeyFile = mkOption {
      type = types.path;
      default = "/var/lib/carrack-agent/identity/key.pem";
      description = "Root-only executor P-256 private key.";
    };

    role = mkOption {
      type = types.str;
      description = "Enrolled executor role.";
    };

    capabilitiesDigestHex = mkOption {
      type = types.strMatching "^[0-9a-f]{64}$";
      description = "Digest of the accepted executor capability document.";
    };

    spoolDirectory = mkOption {
      type = types.path;
      description = "Bounded local spool tree summarized by the heartbeat.";
    };

    spoolLimitBytes = mkOption {
      type = types.ints.positive;
      description = "Configured maximum spool bytes.";
    };

    intervalSeconds = mkOption {
      type = types.ints.between 30 300;
      default = 60;
      description = "Heartbeat interval in seconds.";
    };
  };

  config = mkIf cfg.enable {
    systemd.services.carrack-executor-heartbeat = {
      description = "Carrack signed executor heartbeat";
      after = [ "network-online.target" ];
      wants = [ "network-online.target" ];
      serviceConfig = {
        Type = "oneshot";
        UMask = "0077";
        ExecStart = lib.escapeShellArgs [
          "${cfg.package}/bin/carrack-agent"
          "heartbeat"
          "--control-endpoint"
          cfg.controlEndpoint
          "--executor-id"
          cfg.executorId
          "--executor-generation"
          (toString cfg.executorGeneration)
          "--private-key-file"
          cfg.privateKeyFile
          "--role"
          cfg.role
          "--capabilities-digest-hex"
          cfg.capabilitiesDigestHex
          "--spool-directory"
          cfg.spoolDirectory
          "--spool-limit-bytes"
          (toString cfg.spoolLimitBytes)
        ];
        Nice = 10;
        CPUWeight = 5;
        IOWeight = 5;
        MemoryMax = "64M";
        TasksMax = 16;
        NoNewPrivileges = true;
        PrivateDevices = true;
        PrivateTmp = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        ProtectControlGroups = true;
        RestrictSUIDSGID = true;
        RestrictNamespaces = true;
        LockPersonality = true;
        CapabilityBoundingSet = "";
        ReadOnlyPaths = [
          cfg.privateKeyFile
          cfg.spoolDirectory
        ];
      };
    };

    systemd.timers.carrack-executor-heartbeat = {
      description = "Schedule Carrack signed executor heartbeat";
      wantedBy = [ "timers.target" ];
      timerConfig = {
        # OnBootSec can already be in the past when a rebuilt timer is first
        # activated, leaving a newly installed timer without an initial
        # trigger. OnActiveSec always schedules from this timer activation.
        OnActiveSec = "15s";
        OnUnitInactiveSec = "${toString cfg.intervalSeconds}s";
        AccuracySec = "5s";
        RandomizedDelaySec = "5s";
        Persistent = true;
        Unit = "carrack-executor-heartbeat.service";
      };
    };
  };
}
