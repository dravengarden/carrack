{ self }:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.carrack-hawk-batch;
  inherit (lib)
    mkEnableOption
    mkIf
    mkOption
    types
    ;
in
{
  options.services.carrack-hawk-batch = {
    enable = mkEnableOption "Carrack low-priority Hawk finite batch executor";
    package = mkOption {
      type = types.package;
      default = self.packages.${pkgs.system}.carrack-hawk-batch;
      description = "Carrack agent and provider-neutral catalog runner package.";
    };
    controlEndpoint = mkOption { type = types.str; };
    executorId = mkOption {
      type = types.str;
      default = "hawk-batch";
    };
    executorGeneration = mkOption { type = types.ints.positive; };
    capabilitiesDigestHex = mkOption {
      type = types.strMatching "^[0-9a-f]{64}$";
      description = "Digest of the accepted Hawk batch capability document.";
    };
    privateKeyFile = mkOption {
      type = types.path;
      default = "/var/lib/carrack-hawk-batch/identity/key.pem";
    };
    r2Endpoint = mkOption { type = types.str; };
    sourceCredentialFile = mkOption {
      type = types.nullOr types.path;
      default = null;
      description = "Optional root-only EnvironmentFile containing isolated source credentials.";
    };
    pollSeconds = mkOption {
      type = types.ints.positive;
      default = 30;
    };
    heartbeatSeconds = mkOption {
      type = types.ints.between 30 300;
      default = 60;
    };
  };

  config = mkIf cfg.enable {
    systemd.services.carrack-hawk-batch = {
      description = "Carrack Hawk low-priority finite batch executor";
      after = [ "network-online.target" ];
      wants = [ "network-online.target" ];
      wantedBy = [ "multi-user.target" ];
      serviceConfig = {
        Type = "simple";
        StateDirectory = "carrack-hawk-batch";
        StateDirectoryMode = "0700";
        UMask = "0077";
        EnvironmentFile = lib.optional (cfg.sourceCredentialFile != null) cfg.sourceCredentialFile;
        ExecStart = lib.escapeShellArgs [
          "${cfg.package}/bin/carrack-agent"
          "run-catalog-scan"
          "--control-endpoint"
          cfg.controlEndpoint
          "--executor-id"
          cfg.executorId
          "--executor-generation"
          (toString cfg.executorGeneration)
          "--private-key-file"
          cfg.privateKeyFile
          "--catalog-runner-binary"
          "${cfg.package}/bin/carrack-catalog-run"
          "--r2-endpoint"
          cfg.r2Endpoint
          "--state-root"
          "/var/lib/carrack-hawk-batch/catalog-scan"
          "--poll-seconds"
          (toString cfg.pollSeconds)
        ];
        Restart = "always";
        RestartSec = "15s";
        Nice = 15;
        CPUWeight = 5;
        IOWeight = 5;
        MemoryHigh = "512M";
        MemoryMax = "2G";
        TasksMax = 64;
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
        ReadWritePaths = [ "/var/lib/carrack-hawk-batch" ];
      };
    };

    systemd.services.carrack-hawk-batch-heartbeat = {
      description = "Carrack Hawk batch signed heartbeat";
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
          "catalog-scanner"
          "--capabilities-digest-hex"
          cfg.capabilitiesDigestHex
          "--spool-directory"
          "/var/lib/carrack-hawk-batch/catalog-scan"
          "--spool-limit-bytes"
          "4294967296"
        ];
        Nice = 19;
        CPUWeight = 1;
        IOWeight = 1;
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
          "/var/lib/carrack-hawk-batch/catalog-scan"
        ];
      };
    };

    systemd.timers.carrack-hawk-batch-heartbeat = {
      description = "Schedule Carrack Hawk batch heartbeat";
      wantedBy = [ "timers.target" ];
      timerConfig = {
        OnActiveSec = "15s";
        OnUnitInactiveSec = "${toString cfg.heartbeatSeconds}s";
        AccuracySec = "5s";
        RandomizedDelaySec = "5s";
        Persistent = true;
        Unit = "carrack-hawk-batch-heartbeat.service";
      };
    };
  };
}
