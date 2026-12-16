{ self }:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.carrack-executor-command-inbox;
  inherit (lib)
    mkEnableOption
    mkIf
    mkOption
    types
    ;
in
{
  options.services.carrack-executor-command-inbox = {
    enable = mkEnableOption "Carrack durable executor command inbox";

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
      description = "Enrolled executor role passed to typed observation handlers.";
    };

    capabilitiesDigestHex = mkOption {
      type = types.strMatching "^[0-9a-f]{64}$";
      description = "Digest of the compiled executor capability document.";
    };

    spoolDirectory = mkOption {
      type = types.path;
      description = "Bounded local spool tree observed by typed commands.";
    };

    spoolLimitBytes = mkOption {
      type = types.ints.positive;
      description = "Configured maximum spool bytes.";
    };

    pollSeconds = mkOption {
      type = types.ints.positive;
      default = 30;
      description = "HTTPS recovery polling interval.";
    };
  };

  config = mkIf cfg.enable {
    systemd.services.carrack-executor-command-inbox = {
      description = "Carrack durable executor command inbox";
      after = [ "network-online.target" ];
      wants = [ "network-online.target" ];
      wantedBy = [ "multi-user.target" ];
      serviceConfig = {
        Type = "simple";
        StateDirectory = "carrack-executor-command-inbox";
        StateDirectoryMode = "0700";
        UMask = "0077";
        ExecStart = lib.escapeShellArgs [
          "${cfg.package}/bin/carrack-agent"
          "run-command-inbox"
          "--control-endpoint"
          cfg.controlEndpoint
          "--executor-id"
          cfg.executorId
          "--executor-generation"
          (toString cfg.executorGeneration)
          "--private-key-file"
          cfg.privateKeyFile
          "--database"
          "/var/lib/carrack-executor-command-inbox/inbox.sqlite"
          "--role"
          cfg.role
          "--capabilities-digest-hex"
          cfg.capabilitiesDigestHex
          "--spool-directory"
          cfg.spoolDirectory
          "--spool-limit-bytes"
          (toString cfg.spoolLimitBytes)
          "--poll-seconds"
          (toString cfg.pollSeconds)
        ];
        Restart = "always";
        RestartSec = "15s";
        Nice = 5;
        CPUWeight = 10;
        IOWeight = 10;
        MemoryHigh = "64M";
        MemoryMax = "128M";
        TasksMax = 32;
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
        ReadWritePaths = [ "/var/lib/carrack-executor-command-inbox" ];
        ReadOnlyPaths = [ cfg.spoolDirectory ];
      };
    };
  };
}
