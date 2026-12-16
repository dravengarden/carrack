{ self }:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.carrack-hawk-materializer;
  inherit (lib)
    mkEnableOption
    mkIf
    mkOption
    types
    ;
in
{
  options.services.carrack-hawk-materializer = {
    enable = mkEnableOption "Carrack Hawk exact upload-set materialization";

    package = mkOption {
      type = types.package;
      default = self.packages.${pkgs.system}.carrack-hawk-materializer;
      description = "Carrack agent and exact segment materializer package.";
    };

    controlEndpoint = mkOption {
      type = types.str;
      description = "Carrack control-plane HTTPS origin.";
    };

    executorId = mkOption {
      type = types.str;
      default = "hawk";
      description = "Enrolled Hawk executor identity.";
    };

    executorGeneration = mkOption {
      type = types.ints.positive;
      description = "Active enrolled Hawk executor generation.";
    };

    privateKeyFile = mkOption {
      type = types.path;
      default = "/var/lib/carrack-agent/identity/key.pem";
      description = "Root-only Hawk executor P-256 private key.";
    };

    r2Endpoint = mkOption {
      type = types.str;
      description = "Cloudflare R2 S3 endpoint.";
    };

    materializationProxy = mkOption {
      type = types.nullOr types.str;
      default = null;
      description = "Optional loopback HTTP CONNECT proxy for Hawk bulk R2 reads.";
    };

    outputRoot = mkOption {
      type = types.path;
      default = "/srv/carrack/tasks";
      description = "Final exact raw task tree.";
    };

    pollSeconds = mkOption {
      type = types.ints.positive;
      default = 30;
      description = "Idle claim polling interval.";
    };

    claimDurationMs = mkOption {
      type = types.ints.between 60000 21600000;
      default = 21600000;
      description = "Exclusive materialization claim duration in milliseconds.";
    };
  };

  config = mkIf cfg.enable {
    systemd.tmpfiles.rules = [
      "d ${cfg.outputRoot} 0700 root root - -"
    ];

    systemd.services.carrack-hawk-materializer = {
      description = "Carrack Hawk exact upload-set materializer";
      after = [ "network-online.target" ];
      wants = [ "network-online.target" ];
      wantedBy = [ "multi-user.target" ];
      serviceConfig = {
        Type = "simple";
        StateDirectory = "carrack-hawk-materializer";
        StateDirectoryMode = "0700";
        UMask = "0077";
        ExecStart = lib.escapeShellArgs (
          [
            "${cfg.package}/bin/carrack-agent"
            "run-materializer"
            "--control-endpoint"
            cfg.controlEndpoint
            "--executor-id"
            cfg.executorId
            "--executor-generation"
            (toString cfg.executorGeneration)
            "--private-key-file"
            cfg.privateKeyFile
            "--materializer-binary"
            "${cfg.package}/bin/carrack-segment-materialize"
            "--direct-materializer-binary"
            "${cfg.package}/bin/carrack-r2-materialize"
            "--r2-endpoint"
            cfg.r2Endpoint
            "--output-root"
            cfg.outputRoot
            "--state-root"
            "/var/lib/carrack-hawk-materializer"
            "--claim-duration-ms"
            (toString cfg.claimDurationMs)
            "--poll-seconds"
            (toString cfg.pollSeconds)
          ]
          ++ lib.optionals (cfg.materializationProxy != null) [
            "--materialization-proxy"
            cfg.materializationProxy
          ]
        );
        Restart = "always";
        RestartSec = "15s";
        Nice = 5;
        CPUWeight = 20;
        IOWeight = 20;
        MemoryHigh = "512M";
        MemoryMax = "1G";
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
        ReadWritePaths = [
          cfg.outputRoot
          "/var/lib/carrack-hawk-materializer"
        ];
      };
    };
  };
}
