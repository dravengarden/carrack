{ self }:
{ config, lib, pkgs, ... }:
let
  cfg = config.services.carrack-hawk-materialization-queue;
  completionCondition = pkgs.writeShellScript "carrack-hawk-queue-incomplete" ''
    set -euo pipefail
    latest=$1
    [[ ! -e $latest ]] || ${pkgs.jq}/bin/jq -e '(.state // "") != "complete"' "$latest" >/dev/null
  '';
  inherit (lib) mkEnableOption mkIf mkOption types;
in {
  options.services.carrack-hawk-materialization-queue = {
    enable = mkEnableOption "Carrack finite, verified R2-to-Hawk queue";
    package = mkOption {
      type = types.package;
      default = self.packages.${pkgs.system}.carrack-hawk-materialization-queue;
      description =
        "Carrack Hawk queue controller and sibling materializer package.";
    };
    queueFile = mkOption {
      type = types.path;
      description = "Immutable finite queue specification.";
    };
    workingDirectory = mkOption {
      type = types.strMatching "^/.*";
      description =
        "Root containing the queue's relative receipt and manifest paths.";
    };
    stateRoot = mkOption {
      type = types.strMatching "^/.*";
      description =
        "System-disk queue state root declared by the queue specification.";
    };
    destinationRoot = mkOption {
      type = types.strMatching "^/.*";
      description =
        "Writable destination tree declared by the queue specification.";
    };
    r2CredentialFile = mkOption {
      type = types.path;
      description =
        "Root-only EnvironmentFile containing read-only R2 credentials.";
    };
    pollSeconds = mkOption {
      type = types.ints.positive;
      default = 300;
      description = "Delay between finite queue polls.";
    };
    memoryMax = mkOption {
      type = types.str;
      default = "32G";
      description = "Hard memory ceiling shared by one queue invocation.";
    };
  };

  config = mkIf cfg.enable {
    systemd.tmpfiles.rules = [
      "d ${cfg.stateRoot} 0700 root root - -"
      "d ${cfg.destinationRoot} 0700 root root - -"
    ];
    systemd.services.carrack-hawk-materialization-queue = {
      description = "Carrack finite verified R2-to-Hawk materialization queue";
      after = [ "network-online.target" ];
      wants = [ "network-online.target" ];
      serviceConfig = {
        Type = "oneshot";
        UMask = "0077";
        WorkingDirectory = cfg.workingDirectory;
        LoadCredential = [ "r2-read-environment:${cfg.r2CredentialFile}" ];
        EnvironmentFile = [ "%d/r2-read-environment" ];
        ExecCondition = lib.escapeShellArgs [
          completionCondition
          "${cfg.stateRoot}/latest.json"
        ];
        ExecStart = lib.escapeShellArgs [
          "${cfg.package}/bin/carrack-hawk-queue"
          "--queue"
          cfg.queueFile
        ];
        UnsetEnvironment = [
          "HTTP_PROXY"
          "HTTPS_PROXY"
          "ALL_PROXY"
          "http_proxy"
          "https_proxy"
          "all_proxy"
        ];
        TimeoutStartSec = "infinity";
        Nice = 5;
        IOSchedulingClass = "best-effort";
        IOSchedulingPriority = 5;
        CPUWeight = 20;
        IOWeight = 20;
        MemoryMax = cfg.memoryMax;
        TasksMax = 512;
        NoNewPrivileges = true;
        PrivateDevices = true;
        PrivateTmp = true;
        ProtectSystem = "strict";
        ProtectHome = "read-only";
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        ProtectControlGroups = true;
        RestrictSUIDSGID = true;
        RestrictNamespaces = true;
        LockPersonality = true;
        CapabilityBoundingSet = "";
        ReadOnlyPaths = [ cfg.queueFile cfg.workingDirectory ];
        ReadWritePaths = [ cfg.stateRoot cfg.destinationRoot ];
      };
    };
    systemd.timers.carrack-hawk-materialization-queue = {
      description = "Poll the Carrack finite Hawk materialization queue";
      wantedBy = [ "timers.target" ];
      timerConfig = {
        OnBootSec = "${toString cfg.pollSeconds}s";
        OnUnitInactiveSec = "${toString cfg.pollSeconds}s";
        AccuracySec = "30s";
        Persistent = true;
        Unit = "carrack-hawk-materialization-queue.service";
      };
    };
  };
}
