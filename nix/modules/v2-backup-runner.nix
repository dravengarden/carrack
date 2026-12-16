{ self }:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.carrack-v2-backup-runner;
  inherit (lib)
    mkEnableOption
    mkIf
    mkOption
    types
    ;
in
{
  options.services.carrack-v2-backup-runner = {
    enable = mkEnableOption "Carrack Control-selected finite V2 shadow backup runner";
    package = mkOption {
      type = types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.carrack-v2-backup-runner;
      description = "Separately pinned release of the Carrack assigned-work CLI.";
    };
    configFile = mkOption {
      type = types.path;
      description = "Immutable non-secret selected-work configuration.";
    };
    configSha256 = mkOption {
      type = types.strMatching "[0-9a-f]{64}";
      description = "Explicit approved SHA-256 of the runner configuration.";
    };
    stateRoot = mkOption {
      type = types.strMatching "^/.*";
      default = "/var/lib/carrack-v2-runner";
      description = "Separate owner-private finite work spool.";
    };
    user = mkOption {
      type = types.str;
      default = "carrack-v2-runner";
      description = "Unprivileged independently managed service user.";
    };
    group = mkOption {
      type = types.str;
      default = "carrack-v2-runner";
      description = "Independent service group.";
    };
    credentials = mkOption {
      type = types.attrsOf types.path;
      default = { };
      description = "Private service credential file references; only executor-private-key and exact archive signing seeds.";
    };
    readOnlyPaths = mkOption {
      type = types.listOf (types.strMatching "^/.*");
      default = [ ];
      description = "Exact immutable source snapshots and non-secret custody metadata.";
    };
    custodyWritePaths = mkOption {
      type = types.listOf (types.strMatching "^/.*");
      default = [ ];
      description = "Explicit independent pin and metadata handoff directories only; never V1 source paths.";
    };
  };
  config = mkIf cfg.enable {
    assertions = [
      {
        assertion = cfg.user != "root" && cfg.group != "root" && cfg.credentials ? executor-private-key;
        message = "V2 runner requires a distinct unprivileged user/group and its enrolled executor credential.";
      }
      {
        assertion = lib.all (
          name: name == "executor-private-key" || builtins.match "checkpoint-[A-Za-z0-9._-]+" name != null
        ) (builtins.attrNames cfg.credentials);
        message = "V2 runner credentials may include only the exact executor key and selected archive checkpoint signing seeds.";
      }
    ];
    users.groups.${cfg.group} = { };
    users.users.${cfg.user} = {
      isSystemUser = true;
      group = cfg.group;
    };
    systemd.tmpfiles.rules = [
      "d ${cfg.stateRoot} 0700 ${cfg.user} ${cfg.group} - -"
    ];
    systemd.services.carrack-v2-backup-runner = {
      description = "Carrack assigned finite V2 shadow backup runner";
      wantedBy = [ "multi-user.target" ];
      after = [ "network-online.target" ];
      wants = [ "network-online.target" ];
      path = [
        pkgs.coreutils
        pkgs.util-linux
        pkgs.iproute2
        pkgs.zfs
      ];
      serviceConfig = {
        Type = "simple";
        User = cfg.user;
        Group = cfg.group;
        UMask = "0077";
        ExecStart = lib.escapeShellArgs [
          "${cfg.package}/bin/carrack"
          "v2-runner"
          "run"
          "--config"
          cfg.configFile
          "--config-sha256"
          cfg.configSha256
        ];
        LoadCredential = lib.mapAttrsToList (name: file: "${name}:${file}") cfg.credentials;
        UnsetEnvironment = [
          "HTTP_PROXY"
          "HTTPS_PROXY"
          "ALL_PROXY"
          "http_proxy"
          "https_proxy"
          "all_proxy"
          "CARRACK_CONTROL_API_TOKEN"
          "CONTROL_API_TOKEN"
          "CRYPTO_WORKER_API_TOKEN"
          "CRYPTO_WORKER_ADMIN_TOKEN"
          "BYTE_MOVER_API_TOKEN"
          "BYTE_MOVER_ADMIN_TOKEN"
          "AWS_ACCESS_KEY_ID"
          "AWS_SECRET_ACCESS_KEY"
          "AWS_SESSION_TOKEN"
        ];
        Restart = "on-failure";
        RestartSec = "15s";
        Nice = 10;
        IOSchedulingClass = "best-effort";
        IOSchedulingPriority = 7;
        CPUWeight = 10;
        IOWeight = 10;
        TasksMax = 128;
        NoNewPrivileges = true;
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
        DevicePolicy = "closed";
        # libzfs_init opens /dev/zfs O_RDWR even for the read-only
        # snapshot GUID and hold queries used by the source-pin adapter.
        # Mutating ZFS ioctls remain denied by the unprivileged user,
        # empty capability bounding set, and absence of zfs allow
        # delegation; source snapshots remain read-only mounts.
        DeviceAllow = [ "/dev/zfs rw" ];
        ReadOnlyPaths = [ cfg.configFile ] ++ cfg.readOnlyPaths;
        ReadWritePaths = [ cfg.stateRoot ] ++ cfg.custodyWritePaths;
      };
    };
  };
}
