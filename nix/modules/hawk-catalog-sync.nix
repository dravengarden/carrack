{ self }:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.carrack-hawk-catalog-sync;
  inherit (lib)
    mapAttrs'
    mkEnableOption
    mkIf
    mkOption
    nameValuePair
    types
    ;
  catalogType = types.submodule (
    { name, ... }: {
      options = {
        catalogId = mkOption {
          type = types.str;
          default = name;
          description = "Stable control-plane catalog identity.";
        };
        database = mkOption {
          type = types.str;
          description = "Active SQLite catalog replica path.";
        };
        artifactDirectory = mkOption {
          type = types.str;
          description = "Private transient verified-artifact directory.";
        };
        maximumArtifactBytes = mkOption {
          type = types.ints.positive;
          default = 2147483648;
          description = "Maximum compressed bytes accepted for one catalog artifact.";
        };
        pollSeconds = mkOption {
          type = types.ints.positive;
          default = 60;
          description = "Idle and retry polling interval.";
        };
      };
    }
  );
in
{
  options.services.carrack-hawk-catalog-sync = {
    enable = mkEnableOption "Carrack Hawk crash-safe catalog synchronization";

    package = mkOption {
      type = types.package;
      default = self.packages.${pkgs.system}.carrack-hawk-catalog-sync;
      description = "Hawk-only Carrack catalog synchronization package.";
    };

    controlEndpoint = mkOption {
      type = types.str;
      description = "Carrack control-plane HTTPS origin.";
    };

    executorId = mkOption {
      type = types.str;
      default = "hawk";
      description = "Enrolled Hawk executor and catalog consumer identity.";
    };

    executorGeneration = mkOption {
      type = types.ints.positive;
      description = "Active enrolled Hawk executor generation.";
    };

    privateKeyFile = mkOption {
      type = types.str;
      default = "/var/lib/carrack-agent/identity/key.pem";
      description = "Root-only Hawk executor P-256 private key.";
    };

    user = mkOption {
      type = types.str;
      default = "root";
      description = "Local account that owns the catalog replica files.";
    };

    r2Endpoint = mkOption {
      type = types.str;
      description = "Cloudflare R2 S3 endpoint.";
    };

    catalogs = mkOption {
      type = types.attrsOf catalogType;
      default = { };
      description = "Independently supervised catalog replicas keyed by safe unit suffix.";
    };
  };

  config = mkIf cfg.enable {
    assertions = [
      {
        assertion = cfg.catalogs != { };
        message = "Carrack Hawk catalog sync requires at least one catalog.";
      }
    ];

    systemd.services = mapAttrs' (
      name: catalog:
      nameValuePair "carrack-hawk-catalog-sync-${name}" {
        description = "Carrack Hawk catalog sync for ${catalog.catalogId}";
        after = [ "network-online.target" ];
        wants = [ "network-online.target" ];
        wantedBy = [ "multi-user.target" ];
        serviceConfig = {
          Type = "simple";
          UMask = "0077";
          User = cfg.user;
          LoadCredential = [ "executor-private-key:${cfg.privateKeyFile}" ];
          ExecStart = lib.escapeShellArgs [
            "${cfg.package}/bin/carrack-catalog-sync"
            "--control-endpoint"
            cfg.controlEndpoint
            "--executor-id"
            cfg.executorId
            "--executor-generation"
            (toString cfg.executorGeneration)
            "--private-key-file"
            "%d/executor-private-key"
            "--catalog-id"
            catalog.catalogId
            "--r2-endpoint"
            cfg.r2Endpoint
            "--database"
            catalog.database
            "--artifact-directory"
            catalog.artifactDirectory
            "--maximum-artifact-bytes"
            (toString catalog.maximumArtifactBytes)
            "--poll-seconds"
            (toString catalog.pollSeconds)
          ];
          Restart = "always";
          RestartSec = "15s";
          Nice = 10;
          CPUWeight = 10;
          IOWeight = 10;
          MemoryHigh = "384M";
          MemoryMax = "768M";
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
          ReadWritePaths = [
            (builtins.dirOf catalog.database)
            catalog.artifactDirectory
          ];
        };
      }
    ) cfg.catalogs;
  };
}
