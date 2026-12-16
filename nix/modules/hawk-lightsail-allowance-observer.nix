{ self }:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.carrack-hawk-lightsail-allowance-observer;
  inherit (lib)
    mkEnableOption
    mkIf
    mkOption
    types
    ;
in
{
  options.services.carrack-hawk-lightsail-allowance-observer = {
    enable = mkEnableOption "Carrack Hawk Lightsail allowance observer";

    package = mkOption {
      type = types.package;
      default = self.packages.${pkgs.system}.carrack-lightsail-allowance-observer;
      description = "Carrack Lightsail allowance observer package.";
    };

    controlEndpoint = mkOption {
      type = types.str;
      description = "Carrack control-plane HTTPS origin.";
    };

    controlApiTokenFile = mkOption {
      type = types.strMatching "^/.+$";
      description = "Root-readable control API token loaded as a systemd credential.";
    };

    controlApiTokenEncrypted = mkOption {
      type = types.bool;
      default = false;
      description = "Load the control API token as a systemd encrypted credential.";
    };

    allowancePoolIds = mkOption {
      type = types.nonEmptyListOf (types.strMatching "^[a-z0-9][a-z0-9._:-]{2,127}$");
      description = "Exact immutable monthly allowance pool identities.";
    };

    awsProfile = mkOption {
      type = types.strMatching "^[A-Za-z0-9_.-]{1,128}$";
      description = "Read-only AWS CLI profile.";
    };

    user = mkOption {
      type = types.str;
      default = "root";
      description = "Local account whose AWS profile is used.";
    };

    intervalMinutes = mkOption {
      type = types.ints.between 5 60;
      default = 15;
      description = "Observation interval in minutes.";
    };
  };

  config = mkIf cfg.enable {
    systemd.services.carrack-hawk-lightsail-allowance-observer = {
      description = "Observe complete cumulative Lightsail allowance facts";
      after = [ "network-online.target" ];
      wants = [ "network-online.target" ];
      environment = {
        CARRACK_CONTROL_URL = cfg.controlEndpoint;
        CARRACK_CONTROL_API_TOKEN_FILE = "%d/control-api-token";
      };
      path = [ pkgs.awscli2 ];
      serviceConfig = {
        Type = "oneshot";
        User = cfg.user;
        UMask = "0077";
        StateDirectory = "carrack-lightsail-allowance-observer";
        StateDirectoryMode = "0700";
        ExecStart = lib.escapeShellArgs (
          [ "${cfg.package}/bin/carrack-lightsail-allowance-observer" ]
          ++ lib.concatMap (poolId: [
            "--allowance-pool-id"
            poolId
          ]) cfg.allowancePoolIds
          ++ [
            "--aws-profile"
            cfg.awsProfile
            "--state-dir"
            "/var/lib/carrack-lightsail-allowance-observer"
            "--if-current"
          ]
        );
        Nice = 10;
        CPUWeight = 5;
        IOWeight = 5;
        MemoryHigh = "128M";
        MemoryMax = "256M";
        TasksMax = 32;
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
      }
      // lib.optionalAttrs (!cfg.controlApiTokenEncrypted) {
        LoadCredential = "control-api-token:${cfg.controlApiTokenFile}";
      }
      // lib.optionalAttrs cfg.controlApiTokenEncrypted {
        LoadCredentialEncrypted = "control-api-token:${cfg.controlApiTokenFile}";
      };
    };

    systemd.timers.carrack-hawk-lightsail-allowance-observer = {
      description = "Schedule low-cost Lightsail allowance observations";
      wantedBy = [ "timers.target" ];
      timerConfig = {
        OnActiveSec = "2m";
        OnUnitInactiveSec = "${toString cfg.intervalMinutes}m";
        AccuracySec = "1m";
        RandomizedDelaySec = "2m";
        Persistent = true;
        Unit = "carrack-hawk-lightsail-allowance-observer.service";
      };
    };
  };
}
