{
  description = "Multi-source data acquisition, transformation, and verified publication";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    # OpenSSH 10.3p1 crashes while signing the temporary ECDSA certificate
    # returned by Lightsail. Keep the Hawk control transport on the verified
    # compatible client until upstream fixes that regression.
    openssh-compat.url = "github:NixOS/nixpkgs/nixos-25.05";
    flake-utils.url = "github:numtide/flake-utils";
    vasco = {
      url = "github:dravengarden/vasco/134d21fb6309e546d8526443d593bba9376ed2ee";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      openssh-compat,
      flake-utils,
      rust-overlay,
      vasco,
      ...
    }:
    flake-utils.lib.eachDefaultSystem (
      system:
      let
        pkgs = import nixpkgs {
          inherit system;
          overlays = [ rust-overlay.overlays.default ];
          # MinIO Community is abandoned and has known 2026 CVEs. It is used
          # only as an ephemeral loopback-bound S3 test double; real
          # compatibility and durability acceptance runs against dev R2.
          config.permittedInsecurePackages = [ "minio-2025-10-15T17-29-55Z" ];
        };
        compatPkgs = import openssh-compat { inherit system; };
        rustToolchain = pkgs.rust-bin.fromRustupToolchainFile ./rust-toolchain.toml;
        rustPlatform = pkgs.makeRustPlatform {
          cargo = rustToolchain;
          rustc = rustToolchain;
        };
        muslToolchain = pkgs.pkgsCross.musl64.stdenv.cc;
        carrackDownload = pkgs.buildGoModule {
          pname = "carrack-download";
          version = "0.3.0";
          src = pkgs.lib.fileset.toSource {
            root = ./.;
            fileset = pkgs.lib.fileset.unions [
              ./go/carrack-transfer
              ./runtimes/carrack-download
            ];
          };
          modRoot = "runtimes/carrack-download";
          vendorHash = null;
          subPackages = [ "cmd/carrack-download" ];
          env.CGO_ENABLED = 0;
          postConfigure = ''
            rm -rf vendor
            export GOFLAGS="''${GOFLAGS/-mod=vendor/-mod=readonly}"
          '';
          ldflags = [
            "-s"
            "-w"
            "-X main.version=0.3.0"
          ];
          doCheck = true;
        };
        executorSource = pkgs.lib.fileset.toSource {
          root = ./.;
          fileset = pkgs.lib.fileset.unions [
            ./.cargo/config.toml
            ./Cargo.telemetry-workspace.toml
            ./Cargo.telemetry.lock
            ./apps/carrack-agent
            ./config/carrack-agent
            ./contracts/backup/carrenc1-golden-vectors-v1.json
            ./contracts/transfer/driver-telemetry-r2-v1.json
            ./crates/carrack-aliyun-drive-protocol
            ./crates/carrack-backup-contract
            ./crates/carrack-backup-index
            ./crates/carrack-backup-layout
            ./crates/carrack-backup-pack
            ./crates/carrack-backup-vfs
            ./crates/carrack-cloud-drive
            ./crates/carrack-cloud-drive-aliyun
            ./crates/carrack-cloud-drive-credentials
            ./crates/carrack-core
            ./crates/carrack-transfer
            ./crates/carrack-transfer-contract
            ./crates/telemetry-spool
          ];
        };
        recorderSource = pkgs.lib.fileset.toSource {
          root = ./.;
          fileset = pkgs.lib.fileset.unions [
            ./.cargo/config.toml
            ./Cargo.recorder-hyperliquid.toml
            ./Cargo.recorder-workspace.toml
            ./Cargo.recorder.lock
            ./config/realtime-recorder
            ./crates/carrack-backup-layout
            ./crates/carrack-core
            ./crates/carrack-recorder
            ./crates/carrack-transfer
            ./providers/hyperliquid
          ];
        };
        executorCommon = {
          version = "0.1.0";
          src = executorSource;
          postPatch = ''
            cp Cargo.telemetry-workspace.toml Cargo.toml
            cp Cargo.telemetry.lock Cargo.lock
          '';
          cargoLock.lockFile = ./Cargo.telemetry.lock;
          doCheck = false;
        };
        telemetrySpool = rustPlatform.buildRustPackage (
          executorCommon
          // {
            pname = "carrack-telemetry-spool";
            nativeBuildInputs = [ muslToolchain ];
            CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER = "x86_64-unknown-linux-musl-gcc";
            CC_x86_64_unknown_linux_musl = "x86_64-unknown-linux-musl-gcc";
            AR_x86_64_unknown_linux_musl = "x86_64-unknown-linux-musl-ar";
            cargoBuildFlags = [
              "-p"
              "telemetry-spool"
              "--bin"
              "telemetry-spool-agent"
              "--bin"
              "carrack-telemetry-fetch"
              "--target"
              "x86_64-unknown-linux-musl"
            ];
            installPhase = ''
              runHook preInstall
              install -Dm755 \
                target/x86_64-unknown-linux-musl/release/telemetry-spool-agent \
                "$out/bin/telemetry-spool-agent"
              install -Dm755 \
                target/x86_64-unknown-linux-musl/release/carrack-telemetry-fetch \
                "$out/bin/carrack-telemetry-fetch"
              runHook postInstall
            '';
          }
        );
        carrackAgent = rustPlatform.buildRustPackage (
          executorCommon
          // {
            pname = "carrack-agent";
            nativeBuildInputs = [ muslToolchain ];
            CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER = "x86_64-unknown-linux-musl-gcc";
            CC_x86_64_unknown_linux_musl = "x86_64-unknown-linux-musl-gcc";
            AR_x86_64_unknown_linux_musl = "x86_64-unknown-linux-musl-ar";
            cargoBuildFlags = [
              "-p"
              "carrack-agent"
              "--bin"
              "carrack-agent"
              "--target"
              "x86_64-unknown-linux-musl"
            ];
            installPhase = ''
              runHook preInstall
              install -Dm755 \
                target/x86_64-unknown-linux-musl/release/carrack-agent \
                "$out/bin/carrack-agent"
              runHook postInstall
            '';
          }
        );
        realtimeRecorder = rustPlatform.buildRustPackage {
          pname = "carrack-realtime-recorder";
          version = "0.1.0";
          src = recorderSource;
          postPatch = ''
            cp Cargo.recorder-workspace.toml Cargo.toml
            cp Cargo.recorder-hyperliquid.toml providers/hyperliquid/Cargo.toml
            cp Cargo.recorder.lock Cargo.lock
          '';
          cargoLock.lockFile = ./Cargo.recorder.lock;
          nativeBuildInputs = [ muslToolchain ];
          CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER = "x86_64-unknown-linux-musl-gcc";
          CC_x86_64_unknown_linux_musl = "x86_64-unknown-linux-musl-gcc";
          AR_x86_64_unknown_linux_musl = "x86_64-unknown-linux-musl-ar";
          cargoBuildFlags = [
            "-p"
            "hyperliquid-provider"
            "--bin"
            "carrack-hyperliquid-recorder"
            "-p"
            "carrack-transfer"
            "--bin"
            "carrack-segment-upload"
            "--features"
            "hyperliquid-provider/jemalloc,carrack-transfer/jemalloc"
            "--target"
            "x86_64-unknown-linux-musl"
          ];
          installPhase = ''
            runHook preInstall
            install -Dm755 \
              target/x86_64-unknown-linux-musl/release/carrack-hyperliquid-recorder \
              "$out/bin/carrack-hyperliquid-recorder"
            install -Dm755 \
              target/x86_64-unknown-linux-musl/release/carrack-segment-upload \
              "$out/bin/carrack-segment-upload"
            for unit in config/realtime-recorder/*.service; do
              install -Dm644 "$unit" "$out/lib/systemd/system/$(basename "$unit")"
            done
            install -Dm644 \
              config/realtime-recorder/carrack-recorder.sysusers \
              "$out/lib/sysusers.d/carrack-recorder.conf"
            runHook postInstall
          '';
          doCheck = false;
        };
        catalogRunner = rustPlatform.buildRustPackage (
          executorCommon
          // {
            pname = "carrack-catalog-run";
            nativeBuildInputs = [ muslToolchain ];
            CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER = "x86_64-unknown-linux-musl-gcc";
            CC_x86_64_unknown_linux_musl = "x86_64-unknown-linux-musl-gcc";
            AR_x86_64_unknown_linux_musl = "x86_64-unknown-linux-musl-ar";
            cargoBuildFlags = [
              "-p"
              "carrack-transfer"
              "--bin"
              "carrack-catalog-run"
              "--features"
              "jemalloc"
              "--target"
              "x86_64-unknown-linux-musl"
            ];
            installPhase = ''
              runHook preInstall
              install -Dm755 \
                target/x86_64-unknown-linux-musl/release/carrack-catalog-run \
                "$out/bin/carrack-catalog-run"
              runHook postInstall
            '';
          }
        );
        hawkBatch = pkgs.symlinkJoin {
          name = "carrack-hawk-batch-0.1.0";
          paths = [
            carrackAgent
            catalogRunner
          ];
        };
        v2BackupRunner = rustPlatform.buildRustPackage {
          pname = "carrack-v2-backup-runner";
          version = "0.1.0";
          src = pkgs.lib.fileset.toSource {
            root = ./.;
            fileset = pkgs.lib.fileset.unions [
              ./.cargo
              ./Cargo.toml
              ./Cargo.lock
              ./apps/carrack
              ./apps/carrack-agent
              ./apps/control-worker
              ./apps/crypto-worker
              ./apps/byte-mover-worker
              ./apps/offsite-worker
              ./crates
              ./providers/hyperliquid
              ./providers/pumpfun
              ./config/realtime-recorder
              ./config/v2-runner
              ./contracts
            ];
          };
          cargoLock.lockFile = ./Cargo.lock;
          cargoBuildFlags = [
            "-p"
            "carrack"
            "--bin"
            "carrack"
          ];
          doCheck = false;
        };
        carrackControlCli = rustPlatform.buildRustPackage {
          pname = "carrack-lightsail-allowance-observer";
          version = "0.1.0";
          src = pkgs.lib.fileset.toSource {
            root = ./.;
            fileset = pkgs.lib.fileset.unions [
              ./.cargo
              ./Cargo.allowance-workspace.toml
              ./Cargo.allowance.lock
              ./crates/lightsail-allowance-observer
            ];
          };
          postPatch = ''
            cp Cargo.allowance-workspace.toml Cargo.toml
            cp Cargo.allowance.lock Cargo.lock
          '';
          cargoLock.lockFile = ./Cargo.allowance.lock;
          cargoBuildFlags = [
            "--bin"
            "carrack-lightsail-allowance-observer"
          ];
          doCheck = false;
        };
        segmentMaterializer = rustPlatform.buildRustPackage {
          pname = "carrack-segment-materialize";
          version = "0.1.0";
          src = pkgs.lib.fileset.toSource {
            root = ./.;
            fileset = pkgs.lib.fileset.unions [
              ./.cargo/config.toml
              ./Cargo.materialization-workspace.toml
              ./Cargo.hawk.lock
              ./crates/carrack-core
              ./crates/carrack-transfer
            ];
          };
          postPatch = ''
            cp Cargo.materialization-workspace.toml Cargo.toml
            cp Cargo.hawk.lock Cargo.lock
          '';
          cargoLock.lockFile = ./Cargo.hawk.lock;
          cargoBuildFlags = [
            "-p"
            "carrack-transfer"
            "--bin"
            "carrack-segment-materialize"
            "--bin"
            "carrack-r2-materialize"
            "--features"
            "jemalloc"
          ];
          doCheck = false;
        };
        hawkCatalogSync = rustPlatform.buildRustPackage {
          pname = "carrack-hawk-catalog-sync";
          version = "0.1.0";
          src = pkgs.lib.fileset.toSource {
            root = ./.;
            fileset = pkgs.lib.fileset.unions [
              ./.cargo/config.toml
              ./Cargo.hawk-workspace.toml
              ./Cargo.hawk.lock
              ./apps/carrack-agent
              ./config/carrack-agent
              ./crates/carrack-aliyun-drive-protocol
              ./crates/carrack-backup-contract
              ./crates/carrack-backup-index
              ./crates/carrack-backup-layout
              ./crates/carrack-backup-pack
              ./crates/carrack-backup-vfs
              ./crates/carrack-catalog-replica
              ./crates/carrack-cloud-drive
              ./crates/carrack-cloud-drive-aliyun
              ./crates/carrack-cloud-drive-credentials
              ./crates/carrack-core
              ./crates/carrack-transfer
              ./crates/carrack-transfer-contract
            ];
          };
          postUnpack = ''
            cp "$sourceRoot/Cargo.hawk.lock" "$sourceRoot/Cargo.lock"
          '';
          postPatch = ''
            cp Cargo.hawk-workspace.toml Cargo.toml
          '';
          cargoLock.lockFile = ./Cargo.hawk.lock;
          cargoBuildFlags = [
            "-p"
            "carrack-catalog-replica"
            "--bin"
            "carrack-catalog-sync"
          ];
          doCheck = false;
        };
        hawkMaterializer = pkgs.symlinkJoin {
          name = "carrack-hawk-materializer-0.1.0";
          paths = [
            carrackAgent
            segmentMaterializer
          ];
        };
        hawkMaterializationQueue = pkgs.symlinkJoin {
          name = "carrack-hawk-materialization-queue-0.1.0";
          paths = [
            (rustPlatform.buildRustPackage {
              pname = "carrack-hawk-queue";
              version = "0.1.0";
              src = pkgs.lib.fileset.toSource {
                root = ./.;
                fileset = pkgs.lib.fileset.unions [
                  ./.cargo/config.toml
                  ./Cargo.materialization-workspace.toml
                  ./Cargo.hawk.lock
                  ./crates/carrack-core
                  ./crates/carrack-transfer
                ];
              };
              postPatch = ''
                cp Cargo.materialization-workspace.toml Cargo.toml
                cp Cargo.hawk.lock Cargo.lock
              '';
              cargoLock.lockFile = ./Cargo.hawk.lock;
              cargoBuildFlags = [
                "-p"
                "carrack-transfer"
                "--bin"
                "carrack-hawk-queue"
                "--features"
                "jemalloc"
              ];
              doCheck = false;
            })
            segmentMaterializer
          ];
        };
      in
      {
        packages = {
          default = telemetrySpool;
          carrack-agent = carrackAgent;
          carrack-download = carrackDownload;
          carrack-hawk-batch = hawkBatch;
          carrack-lightsail-allowance-observer = carrackControlCli;
          carrack-v2-backup-runner = v2BackupRunner;
          carrack-hawk-materializer = hawkMaterializer;
          carrack-hawk-materialization-queue = hawkMaterializationQueue;
          carrack-hawk-catalog-sync = hawkCatalogSync;
          carrack-realtime-recorder = realtimeRecorder;
          carrack-segment-materialize = segmentMaterializer;
          telemetry-spool = telemetrySpool;
        };

        devShells.default = pkgs.mkShell {
          packages = with pkgs; [
            awscli2
            go
            rustToolchain
            sccache
            cargo-nextest
            cargo-deny
            cargo-machete
            rust-analyzer
            lld
            muslToolchain
            minio
            compatPkgs.openssh
            curl
            docker-client
            iproute2
            nodejs_24
            pnpm
            just
            git
            jq
            nixfmt
            nix
            opentofu
            openssl
            ripgrep
            shellcheck
            sqlite
            util-linux
            worker-build
            vasco.packages.${system}.default
          ];

          shellHook = ''
            export CC_wasm32_unknown_unknown="${pkgs.llvmPackages.clang-unwrapped}/bin/clang"
            export PATH="$PWD/target/debug:$PWD/target/release:$PATH"
            export PNPM_HOME="$PWD/.pnpm-home"
            export PATH="$PNPM_HOME:$PATH"
            export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=x86_64-unknown-linux-musl-gcc
            export CARRACK_CA_BUNDLE="${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt"
            export TF_PLUGIN_CACHE_DIR="''${CARRACK_OPENTOFU_PLUGIN_CACHE:-''${XDG_CACHE_HOME:-$HOME/.cache}/carrack/opentofu/plugin-cache}"
            unset TF_PLUGIN_CACHE_MAY_BREAK_DEPENDENCY_LOCK_FILE
            install -d -m 0700 "$TF_PLUGIN_CACHE_DIR"
            if [ "$(uname -s)" = Linux ] && [ -n "''${XDG_RUNTIME_DIR:-}" ]; then
              export DOCKER_HOST="unix://$XDG_RUNTIME_DIR/docker.sock"
            fi
            echo "carrack dev shell — $(rustc --version | cut -d' ' -f2)"
          '';
        };

        formatter = pkgs.nixfmt;
      }
    )
    // {
      nixosModules.v2-backup-runner = import ./nix/modules/v2-backup-runner.nix { inherit self; };
      nixosModules.hawk-materializer = import ./nix/modules/hawk-materializer.nix { inherit self; };
      nixosModules.hawk-batch = import ./nix/modules/hawk-batch.nix { inherit self; };
      nixosModules.hawk-catalog-sync = import ./nix/modules/hawk-catalog-sync.nix { inherit self; };
      nixosModules.hawk-materialization-queue = import ./nix/modules/hawk-materialization-queue.nix {
        inherit self;
      };
      nixosModules.executor-command-inbox = import ./nix/modules/executor-command-inbox.nix {
        inherit self;
      };
      nixosModules.executor-heartbeat = import ./nix/modules/executor-heartbeat.nix {
        inherit self;
      };
      nixosModules.hawk-lightsail-allowance-observer =
        import ./nix/modules/hawk-lightsail-allowance-observer.nix
          { inherit self; };
    };
}
