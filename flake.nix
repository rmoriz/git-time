{
  description = "RFC 3161 timestamp evidence for git commits";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    {
      nixpkgs,
      rust-overlay,
      ...
    }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];

      mkPkgs =
        {
          system,
          overlays ? [ ],
        }:
        import nixpkgs {
          inherit system overlays;
        };

      forAllSystems =
        f:
        nixpkgs.lib.genAttrs systems (
          system:
          f {
            inherit system;
            pkgs = mkPkgs { inherit system; };
          }
        );

      forAllSystemsWithRust =
        f:
        nixpkgs.lib.genAttrs systems (
          system:
          f {
            inherit system;
            pkgs = mkPkgs {
              inherit system;
              overlays = [ rust-overlay.overlays.default ];
            };
          }
        );

      # The version lives in the manifest the release preflight already guards; the flake
      # must not become a second place to forget it.
      version = (nixpkgs.lib.importTOML ./Cargo.toml).workspace.package.version;

      # `util-linux` and `procps` are Linux-only in nixpkgs, and the suite shells out to
      # their `script`, `pgrep` and `ps`. Darwin builds without the suite rather than with
      # a `nativeCheckInputs` nixpkgs cannot provide.
      suiteTools =
        pkgs:
        with pkgs;
        lib.optionals pkgs.stdenv.hostPlatform.isLinux [
          git
          gnupg
          openssh
          openssl
          util-linux
          procps
        ];
    in
    {
      packages = forAllSystems (
        { pkgs, ... }:
        let
          inherit (pkgs) lib;
        in
        rec {
          git-time = pkgs.rustPlatform.buildRustPackage {
            pname = "git-time";
            inherit version;
            src = ./.;

            # `Cargo.lock` is the provenance: a dependency bump edits the lock and never
            # this file, so there is no hash to keep in step.
            cargoLock.lockFile = ./Cargo.lock;

            # Build the test targets in the same pass as the binary so checkPhase
            # reuses them instead of recompiling the dependency graph with the
            # dev-dependencies enabled.
            cargoBuildFlags = [
              "--tests"
              "--bins"
            ];

            nativeBuildInputs = with pkgs; [
              cmake
              perl
              pkg-config
              installShellFiles
            ];

            buildInputs = with pkgs; [
              aws-lc
              zstd
            ];

            doCheck = pkgs.stdenv.hostPlatform.isLinux;
            nativeCheckInputs = suiteTools pkgs;

            postInstall = ''
              installManPage docs/git-time.1
            '';

            meta = {
              description = "Seal git commits with RFC 3161 timestamps";
              homepage = "https://github.com/rmoriz/git-time";
              license = lib.licenses.gpl3Plus;
              mainProgram = "git-time";
              platforms = lib.platforms.linux ++ lib.platforms.darwin;
            };
          };

          default = git-time;
        }
      );

      devShells = forAllSystemsWithRust (
        { pkgs, ... }:
        let
          inherit (pkgs) lib;
        in
        {
          default = pkgs.mkShell {
            packages =
              with pkgs;
              [
                (rust-bin.fromRustupToolchainFile ./rust-toolchain.toml)
                cmake
                perl
                pkg-config
              ]
              ++ suiteTools pkgs;
          };
        }
      );

      formatter = forAllSystems ({ pkgs, ... }: pkgs.nixfmt);
    };
}
