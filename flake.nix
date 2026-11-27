{
  inputs = {
    devshell.url = "github:urie96/devshell";
    nixpkgs.follows = "devshell/nixpkgs";
  };

  outputs =
    {
      nixpkgs,
      devshell,
      ...
    }@inputs:
    let
      supportedSystems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];

      forEachSupportedSystem =
        f:
        nixpkgs.lib.genAttrs supportedSystems (
          system:
          f {
            inherit system;
            pkgs = import nixpkgs { inherit system; };
          }
        );
    in
    {
      packages = forEachSupportedSystem (
        { pkgs, ... }:
        {
          default = pkgs.rustPlatform.buildRustPackage {
            pname = "baton";
            version = "0.1.0";
            src = ./.;
            cargoLock.lockFile = ./Cargo.lock;
            meta = {
              description = "Pass a command from a remote shell to allow-listed actions on the local machine";
              license = pkgs.lib.licenses.mit;
              mainProgram = "baton";
            };
          };
        }
      );

      devShells = forEachSupportedSystem (
        { pkgs, system }:
        {
          default = devshell.lib.mkShell {
            inherit inputs pkgs;
            modules = [
              {
                languages.rust.enable = true;
              }
            ];
          };
        }
      );
    };
}
