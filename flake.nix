{
  description = "A landing page for upki revocation mirrors";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" "x86_64-darwin" "aarch64-darwin" ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f (import nixpkgs { inherit system; }));

      # What a package build reads from this repository, so that editing anything else leaves
      # it built: the Rust for both packages, and `more` for the one that needs more.
      source = pkgs: more: pkgs.lib.fileset.toSource {
        root = ./.;
        fileset = pkgs.lib.fileset.unions ([
          ./Cargo.toml
          ./Cargo.lock
          ./src
          ./extra
        ] ++ more);
      };

      # Everything builds with nixpkgs' own Rust. It targets WebAssembly as it comes, given
      # lld to link with, having no linker of its own for that.
      rustPackage = pkgs: args: pkgs.rustPlatform.buildRustPackage ({
        version = (pkgs.lib.importTOML ./Cargo.toml).workspace.package.version;
        src = source pkgs [ ];
        cargoLock.lockFile = ./Cargo.lock;
        # The tests run under `just check`, not once more for every package build.
        doCheck = false;
      } // args // {
        meta = { license = with pkgs.lib.licenses; [ asl20 mit ]; } // args.meta;
      });
    in {
      packages = forAllSystems (pkgs: rec {
        # The landing page as static files to serve from a web root: index.html and a
        # upki-web folder. `mirror` is where the mirror directory is, relative to that root.
        # For somewhere else, use `site.override { mirror = "..."; }`.
        site = pkgs.lib.makeOverridable ({ mirror, intermediates }: rustPackage pkgs {
          pname = "upki-web-site";
          src = source pkgs [ ./justfile ./site ];
          nativeBuildInputs = [ pkgs.binaryen pkgs.just pkgs.lld pkgs.llvmPackages.clang-unwrapped pkgs.llvmPackages.llvm ];
          # The same recipes a manual build and install use.
          buildPhase = ''
            runHook preBuild
            just build
            runHook postBuild
          '';
          installPhase = ''
            runHook preInstall
            just --no-deps install "$out" ${pkgs.lib.escapeShellArg mirror} ${pkgs.lib.escapeShellArg intermediates}
            runHook postInstall
          '';
          meta.description = "A landing page for upki revocation mirrors, as static files";
        }) { mirror = "revocation/"; intermediates = "intermediates/"; };

        # The tool that fetches the page's optional extra data, to run from a timer.
        upki-web-extra = rustPackage pkgs {
          pname = "upki-web-extra";
          cargoBuildFlags = [ "--package=upki-web-extra" ];
          meta = {
            description = "Fetches the optional extra data the upki-web landing page can use";
            mainProgram = "upki-web-extra";
          };
        };

        default = site;
      });

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          # What the two packages build with, and the rest of what the justfile calls: the
          # linters, node and prettier for the page's scripts, and python for the dev server.
          inputsFrom = [ self.packages.${pkgs.stdenv.hostPlatform.system}.site ];
          packages = [ pkgs.clippy pkgs.rustfmt pkgs.nodejs pkgs.prettier pkgs.python3 ];
          shellHook = ''
            echo "upki-web: run 'just' to list recipes, 'just dev' to build and serve the page" >&2
          '';
        };
      });
    };
}
