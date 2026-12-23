# The remote artifact only: the root-owned POSIX sh forced-command endpoint
# and its example authorized_keys/sudoers snippets. The Python patchbay plugin
# is intentionally not part of this package (see README.md).
{
  lib,
  stdenvNoCC,
  shellcheck,
  # Managed by scripts/pre-commit-nix-pins.sh: the pre-commit hook rewrites
  # this rev to the repository HEAD at commit time. The flake itself passes
  # `src = self`, so this default is only for standalone callPackage use.
  src ? builtins.fetchGit {
    url = "https://github.com/Finkregh/patchbay-ssh.git";
    rev = "9a5b5db6a28ef031124726e88e5a8faf8004d977";
  },
}:

stdenvNoCC.mkDerivation {
  pname = "patchbay-ssh-remote";
  version = "0.1.0";

  inherit src;

  nativeBuildInputs = [ shellcheck ];

  dontUnpack = true;
  dontBuild = true;
  doCheck = true;

  checkPhase = ''
    runHook preCheck
    sh -n ${src}/remote/patchbay-ssh
    shellcheck ${src}/remote/patchbay-ssh
    runHook postCheck
  '';

  installPhase = ''
    runHook preInstall
    install -Dm0755 ${src}/remote/patchbay-ssh $out/libexec/patchbay-ssh
    install -Dm0644 ${src}/remote/authorized_keys.example $out/share/doc/patchbay-ssh/authorized_keys.example
    install -Dm0644 ${src}/remote/sudoers.example $out/share/doc/patchbay-ssh/sudoers.example
    runHook postInstall
  '';

  meta = {
    description = "Read-only SSH forced-command endpoint for the patchbay-ssh collector";
    homepage = "https://github.com/Finkregh/patchbay-ssh";
    license = lib.licenses.mit;
    platforms = lib.platforms.linux;
  };
}
