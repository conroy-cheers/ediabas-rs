# Release of the Kani model checker, which is not in nixpkgs.  `cargo install kani-verifier` would download
# the same files into the home directory.
{
  lib,
  stdenv,
  fetchurl,
  autoPatchelfHook,
  makeWrapper,
  rust-bin,
}:
let
  # rust-toolchain-version in the release
  toolchain = rust-bin.beta."2026-12-22".minimal;
in
stdenv.mkDerivation (final: {
  pname = "kani";
  version = "0.69.0";
  src = fetchurl {
    url = "https://github.com/model-checking/kani/releases/download/kani-${final.version}/kani-${final.version}-x86_64-unknown-linux-gnu.tar.gz";
    hash = "sha256-HhCF6nhMFTAnvAFgs3/FMO++utMXURWPKoBjaE3iPjU=";
  };
  nativeBuildInputs = [
    autoPatchelfHook
    makeWrapper
  ];
  buildInputs = [
    stdenv.cc.cc.lib
    toolchain
  ];
  dontConfigure = true;
  dontBuild = true;
  dontStrip = true; # the libraries contain metadata of the compiler

  installPhase = ''
    runHook preInstall
    grep -qx "beta-2026-12-22-x86_64-unknown-linux-gnu" rust-toolchain-version
    mkdir -p $out/lib $out/bin
    cp -r . $out/lib/kani
    ln -s ${toolchain} $out/lib/kani/toolchain
    # the driver decides by its name what it is
    for name in kani cargo-kani; do
      makeWrapper $out/lib/kani/bin/kani-driver $out/bin/$name \
        --argv0 $name \
        --prefix PATH : $out/lib/kani/bin:${toolchain}/bin
    done
    runHook postInstall
  '';

  meta = {
    description = "Model checker for Rust";
    homepage = "https://github.com/model-checking/kani";
    license = with lib.licenses; [
      asl20
      mit
    ];
    platforms = [ "x86_64-linux" ];
    mainProgram = "cargo-kani";
  };
})
