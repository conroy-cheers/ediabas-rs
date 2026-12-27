# The original in C#, for the comparison (docs/EQUIVALENCE.md)
{
  lib,
  buildDotnetModule,
  dotnetCorePackages,
  fetchFromGitHub,
}:
let
  sdk = dotnetCorePackages.sdk_10_0;
  runtime = dotnetCorePackages.runtime_10_0;

  upstream = fetchFromGitHub {
    owner = "uholeschak";
    repo = "ediabaslib";
    rev = "875a7b89eff4b6d3eef2e3259e268728cbfc3458";
    sparseCheckout = [
      "BmwDeepObd/Xml"
      "EdiabasLib/EdiabasLib"
      "EdiabasLib/EdiabasTest"
      "EdiabasLib/Test/Ecu"
    ];
    hash = "sha256-Ji5XsrAu4JWoOWas7aOqtTT1OJH/VOQceF3cqfFf2aM=";
  };

  build =
    pname: project:
    buildDotnetModule {
      inherit pname;
      version = "0-unstable-${builtins.substring 0 8 upstream.rev}";
      src = lib.fileset.toSource {
        root = ../oracle;
        fileset = lib.fileset.fileFilter (f: f.hasExt "cs" || f.hasExt "csproj") (
          ../oracle + "/${project}"
        );
      };
      projectFile = "${project}/${project}.csproj";
      nugetDeps = ./oracle-deps.json;
      dotnetFlags = [ "-p:EdiabasUpstream=${upstream}" ];
      dotnet-sdk = sdk;
      dotnet-runtime = runtime;
      meta.license = lib.licenses.gpl3Plus;
    };
in
{
  inherit sdk runtime upstream;
  host = build "oracle-host" "OracleHost";
  cli = build "oracle-cli" "EdiabasTest";
}
