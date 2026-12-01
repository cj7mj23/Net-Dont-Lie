#!/bin/sh
# Compila Net Don't Lie para Windows desde Linux con el SDK de .NET en Docker.
# Resultado: out/NetDontLie.exe (único fichero, portable). Uso: ./build.sh
set -e
DIR="$(cd "$(dirname "$0")" && pwd)"
rm -rf "$DIR/out"
docker run --rm -v "$DIR":/src -v ndl-nuget:/root/.nuget/packages -w /src \
  -e DOTNET_CLI_TELEMETRY_OPTOUT=1 -e DOTNET_NOLOGO=1 \
  mcr.microsoft.com/dotnet/sdk:10.0.404 \
  sh -c "dotnet build src/NetDontLie -c Release -nologo -o out/build && cp out/build/NetDontLie.exe out/ && rm -rf out/build src/NetDontLie/obj src/NetDontLie/bin; chown -R $(id -u):$(id -g) out"
ls -la "$DIR/out/NetDontLie.exe"
sha256sum "$DIR/out/NetDontLie.exe"
