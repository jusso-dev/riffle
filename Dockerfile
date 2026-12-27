# Stage 1: Build the React 19 + Tailwind CSS v4 web dashboard
FROM node:22-slim AS web-builder

WORKDIR /src/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

# Stage 2: Compile the C# .NET 11 Native AOT backend binary
FROM mcr.microsoft.com/dotnet/sdk:11.0 AS aot-builder

RUN apt-get update && \
    apt-get install -y --no-install-recommends clang zlib1g-dev && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY global.json Directory.Build.props Riffle.slnx ./
COPY src/Riffle.Core/Riffle.Core.csproj ./src/Riffle.Core/
COPY src/Riffle.Classifiers/Riffle.Classifiers.csproj ./src/Riffle.Classifiers/
COPY src/Riffle.Connectors/Riffle.Connectors.csproj ./src/Riffle.Connectors/
COPY src/Riffle.Engine/Riffle.Engine.csproj ./src/Riffle.Engine/
COPY src/Riffle.Server/Riffle.Server.csproj ./src/Riffle.Server/
RUN dotnet restore src/Riffle.Server/Riffle.Server.csproj

COPY src/ ./src/
COPY frontend/src/names.json ./frontend/src/names.json
RUN dotnet publish src/Riffle.Server/Riffle.Server.csproj \
    -c Release \
    -o /app/publish

# Stage 3: The program and the console, run by an account that is not root
FROM mcr.microsoft.com/dotnet/runtime-deps:11.0 AS runner

LABEL org.opencontainers.image.title="Riffle" \
      org.opencontainers.image.description="Finds sensitive Australian data in your own environment, and who can reach it" \
      org.opencontainers.image.source="https://github.com/jusso-dev/riffle"

WORKDIR /app
ENV RIFFLE_HOST=0.0.0.0 \
    RIFFLE_PORT=8787 \
    RIFFLE_DB_PATH=/data/riffle.db \
    RIFFLE_WEB_DIST=/app/frontend/dist \
    RIFFLE_DEMO_FIXTURES=/scan-target

RUN apt-get update && \
    apt-get install -y --no-install-recommends git ca-certificates tzdata && \
    rm -rf /var/lib/apt/lists/* && \
    groupadd --system --gid 1001 riffle && \
    useradd --system --uid 1001 --gid riffle riffle && \
    mkdir -p /data /scan-target && \
    chown -R riffle:riffle /data /scan-target /app

COPY --from=aot-builder --chown=riffle:riffle /app/publish/ ./
COPY --from=web-builder --chown=riffle:riffle /src/frontend/dist ./frontend/dist
COPY --chown=riffle:riffle fixtures/demo-tenancy /scan-target

USER riffle
EXPOSE 8787

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["/app/Riffle.Server", "healthcheck"]

ENTRYPOINT ["/app/Riffle.Server"]
CMD ["serve"]
