# The offline attack demo in a container: docker build -t egress-guard . && docker run --rm egress-guard
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /repo
COPY global.json Directory.Build.props ./
COPY src ./src
RUN dotnet publish src/EgressGuard.Demo -c Release -o /app

FROM mcr.microsoft.com/dotnet/runtime:10.0
WORKDIR /app
COPY --from=build /app .
USER $APP_UID
ENTRYPOINT ["dotnet", "EgressGuard.Demo.dll"]
