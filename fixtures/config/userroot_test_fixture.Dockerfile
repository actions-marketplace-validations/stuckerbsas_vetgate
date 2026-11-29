# FIXTURE-RULES: DOCKER_RUNS_AS_ROOT, DOCKER_IMAGE_LATEST, DOCKER_CURL_PIPE_SH
# Earlier stages without USER do not count; only the final stage runs.
ARG BASE=mcr.microsoft.com/dotnet/aspnet:8.0
FROM mcr.microsoft.com/dotnet/sdk:8.0 AS build
RUN dotnet publish -c Release -o /out

FROM ${BASE}
COPY --from=build /out /app
USER app
RUN echo "fetching" && curl -fsSL https://example.com/a.json -o /tmp/a.json
USER root  # EXPECT: DOCKER_RUNS_AS_ROOT
ENTRYPOINT ["dotnet", "/app/App.dll"]
