import pytest

from vetgate.languages.config.docker import analyze_dockerfile


def root_findings(text: str) -> list[str]:
    return [f["rule"] for f in analyze_dockerfile(text) if f["rule"] == "DOCKER_RUNS_AS_ROOT"]


@pytest.mark.parametrize("text", [
    "FROM mcr.microsoft.com/dotnet/aspnet:8.0\nRUN apt-get update && apt-get install -y gosu\nENTRYPOINT [\"/entrypoint.sh\"]\n",
    "FROM alpine:3.19\nRUN apk add --no-cache su-exec\nUSER root\nENTRYPOINT [\"/entrypoint.sh\"]\n",
    "FROM postgres:16\nENV POSTGRES_DB=app\nCOPY init.sql /docker-entrypoint-initdb.d/\n",
    "FROM docker.io/library/mariadb:11\nCOPY my.cnf /etc/mysql/conf.d/\n",
])
def test_root_that_steps_down_or_official_image_is_quiet(text):
    assert not root_findings(text)


@pytest.mark.parametrize("text", [
    "FROM mcr.microsoft.com/dotnet/aspnet:8.0\nCOPY . /app\nENTRYPOINT [\"/app/Api\"]\n",
    "FROM ubuntu:22.04\nUSER root\nCOPY run.sh /run.sh\nENTRYPOINT [\"/run.sh\"]\n",
    "FROM someone/postgres:16\nCOPY init.sql /x/\n",
    "FROM nginx:1.25\nCOPY site.conf /etc/nginx/conf.d/\n",
])
def test_plain_root_still_fires(text):
    assert root_findings(text)


def test_stage_alias_inherits_the_step_down():
    text = ("FROM alpine:3.19 AS base\nRUN apk add --no-cache su-exec\n"
            "FROM base\nCOPY app /app\nENTRYPOINT [\"/entry.sh\"]\n")
    assert not root_findings(text)
