FROM golang:1.22 AS build
WORKDIR /src
COPY . .
RUN go build -o /out/app .

FROM alpine:3.19
ADD https://example-cdn.net/geoip.mmdb /data/geoip.mmdb
COPY --from=build /out/app /app
USER nobody
