# Runs Specter without installing anything on the host. See "Docker" in README.md.
FROM ubuntu:24.04
ENV SPECTER_CONTAINER=1 LANG=C.UTF-8
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates git python3 sudo \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /opt/specter
COPY . .
RUN echo yes | ./install.sh && rm -rf /root/.cache/go-build /root/go/pkg /var/lib/apt/lists/*
VOLUME /opt/specter/projects
ENTRYPOINT ["./specter.sh"]
