# Runs GhostRecon without installing anything on the host. See docs/INSTALL.md.
FROM ubuntu:24.04
ENV GHOSTRECON_CONTAINER=1 LANG=C.UTF-8
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates git python3 sudo \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /opt/ghostrecon
COPY . .
# A tool that cannot be installed is left out, as it is outside Docker. ghostrecon --doctor lists it.
RUN (echo yes | ./install.sh || true) && rm -rf /root/.cache/go-build /root/go/pkg /var/lib/apt/lists/*
VOLUME /opt/ghostrecon/projects
ENTRYPOINT ["./ghostrecon.sh"]
