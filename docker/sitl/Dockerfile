# ArduCopter SITL 4.7.3: official prebuilt binary from firmware.ardupilot.org, pinned by SHA-256.
# (Building from source needs a full GitHub clone of ArduPilot; the prebuilt binary is the same release.)
FROM ubuntu:22.04
ARG AP_VER=stable-4.7.3
ARG AP_TAG=Copter-4.7.3
ARG AP_SHA256=0cab7ddc9e9f1ef7f7c88138fcf925824fb952eb15e4f69cd6c8ef9210e25bf0
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl iproute2 \
      && rm -rf /var/lib/apt/lists/*
RUN curl -fsSL -o /usr/local/bin/arducopter \
      "https://firmware.ardupilot.org/Copter/${AP_VER}/SITL_x86_64_linux_gnu/arducopter" \
 && echo "${AP_SHA256}  /usr/local/bin/arducopter" | sha256sum -c - \
 && chmod +x /usr/local/bin/arducopter \
 && mkdir -p /sitl \
 && curl -fsSL -o /sitl/copter.parm \
      "https://raw.githubusercontent.com/ArduPilot/ardupilot/${AP_TAG}/Tools/autotest/default_params/copter.parm"
COPY entrypoint.sh lab.parm /sitl/
WORKDIR /sitl
ENTRYPOINT ["/sitl/entrypoint.sh"]
