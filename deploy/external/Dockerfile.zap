FROM ghcr.io/zaproxy/zaproxy@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c AS upstream
FROM public.ecr.aws/docker/library/python@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76 AS buildpython
RUN snapshot=20261220T000000Z \
 && printf '%s\n' \
    'Types: deb' "URIs: https://snapshot.debian.org/archive/debian/$snapshot" 'Suites: trixie trixie-updates' \
    'Components: main' 'Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg' '' \
    'Types: deb' "URIs: https://snapshot.debian.org/archive/debian-security/$snapshot" 'Suites: trixie-security' \
    'Components: main' 'Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg' \
    > /etc/apt/sources.list.d/debian.sources \
 && apt-get -o Acquire::Check-Valid-Until=false -o Acquire::Retries=3 update
RUN apt-get -o Acquire::Retries=3 install -y --no-install-recommends openjdk-21-jre-headless=21.0.13.1+2-1~deb13u1
COPY worker/runtime.py external/zap_runtime.py /builder/
RUN --network=none python3 /builder/zap_runtime.py

FROM scratch
LABEL org.opencontainers.image.base.name="ghcr.io/zaproxy/zaproxy@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c"
COPY --from=buildpython /rootfs/ /
COPY --from=upstream /zap/zap-2.17.1.jar /zap/
COPY --from=upstream /zap/lib/ /zap/lib/
COPY --from=upstream /zap/license/ /zap/license/
COPY --from=upstream /zap/db/ /zap/db/
COPY --from=upstream /zap/lang/ /zap/lang/
COPY --from=upstream /zap/xml/ /zap/xml/
COPY --from=upstream /zap/plugin/callhome-release-0.23.0.zap /zap/plugin/database-alpha-0.9.0.zap /zap/plugin/automation-beta-0.62.0.zap /zap/plugin/commonlib-release-1.45.0.zap /zap/plugin/network-beta-0.33.0.zap /zap/plugin/pscan-alpha-0.6.0.zap /zap/plugin/pscanrules-release-79.zap /zap/plugin/reports-release-0.46.0.zap /zap/plugin/requester-beta-7.10.0.zap /zap/plugin/
COPY --chmod=0555 external/zap_launcher.py /zap/zap.sh
ENV PATH=/usr/local/bin:/zap HOME=/tmp LANG=C.UTF-8
WORKDIR /tmp
USER 65533:65533
ENTRYPOINT ["/zap/zap.sh"]
