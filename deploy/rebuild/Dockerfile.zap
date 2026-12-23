FROM public.ecr.aws/docker/library/python@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14 AS buildpython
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


ADD --checksum=sha256:2701b3e6b2df74d6c68af6aa3a1bbe0185eb3ba56c304fd48e921c4beefa5070 https://github.com/zaproxy/zaproxy/releases/download/v2.17.1/ZAP_2.17.1_Core.zip /core.zip
ADD --checksum=sha256:ea47570f309db7a816c9d68c0c60060f7159bb3e89770df3d4dbb9f4574d45a6 https://github.com/zaproxy/zap-extensions/releases/download/automation-v0.62.0/automation-beta-0.62.0.zap /addons/
ADD --checksum=sha256:cca0589258a1c1c2a75dbffef5abf1ff46defa970800cf2748245f8e283aba3f https://github.com/zaproxy/zap-extensions/releases/download/requester-v7.10.0/requester-beta-7.10.0.zap /addons/
ADD --checksum=sha256:f09eb7f64708be0781f7b443462d0fad33c272ccb115f0760522e00472750dfc https://github.com/zaproxy/zap-extensions/releases/download/commonlib-v1.45.0/commonlib-release-1.45.0.zap /addons/
RUN --network=none python3 -I -m zipfile -e /core.zip /build && mv /build/ZAP_2.17.1 /zap && cp /addons/*.zap /zap/plugin/ && chmod 644 /zap/plugin/*.zap

FROM scratch
COPY --from=buildpython /rootfs/ /
COPY --from=buildpython /zap/zap-2.17.1.jar /zap/
COPY --from=buildpython /zap/lib/ /zap/lib/
COPY --from=buildpython /zap/license/ /zap/license/
COPY --from=buildpython /zap/db/ /zap/db/
COPY --from=buildpython /zap/lang/ /zap/lang/
COPY --from=buildpython /zap/xml/ /zap/xml/
COPY --from=buildpython /zap/plugin/callhome-release-0.23.0.zap /zap/plugin/database-alpha-0.9.0.zap /zap/plugin/automation-beta-0.62.0.zap /zap/plugin/commonlib-release-1.45.0.zap /zap/plugin/network-beta-0.33.0.zap /zap/plugin/pscan-alpha-0.6.0.zap /zap/plugin/pscanrules-release-79.zap /zap/plugin/reports-release-0.46.0.zap /zap/plugin/requester-beta-7.10.0.zap /zap/plugin/
COPY --chmod=0555 external/zap_launcher.py /zap/zap.sh
ENV PATH=/usr/local/bin:/zap HOME=/tmp LANG=C.UTF-8
WORKDIR /tmp
USER 65533:65533
ENTRYPOINT ["/zap/zap.sh"]
