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
# Debian records the current millisecond for each imported CA. Recreate only this
# build-stage file at the source epoch and verify the exact certificate collection.
RUN apt-get -o Acquire::Retries=3 install -y --no-install-recommends libfaketime=0.9.10+2024-06-05+gba9ed5b2-0.6
RUN --network=none set -eu; \
    keytool -list -rfc -cacerts -storepass changeit > /before; \
    mv /etc/ssl/certs/java/cacerts /original; \
    touch /var/lib/ca-certificates-java/fresh; \
    LD_PRELOAD="$(find /usr/lib -name libfaketime.so.1)" FAKETIME_DONT_FAKE_MONOTONIC=1 \
      FAKETIME='2026-12-22 00:00:00' /var/lib/dpkg/info/ca-certificates-java.postinst triggered; \
    keytool -list -rfc -cacerts -storepass changeit > /after; \
    sed '/^Creation date:/d' /before > /old-certs; \
    sed '/^Creation date:/d' /after > /new-certs; \
    cmp /old-certs /new-certs
COPY worker/glibc.py /glibc.py
USER _apt
RUN python3 -I /glibc.py download
USER root
COPY worker/runtime.py external/zap_runtime.py /builder/
RUN --network=none python3 /builder/zap_runtime.py
RUN --network=none python3 -I /glibc.py project
RUN apt-get -o Acquire::Retries=3 install -y --no-install-recommends openjdk-21-jdk-headless=21.0.13.1+2-1~deb13u1
ADD --checksum=sha256:061e4954f5b7cbacdc60337f70308582029c44329fa34b38563f899eda72acc5 https://codeload.github.com/zaproxy/zaproxy/tar.gz/4e3ddc14f423d433dccc6ebd81c474beb3f8078c /zap.tar.gz
ADD --checksum=sha256:ea7f7ba912748c42b6c2ee63ddf5fbd9d0d4276273e36b1c6a6bb2e70d13cd89 https://repo.maven.apache.org/maven2/biz/aQute/bnd/biz.aQute.bnd.annotation/7.3.0/biz.aQute.bnd.annotation-7.3.0.jar /compile/
ADD --checksum=sha256:8de57cec5c240788a4d5301f67d51921d584fb25bff3899695a53e7e46205a71 https://repo.maven.apache.org/maven2/com/google/code/findbugs/findbugs-annotations/3.0.1/findbugs-annotations-3.0.1.jar /compile/
# Obtain the ABI-compatible security backport from the signed trixie snapshot.
RUN mkdir /httpclient && cd /httpclient && chown _apt . \
 && apt-get -o Acquire::Retries=3 download libcommons-httpclient-java=3.1-16
RUN --network=none cd /httpclient \
 && echo '302566fba3d59da280849842a46a55724fa8d3f221827e446ec1293e424177d7  libcommons-httpclient-java_3.1-16_all.deb' | sha256sum --strict -c - \
 && dpkg-deb -x libcommons-httpclient-java_3.1-16_all.deb .
# Keep the net.sf.json ABI. The pinned bookworm archive and source are
# authenticated independently of Maven and patched in the offline stage.
RUN install -d -o _apt /java-inputs && cd /java-inputs \
 && apt-get -o Acquire::Retries=3 download libcommons-lang-java=2.6-10+deb13u1 libezmorph-java=1.0.6-4
ADD --checksum=sha256:7aa1be07061f740fc891a95821bdb2378f8ceffc18173f356dbe0ef1f9ae4d7c https://snapshot.debian.org/archive/debian/20261220T000000Z/pool/main/libj/libjson-java/libjson-java_2.4-3.1_all.deb /java-inputs/
ADD --checksum=sha256:2d1efba89953fea8d0883d41e9422ebb5b498f310e2f8275fc0bfc8ef4d0baf0 https://snapshot.debian.org/archive/debian/20261220T000000Z/pool/main/libj/libjson-java/libjson-java_2.4.orig.tar.xz /java-inputs/json.tar.xz
COPY rebuild/build_zap.py rebuild/patch_json.py runtime-components.lock.json /


ADD --checksum=sha256:2701b3e6b2df74d6c68af6aa3a1bbe0185eb3ba56c304fd48e921c4beefa5070 https://github.com/zaproxy/zaproxy/releases/download/v2.17.1/ZAP_2.17.1_Core.zip /core.zip
ADD --checksum=sha256:ea47570f309db7a816c9d68c0c60060f7159bb3e89770df3d4dbb9f4574d45a6 https://github.com/zaproxy/zap-extensions/releases/download/automation-v0.62.0/automation-beta-0.62.0.zap /addons/
ADD --checksum=sha256:cca0589258a1c1c2a75dbffef5abf1ff46defa970800cf2748245f8e283aba3f https://github.com/zaproxy/zap-extensions/releases/download/requester-v7.10.0/requester-beta-7.10.0.zap /addons/
ADD --checksum=sha256:f09eb7f64708be0781f7b443462d0fad33c272ccb115f0760522e00472750dfc https://github.com/zaproxy/zap-extensions/releases/download/commonlib-v1.45.0/commonlib-release-1.45.0.zap /addons/
ADD --checksum=sha256:20e54f4e01497439f3bd24f20294c3e54421b78c49a40dee619b140a4754dd96 https://raw.githubusercontent.com/zaproxy/zap-admin/3fa437d1c0065590e12fc58bd31b31fd8f494224/ZapVersions-2.17.xml /catalog.xml
ADD --checksum=sha256:422ef5424c291a6ed7154894e83df3f4e6fbad511465c0ceaf0fc47b0eb24a58 https://github.com/zaproxy/zaproxy/releases/download/v2.17.1/ZAP_2.17.1_Linux.tar.gz /linux.tar.gz
COPY rebuild/verify_zap.py /
FROM buildpython AS verified
RUN --network=none python3 -I /verify_zap.py && mv /build/ZAP_2.17.1 /zap && cp /addons/*.zap /zap/plugin/ && chmod 644 /zap/plugin/*.zap

RUN --network=none python3 -I /build_zap.py

FROM scratch
LABEL org.opencontainers.image.base.name="public.ecr.aws/docker/library/python@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76" org.vibeaudit.zap.replacements="de0efa917fea9aab58ff49f22e6b46cdb67a18ebbe15edac466148fb8c5d198b" org.vibeaudit.zap.jar="49458d1a9b43a3187b0a674ab835bf71e2bc07229cf2abb224402eedade8e90b"
COPY --from=verified /zap/build.json /zap/
COPY --from=verified /rootfs/ /
COPY --from=verified /zap/zap-2.17.1.jar /zap/
COPY --from=verified /zap/lib/ /zap/lib/
COPY --from=verified /zap/license/ /zap/license/
COPY --from=verified /httpclient/usr/share/doc/libcommons-httpclient-java/copyright /zap/license/httpclient-debian.txt
COPY --from=verified /java-inputs/licenses/ /zap/license/
COPY --from=verified /zap/db/ /zap/db/
COPY --from=verified /zap/lang/ /zap/lang/
COPY --from=verified /zap/xml/ /zap/xml/
COPY --from=verified /zap/plugin/callhome-release-0.23.0.zap /zap/plugin/database-alpha-0.9.0.zap /zap/plugin/automation-beta-0.62.0.zap /zap/plugin/commonlib-release-1.45.0.zap /zap/plugin/network-beta-0.33.0.zap /zap/plugin/pscan-alpha-0.6.0.zap /zap/plugin/pscanrules-release-79.zap /zap/plugin/reports-release-0.46.0.zap /zap/plugin/requester-beta-7.10.0.zap /zap/plugin/
COPY --chmod=0555 external/zap_launcher.py /zap/zap.sh
ENV PATH=/usr/local/bin:/zap HOME=/tmp LANG=C.UTF-8
WORKDIR /tmp
USER 65533:65533
ENTRYPOINT ["/zap/zap.sh"]
