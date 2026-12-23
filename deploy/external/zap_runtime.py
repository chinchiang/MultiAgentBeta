"""Build the offline, headless ZAP root from the signed Debian snapshot."""

from pathlib import Path
import shutil

from runtime import ROOT, assemble, install, query


def project():
    assemble()
    status = ROOT / "var/lib/dpkg/status"
    packages = {
        line[9:]
        for line in status.read_text().splitlines()
        if line.startswith("Package: ")
    }
    packages.update(
        {"openjdk-21-jre-headless", "ca-certificates-java", "libgcc-s1", "libstdc++6"}
    )
    (java,) = Path("/usr/lib/jvm").glob("java-21-openjdk-*")
    # Keep the vendor's legal files and the external configuration targeted by JRE symlinks.
    shutil.copytree(java, ROOT / "jre", symlinks=True)
    shutil.copytree("/etc/java-21-openjdk", ROOT / "etc/java-21-openjdk", symlinks=True)
    install("/etc/ssl/certs/java/cacerts")
    for name in (
        "libgcc_s.so.1",
        "libstdc++.so.6",
        "libpthread.so.0",
        "librt.so.1",
        "libdl.so.2",
        "libresolv.so.2",
        "libnss_files.so.2",
        "libnss_dns.so.2",
    ):
        (library,) = Path("/usr/lib").glob("*-linux-gnu/" + name)
        install(str(library).removeprefix("/usr"))
    for package in sorted(packages):
        install(f"/usr/share/doc/{package}/copyright")
    status.write_text(query("/usr/bin/dpkg-query", "-s", *sorted(packages)))
    print(sorted(packages))


if __name__ == "__main__":
    project()
