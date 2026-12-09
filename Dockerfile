# Pinned to a release patched for Java4Shell (OpenJDK advisory 2026-11-17).
FROM eclipse-temurin:17.0.21.1_2-jre

WORKDIR /

COPY [ "./target/docker/ddccg.jar", "/ddccg.jar" ]

ENV JAVA_OPTS="$JAVA_OPTS -Xms256M -Xmx1G"

# Defense-in-depth for Java4Shell (OpenJDK x86-64 AVX-512 Base64 intrinsic OOB write).
# JAVA_TOOL_OPTIONS is picked up by the JVM even when the entrypoint is overridden.
ENV JAVA_TOOL_OPTIONS="-XX:-UseBASE64Intrinsics"

EXPOSE 8080

USER 65534:65534

ENTRYPOINT [ "sh", "-c", "java $JAVA_OPTS -Djava.security.egd=file:/dev/./urandom -jar /ddccg.jar" ]
