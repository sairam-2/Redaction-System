# Stage 1: Reproducible Maven Build (Java 21)
FROM maven:3.9.9-eclipse-temurin-21-alpine AS builder
WORKDIR /build

COPY pom.xml ./
RUN mvn -B -q dependency:go-offline

COPY src/ ./src/
COPY static/ ./static/
RUN mvn -B -q -DskipTests package

# Stage 2: Minimal Non-Root Java 21 Runtime
FROM eclipse-temurin:21-jre-alpine AS runtime

RUN addgroup -S appgroup && adduser -S appuser -G appgroup

WORKDIR /app
COPY --from=builder --chown=appuser:appgroup /build/target/pii-redaction-system-1.0.0.jar /app/app.jar

USER appuser

ENV HOST=0.0.0.0 \
    PORT=8080 \
    APP_ENV=production

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD wget -q --spider http://127.0.0.1:${PORT}/health || exit 1

# Exec form ensures PID 1 receives SIGTERM directly for graceful shutdown
ENTRYPOINT ["java", "-XX:MaxRAMPercentage=75.0", "-XX:+UseG1GC", "-XX:+ExitOnOutOfMemoryError", "-Djava.security.egd=file:/dev/urandom", "-jar", "/app/app.jar"]
