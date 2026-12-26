# Stage 1: Build Jar using official Gradle JDK 17 image
FROM gradle:8.6-jdk17 AS builder
WORKDIR /app

# Copy gradle build files and source code
COPY settings.gradle.kts build.gradle.kts ./
COPY src ./src

# Build the Spring Boot bootJar
RUN gradle bootJar --no-daemon

# Stage 2: Lightweight Runtime Image
FROM eclipse-temurin:17-jre
WORKDIR /app
EXPOSE 8080

COPY --from=builder /app/build/libs/*.jar app.jar

ENTRYPOINT ["java", "-jar", "app.jar"]
