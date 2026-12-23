FROM eclipse-temurin:17-jre
WORKDIR /app
COPY target/identity-service-0.1.0-SNAPSHOT.jar /app/identity-service.jar
USER 10001:10001
ENTRYPOINT ["java", "-jar", "/app/identity-service.jar"]
