FROM eclipse-temurin:21-jre
WORKDIR /opt/app
COPY target/app.jar app.jar
USER 0
ENTRYPOINT ["java", "-jar", "app.jar"]
