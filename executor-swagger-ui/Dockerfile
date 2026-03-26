FROM eclipse-temurin:21-jdk

COPY ./pom.xml /executor-swagger-ui/pom.xml
COPY ./src /executor-swagger-ui/src
COPY ./.mvn /executor-swagger-ui/.mvn
COPY ./mvnw /executor-swagger-ui/mvnw


WORKDIR /executor-swagger-ui

RUN ["chmod", "+x", "./mvnw"]

RUN ["./mvnw", "-X", "clean", "install"]

ENV APPLICATION_JAR_NAME=executor-swagger-ui.jar

# ENV APPLICATION_PROPERTIES_FILE_PATH=/executor-swagger-ui/application.yaml

COPY ./run.sh /executor-swagger-ui/run.sh
RUN ["chmod", "+x", "./run.sh"]

ENTRYPOINT ["/bin/sh", "/executor-swagger-ui/run.sh"]