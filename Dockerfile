# Use an official Java 21 runtime as a parent image
FROM eclipse-temurin:21-jdk-alpine

# Set the working directory in the container
WORKDIR /app

# Copy the source code and static files into the container
COPY src/ ./src/
COPY static/ ./static/

# Create bin directory
RUN mkdir -p bin

# Compile all Java files in the src directory and output to bin
RUN find src -name "*.java" > sources.txt && javac -d bin @sources.txt

# The application runs on port 8080 by default, but the PORT env var overrides it
EXPOSE 8080

# Command to run the application
CMD ["java", "-cp", "bin", "com.redaction.Main"]
