@echo off
echo =================================────────
echo 🛠️ Compiling Java 21 PII Redaction System...
echo =================================────────

if not exist bin mkdir bin

javac -d bin -sourcepath src src\com\redaction\Main.java src\com\redaction\model\*.java src\com\redaction\detector\*.java src\com\redaction\detector\rules\*.java src\com\redaction\detector\validators\*.java src\com\redaction\parser\*.java src\com\redaction\exporter\*.java src\com\redaction\redactor\*.java src\com\redaction\util\*.java

if %ERRORLEVEL% NEQ 0 (
    echo ❌ Java compilation failed!
    exit /b %ERRORLEVEL%
)

echo ✅ Java Compilation Succeeded!

javac -d bin -cp bin tests\com\redaction\PIIDetectorTest.java
if %ERRORLEVEL% EQU 0 (
    echo 🧪 Executing Unit Tests...
    java -cp bin com.redaction.PIIDetectorTest
)

echo.
echo 🚀 Launching Java 21 Web Server on http://localhost:8080 ...
java -cp bin com.redaction.Main
