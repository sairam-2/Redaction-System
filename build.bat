@echo off
echo ════════════════════════════════════════════════════════════
echo   Building SS PII Data Protection Platform (Java 21)
echo ════════════════════════════════════════════════════════════

if not exist bin mkdir bin

javac -d bin -sourcepath src src\com\redaction\Main.java src\com\redaction\ConsoleMain.java src\com\redaction\config\*.java src\com\redaction\model\*.java src\com\redaction\detector\*.java src\com\redaction\detector\rules\*.java src\com\redaction\detector\validators\*.java src\com\redaction\parser\*.java src\com\redaction\exporter\*.java src\com\redaction\redactor\*.java src\com\redaction\service\*.java src\com\redaction\util\*.java

if %ERRORLEVEL% NEQ 0 (
    echo.
    echo   ERROR: Java compilation failed!
    exit /b %ERRORLEVEL%
)

echo.
echo   Compilation Succeeded!
echo.
echo   Launching SS PII Data Protection Platform...
echo   Access: http://localhost:8080
echo ════════════════════════════════════════════════════════════
java -cp bin com.redaction.Main
