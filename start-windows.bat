@echo off
chcp 65001 >nul
cd /d "%~dp0"
if not exist .env (
  copy .env.example .env >nul
  echo Открой .env и укажи настройки своей почты.
  notepad .env
)
if not exist node_modules (
  echo Устанавливаем компоненты iChat...
  call npm install
  if errorlevel 1 pause & exit /b 1
)
echo Запускаем iChat...
call npm start
pause
