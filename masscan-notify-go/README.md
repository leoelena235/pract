# Masscan Notifier

Учебно-защитный проект для **разрешённого сканирования** собственных или выделенных тестовых сетей.

## Назначение
Программа автоматизирует многопоточное сканирование сетей с помощью Masscan, определяет открытые порты и сервисы, сравнивает результаты с историей сканирований и отправляет уведомления о новых находках через Telegram или email.

## Архитектура

```text
cmd/scanner        ← точка входа
internal/app       ← оркестрация сканирования
internal/masscan   ← запуск и парсинг Masscan
internal/store     ← JSON-хранилище истории
internal/notify    ← Telegram + Email уведомления
internal/config    ← валидация конфигурации
```

Алгоритмическая схема находится в файле diagram.mmd

## Быстрый запуск

### 1. Установка зависимостей
```bash
go version

# Masscan
sudo apt install masscan

# Nmap 
sudo apt install nmap
```

### 2. Подготовка
```bash
cp config.example.json config.json
```

### 3. Запуск
```bash
sudo go run ./cmd/scanner -config config.json
```

### 4. Результаты
```bash
cat data/latest-report.json    
cat data/state.json          
```

## Конфигурация
Полная настройка через `config.json`:
- **targets**: список IP/диапазонов для сканирования
- **ports**: порты (например: "80,443,8080")
- **rate**: скорость Masscan (пакетов/сек)
- **workers**: количество воркеров
- **notifications**: Telegram bot + Email SMTP
- **validate_with_nmap**: валидация через Nmap

## Сборка
```bash
go build -o scanner ./cmd/scanner
sudo ./scanner -config config.json
```

## Тестирование
1. Запуск тестового HTTP сервера:
```bash
python3 -m http.server 8080 --bind 0.0.0.0
```

2. Проверка доступности:
```bash
curl http://127.0.0.1:8080
nmap -p 8080 127.0.0.1
```

3. Запуск сканера
