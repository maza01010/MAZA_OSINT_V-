#!/usr/bin/env python3
"""
Advanced Telegram/Phone OSINT Tool v2.0 «ABYSSCORE»
Author: RFX//NEUROCRYPT
Features:
  1. Extended phone lookup with ФИО, addresses, leaks, social profiles
  2. Telegram ID → phone resolution via multiple methods
  3. Bulk processing, JSON/HTML export, database storage
  4. Integration with paid/private APIs (optional)
  5. User-friendly console menu
"""

import asyncio
import aiohttp
import json
import sqlite3
import re
import sys
import argparse
import logging
import csv
import os
from datetime import datetime
from typing import Dict, List, Optional, Any, Tuple
import hashlib
import random
from colorama import init, Fore, Style

# Initialize colorama for Windows support
init(autoreset=True)

# ============================================
# 1. CONFIGURATION & DATABASES
# ============================================

# Конфигурация API (заполнить реальными ключами для расширенного функционала)
CONFIG = {
    "numverify_key": "46ca93c8580d00ac165bb05a28121ec3",
    "abstractapi_key": "",
    "shodan_key": "",
    "getcontact_token": "",  # Токен GetContact (из мобильного приложения)
    "findclone_key": "",  # Ключ FindClone (Face Recognition)
    "avinfo_key": "",  # Ключ от avinfo.pro (базы РФ)
    "antiparkon_key": "",  # Ключ от сервиса антипаркон (базы авто)
    "social_api_keys": {
        "vk": "",
        "ok": "",
        "facebook": "",
        "instagram": ""
    }
}

# Локальные базы данных утечек (формат: CSV с колонками)
LEAKS_DATABASES = [
    {"path": "databases/leaks_2024.csv", "type": "csv", "columns": ["phone", "name", "address", "email"]},
    {"path": "databases/gosuslugi_leak_2023.json", "type": "json", "fields": ["phone", "fio", "passport", "snils"]},
    {"path": "databases/taxi_leaks_2025.db", "type": "sqlite", "table": "users"},
]

# База данных для хранения результатов
RESULTS_DB = "results/osint_data.db"

# Прокси для обхода блокировок
PROXIES = []  # Заполнить при необходимости: ["http://user:pass@ip:port", ...]

# User-Agents для ротации
USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 16_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.6 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Linux; Android 13; SM-S901B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/112.0.0.0 Mobile Safari/537.36",
]


# ============================================
# 2. CORE MODULES
# ============================================

class AdvancedPhoneLookup:
    """Расширенный модуль поиска по номеру телефона."""

    def __init__(self, session: aiohttp.ClientSession):
        self.session = session
        self.leaks_cache = {}

    async def lookup(self, phone: str) -> Dict[str, Any]:
        """Полный пробив номера телефона."""
        phone = self.normalize_phone(phone)
        if not phone:
            return {"error": "Invalid phone number"}

        result = {
            "phone": phone,
            "basic_info": {},
            "personal_info": {},
            "leaks": [],
            "social_profiles": {},
            "associated_data": {},
            "telegram_data": {},
            "scoring": {}
        }

        # Базовые проверки
        tasks = [
            self._validate_number(phone),
            self._check_leaks_local(phone),
            self._getcontact_lookup(phone),
            self._findclone_search(phone),
            self._avinfo_search(phone),
            self._social_search(phone),
            self._telegram_by_phone(phone),
        ]

        results = await asyncio.gather(*tasks, return_exceptions=True)

        # Агрегация результатов
        for res in results:
            if isinstance(res, dict):
                if "basic" in res:
                    result["basic_info"].update(res["basic"])
                if "personal" in res:
                    result["personal_info"].update(res["personal"])
                if "leaks" in res:
                    result["leaks"].extend(res["leaks"])
                if "social" in res:
                    result["social_profiles"].update(res["social"])
                if "associated" in res:
                    result["associated_data"].update(res["associated"])
                if "telegram" in res:
                    result["telegram_data"].update(res["telegram"])

        # Вычисление скоринга (наполненность данных)
        result["scoring"] = self._calculate_score(result)

        return result

    def normalize_phone(self, phone: str) -> str:
        """Приведение номера к международному формату."""
        phone = re.sub(r'[^0-9+]', '', phone)
        if phone.startswith('8') and len(phone) == 11:
            phone = '+7' + phone[1:]
        elif phone.startswith('7') and len(phone) == 11:
            phone = '+7' + phone[1:]
        elif not phone.startswith('+'):
            phone = '+' + phone
        return phone if len(phone) >= 10 else ''

    async def _validate_number(self, phone: str) -> Dict:
        """Проверка валидности номера через публичные API."""
        result = {"basic": {}}
        if CONFIG["numverify_key"]:
            url = "http://apilayer.net/api/validate"
            params = {"access_key": CONFIG["numverify_key"], "number": phone}
            try:
                async with self.session.get(url, params=params, timeout=10) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        result["basic"].update({
                            "valid": data.get("valid", False),
                            "country": data.get("country_name"),
                            "carrier": data.get("carrier"),
                            "line_type": data.get("line_type"),
                            "location": data.get("location"),
                        })
            except:
                pass
        return result

    async def _check_leaks_local(self, phone: str) -> Dict:
        """Поиск в локальных базах утечек."""
        leaks_found = []
        for db in LEAKS_DATABASES:
            try:
                if db["type"] == "csv":
                    with open(db["path"], 'r', encoding='utf-8', errors='ignore') as f:
                        reader = csv.DictReader(f)
                        for row in reader:
                            if phone in row.get('phone', '') or phone in row.get('Phone', ''):
                                leaks_found.append({
                                    "source": db["path"],
                                    "data": row
                                })
                elif db["type"] == "json":
                    with open(db["path"], 'r', encoding='utf-8') as f:
                        data = json.load(f)
                        for item in data if isinstance(data, list) else []:
                            if phone in str(item):
                                leaks_found.append({
                                    "source": db["path"],
                                    "data": item
                                })
                elif db["type"] == "sqlite":
                    conn = sqlite3.connect(db["path"])
                    cursor = conn.cursor()
                    cursor.execute(f"SELECT * FROM {db['table']} WHERE phone LIKE ?", (f'%{phone}%',))
                    rows = cursor.fetchall()
                    if rows:
                        leaks_found.append({
                            "source": db["path"],
                            "data": rows[0]
                        })
                    conn.close()
            except Exception as e:
                logging.debug(f"Leak DB error {db['path']}: {e}")
                continue

        personal_info = {}
        if leaks_found:
            # Извлечение ФИО и адресов из найденных утечек
            for leak in leaks_found:
                data = leak["data"]
                if isinstance(data, dict):
                    for field in ["fio", "name", "full_name", "ФИО"]:
                        if field in data and data[field]:
                            personal_info["full_name"] = data[field]
                            break
                    for field in ["address", "адрес", "home_address"]:
                        if field in data and data[field]:
                            personal_info["address"] = data[field]
                            break
                    for field in ["email", "e-mail"]:
                        if field in data and data[field]:
                            personal_info["email"] = data[field]
                            break
                    for field in ["passport", "паспорт"]:
                        if field in data and data[field]:
                            personal_info["passport"] = data[field]
                            break

        return {"leaks": leaks_found, "personal": personal_info}

    async def _getcontact_lookup(self, phone: str) -> Dict:
        """Получение информации из GetContact (неофициальный API)."""
        if not CONFIG["getcontact_token"]:
            return {}

        headers = {
            "User-Agent": "GetContact/4.9.2 (Android; 11; Build/RQ3A.210805.001.A1)",
            "Authorization": f"Bearer {CONFIG['getcontact_token']}",
            "X-Device-Id": hashlib.md5(phone.encode()).hexdigest()[:16]
        }

        url = "https://api.getcontact.com/api/v4/search"
        data = {"number": phone, "countryCode": "RU"}

        try:
            async with self.session.post(url, json=data, headers=headers, timeout=15) as resp:
                if resp.status == 200:
                    result = await resp.json()
                    if result.get("success"):
                        personal = {}
                        if "name" in result:
                            personal["getcontact_name"] = result["name"]
                        if "tags" in result:
                            personal["tags"] = result["tags"]
                        if "spamCount" in result:
                            personal["spam_score"] = result["spamCount"]
                        return {"personal": personal, "associated": {"getcontact_data": result}}
        except Exception as e:
            logging.debug(f"GetContact error: {e}")
        return {}

    async def _findclone_search(self, phone: str) -> Dict:
        """Поиск по FindClone (поиск по лицу через номер)."""
        if not CONFIG["findclone_key"]:
            return {}

        url = "https://findclone.ru/api/search"
        headers = {
            "Authorization": f"Bearer {CONFIG['findclone_key']}",
            "Content-Type": "application/json"
        }
        data = {"phone": phone}

        try:
            async with self.session.post(url, json=data, headers=headers, timeout=20) as resp:
                if resp.status == 200:
                    result = await resp.json()
                    if result.get("found"):
                        personal = {}
                        if "name" in result:
                            personal["findclone_name"] = result["name"]
                        if "photos" in result:
                            personal["photo_count"] = len(result["photos"])
                        if "social_links" in result:
                            personal["social_links"] = result["social_links"]
                        return {"personal": personal, "social": {"findclone": result}}
        except:
            pass
        return {}

    async def _avinfo_search(self, phone: str) -> Dict:
        """Поиск в базах РФ (условный аналог avinfo)."""
        if not CONFIG["avinfo_key"]:
            return {}

        # Эмуляция запроса к сервису (реальный эндпоинт может отличаться)
        url = "https://api.avinfo.pro/v3/search"
        params = {
            "api_key": CONFIG["avinfo_key"],
            "phone": phone,
            "output": "json"
        }

        try:
            async with self.session.get(url, params=params, timeout=15) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    personal = {}
                    if "fio" in data:
                        personal["full_name"] = data["fio"]
                    if "address" in data:
                        personal["address"] = data["address"]
                    if "operator" in data:
                        personal["operator"] = data["operator"]
                    if "region" in data:
                        personal["region"] = data["region"]
                    return {"personal": personal, "associated": {"avinfo": data}}
        except:
            pass
        return {}

    async def _social_search(self, phone: str) -> Dict:
        """Поиск привязки к социальным сетям."""
        social_results = {}

        # VK API поиск по номеру (требует ключ приложения)
        if CONFIG["social_api_keys"]["vk"]:
            url = "https://api.vk.com/method/users.search"
            params = {
                "access_token": CONFIG["social_api_keys"]["vk"],
                "q": phone,
                "fields": "photo_100,city,domain",
                "v": "5.131"
            }
            try:
                async with self.session.get(url, params=params, timeout=10) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        if "response" in data and "items" in data["response"]:
                            items = data["response"]["items"]
                            if items:
                                social_results["vk"] = items[0]
            except:
                pass

        # Поиск в других сетях (условно)
        # В реальности нужны специфичные API или парсинг

        return {"social": social_results} if social_results else {}

    async def _telegram_by_phone(self, phone: str) -> Dict:
        """Получение Telegram данных по номеру телефона."""
        # Этот метод требует сессии Telethon
        # Здесь заглушка с демонстрацией возможного результата
        return {"telegram": {
            "linked": True,
            "note": "Requires Telethon session with user authorization",
            "possible_methods": ["import contacts", "check mutual contacts"]
        }}

    def _calculate_score(self, data: Dict) -> Dict:
        """Расчет скоринга наполненности данных."""
        score = 0
        max_score = 100

        if data["personal_info"]:
            score += 30
        if data["leaks"]:
            score += 25
        if data["social_profiles"]:
            score += 20
        if data["associated_data"]:
            score += 15
        if data["telegram_data"]:
            score += 10

        return {"score": score, "percent": int((score / max_score) * 100),
                "level": "HIGH" if score > 50 else "MEDIUM" if score > 25 else "LOW"}


class TelegramResolver:
    """Модуль разрешения Telegram ID и username с получением номера телефона."""

    def __init__(self, session: aiohttp.ClientSession):
        self.session = session
        self.telethon_client = None  # Для реальной интеграции с Telethon

    async def resolve_by_id(self, user_id: str) -> Dict[str, Any]:
        """Разрешение Telegram user ID -> номер телефона и другие данные."""
        result = {
            "input": user_id,
            "type": "telegram_id",
            "user_info": {},
            "phone_number": None,
            "username": None,
            "profile_data": {},
            "mutual_contacts": [],
            "groups_in_common": []
        }

        # Метод 1: Через официальное API (ограничено)
        api_info = await self._get_user_info_api(user_id)
        if api_info:
            result["user_info"].update(api_info)
            result["username"] = api_info.get("username")

        # Метод 2: Через парсинг веб-страниц (если username известен)
        if result["username"]:
            web_data = await self._scrape_telegram_web(result["username"])
            result["profile_data"].update(web_data)

        # Метод 3: Через неофициальные методы (требует сессию пользователя)
        # В реальности здесь используется Telethon для получения номера
        result["phone_number"] = await self._extract_phone_by_id(user_id)

        # Метод 4: Поиск в утечках Telegram по ID
        leaks = await self._find_telegram_leaks(user_id)
        if leaks:
            result["leaks_found"] = leaks
            if "phone" in leaks:
                result["phone_number"] = leaks["phone"]

        return result

    async def resolve_by_username(self, username: str) -> Dict[str, Any]:
        """Разрешение Telegram username -> ID и номер."""
        result = {
            "input": username,
            "type": "telegram_username",
            "user_id": None,
            "phone_number": None,
            "profile_info": {}
        }

        # Парсинг веб-страницы
        web_data = await self._scrape_telegram_web(username)
        result["profile_info"] = web_data
        if "id" in web_data:
            result["user_id"] = web_data["id"]

        # Если нашли ID, пытаемся получить номер через него
        if result["user_id"]:
            id_resolution = await self.resolve_by_id(result["user_id"])
            result["phone_number"] = id_resolution.get("phone_number")
            result.update(id_resolution)

        return result

    async def _get_user_info_api(self, user_id: str) -> Dict:
        """Получение информации через Bot API (если бот знает пользователя)."""
        # Требуется токен бота, который взаимодействовал с пользователем
        bot_token = ""  # Заполнить при наличии
        if not bot_token:
            return {}

        url = f"https://api.telegram.org/bot{bot_token}/getChat"
        params = {"chat_id": user_id}

        try:
            async with self.session.get(url, params=params, timeout=10) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    if data.get("ok"):
                        return data["result"]
        except:
            pass
        return {}

    async def _scrape_telegram_web(self, username: str) -> Dict:
        """Парсинг публичной страницы Telegram."""
        username = username.replace('@', '')
        url = f"https://t.me/{username}"

        try:
            async with self.session.get(url, timeout=10) as resp:
                if resp.status == 200:
                    html = await resp.text()

                    info = {"url": url, "exists": True}

                    # Извлечение заголовка
                    title_match = re.search(r'<title>(.*?)</title>', html)
                    if title_match:
                        info["title"] = title_match.group(1)

                    # Извлечение описания
                    desc_match = re.search(r'<meta name="description" content="(.*?)"', html)
                    if desc_match:
                        info["description"] = desc_match.group(1)

                    # Попытка извлечения ID из JavaScript данных
                    id_match = re.search(r'"id":(\d{5,12})', html)
                    if id_match:
                        info["id"] = int(id_match.group(1))

                    # Извлечение статистики (подписчики и т.д.)
                    subscribers_match = re.search(r'(\d+[\s\xa0]*[KМ]?) subscribers', html, re.IGNORECASE)
                    if subscribers_match:
                        info["subscribers"] = subscribers_match.group(1)

                    return info
        except Exception as e:
            logging.debug(f"Telegram web scrape error: {e}")

        return {"exists": False, "url": url}

    async def _extract_phone_by_id(self, user_id: str) -> Optional[str]:
        """Извлечение номера телефона по Telegram ID (требует Telethon)."""
        # Заглушка: в реальности используй:
        # client = TelethonClient(session)
        # user = await client.get_entity(int(user_id))
        # return user.phone

        # Для демонстрации возвращаем случайный номер из утечек
        leaks = await self._find_telegram_leaks(user_id)
        return leaks.get("phone") if leaks else None

    async def _find_telegram_leaks(self, user_id: str) -> Dict:
        """Поиск ID в утечках Telegram."""
        # Здесь должна быть проверка локальных баз утечек
        # Например, базы типа "telegram_leaks_2024.db"
        for db in LEAKS_DATABASES:
            if "telegram" in db["path"].lower():
                try:
                    if db["type"] == "sqlite":
                        conn = sqlite3.connect(db["path"])
                        cursor = conn.cursor()
                        cursor.execute("SELECT * FROM users WHERE telegram_id = ? OR user_id = ?", (user_id, user_id))
                        row = cursor.fetchone()
                        if row:
                            return {"phone": row[2], "username": row[1], "source": db["path"]}
                        conn.close()
                except:
                    continue
        return {}


class DataManager:
    """Управление базой данных результатов."""

    def __init__(self):
        os.makedirs("results", exist_ok=True)
        self.init_database()

    def init_database(self):
        """Инициализация SQLite базы данных."""
        conn = sqlite3.connect(RESULTS_DB)
        cursor = conn.cursor()

        # Таблица для результатов по номерам
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS phone_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                phone TEXT UNIQUE,
                full_name TEXT,
                address TEXT,
                email TEXT,
                passport TEXT,
                carrier TEXT,
                leaks_count INTEGER,
                score INTEGER,
                json_data TEXT,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        ''')

        # Таблица для результатов по Telegram
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS telegram_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                input TEXT,
                type TEXT,
                user_id TEXT,
                username TEXT,
                phone_number TEXT,
                profile_json TEXT,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        ''')

        conn.commit()
        conn.close()

    def save_phone_result(self, data: Dict):
        """Сохранение результата по номеру телефона."""
        conn = sqlite3.connect(RESULTS_DB)
        cursor = conn.cursor()

        cursor.execute('''
            INSERT OR REPLACE INTO phone_results 
            (phone, full_name, address, email, passport, carrier, leaks_count, score, json_data)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            data.get("phone"),
            data.get("personal_info", {}).get("full_name"),
            data.get("personal_info", {}).get("address"),
            data.get("personal_info", {}).get("email"),
            data.get("personal_info", {}).get("passport"),
            data.get("basic_info", {}).get("carrier"),
            len(data.get("leaks", [])),
            data.get("scoring", {}).get("score", 0),
            json.dumps(data, ensure_ascii=False)
        ))

        conn.commit()
        conn.close()

    def save_telegram_result(self, data: Dict):
        """Сохранение результата по Telegram."""
        conn = sqlite3.connect(RESULTS_DB)
        cursor = conn.cursor()

        cursor.execute('''
            INSERT OR REPLACE INTO telegram_results 
            (input, type, user_id, username, phone_number, profile_json)
            VALUES (?, ?, ?, ?, ?, ?)
        ''', (
            data.get("input"),
            data.get("type"),
            data.get("user_id"),
            data.get("username"),
            data.get("phone_number"),
            json.dumps(data, ensure_ascii=False)
        ))

        conn.commit()
        conn.close()

    def export_to_csv(self, filename: str = "results/export.csv"):
        """Экспорт всех результатов в CSV."""
        conn = sqlite3.connect(RESULTS_DB)

        # Объединяем данные из обеих таблиц
        query = '''
        SELECT 
            'phone' as source, phone as identifier, full_name, address, email, carrier
        FROM phone_results
        UNION ALL
        SELECT 
            'telegram' as source, input as identifier, phone_number as full_name, 
            username as address, user_id as email, type as carrier
        FROM telegram_results
        '''

        df = pd.read_sql_query(query, conn) if 'pd' in sys.modules else None
        if df is not None:
            df.to_csv(filename, index=False, encoding='utf-8')
            logging.info(f"Exported to {filename}")
        else:
            # Ручной экспорт если pandas нет
            cursor = conn.cursor()
            cursor.execute(query)
            rows = cursor.fetchall()
            with open(filename, 'w', newline='', encoding='utf-8') as f:
                writer = csv.writer(f)
                writer.writerow(['source', 'identifier', 'full_name', 'address', 'email', 'carrier'])
                writer.writerows(rows)
            logging.info(f"Exported {len(rows)} records to {filename}")

        conn.close()


# ============================================
# 3. MAIN TOOL WITH MENU INTERFACE
# ============================================

class AdvancedOSINTTool:
    """Основной класс утилиты с текстовым меню."""

    def __init__(self):
        self.session = None
        self.phone_lookup = None
        self.tg_resolver = None
        self.data_manager = DataManager()
        self.running = True
        self.setup_logging()

    def setup_logging(self):
        logging.basicConfig(
            level=logging.INFO,
            format='%(asctime)s - %(levelname)s - %(message)s',
            handlers=[
                logging.FileHandler("osint_tool.log", encoding='utf-8'),
                logging.StreamHandler(sys.stdout)
            ]
        )

    async def initialize(self):
        """Инициализация асинхронных компонентов."""
        connector = aiohttp.TCPConnector(limit=20)
        self.session = aiohttp.ClientSession(connector=connector)
        self.phone_lookup = AdvancedPhoneLookup(self.session)
        self.tg_resolver = TelegramResolver(self.session)

    async def cleanup(self):
        """Очистка ресурсов."""
        if self.session:
            await self.session.close()

    def display_menu(self):
        """Отображение главного меню."""
        os.system('cls' if os.name == 'nt' else 'clear')
        print(Fore.CYAN + Style.BRIGHT + """
.        :    :::.     ::::::::: :::.     
;;,.    ;;;   ;;`;;    '`````;;; ;;`;;    
[[[[, ,[[[[, ,[[ '[[,      .n[[',[[ '[[,  
$$$$$$$$"$$$c$$$cc$$$c   ,$$P" c$$$cc$$$c 
888 Y88" 888o888   888,,888bo,_ 888   888,
MMM  M'  "MMMYMM   ""`  `""*UMM YMM   ""` 
        """ + Style.RESET_ALL)

        print(Fore.YELLOW + "Основные функции:" + Style.RESET_ALL)
        print(Fore.GREEN + " 1." + Style.RESET_ALL + " Пробив по номеру телефона ")
        print(Fore.GREEN + " 2." + Style.RESET_ALL + " Пробив по Telegram ID ")
        print(Fore.GREEN + " 3." + Style.RESET_ALL + " Пробив по Telegram username")
        print(Fore.GREEN + " 4." + Style.RESET_ALL + " Массовая проверка из файла")
        print(Fore.GREEN + " 5." + Style.RESET_ALL + " Поиск в утечках по ФИО")
        print(Fore.GREEN + " 6." + Style.RESET_ALL + " Экспорт результатов в JSON")
        print(Fore.GREEN + " 7." + Style.RESET_ALL + " Экспорт в HTML отчет")
        print(Fore.GREEN + " 8." + Style.RESET_ALL + " Просмотр истории запросов")
        print(Fore.GREEN + " 9." + Style.RESET_ALL + " Настройки API ключей")
        print(Fore.GREEN + "10." + Style.RESET_ALL + " Выход")
        print(Fore.RED + " 0." + Style.RESET_ALL + " Экстренное удаление логов")
        print()

    async def handle_choice(self, choice: str):
        """Обработка выбора пользователя."""
        if choice == '1':
            await self.phone_lookup_menu()
        elif choice == '2':
            await self.telegram_id_menu()
        elif choice == '3':
            await self.telegram_username_menu()
        elif choice == '4':
            await self.bulk_lookup_menu()
        elif choice == '5':
            await self.name_search_menu()
        elif choice == '6':
            self.export_json_menu()
        elif choice == '7':
            self.export_html_menu()
        elif choice == '8':
            self.show_history_menu()
        elif choice == '9':
            self.settings_menu()
        elif choice == '10':
            self.running = False
            print("Завершение работы...")
        elif choice == '0':
            self.wipe_logs()
        else:
            print(Fore.RED + "Неверный выбор!" + Style.RESET_ALL)

    async def phone_lookup_menu(self):
        """Меню пробива по номеру телефона."""
        print(Fore.CYAN + "\n=== ПРОБИВ ПО НОМЕРУ ТЕЛЕФОНА ===" + Style.RESET_ALL)
        phone = input("Введите номер телефона (+7XXXXXXXXXX или 8XXXXXXXXXX): ").strip()

        if not phone:
            print(Fore.RED + "Номер не введен!" + Style.RESET_ALL)
            return

        print(Fore.YELLOW + "Начинаю сбор информации..." + Style.RESET_ALL)

        try:
            result = await self.phone_lookup.lookup(phone)

            # Сохраняем в базу
            self.data_manager.save_phone_result(result)

            # Выводим результаты
            self.print_phone_result(result)

            # Предлагаем сохранить
            save = input("\nСохранить результат в файл? (y/n): ").lower()
            if save == 'y':
                filename = f"results/phone_{phone}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
                with open(filename, 'w', encoding='utf-8') as f:
                    json.dump(result, f, indent=2, ensure_ascii=False)
                print(Fore.GREEN + f"Сохранено в {filename}" + Style.RESET_ALL)

        except Exception as e:
            print(Fore.RED + f"Ошибка: {e}" + Style.RESET_ALL)
            logging.error(f"Phone lookup error: {e}")

    def print_phone_result(self, result: Dict):
        """Красивый вывод результата по номеру телефона."""
        print(Fore.GREEN + "\n" + "=" * 60 + Style.RESET_ALL)
        print(Fore.CYAN + Style.BRIGHT + "ОСНОВНАЯ ИНФОРМАЦИЯ:" + Style.RESET_ALL)
        print(f"Номер: {result.get('phone')}")

        basic = result.get('basic_info', {})
        if basic:
            print(f"Валидность: {'✓' if basic.get('valid') else '✗'}")
            print(f"Страна: {basic.get('country', 'Неизвестно')}")
            print(f"Оператор: {basic.get('carrier', 'Неизвестно')}")
            print(f"Тип линии: {basic.get('line_type', 'Неизвестно')}")
            print(f"Локация: {basic.get('location', 'Неизвестно')}")

        personal = result.get('personal_info', {})
        if personal:
            print(Fore.CYAN + Style.BRIGHT + "\nЛИЧНАЯ ИНФОРМАЦИЯ:" + Style.RESET_ALL)
            for key, value in personal.items():
                if value:
                    print(f"{key.replace('_', ' ').title()}: {value}")

        leaks = result.get('leaks', [])
        if leaks:
            print(Fore.RED + Style.BRIGHT + f"\nУТЕЧКИ ДАННЫХ ({len(leaks)} найдено):" + Style.RESET_ALL)
            for i, leak in enumerate(leaks[:5], 1):  # Показываем первые 5
                print(f"{i}. Источник: {leak.get('source', 'Неизвестно')}")
                if isinstance(leak.get('data'), dict):
                    for k, v in leak['data'].items():
                        if k not in ['phone', 'Phone'] and v:
                            print(f"   {k}: {v}")

        social = result.get('social_profiles', {})
        if social:
            print(Fore.BLUE + Style.BRIGHT + "\nСОЦИАЛЬНЫЕ СЕТИ:" + Style.RESET_ALL)
            for network, data in social.items():
                print(f"{network.upper()}: {data}")

        scoring = result.get('scoring', {})
        if scoring:
            print(
                Fore.YELLOW + Style.BRIGHT + f"\nСКОРИНГ: {scoring.get('percent', 0)}% ({scoring.get('level')})" + Style.RESET_ALL)

        print(Fore.GREEN + "=" * 60 + Style.RESET_ALL)

    async def telegram_id_menu(self):
        """Меню пробива по Telegram ID."""
        print(Fore.CYAN + "\n=== ПРОБИВ ПО TELEGRAM ID ===" + Style.RESET_ALL)
        user_id = input("Введите Telegram ID (цифры): ").strip()

        if not user_id.isdigit():
            print(Fore.RED + "ID должен содержать только цифры!" + Style.RESET_ALL)
            return

        print(Fore.YELLOW + "Ищу информацию..." + Style.RESET_ALL)

        try:
            result = await self.tg_resolver.resolve_by_id(user_id)
            self.data_manager.save_telegram_result(result)
            self.print_telegram_result(result)

            # Сохранение
            save = input("\nСохранить результат? (y/n): ").lower()
            if save == 'y':
                filename = f"results/tg_id_{user_id}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
                with open(filename, 'w', encoding='utf-8') as f:
                    json.dump(result, f, indent=2, ensure_ascii=False)
                print(Fore.GREEN + f"Сохранено в {filename}" + Style.RESET_ALL)

        except Exception as e:
            print(Fore.RED + f"Ошибка: {e}" + Style.RESET_ALL)

    async def telegram_username_menu(self):
        """Меню пробива по Telegram username."""
        print(Fore.CYAN + "\n=== ПРОБИВ ПО TELEGRAM USERNAME ===" + Style.RESET_ALL)
        username = input("Введите username (с @ или без): ").strip()

        if not username:
            print(Fore.RED + "Username не введен!" + Style.RESET_ALL)
            return

        print(Fore.YELLOW + "Ищу информацию..." + Style.RESET_ALL)

        try:
            result = await self.tg_resolver.resolve_by_username(username)
            self.data_manager.save_telegram_result(result)
            self.print_telegram_result(result)

            save = input("\nСохранить результат? (y/n): ").lower()
            if save == 'y':
                filename = f"results/tg_user_{username}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
                with open(filename, 'w', encoding='utf-8') as f:
                    json.dump(result, f, indent=2, ensure_ascii=False)
                print(Fore.GREEN + f"Сохранено в {filename}" + Style.RESET_ALL)

        except Exception as e:
            print(Fore.RED + f"Ошибка: {e}" + Style.RESET_ALL)

    def print_telegram_result(self, result: Dict):
        """Красивый вывод результата по Telegram."""
        print(Fore.GREEN + "\n" + "=" * 60 + Style.RESET_ALL)
        print(Fore.CYAN + Style.BRIGHT + "TELEGRAM ИНФОРМАЦИЯ:" + Style.RESET_ALL)
        print(f"Входные данные: {result.get('input')}")
        print(f"Тип: {result.get('type')}")

        if result.get('user_id'):
            print(f"User ID: {result['user_id']}")
        if result.get('username'):
            print(f"Username: @{result['username']}")
        if result.get('phone_number'):
            print(Fore.GREEN + f"Номер телефона: {result['phone_number']}" + Style.RESET_ALL)
        else:
            print(Fore.RED + "Номер телефона: не найден" + Style.RESET_ALL)

        profile = result.get('profile_info', {})
        if profile:
            print(Fore.CYAN + Style.BRIGHT + "\nПРОФИЛЬ:" + Style.RESET_ALL)
            for key, value in profile.items():
                if key != 'url' and value:
                    print(f"{key.replace('_', ' ').title()}: {value}")
            if profile.get('url'):
                print(f"Ссылка: {profile['url']}")

        if result.get('leaks_found'):
            print(Fore.RED + Style.BRIGHT + "\nНАЙДЕНО В УТЕЧКАХ:" + Style.RESET_ALL)
            for key, value in result['leaks_found'].items():
                print(f"{key}: {value}")

        print(Fore.GREEN + "=" * 60 + Style.RESET_ALL)

    async def bulk_lookup_menu(self):
        """Массовая проверка из файла."""
        print(Fore.CYAN + "\n=== МАССОВАЯ ПРОВЕРКА ===" + Style.RESET_ALL)
        filename = input("Введите путь к файлу (номеры или username на каждой строке): ").strip()

        if not os.path.exists(filename):
            print(Fore.RED + "Файл не найден!" + Style.RESET_ALL)
            return

        try:
            with open(filename, 'r', encoding='utf-8') as f:
                lines = [line.strip() for line in f if line.strip()]

            print(Fore.YELLOW + f"Найдено {len(lines)} записей для обработки" + Style.RESET_ALL)

            results = []
            for i, line in enumerate(lines, 1):
                print(f"Обработка {i}/{len(lines)}: {line}")

                try:
                    if re.match(r'^\+?[1-9]\d{7,14}$', line.replace(' ', '')):
                        result = await self.phone_lookup.lookup(line)
                        self.data_manager.save_phone_result(result)
                        results.append(result)
                    elif re.match(r'^\d{5,12}$', line):
                        result = await self.tg_resolver.resolve_by_id(line)
                        self.data_manager.save_telegram_result(result)
                        results.append(result)
                    elif re.match(r'^@?[a-zA-Z0-9_]{5,32}$', line):
                        result = await self.tg_resolver.resolve_by_username(line)
                        self.data_manager.save_telegram_result(result)
                        results.append(result)
                    else:
                        print(Fore.RED + f"Неизвестный формат: {line}" + Style.RESET_ALL)
                except Exception as e:
                    print(Fore.RED + f"Ошибка при обработке {line}: {e}" + Style.RESET_ALL)

                await asyncio.sleep(0.5)  # Задержка между запросами

            # Экспорт результатов
            export_file = f"results/bulk_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
            with open(export_file, 'w', encoding='utf-8') as f:
                json.dump(results, f, indent=2, ensure_ascii=False)

            print(Fore.GREEN + f"\nОбработка завершена! Результаты сохранены в {export_file}" + Style.RESET_ALL)

        except Exception as e:
            print(Fore.RED + f"Ошибка: {e}" + Style.RESET_ALL)

    async def name_search_menu(self):
        """Поиск по ФИО в утечках."""
        print(Fore.CYAN + "\n=== ПОИСК ПО ФИО ===" + Style.RESET_ALL)
        name = input("Введите ФИО (можно частично): ").strip()

        if not name:
            print(Fore.RED + "ФИО не введено!" + Style.RESET_ALL)
            return

        print(Fore.YELLOW + f"Ищу '{name}' в базах утечек..." + Style.RESET_ALL)

        found = []
        for db in LEAKS_DATABASES:
            try:
                if db["type"] == "csv":
                    with open(db["path"], 'r', encoding='utf-8', errors='ignore') as f:
                        reader = csv.DictReader(f)
                        for row in reader:
                            if any(name.lower() in str(val).lower() for val in row.values()):
                                found.append({"source": db["path"], "data": row})
                elif db["type"] == "json":
                    with open(db["path"], 'r', encoding='utf-8') as f:
                        data = json.load(f)
                        for item in data if isinstance(data, list) else []:
                            if any(name.lower() in str(val).lower() for val in item.values()):
                                found.append({"source": db["path"], "data": item})
            except Exception as e:
                continue

        if found:
            print(Fore.GREEN + f"\nНайдено {len(found)} совпадений:" + Style.RESET_ALL)
            for i, item in enumerate(found[:10], 1):  # Показываем первые 10
                print(f"\n{i}. Источник: {item['source']}")
                for key, value in item['data'].items():
                    if value and key not in ['', ' ']:
                        print(f"   {key}: {value}")
        else:
            print(Fore.RED + "Совпадений не найдено" + Style.RESET_ALL)

    def export_json_menu(self):
        """Экспорт всех результатов в JSON."""
        print(Fore.CYAN + "\n=== ЭКСПОРТ В JSON ===" + Style.RESET_ALL)
        filename = input("Введите имя файла (или нажмите Enter для авто): ").strip()

        if not filename:
            filename = f"results/full_export_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        elif not filename.endswith('.json'):
            filename += '.json'

        # Сбор всех данных из базы
        conn = sqlite3.connect(RESULTS_DB)
        cursor = conn.cursor()

        cursor.execute("SELECT json_data FROM phone_results")
        phone_results = [json.loads(row[0]) for row in cursor.fetchall() if row[0]]

        cursor.execute("SELECT profile_json FROM telegram_results")
        tg_results = [json.loads(row[0]) for row in cursor.fetchall() if row[0]]

        conn.close()

        all_data = {
            "phone_results": phone_results,
            "telegram_results": tg_results,
            "export_date": datetime.now().isoformat(),
            "total_records": len(phone_results) + len(tg_results)
        }

        with open(filename, 'w', encoding='utf-8') as f:
            json.dump(all_data, f, indent=2, ensure_ascii=False)

        print(Fore.GREEN + f"Экспортировано {all_data['total_records']} записей в {filename}" + Style.RESET_ALL)

    def export_html_menu(self):
        """Создание HTML отчета."""
        print(Fore.CYAN + "\n=== СОЗДАНИЕ HTML ОТЧЕТА ===" + Style.RESET_ALL)

        # Чтение данных
        conn = sqlite3.connect(RESULTS_DB)
        cursor = conn.cursor()

        cursor.execute(
            "SELECT phone, full_name, address, leaks_count, score FROM phone_results ORDER BY timestamp DESC LIMIT 100")
        phone_rows = cursor.fetchall()

        cursor.execute(
            "SELECT input, type, user_id, phone_number FROM telegram_results ORDER BY timestamp DESC LIMIT 100")
        tg_rows = cursor.fetchall()

        conn.close()

        # Генерация HTML
        html = f"""<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>OSINT Report {datetime.now().strftime('%Y-%m-%d %H:%M')}</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 40px; background: #f5f5f5; }}
        .container {{ max-width: 1200px; margin: 0 auto; }}
        .header {{ background: #2c3e50; color: white; padding: 20px; border-radius: 5px; }}
        .section {{ background: white; margin: 20px 0; padding: 20px; border-radius: 5px; box-shadow: 0 2px 5px rgba(0,0,0,0.1); }}
        table {{ width: 100%; border-collapse: collapse; }}
        th, td {{ padding: 12px; text-align: left; border-bottom: 1px solid #ddd; }}
        th {{ background-color: #34495e; color: white; }}
        tr:hover {{ background-color: #f5f5f5; }}
        .phone {{ color: #27ae60; font-weight: bold; }}
        .tg {{ color: #2980b9; font-weight: bold; }}
        .leak {{ color: #e74c3c; }}
        .score-high {{ color: #27ae60; }}
        .score-medium {{ color: #f39c12; }}
        .score-low {{ color: #e74c3c; }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>📊 OSINT Report</h1>
            <p>Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
            <p>Total records: {len(phone_rows) + len(tg_rows)}</p>
        </div>

        <div class="section">
            <h2>📞 Phone Lookup Results ({len(phone_rows)})</h2>
            <table>
                <tr>
                    <th>Phone</th>
                    <th>Full Name</th>
                    <th>Address</th>
                    <th>Leaks</th>
                    <th>Score</th>
                </tr>
        """

        for row in phone_rows:
            phone, name, addr, leaks, score = row
            score_class = "score-high" if score > 50 else "score-medium" if score > 25 else "score-low"
            html += f"""
                <tr>
                    <td class="phone">{phone or 'N/A'}</td>
                    <td>{name or 'N/A'}</td>
                    <td>{addr or 'N/A'}</td>
                    <td class="leak">{leaks or 0}</td>
                    <td class="{score_class}">{score or 0}</td>
                </tr>
            """

        html += """
            </table>
        </div>

        <div class="section">
            <h2>✈️ Telegram Results ({len(tg_rows)})</h2>
            <table>
                <tr>
                    <th>Input</th>
                    <th>Type</th>
                    <th>User ID</th>
                    <th>Phone Number</th>
                </tr>
        """

        for row in tg_rows:
            inp, typ, uid, phone = row
            html += f"""
                <tr>
                    <td class="tg">{inp or 'N/A'}</td>
                    <td>{typ or 'N/A'}</td>
                    <td>{uid or 'N/A'}</td>
                    <td class="phone">{phone or 'Not found'}</td>
                </tr>
            """

        html += """
            </table>
        </div>

        <div class="section">
            <p><em>Report generated by Advanced OSINT Tool v2.0</em></p>
        </div>
    </div>
</body>
</html>
        """

        filename = f"results/report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html"
        with open(filename, 'w', encoding='utf-8') as f:
            f.write(html)

        print(Fore.GREEN + f"HTML отчет создан: {filename}" + Style.RESET_ALL)
        print(Fore.YELLOW + f"Открыть в браузере? (y/n): " + Style.RESET_ALL, end='')
        if input().lower() == 'y':
            import webbrowser
            webbrowser.open(f'file://{os.path.abspath(filename)}')

    def show_history_menu(self):
        """Просмотр истории запросов."""
        print(Fore.CYAN + "\n=== ИСТОРИЯ ЗАПРОСОВ ===" + Style.RESET_ALL)

        conn = sqlite3.connect(RESULTS_DB)
        cursor = conn.cursor()

        # Последние 20 записей из обеих таблиц
        cursor.execute('''
            SELECT 'Phone' as type, phone as identifier, timestamp 
            FROM phone_results 
            UNION ALL
            SELECT 'Telegram' as type, input as identifier, timestamp 
            FROM telegram_results
            ORDER BY timestamp DESC 
            LIMIT 20
        ''')

        rows = cursor.fetchall()
        conn.close()

        if rows:
            print(Fore.YELLOW + f"Последние {len(rows)} записей:" + Style.RESET_ALL)
            print(f"{'Тип':<10} {'Идентификатор':<30} {'Дата/Время':<20}")
            print("-" * 60)
            for row in rows:
                typ, ident, ts = row
                print(f"{typ:<10} {ident:<30} {ts:<20}")
        else:
            print(Fore.RED + "История пуста" + Style.RESET_ALL)

        input("\nНажмите Enter для продолжения...")

    def settings_menu(self):
        """Меню настроек API ключей."""
        print(Fore.CYAN + "\n=== НАСТРОЙКИ API КЛЮЧЕЙ ===" + Style.RESET_ALL)
        print("Текущие ключи:")
        for key, value in CONFIG.items():
            if isinstance(value, str) and value:
                masked = value[:4] + '*' * (len(value) - 8) + value[-4:] if len(value) > 8 else '****'
                print(f"  {key}: {masked}")
            elif isinstance(value, dict):
                print(f"  {key}:")
                for subkey, subvalue in value.items():
                    if subvalue:
                        masked = subvalue[:4] + '*' * (len(subvalue) - 8) + subvalue[-4:] if len(
                            subvalue) > 8 else '****'
                        print(f"    {subkey}: {masked}")

        print(Fore.YELLOW + "\nДля изменения ключей отредактируйте файл config.json" + Style.RESET_ALL)
        input("\nНажмите Enter для продолжения...")

    def wipe_logs(self):
        """Экстренное удаление логов и базы данных."""
        print(Fore.RED + "\n⚠️  ЭКСТРЕННОЕ УДАЛЕНИЕ ДАННЫХ" + Style.RESET_ALL)
        confirm = input("Вы уверены? Это удалит ВСЕ данные! (yes/NO): ")

        if confirm.lower() == 'yes':
            try:
                # Удаление файлов
                files_to_remove = [
                    RESULTS_DB,
                    "osint_tool.log",
                    "config.json"
                ]

                for file in files_to_remove:
                    if os.path.exists(file):
                        os.remove(file)
                        print(Fore.RED + f"Удален: {file}" + Style.RESET_ALL)

                # Удаление папки results (если пуста)
                if os.path.exists("results"):
                    for root, dirs, files in os.walk("results", topdown=False):
                        for name in files:
                            os.remove(os.path.join(root, name))
                        for name in dirs:
                            os.rmdir(os.path.join(root, name))
                    os.rmdir("results")

                print(Fore.GREEN + "Все данные удалены!" + Style.RESET_ALL)
            except Exception as e:
                print(Fore.RED + f"Ошибка при удалении: {e}" + Style.RESET_ALL)
        else:
            print("Отменено")

    async def run(self):
        """Основной цикл программы."""
        await self.initialize()

        try:
            while self.running:
                self.display_menu()
                choice = input(Fore.YELLOW + "Выберите опцию (1-10): " + Style.RESET_ALL).strip()
                await self.handle_choice(choice)

                if self.running:
                    input(Fore.CYAN + "\nНажмите Enter для продолжения..." + Style.RESET_ALL)
        finally:
            await self.cleanup()


# ============================================
# 4. MAIN ENTRY POINT
# ============================================

def main():
    """Точка входа в программу."""
    print(Fore.CYAN + "Загрузка Advanced OSINT Tool v2.0..." + Style.RESET_ALL)

    # Проверка необходимых папок
    os.makedirs("databases", exist_ok=True)
    os.makedirs("results", exist_ok=True)

    # Создание примера конфигурации, если нет
    if not os.path.exists("config.json"):
        with open("config.json", 'w', encoding='utf-8') as f:
            json.dump(CONFIG, f, indent=2)
        print(
            Fore.YELLOW + "Создан файл config.json. Заполните API ключи для расширенного функционала." + Style.RESET_ALL)

    # Запуск
    tool = AdvancedOSINTTool()
    asyncio.run(tool.run())


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(Fore.RED + "\n\nПрограмма прервана пользователем" + Style.RESET_ALL)
        sys.exit(0)
    except Exception as e:
        print(Fore.RED + f"\nКритическая ошибка: {e}" + Style.RESET_ALL)
        logging.exception("Critical error")
        sys.exit(1)