"""
Модуль анализатора конфигураций межсетевых экранов. Предоставляет класс FirewallAnalyzer для сравнения двух конфигураций
правил файрвола, поиска расхождений и конфликтов.
"""

import json
import logging
from collections import Counter
from typing import List, Tuple, Set, Dict, Any, Generator

# Настройка логгера для этого модуля
logger = logging.getLogger(__name__)


class FirewallAnalyzer:
    """
    Класс для анализа и сравнения конфигураций правил файрвола.
    """

    def __init__(self):
        """
        Инициализация объекта анализатора с пустыми конфигурациями.
        """
        self.primary_rules: List[tuple] = []
        self.backup_rules: List[tuple] = []
        self._primary_set: frozenset = frozenset()
        self._backup_set: frozenset = frozenset()
        logger.info("Создан новый экземпляр FirewallAnalyzer")

    @property
    def primary_unique_count(self) -> int:
        """
        Свойство: количество уникальных правил в основной конфигурации.

        Returns:
            int: Количество уникальных правил
        """
        return len(self._primary_set)

    @property
    def backup_unique_count(self) -> int:
        """
        Свойство: количество уникальных правил в резервной конфигурации.

        Returns:
            int: Количество уникальных правил
        """
        return len(self._backup_set)

    def _rule_to_tuple(self, rule: list) -> tuple:
        """
        Преобразование правила из списка в кортеж для использования во множествах.
        """
        return tuple(rule)

    def _rules_generator(self, rules_list: List[list]) -> Generator[tuple, None, None]:
        """
        Генератор для последовательного чтения правил без загрузки всего в память.
        """
        for rule in rules_list:
            yield self._rule_to_tuple(rule)
            logger.debug(f"Обработано правило: {rule}")

    def load_from_file(self, filename: str) -> None:
        """
        Загрузка конфигурации из JSON-файла.
        """
        logger.info(f"Загрузка конфигураций из файла: {filename}")

        try:
            with open(filename, 'r', encoding='utf-8') as file:
                data = json.load(file)

            # Проверка наличия ключей
            if 'primary_config' not in data or 'backup_config' not in data:
                logger.error("Отсутствуют обязательные ключи 'primary_config' и 'backup_config'")
                raise KeyError("JSON должен содержать ключи 'primary_config' и 'backup_config'")

            # Проверка, что данные не пустые
            if not data['primary_config'] or not data['backup_config']:
                logger.error("Конфигурации не могут быть пустыми")
                raise ValueError("Конфигурации не могут быть пустыми")

            # Преобразование правила в кортежи
            self.primary_rules = [
                self._rule_to_tuple(rule)
                for rule in data['primary_config']
            ]
            self.backup_rules = [
                self._rule_to_tuple(rule)
                for rule in data['backup_config']
            ]

            # Создаём frozenset для неизменяемых операций сравнения
            self._primary_set = frozenset(self.primary_rules)
            self._backup_set = frozenset(self.backup_rules)

            logger.info(
                f"Загружено: основная={len(self.primary_rules)} правил, "
                f"резервная={len(self.backup_rules)} правил"
            )

        except FileNotFoundError as e:
            logger.error(f"Файл не найден: {filename}")
            raise
        except json.JSONDecodeError as e:
            logger.error(f"Ошибка парсинга JSON: {e}")
            raise
        except Exception as e:
            logger.error(f"Непредвиденная ошибка при загрузке: {e}")
            raise

    def find_unique_rules(self) -> Dict[str, Set[tuple]]:
        """
        поиск правила, уникальные для каждой конфигурации (симметрическая разность).
        """
        logger.info("Поиск уникальных правил (симметрическая разность)")

        #Операции с frozenset
        only_in_primary = self._primary_set - self._backup_set
        only_in_backup = self._backup_set - self._primary_set

        logger.info(
            f"Найдено уникальных правил: "
            f"в основной={len(only_in_primary)}, "
            f"в резервной={len(only_in_backup)}"
        )

        return {
            'only_in_primary': only_in_primary,
            'only_in_backup': only_in_backup
        }

    def find_conflicts(self) -> List[Dict[str, Any]]:
        """
        Поиск правила с одинаковыми условиями, но разными действиями (конфликты).
        """
        logger.info("Поиск конфликтующих правил")
        conflicts = []

        # Создание словарей: ключ - условия (без action), значение - action
        primary_conditions = {}
        for rule in self._primary_set:
            # Условия: protocol, src_ip, dst_ip, dst_port (без action)
            conditions = rule[1:]  # (protocol, src_ip, dst_ip, dst_port)
            primary_conditions[conditions] = rule[0]  # action

        backup_conditions = {}
        for rule in self._backup_set:
            conditions = rule[1:]
            backup_conditions[conditions] = rule[0]

        # поиск совпадающих условий с разными действиями
        for conditions in primary_conditions:
            if conditions in backup_conditions:
                if primary_conditions[conditions] != backup_conditions[conditions]:
                    conflict = {
                        'conditions': conditions,
                        'primary_action': primary_conditions[conditions],
                        'backup_action': backup_conditions[conditions]
                    }
                    conflicts.append(conflict)
                    logger.debug(f"Найден конфликт: {conflict}")

        logger.info(f"Найдено конфликтов: {len(conflicts)}")
        return conflicts

    def is_superset(self) -> Dict[str, Any]:
        """
        Проверка  является ли одна конфигурация надмножеством другой.
        """
        logger.info("Проверка отношения надмножества")

        #Операции с frozenset
        primary_contains_backup = self._backup_set.issubset(self._primary_set)
        backup_contains_primary = self._primary_set.issubset(self._backup_set)
        are_equal = self._primary_set == self._backup_set

        result = {
            'primary_contains_backup': primary_contains_backup,
            'backup_contains_primary': backup_contains_primary,
            'are_equal': are_equal
        }

        logger.info(f"Результаты проверки надмножества: {result}")
        return result

    def generate_report(self, output_file: str = "audit_report.json") -> None:
        """
        Генерирация полного аналитического отчёта в формате JSON.
        """
        logger.info(f"Генерация отчёта в файл: {output_file}")

        unique_rules = self.find_unique_rules()
        conflicts = self.find_conflicts()
        superset_check = self.is_superset()

        report = {
            "report_title": "Отчёт аудита конфигураций межсетевых экранов",
            "summary": {
                "total_primary_rules": len(self.primary_rules),
                "total_backup_rules": len(self.backup_rules),
                "unique_primary_rules": self.primary_unique_count,
                "unique_backup_rules": self.backup_unique_count,
                "rules_only_in_primary": len(unique_rules['only_in_primary']),
                "rules_only_in_backup": len(unique_rules['only_in_backup']),
                "total_conflicts": len(conflicts)
            },
            "unique_rules": {
                "only_in_primary": [
                    {
                        "action": rule[0],
                        "protocol": rule[1],
                        "src_ip": rule[2],
                        "dst_ip": rule[3],
                        "dst_port": rule[4]
                    }
                    for rule in unique_rules['only_in_primary']
                ],
                "only_in_backup": [
                    {
                        "action": rule[0],
                        "protocol": rule[1],
                        "src_ip": rule[2],
                        "dst_ip": rule[3],
                        "dst_port": rule[4]
                    }
                    for rule in unique_rules['only_in_backup']
                ]
            },
            "conflicts": [
                {
                    "protocol": conflict['conditions'][0],
                    "src_ip": conflict['conditions'][1],
                    "dst_ip": conflict['conditions'][2],
                    "dst_port": conflict['conditions'][3],
                    "primary_action": conflict['primary_action'],
                    "backup_action": conflict['backup_action']
                }
                for conflict in conflicts
            ],
            "superset_analysis": superset_check
        }

        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(report, f, indent=2, ensure_ascii=False)

        logger.info(f"Отчёт сохранён в {output_file}")
        print(f"Отчёт сохранён в {output_file}")

    def to_dict(self) -> Dict[str, Any]:
        """
        Сериализация полного состояния объекта в словарь.
        """
        logger.info("Сериализация состояния объекта в словарь")
        return {
            'primary_rules': [list(rule) for rule in self.primary_rules],
            'backup_rules': [list(rule) for rule in self.backup_rules]
        }

    def from_dict(self, data: Dict[str, Any]) -> None:
        """
        Восстанавление состояния объекта из словаря.
        """
        logger.info("Восстановление состояния объекта из словаря")

        if 'primary_rules' not in data or 'backup_rules' not in data:
            logger.error("Отсутствуют обязательные ключи в данных")
            raise KeyError("Словарь должен содержать ключи 'primary_rules' и 'backup_rules'")

        if not data['primary_rules'] or not data['backup_rules']:
            logger.error("Данные правил не могут быть пустыми")
            raise ValueError("Списки правил не могут быть пустыми")

        self.primary_rules = [
            self._rule_to_tuple(rule) for rule in data['primary_rules']
        ]
        self.backup_rules = [
            self._rule_to_tuple(rule) for rule in data['backup_rules']
        ]

        # Обновление frozenset
        self._primary_set = frozenset(self.primary_rules)
        self._backup_set = frozenset(self.backup_rules)

        logger.info(
            f"Состояние восстановлено: "
            f"основная={len(self.primary_rules)} правил, "
            f"резервная={len(self.backup_rules)} правил"
        )

    def save_state(self, filename: str) -> None:
        """
        Сохранение полного состояния объекта в JSON-файл.
        """
        logger.info(f"Сохранение состояния в файл: {filename}")

        state = self.to_dict()

        with open(filename, 'w', encoding='utf-8') as f:
            json.dump(state, f, indent=2, ensure_ascii=False)

        logger.info(f"Состояние сохранено в {filename}")
        print(f"Состояние анализатора сохранено в {filename}")

    def load_state(self, filename: str) -> None:
        """
        Загрузка состояния объекта из JSON-файла.
        """
        logger.info(f"Загрузка состояния из файла: {filename}")

        try:
            with open(filename, 'r', encoding='utf-8') as f:
                data = json.load(f)

            self.from_dict(data)
            logger.info(f"Состояние загружено из {filename}")

        except FileNotFoundError as e:
            logger.error(f"Файл состояния не найден: {filename}")
            raise
        except json.JSONDecodeError as e:
            logger.error(f"Ошибка парсинга файла состояния: {e}")
            raise