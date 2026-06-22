"""
Модуль тестирования анализатора конфигураций файрвола.
Содержит тесты для всех публичных методов класса FirewallAnalyzer.
"""

import json
import pytest
import os
import tempfile
from firewall_analyzer import FirewallAnalyzer
from data_generator import generate_firewall_rules


# Фикстура для создания временных тестовых данных
@pytest.fixture
def sample_configs():
    """Создаёт тестовые конфигурации для тестов."""
    return {
        "primary_config": [
            ["ALLOW", "TCP", "192.168.1.1", "10.0.0.1", 80],
            ["DENY", "UDP", "192.168.1.2", "10.0.0.2", 53],
            ["ALLOW", "TCP", "192.168.1.3", "10.0.0.3", 443],
            ["ALLOW", "ICMP", "192.168.1.4", "10.0.0.4", 0],
            ["DENY", "TCP", "192.168.1.5", "10.0.0.5", 22],
        ],
        "backup_config": [
            ["ALLOW", "TCP", "192.168.1.1", "10.0.0.1", 80],  # Совпадает
            ["ALLOW", "UDP", "192.168.1.2", "10.0.0.2", 53],  # Конфликт (действие)
            ["ALLOW", "TCP", "192.168.1.6", "10.0.0.6", 8080],  # Только в backup
            ["ALLOW", "ICMP", "192.168.1.4", "10.0.0.4", 0],  # Совпадает
        ]
    }


@pytest.fixture
def temp_json_file(sample_configs):
    """Создаёт временный JSON-файл с тестовыми конфигурациями."""
    with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False, encoding='utf-8') as f:
        json.dump(sample_configs, f)
        temp_file = f.name

    yield temp_file

    # Очистка после теста
    if os.path.exists(temp_file):
        os.unlink(temp_file)


@pytest.fixture
def analyzer_with_data(temp_json_file):
    """Создаёт анализатор с загруженными тестовыми данными."""
    analyzer = FirewallAnalyzer()
    analyzer.load_from_file(temp_json_file)
    return analyzer


# Тесты создания объекта
class TestFirewallAnalyzerInit:
    """Тесты инициализации анализатора."""

    def test_init_empty(self):
        """Проверка создания пустого анализатора."""
        analyzer = FirewallAnalyzer()
        assert len(analyzer.primary_rules) == 0
        assert len(analyzer.backup_rules) == 0
        assert analyzer.primary_unique_count == 0
        assert analyzer.backup_unique_count == 0

    def test_init_properties(self):
        """Проверка свойств после инициализации."""
        analyzer = FirewallAnalyzer()
        assert isinstance(analyzer.primary_unique_count, int)
        assert isinstance(analyzer.backup_unique_count, int)


# Тесты загрузки данных
class TestLoadFromFile:
    """Тесты метода load_from_file."""

    def test_load_valid_file(self, temp_json_file):
        """Позитивный тест: загрузка корректного файла."""
        analyzer = FirewallAnalyzer()
        analyzer.load_from_file(temp_json_file)
        assert len(analyzer.primary_rules) == 5
        assert len(analyzer.backup_rules) == 4
        assert analyzer.primary_unique_count == 5
        assert analyzer.backup_unique_count == 4

    def test_load_nonexistent_file(self):
        """Негативный тест: файл не существует."""
        analyzer = FirewallAnalyzer()
        with pytest.raises(FileNotFoundError):
            analyzer.load_from_file("nonexistent_file.json")

    def test_load_invalid_json(self):
        """Негативный тест: повреждённый JSON."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False, encoding='utf-8') as f:
            f.write("Это не JSON")
            invalid_file = f.name

        analyzer = FirewallAnalyzer()
        with pytest.raises(json.JSONDecodeError):
            analyzer.load_from_file(invalid_file)

        os.unlink(invalid_file)

    def test_load_missing_keys(self):
        """Негативный тест: отсутствуют необходимые ключи."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False, encoding='utf-8') as f:
            json.dump({"wrong_key": []}, f)
            invalid_file = f.name

        analyzer = FirewallAnalyzer()
        with pytest.raises(KeyError):
            analyzer.load_from_file(invalid_file)

        os.unlink(invalid_file)

    def test_load_empty_configs(self):
        """Негативный тест: пустые конфигурации."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False, encoding='utf-8') as f:
            json.dump({"primary_config": [], "backup_config": []}, f)
            empty_file = f.name

        analyzer = FirewallAnalyzer()
        with pytest.raises(ValueError, match="не могут быть пустыми"):
            analyzer.load_from_file(empty_file)

        os.unlink(empty_file)


# Тесты поиска уникальных правил
class TestFindUniqueRules:
    """Тесты метода find_unique_rules."""

    def test_find_unique_rules(self, analyzer_with_data):
        """Позитивный тест: поиск уникальных правил."""
        unique = analyzer_with_data.find_unique_rules()

        # Должны быть правила только в primary и только в backup
        assert 'only_in_primary' in unique
        assert 'only_in_backup' in unique

        # Проверяем конкретные правила
        primary_only = unique['only_in_primary']
        backup_only = unique['only_in_backup']

        # Правило ["DENY", "TCP", "192.168.1.5", "10.0.0.5", 22] должно быть только в primary
        assert ("DENY", "TCP", "192.168.1.5", "10.0.0.5", 22) in primary_only
        assert ("ALLOW", "TCP", "192.168.1.3", "10.0.0.3", 443) in primary_only

        # Правило ["ALLOW", "TCP", "192.168.1.6", "10.0.0.6", 8080] должно быть только в backup
        assert ("ALLOW", "TCP", "192.168.1.6", "10.0.0.6", 8080) in backup_only

    def test_find_unique_rules_empty(self):
        """Проверка на пустых данных."""
        analyzer = FirewallAnalyzer()
        # Вручную устанавливаем пустые frozenset
        analyzer._primary_set = frozenset()
        analyzer._backup_set = frozenset()
        unique = analyzer.find_unique_rules()
        assert len(unique['only_in_primary']) == 0
        assert len(unique['only_in_backup']) == 0


# Тесты поиска конфликтов
class TestFindConflicts:
    """Тесты метода find_conflicts."""

    def test_find_conflicts(self, analyzer_with_data):
        """Позитивный тест: поиск конфликтов."""
        conflicts = analyzer_with_data.find_conflicts()

        # Должен быть найден 1 конфликт:
        assert len(conflicts) == 1

        conflict = conflicts[0]
        assert conflict['conditions'] == ("UDP", "192.168.1.2", "10.0.0.2", 53)
        assert conflict['primary_action'] == "DENY"
        assert conflict['backup_action'] == "ALLOW"

    def test_find_conflicts_none(self):
        """Проверка отсутствия конфликтов при идентичных конфигурациях."""
        analyzer = FirewallAnalyzer()
        # Создание идентичных конфигураций
        rules = [("ALLOW", "TCP", "192.168.1.1", "10.0.0.1", 80)]
        analyzer.primary_rules = rules
        analyzer.backup_rules = rules
        analyzer._primary_set = frozenset(rules)
        analyzer._backup_set = frozenset(rules)

        conflicts = analyzer.find_conflicts()
        assert len(conflicts) == 0


# Тесты проверки надмножества
class TestIsSuperset:
    """Тесты метода is_superset."""

    def test_is_superset(self, analyzer_with_data):
        """Позитивный тест: проверка надмножества."""
        result = analyzer_with_data.is_superset()

        assert 'primary_contains_backup' in result
        assert 'backup_contains_primary' in result
        assert 'are_equal' in result

        # Основная не содержит все правила резервной (есть уникальное в backup)
        assert result['primary_contains_backup'] is False
        # Резервная не содержит все правила основной (есть уникальные в primary)
        assert result['backup_contains_primary'] is False
        # Конфигурации не идентичны
        assert result['are_equal'] is False

    def test_is_superset_identical(self):
        """Проверка идентичных конфигураций."""
        analyzer = FirewallAnalyzer()
        rules = [
            ("ALLOW", "TCP", "192.168.1.1", "10.0.0.1", 80),
            ("DENY", "UDP", "192.168.1.2", "10.0.0.2", 53),
        ]
        analyzer.primary_rules = rules
        analyzer.backup_rules = rules
        analyzer._primary_set = frozenset(rules)
        analyzer._backup_set = frozenset(rules)

        result = analyzer.is_superset()
        assert result['primary_contains_backup'] is True
        assert result['backup_contains_primary'] is True
        assert result['are_equal'] is True

    def test_is_superset_contains_all(self):
        """Проверка, когда одна конфигурация - надмножество другой."""
        analyzer = FirewallAnalyzer()
        subset_rules = [("ALLOW", "TCP", "192.168.1.1", "10.0.0.1", 80)]
        superset_rules = [
            ("ALLOW", "TCP", "192.168.1.1", "10.0.0.1", 80),
            ("DENY", "UDP", "192.168.1.2", "10.0.0.2", 53),
        ]
        analyzer.primary_rules = superset_rules
        analyzer.backup_rules = subset_rules
        analyzer._primary_set = frozenset(superset_rules)
        analyzer._backup_set = frozenset(subset_rules)

        result = analyzer.is_superset()
        assert result['primary_contains_backup'] is True
        assert result['backup_contains_primary'] is False
        assert result['are_equal'] is False


# Тесты сериализации
class TestSerialization:
    """Тесты методов to_dict и from_dict."""

    def test_to_dict(self, analyzer_with_data):
        """Позитивный тест: сериализация в словарь."""
        state = analyzer_with_data.to_dict()

        assert 'primary_rules' in state
        assert 'backup_rules' in state
        assert isinstance(state['primary_rules'], list)
        assert isinstance(state['backup_rules'], list)
        # Правила должны быть списками (не кортежами) для JSON
        assert isinstance(state['primary_rules'][0], list)
        assert len(state['primary_rules']) == 5
        assert len(state['backup_rules']) == 4

    def test_from_dict_valid(self):
        """Позитивный тест: восстановление из корректного словаря."""
        analyzer = FirewallAnalyzer()
        data = {
            "primary_rules": [
                ["ALLOW", "TCP", "192.168.1.1", "10.0.0.1", 80]
            ],
            "backup_rules": [
                ["DENY", "UDP", "192.168.1.2", "10.0.0.2", 53]
            ]
        }
        analyzer.from_dict(data)

        assert len(analyzer.primary_rules) == 1
        assert len(analyzer.backup_rules) == 1
        assert analyzer.primary_rules[0] == ("ALLOW", "TCP", "192.168.1.1", "10.0.0.1", 80)

    def test_from_dict_missing_keys(self):
        """Негативный тест: отсутствуют ключи в словаре."""
        analyzer = FirewallAnalyzer()
        with pytest.raises(KeyError):
            analyzer.from_dict({"wrong_key": []})

    def test_from_dict_empty(self):
        """Негативный тест: пустые данные."""
        analyzer = FirewallAnalyzer()
        with pytest.raises(ValueError, match="не могут быть пустыми"):
            analyzer.from_dict({"primary_rules": [], "backup_rules": []})

    def test_save_and_load_state(self, analyzer_with_data):
        """Тест сохранения и загрузки состояния."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False, encoding='utf-8') as f:
            state_file = f.name

        try:
            # Сохранение состояния
            analyzer_with_data.save_state(state_file)
            assert os.path.exists(state_file)

            # Создание нового анализатора и загрузка состояния
            new_analyzer = FirewallAnalyzer()
            new_analyzer.load_state(state_file)

            # Проверка идентичности данных
            assert len(new_analyzer.primary_rules) == len(analyzer_with_data.primary_rules)
            assert len(new_analyzer.backup_rules) == len(analyzer_with_data.backup_rules)

        finally:
            if os.path.exists(state_file):
                os.unlink(state_file)

    def test_load_state_nonexistent(self):
        """Негативный тест: загрузка несуществующего файла состояния."""
        analyzer = FirewallAnalyzer()
        with pytest.raises(FileNotFoundError):
            analyzer.load_state("nonexistent_state.json")


# Тесты генерации отчёта
class TestGenerateReport:
    """Тесты метода generate_report."""

    def test_generate_report(self, analyzer_with_data):
        """Позитивный тест: генерация отчёта."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False, encoding='utf-8') as f:
            report_file = f.name

        try:
            analyzer_with_data.generate_report(report_file)
            assert os.path.exists(report_file)

            # Проверка содержимого отчёта
            with open(report_file, 'r', encoding='utf-8') as f:
                report = json.load(f)

            assert 'report_title' in report
            assert 'summary' in report
            assert 'unique_rules' in report
            assert 'conflicts' in report
            assert 'superset_analysis' in report

        finally:
            if os.path.exists(report_file):
                os.unlink(report_file)


# Тесты с использованием frozenset
class TestFrozensetUsage:
    """Тесты использования frozenset."""

    def test_frozenset_creation(self, analyzer_with_data):
        """Проверка, что используются frozenset."""
        assert isinstance(analyzer_with_data._primary_set, frozenset)
        assert isinstance(analyzer_with_data._backup_set, frozenset)

    def test_frozenset_immutable(self, analyzer_with_data):
        """Проверка неизменяемости frozenset."""
        with pytest.raises(AttributeError):
            analyzer_with_data._primary_set.add(("NEW", "TCP", "1.1.1.1", "2.2.2.2", 80))

    def test_frozenset_operations(self):
        """Проверка операций с frozenset."""
        set1 = frozenset([(1, 2), (3, 4)])
        set2 = frozenset([(3, 4), (5, 6)])

        # Объединение
        union = set1 | set2
        assert len(union) == 3

        # Пересечение
        intersection = set1 & set2
        assert len(intersection) == 1
        assert (3, 4) in intersection

        # Разность
        diff = set1 - set2
        assert (1, 2) in diff
        assert (3, 4) not in diff


if __name__ == "__main__":
    pytest.main([__file__, "-v"])