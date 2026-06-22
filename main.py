"""
Главный модуль приложения для аудита конфигураций файрвола.
"""
import json
import logging
from data_generator import generate_firewall_rules
from firewall_analyzer import FirewallAnalyzer


def setup_logging():
    """
    Настраивает логирование в файл app.log.

    Уровни логирования:
    INFO: основные события (загрузка, сохранение, результаты)
    DEBUG: детальная информация (обработка каждого правила)
    """
    logging.basicConfig(
        level=logging.DEBUG,  #  запись всех уровней
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
        handlers=[
            logging.FileHandler('app.log', encoding='utf-8'),
            logging.StreamHandler()
        ]
    )
    logging.info("Запуск приложения аудита конфигураций файрвола")


def main():

    # Настройка логирования
    setup_logging()
    logger = logging.getLogger(__name__)

    try:
        # Генерация данных
        logger.info("Генерация тестовых конфигураций")
        print("\nГенерация данных")
        generate_firewall_rules(num_rules=1000, output_file="firewall_configs.json")

        # Создание анализатора и загрузка данных
        logger.info("Загрузка конфигураций в анализатор")
        print("\nАнализ конфигураций")
        analyzer = FirewallAnalyzer()
        analyzer.load_from_file("firewall_configs.json")

        # Вывод статистики
        print(f"\nОсновная конфигурация: {len(analyzer.primary_rules)} правил")
        print(f"Резервная конфигурация: {len(analyzer.backup_rules)} правил")
        print(f"Уникальных в основной: {analyzer.primary_unique_count}")
        print(f"Уникальных в резервной: {analyzer.backup_unique_count}")

        # Поиск уникальных правил
        logger.info("Поиск уникальных правил")
        unique = analyzer.find_unique_rules()
        print(f"\nПравил только в основной: {len(unique['only_in_primary'])}")
        print(f"Правил только в резервной: {len(unique['only_in_backup'])}")

        # Поиск конфликтов
        logger.info("Поиск конфликтов")
        conflicts = analyzer.find_conflicts()
        print(f"\nНайдено конфликтов: {len(conflicts)}")
        if conflicts:
            print("Пример конфликта:")
            conf = conflicts[0]
            print(f"  Условия: {conf['conditions']}")
            print(f"  Основная: {conf['primary_action']}")
            print(f"  Резервная: {conf['backup_action']}")

        # Проверка надмножества
        logger.info("Проверка отношения надмножества")
        superset = analyzer.is_superset()
        print(f"\nОсновная содержит все правила резервной: {superset['primary_contains_backup']}")
        print(f"Резервная содержит все правила основной: {superset['backup_contains_primary']}")
        print(f"Конфигурации идентичны: {superset['are_equal']}")

        # Генерация отчёта
        logger.info("Генерация отчёта")
        print("\nГенерация отчёта")
        analyzer.generate_report("audit_report.json")

        # Сохранение состояния анализатора
        logger.info("Сохранение состояния")
        analyzer.save_state("analyzer_state.json")

        print("\nАнализ завершён успешно")
        logger.info("Приложение завершило работу успешно")

    except FileNotFoundError as e:
        logger.error(f"Файл не найден: {e}")
        print(f"Ошибка: Файл не найден - {e}")
    except json.JSONDecodeError as e:
        logger.error(f"Ошибка формата JSON: {e}")
        print(f"Ошибка: Некорректный формат JSON - {e}")
    except KeyError as e:
        logger.error(f"Отсутствует ключ: {e}")
        print(f"Ошибка: Отсутствует необходимый ключ - {e}")
    except ValueError as e:
        logger.error(f"Ошибка данных: {e}")
        print(f"Ошибка: Некорректные данные - {e}")
    except Exception as e:
        logger.error(f"Непредвиденная ошибка: {e}")
        print(f"Непредвиденная ошибка: {e}")
        raise


if __name__ == "__main__":
    main()