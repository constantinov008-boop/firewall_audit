"""Модуль для генерации тестовых конфигураций правил файрвола. Создаёт JSON-файлы с правилами файрвола для основного
и резервного устройств, используя библиотеку Faker.
"""

import json
import random
from faker import Faker


def generate_firewall_rules(
    num_rules: int = 1000,
    output_file: str = "firewall_configs.json",
    seed: int = 42
) -> None:
    """
    Генерирует две конфигурации правил файрвола и сохраняет в JSON.
    """
    fake = Faker()
    Faker.seed(seed)
    random.seed(seed)

    actions = ["ALLOW", "DENY"]
    protocols = ["TCP", "UDP", "ICMP", "HTTP", "HTTPS", "SSH", "FTP", "DNS"]

    def generate_rule(action=None):
        """
        Создаёт одно правило файрвола.
        """
        if action is None:
            action = random.choice(actions)
        protocol = random.choice(protocols)
        src_ip = fake.ipv4()
        dst_ip = fake.ipv4()
        dst_port = 0 if protocol == "ICMP" else random.randint(1, 65535)

        return [action, protocol, src_ip, dst_ip, dst_port]

    primary_config = [generate_rule() for _ in range(num_rules)]

    num_common = int(num_rules * 0.7)
    backup_config = primary_config[:num_common].copy()

    for _ in range(num_rules - num_common):
        backup_config.append(generate_rule())

    num_conflicts = min(15, len(primary_config))
    conflict_count = 0

    for i in range(num_conflicts):
        if i < len(primary_config):
            original_rule = primary_config[i].copy()
            conflicting_action = "DENY" if original_rule[0] == "ALLOW" else "ALLOW"
            conflicting_rule = [conflicting_action] + original_rule[1:]
            backup_config.append(conflicting_rule)
            conflict_count += 1

            if i < num_conflicts // 3:
                if num_common + i < len(backup_config):
                    another_rule = backup_config[num_common + i].copy()
                    another_conflicting_action = "DENY" if another_rule[0] == "ALLOW" else "ALLOW"
                    another_conflicting = [another_conflicting_action] + another_rule[1:]
                    primary_config.append(another_conflicting)
                    conflict_count += 1

    random.shuffle(primary_config)
    random.shuffle(backup_config)

    configs = {
        "primary_config": primary_config,
        "backup_config": backup_config,
        "metadata": {
            "description": "Конфигурации правил файрвола",
            "primary_device": "FW-MAIN-01",
            "backup_device": "FW-BACKUP-02",
            "total_rules_primary": len(primary_config),
            "total_rules_backup": len(backup_config),
            "expected_conflicts": conflict_count
        }
    }

    with open(output_file, 'w', encoding='utf-8') as f:
        json.dump(configs, f, indent=2, ensure_ascii=False)

    print(f"Сгенерированы конфигурации:")
    print(f"  Основная: {len(primary_config)} правил")
    print(f"  Резервная: {len(backup_config)} правил")
    print(f"  Создано конфликтов: {conflict_count}")
    print(f"  Сохранено в файл: {output_file}")


if __name__ == "__main__":
    generate_firewall_rules(num_rules=1000)