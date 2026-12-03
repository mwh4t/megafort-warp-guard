# megafort warp guard

проверяет выход через Cloudflare WARP и доступ к Google на Linux

после двух сбоев при рабочем прямом соединении скрипт ищет другой адрес и сохраняет его после проверки, а если подходящего нет - возвращает прежний

нужны Python 3.10+, curl с поддержкой `if!DEVICE`, инструменты WireGuard и уже настроенный туннель с одним пиром

## установка

для интерфейса `warp` с конфигом `/etc/wireguard/warp.conf`

```sh
sudo install -m 0755 megafort-warp-guard.py /usr/local/sbin/megafort-warp-guard
sudo install -m 0644 megafort-warp-guard.service megafort-warp-guard.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl start megafort-warp-guard.service
sudo systemctl enable --now megafort-warp-guard.timer
```

таймер запускает проверку примерно раз в две минуты
для другого интерфейса укажите `--interface` и обновите привязку в unit-файле

## gemini через ipv6

пример для рабочего туннеля `warp-ai` и маркера региона `FIN`

```sh
sudo install -m 0644 megafort-warp-geo@.service megafort-warp-geo@.timer /etc/systemd/system/
echo REGION=FIN | sudo tee /etc/default/megafort-warp-geo-warp-ai
sudo systemctl daemon-reload
sudo systemctl start megafort-warp-geo@warp-ai.service
sudo systemctl enable --now megafort-warp-geo@warp-ai.timer
```

проверка сверяет маркер на публичной странице Gemini
для одного интерфейса достаточно одного таймера

## проверка

```sh
sudo /usr/local/sbin/megafort-warp-guard --interface warp --status
sudo journalctl -u megafort-warp-guard.service -n 30
python3 -m unittest -v
```

остановить автопоиск можно через `sudo systemctl disable --now megafort-warp-guard.timer`

## участники

- [mwh4t](https://github.com/mwh4t) - проект Megafort VPN и эксплуатация
- [OpenAI Codex](https://openai.com/codex/) - скрипт, тесты и документация
