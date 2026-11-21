from __future__ import annotations

import sys
from typing import List, Optional

from scapy.all import sniff, TCP, Raw
from scapy.layers.http import HTTPRequest, HTTPResponse
from scapy.packet import Packet
from scapy.sessions import TCPSession


def _print_headers(fields: dict, exclude: tuple[str, ...]) -> None:
    """
    Печатает HTTP-заголовки, исключая служебные поля.

    :param fields: Словарь полей Scapy-слоя.
    :param exclude: Кортеж имён полей, которые нужно пропустить.
    :return: None
    """
    for key, val in fields.items():
        if key not in exclude:
            print(f"    {key}: {val}")


def _print_body(pkt: Packet, label: str, max_len: int = 500) -> None:
    """
    Печатает тело HTTP-сообщения (с попыткой декодировать как UTF-8).

    :param pkt: Пакет Scapy.
    :param label: Подпись для вывода ("[Тело]" или "[Тело HTML/JS]").
    :param max_len: Максимальная длина выводимого фрагмента.
    :return: None
    """
    if not pkt.haslayer(Raw):
        return

    raw_payload: bytes = pkt[Raw].load
    try:
        text: str = raw_payload.decode("utf-8", errors="replace")
    except Exception as e:
        print(f"    {label} (не удалось декодировать): {e}")
        return

    # Признаки XSS/HTML в ответе
    suspicious_tags: tuple[str, ...] = ("<script", "alert", "onerror", "onload", "<img", "href=")
    if any(tag in text.lower() for tag in suspicious_tags):
        print(f"    {label} (возможная XSS-нагрузка):")
        for line in text.split("\n"):
            if any(tag in line.lower() for tag in suspicious_tags):
                print(f"      >>> {line.strip()[:200]}")
    else:
        print(f"    {label} (фрагмент): {text[:max_len]}...")


def analyze_pcap(filename: str) -> None:
    """
    Анализирует .pcap-файл и выводит HTTP-запросы и ответы.

    :param filename: Путь к .pcap-файлу.
    :return: None
    """
    print(f"[*] Анализ файла: {filename}\n")

    # Ключевой момент: session=TCPSession для сборки TCP-потоков.
    # Это позволяет Scapy склеить TCP-сегменты и автоматически распаковать gzip.
    packets: List[Packet] = sniff(offline=filename, session=TCPSession)

    print(f"[*] Всего пакетов (после сборки сессий): {len(packets)}\n")

    for i, pkt in enumerate(packets):
        # --- HTTP-запрос ---
        if pkt.haslayer(HTTPRequest):
            req = pkt[HTTPRequest]
            method: str = req.Method.decode() if req.Method else "N/A"
            host: str = req.Host.decode() if req.Host else "N/A"
            path: str = req.Path.decode() if req.Path else "N/A"

            print(f"--- Пакет #{i} ---")
            print(f"[HTTP ЗАПРОС] {method} http://{host}{path}")

            if req.fields:
                _print_headers(req.fields, exclude=("Method", "Path", "Http_Version"))

            _print_body(pkt, label="[Тело]")
            print()

        # --- HTTP-ответ ---
        elif pkt.haslayer(HTTPResponse):
            resp = pkt[HTTPResponse]
            status_code: str = resp.Status_Code.decode() if resp.Status_Code else "N/A"
            reason: str = resp.Reason_Phrase.decode() if resp.Reason_Phrase else "N/A"

            print(f"--- Пакет #{i} ---")
            print(f"[HTTP ОТВЕТ] {status_code} {reason}")

            if resp.fields:
                _print_headers(resp.fields, exclude=("Status_Code", "Reason_Phrase"))

            _print_body(pkt, label="[Тело HTML/JS]")
            print()


def main() -> None:
    """Точка входа: проверяет аргументы и запускает анализ."""
    if len(sys.argv) != 2:
        print("Использование: python3 analyze_pcap.py <файл.pcap>")
        sys.exit(1)

    analyze_pcap(sys.argv[1])


if __name__ == "__main__":
    main()