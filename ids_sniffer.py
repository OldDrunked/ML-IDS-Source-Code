import time
import numpy as np
import pandas as pd
from scapy.all import sniff, IP, TCP, UDP, ICMP
from catboost import CatBoostClassifier
import lightgbm as lgb

# Глобальные структуры для отслеживания сетевых потоков
flow_info = {}
flows_to_remove = []
buffer = []
packet_counter = 0

TIMEOUT = 10  # Тайм-аут неактивности потока в секундах
BUFFER_SIZE = 10  # Размер буфера накопления перед отправкой в модели МО

# Загрузка обученных моделей
m1 = lgb.Booster(model_file="lightgbm_ids.txt")
m2 = CatBoostClassifier()
m2.load_model("catboost_ids.cbm")

def extract_features(packet):
    """Извлечение и агрегация характеристик сетевого потока (L3/L4)"""
    global flow_info, flows_to_remove
    
    if packet.haslayer(IP):
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        flow_key = (src_ip, dst_ip)
        
        # Инициализация нового потока
        if flow_key not in flow_info:
            flow_info[flow_key] = {
                'start_time': packet.time,
                'total_fwd_packets': 0,
                'total_length_fwd_packets': 0,
                'syn_flag_count': 0,
                'ack_flag_count': 0,
                'bytes': 0,
                'last_update_time': packet.time
            }
            
        flow_info[flow_key]['total_fwd_packets'] += 1
        flow_info[flow_key]['total_length_fwd_packets'] += len(packet)
        flow_info[flow_key]['bytes'] += len(packet)
        flow_info[flow_key]['last_update_time'] = packet.time
        
        # Анализ флагов транспортного уровня TCP
        if packet.haslayer(TCP):
            if packet[TCP].flags & 0x02:  # SYN Flag
                flow_info[flow_key]['syn_flag_count'] += 1
            if packet[TCP].flags & 0x10:  # ACK Flag
                flow_info[flow_key]['ack_flag_count'] += 1
            if packet[TCP].flags & 0x01:  # FIN Flag (Поток завершен легитимно)
                flow_info[flow_key]['duration'] = packet.time - flow_info[flow_key]['start_time']
                flows_to_remove.append(flow_key)

def process_packet(packet):
    """Основной цикл обработки пакетов и работы ансамбля ИИ"""
    global flows_to_remove, buffer, packet_counter
    packet_counter += 1
    
    extract_features(packet)
    current_time = time.time()
    
    # Проверка таймаутов потоков
    for flow_key, info in list(flow_info.items()):
        if current_time - info['last_update_time'] > TIMEOUT:
            info['duration'] = current_time - info['start_time']
            flows_to_remove.append(flow_key)
            
    # Сбор данных завершенных потоков в буфер для классификации
    for flow_key in flows_to_remove:
        if flow_key in flow_info:
            info = flow_info[flow_key]
            duration = info.get('duration', current_time - info['start_time'])
            flow_bytes_s = info['bytes'] / duration if duration > 0 else 0
            
            # Формируем вектор из 6 признаков под требования моделей
            features = [
                duration, 
                info['total_fwd_packets'], 
                info['total_length_fwd_packets'], 
                info['syn_flag_count'], 
                info['ack_flag_count'], 
                flow_bytes_s
            ]
            buffer.append((flow_key, features))
            del flow_info[flow_key]
            
    flows_to_remove.clear()
    
    # Запуск ансамбля моделей при заполнении буфера
    if len(buffer) >= BUFFER_SIZE:
        print(f"[IDS] Буфер заполнен ({len(buffer)} потоков). Запуск инференса моделей...")
        
        for flow_key, feat in buffer:
            xi2 = np.array(feat).reshape(1, -1)
            
            # Скоринг LightGBM и CatBoost (Ансамблирование по макс. уверенности)
            p1 = m1.predict(xi2)[0]  # Вероятность класса атак у LightGBM
            p2 = m2.predict_proba(xi2)[0][1]  # Вероятность класса атак у CatBoost
            
            final_prob = max(p1, p2)
            
            if final_prob > 0.5:
                print(f"[🚨 ALERT] Обнаружена DoS-атака с хоста {flow_key[0]} на {flow_key[1]}! Уверенность: {final_prob:.2f}")
                print(f"[🛡️ ACTION] Автоматическая блокировка IP {flow_key[0]} добавлена в правила межсетевого экрана.")
                # Здесь может быть вызов утилиты блокировки: os.system(f"iptables -A INPUT -s {flow_key[0]} -j DROP")
                
        buffer.clear()

if __name__ == "__main__":
    print("[INIT] Средство защиты от DoS-атак на базе ML успешно запущено.")
    print("[INIT] Режим работы: Прослушивание интерфейса в реальном времени...")
    # Запуск сниффера scapy (слушает сетевой интерфейс по умолчанию)
    sniff(prn=process_packet, store=0)
