import pandas as pd
import numpy as np
import random
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix
from catboost import CatBoostClassifier
from lightgbm import LGBMClassifier

# 1. Загрузка и предобработка данных CICIDS2017
df = pd.read_csv("Wednesday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv")

# Очистка пустых строк и коррекция бесконечных значений
df = df.drop(df[pd.isnull(df['Flow ID'])].index)
df.replace('Infinity', -1, inplace=True)
df[["Flow Bytes/s", "Flow Packets/s"]] = df[["Flow Bytes/s", "Flow Packets/s"]].astype(float)

# 2. Балансировка классов (Случайное сэмплирование для устранения дисбаланса)
benign_total = len(df[df['Label'] == "BENIGN"])
attack_total = len(df[df['Label'] != "BENIGN"])
enlargement = 1.1

benign_included_max = attack_total / 30 * 70
benign_inc_probability = (benign_included_max / benign_total) * enlargement

indexes = []
benign_included_count = 0

for index, row in df.iterrows():
    if row['Label'] != "BENIGN":
        indexes.append(index)
    else:
        if random.random() > benign_inc_probability: 
            continue
        if benign_included_count > benign_included_max: 
            continue
        benign_included_count += 1
        indexes.append(index)

df_balanced = df.loc[indexes]
print("Распределение классов после балансировки:\n", df_balanced['Label'].value_counts())

# 3. Отбор 6 ключевых признаков, определенных в ВКР
features_list = ['Flow Duration', 'Total Fwd Packets', 'Total Length of Fwd Packets', 'SYN Flag Count', 'ACK Flag Count', 'Flow Bytes/s']
X = df_balanced[features_list].values
y = (df_balanced['Label'] != "BENIGN").astype(int).values # Бинарная классификация

X_train, X_test, y_train, y_test = train_test_split(X, y, test_test_split=0.2, random_state=42)

# 4. Обучение модели CatBoost
print("Обучение CatBoost...")
cb = CatBoostClassifier(
    iterations=500,
    learning_rate=0.1,
    depth=4,
    l2_leaf_reg=7,
    loss_function='Logloss',
    verbose=False
)
cb.fit(X_train, y_train)

# 5. Обучение модели LightGBM
print("Обучение LightGBM...")
lgb = LGBMClassifier(
    n_estimators=500,
    learning_rate=0.1,
    max_depth=4,
    random_state=42,
    verbose=-1
)
lgb.fit(X_train, y_train)

# Метрики
y_pred_cb = cb.predict(X_test)
print(f"CatBoost Accuracy: {accuracy_score(y_test, y_pred_cb):.4f} | F1: {f1_score(y_test, y_pred_cb):.4f}")

# Сохранение моделей для использования в сниффере
cb.save_model("catboost_ids.cbm")
lgb.save_model("lightgbm_ids.txt")
