import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score


class NetworkIntrusionDetection:

    def __init__(self):

        self.model = RandomForestClassifier(
            n_estimators=100,
            random_state=42
        )

        self.dataset_loaded = False
        self.model_trained = False

    def load_dataset(self):

        self.data = pd.read_csv("network_data.csv")

        self.data["Attack"] = self.data["Attack"].map(
            {
                "Normal": 0,
                "Attack": 1
            }
        )

        self.dataset_loaded = True

        print("\nDataset Loaded Successfully\n")
        print(self.data)

    def train_model(self):

        if not self.dataset_loaded:
            print("\nPlease Load Dataset First.")
            return

        X = self.data[
            [
                "Duration",
                "Protocol",
                "Packets",
                "Bytes",
                "Connections"
            ]
        ]

        y = self.data["Attack"]

        X_train, X_test, y_train, y_test = train_test_split(
            X,
            y,
            test_size=0.20,
            random_state=42
        )

        self.model.fit(X_train, y_train)

        prediction = self.model.predict(X_test)

        accuracy = accuracy_score(y_test, prediction)

        self.model_trained = True

        print("\nModel Trained Successfully")
        print(f"Accuracy : {accuracy * 100:.2f}%")

    def predict_attack(self):

        if not self.model_trained:
            print("\nPlease Train the Model First.")
            return

        print("\nEnter Network Details\n")

        duration = int(input("Duration : "))
        protocol = int(input("Protocol (1=TCP, 2=UDP, 3=ICMP) : "))
        packets = int(input("Packets : "))
        bytes_data = int(input("Bytes : "))
        connections = int(input("Connections : "))

        network = [[
            duration,
            protocol,
            packets,
            bytes_data,
            connections
        ]]

        result = self.model.predict(network)

        if result[0] == 1:

            print("\nPrediction : NETWORK ATTACK DETECTED")

        else:

            print("\nPrediction : NORMAL NETWORK TRAFFIC")


system = NetworkIntrusionDetection()

while True:

    print("\n")
    print("=" * 60)
    print("      NETWORK INTRUSION DETECTION SYSTEM")
    print("=" * 60)

    print("1. Load Dataset")
    print("2. Train Model")
    print("3. Predict Network Traffic")
    print("4. Exit")

    choice = input("\nEnter Choice : ")

    if choice == "1":

        system.load_dataset()

    elif choice == "2":

        system.train_model()

    elif choice == "3":

        system.predict_attack()

    elif choice == "4":

        print("\nThank You")
        break

    else:

        print("\nInvalid Choice")