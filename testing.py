
import csv
from pathlib import Path
from main import analyze_url

BASE_DIR = Path(__file__).resolve().parent
INPUT_FILE = BASE_DIR / "Independent_Test_Dataset_100.csv"
OUTPUT_FILE = BASE_DIR / "Independent_Testing_Results.csv"

TP = 0
TN = 0
FP = 0
FN = 0
errors = 0

results = []

print("=" * 60)
print("PHISHING URL DETECTION - DATASET TESTING")
print("=" * 60)

with open(INPUT_FILE, "r", encoding="utf-8-sig") as file:
    reader = csv.DictReader(file)

    for row in reader:
        url_id = row["ID"]
        url = row["URL"]
        actual = row["Actual Label"].strip().lower()

        if actual not in {"phishing", "legitimate"}:
            raise ValueError(f"Invalid dataset label: {actual}")

        try:
            # Use Student 1's original detection function
            result = analyze_url(url)

            score = result["score"]
            indicators = "; ".join(result["reasons"])

            # Convert heuristic output into evaluation labels
            if result["label"] == "Potentially Phishing":
                predicted = "phishing"
            else:
                predicted = "legitimate"

            # Confusion matrix classification
            if actual == "phishing" and predicted == "phishing":
                TP += 1
                outcome = "TP"

            elif actual == "legitimate" and predicted == "legitimate":
                TN += 1
                outcome = "TN"

            elif actual == "legitimate" and predicted == "phishing":
                FP += 1
                outcome = "FP"

            else:
                FN += 1
                outcome = "FN"

        except ValueError as exc:
            errors += 1
            predicted = "error"
            score = ""
            indicators = str(exc)
            outcome = "Error"

        results.append({
            "ID": url_id,
            "URL": url,
            "Actual Label": actual.capitalize(),
            "Predicted Label": predicted.capitalize(),
            "Suspicion Score": score,
            "Detected Indicators": indicators,
            "Outcome": outcome
        })

        print(
            f"ID: {url_id} | "
            f"Actual: {actual.capitalize()} | "
            f"Predicted: {predicted.capitalize()} | "
            f"Score: {score} | "
            f"Result: {outcome}"
        )

# Calculate evaluation metrics
total = TP + TN + FP + FN

accuracy = (TP + TN) / total if total else 0
precision = TP / (TP + FP) if TP + FP else 0
recall = TP / (TP + FN) if TP + FN else 0

f1 = (
    2 * precision * recall / (precision + recall)
    if precision + recall else 0
)

# Display testing summary
print("\n" + "=" * 60)
print("TESTING SUMMARY")
print("=" * 60)

print(f"Total Dataset URLs : {len(results)}")
print(f"Evaluated URLs     : {total}")
print(f"Input Errors       : {errors}")
print(f"Correct Predictions: {TP + TN}")
print(f"Wrong Predictions  : {FP + FN}")

# Display confusion matrix
print("\nCONFUSION MATRIX")
print("-" * 60)
print(f"True Positives  (TP): {TP}")
print(f"True Negatives  (TN): {TN}")
print(f"False Positives (FP): {FP}")
print(f"False Negatives (FN): {FN}")

# Display evaluation metrics
print("\nEVALUATION METRICS")
print("-" * 60)
print(f"Accuracy : {accuracy * 100:.2f}%")
print(f"Precision: {precision * 100:.2f}%")
print(f"Recall   : {recall * 100:.2f}%")
print(f"F1-Score : {f1 * 100:.2f}%")

# Save detailed testing results
with open(OUTPUT_FILE, "w", newline="", encoding="utf-8-sig") as file:
    fieldnames = [
        "ID",
        "URL",
        "Actual Label",
        "Predicted Label",
        "Suspicion Score",
        "Detected Indicators",
        "Outcome"
    ]

    writer = csv.DictWriter(file, fieldnames=fieldnames)
    writer.writeheader()
    writer.writerows(results)

print("\n" + "=" * 60)
print("Testing completed successfully.")
print(f"Results saved to: {OUTPUT_FILE.name}")
print("=" * 60)
