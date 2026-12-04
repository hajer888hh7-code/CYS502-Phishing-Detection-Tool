# CYS502-Phishing-Detection-Tool

# Phishing Detection Tool

A Python-based phishing URL detection tool developed for the CYS502 Network Security course at Imam Abdulrahman Bin Faisal University.

The tool uses 10 heuristic detection rules to classify URLs as potentially phishing or likely legitimate.

## Project Files

- `main.py` — Phishing detection tool.
- `testing.py` — Automated testing script.
- `Phishing_Test_Dataset_100.csv` — Development dataset.
- `Independent_Test_Dataset_100.csv` — Independent test dataset.
- `Development_Testing_Results.csv` — Development evaluation results.
- `Independent_Testing_Results.csv` — Independent evaluation results.

## Results

- Functional Testing: 16/16 passed.
- Development Dataset Accuracy: 82%.
- Independent Dataset Accuracy: 72%.

## Original Dataset

The original PhiUSIIL Phishing URL Dataset is not included due to its large file size. It is available at:

[UCI Machine Learning Repository](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset)

## How to Run

- Run `main.py` for URL detection.
- Run `testing.py` for automated evaluation after selecting the desired dataset in the script.

## Disclaimer

This project is intended for educational purposes. Potentially malicious URLs should not be opened directly.
