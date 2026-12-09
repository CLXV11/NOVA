# NOVA

**Facebook Engagement Analyzer — Professional Edition**

The current source identifies this project as version **3.0.0 (Complete Rewrite)** and describes a hybrid analysis approach using Graph API data, machine-learning-based fake-account detection, and a limited scraping fallback.

## Version

- Source version: 3.0.0
- Source file: `nova.py`
- Project type: Python command-line application

This is the version stated by the current source code. No package manifest or published GitHub Release was found during this repository review.

## Dependencies

The source imports `requests`, `colorama`, and `tqdm`. NumPy, scikit-learn, and NLTK are optional imports with fallback behavior in the code.

Install the directly imported packages:

```bash
python -m pip install requests colorama tqdm
```

Run:

```bash
python nova.py --help
```

Check the command-line help before running any analysis. Use only data and accounts you are authorized to access.

## License

See [LICENSE](LICENSE) for the project license.
