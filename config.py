import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATABASE = os.path.join(BASE_DIR, 'database', 'forensics.db')
MODEL_PATH = os.path.join(BASE_DIR, 'models', 'email_classifier.pkl')
VECTORIZER_PATH = os.path.join(BASE_DIR, 'models', 'tfidf_vectorizer.pkl')
UPLOAD_FOLDER = os.path.join(BASE_DIR, 'static', 'uploads')
REPORTS_FOLDER = os.path.join(BASE_DIR, 'static', 'reports')
SECRET_KEY = os.environ.get('SECRET_KEY', 'forensics_demo_key_2024')

