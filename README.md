<p align="center">
  <img src="https://img.shields.io/badge/AES--256--GCM-Encryption-00d4ff?style=for-the-badge&logo=gnuprivacyguard&logoColor=white" alt="AES-256-GCM"/>
  <img src="https://img.shields.io/badge/PBKDF2-Key%20Derivation-a855f7?style=for-the-badge&logo=keycdn&logoColor=white" alt="PBKDF2"/>
  <img src="https://img.shields.io/badge/Flask-Backend-00ff9d?style=for-the-badge&logo=flask&logoColor=black" alt="Flask"/>
  <img src="https://img.shields.io/badge/Python-3.10+-ffd444?style=for-the-badge&logo=python&logoColor=black" alt="Python"/>
</p>

```
 ██████╗██████╗ ██╗   ██╗██████╗ ████████╗ ██████╗ ██╗   ██╗ █████╗ ██╗   ██╗██╗  ████████╗
██╔════╝██╔══██╗╚██╗ ██╔╝██╔══██╗╚══██╔══╝██╔═══██╗██║   ██║██╔══██╗██║   ██║██║  ╚══██╔══╝
██║     ██████╔╝ ╚████╔╝ ██████╔╝   ██║   ██║   ██║██║   ██║███████║██║   ██║██║     ██║
██║     ██╔══██╗  ╚██╔╝  ██╔═══╝    ██║   ██║   ██║╚██╗ ██╔╝██╔══██║██║   ██║██║     ██║
╚██████╗██║  ██║   ██║   ██║        ██║   ╚██████╔╝ ╚████╔╝ ██║  ██║╚██████╔╝███████╗██║
 ╚═════╝╚═╝  ╚═╝   ╚═╝   ╚═╝        ╚═╝    ╚═════╝   ╚═══╝  ╚═╝  ╚═╝ ╚═════╝ ╚══════╝╚═╝
                        🔒 AES-256-GCM Encryption Suite
```

<p align="center">
  A web-based encryption suite powered by <strong>AES-256-GCM</strong> with <strong>PBKDF2-HMAC-SHA256</strong> key derivation.<br/>
  Encrypt text, files, and archives through a sleek dark-themed UI — all from your browser.
</p>

---

## ✨ Features

| Feature | Description |
|---------|-------------|
| **Text Cipher** | Encrypt & decrypt text with selectable security profiles |
| **File Vault** | Encrypt/decrypt files with drag-and-drop upload |
| **Archive Vault** | Bundle multiple files into a single encrypted archive |
| **Clipboard Manager** | Quick encrypt/decrypt directly from clipboard |
| **Audit Trail** | Full operation log with timestamps, status & IP tracking (export as JSON/CSV) |
| **Backup Manager** | Create and restore encrypted file backups |
| **File Compare** | Side-by-side file comparison |
| **Security Profiles** | 4 levels — Light (100k), Standard (300k), High (480k), Paranoid (600k) iterations |

---

## 🛠️ Installation

### Prerequisites

- **Python 3.10** or higher — [Download Python](https://www.python.org/downloads/)
- **pip** (comes with Python)
- **Git** (optional, for cloning)

### Step 1 — Clone the Repository

```bash
git clone https://github.com/YOUR_USERNAME/cryptovault.git
cd cryptovault
```

Or download and extract the ZIP from GitHub.

### Step 2 — Create a Virtual Environment (recommended)

**Windows:**
```powershell
python -m venv venv
venv\Scripts\activate
```

**macOS / Linux:**
```bash
python3 -m venv venv
source venv/bin/activate
```

### Step 3 — Install Dependencies

```bash
pip install -r requirements.txt
```

This installs:
| Package | Purpose |
|---------|---------|
| `flask` | Web framework |
| `flask-cors` | Cross-origin request support |
| `cryptography` | AES-256-GCM & PBKDF2 engine |
| `pyperclip` | Clipboard integration |
| `Werkzeug` | Secure file handling |

### Step 4 — Run the Server

```bash
python app.py
```

You should see:
```
  ============================================
   CryptoVault  v1.0  -- AES-256-GCM Suite
   PBKDF2-HMAC-SHA256 | Flask backend
  ============================================

  Server : http://127.0.0.1:5000
  Open the URL above in your browser.
```

### Step 5 — Open in Browser

Navigate to **http://127.0.0.1:5000** and start encrypting!

---

## 📁 Project Structure

```
cryptovault/
├── app.py                  # Flask application & API routes
├── requirements.txt        # Python dependencies
├── crypto/
│   ├── engine.py           # AES-256-GCM encryption engine
│   ├── file_handler.py     # File encrypt/decrypt operations
│   └── archive_manager.py  # Multi-file archive encryption
├── utils/
│   ├── audit_logger.py     # JSON-lines audit logging
│   ├── backup_manager.py   # Backup create/restore
│   ├── clipboard_manager.py# Clipboard encrypt/decrypt
│   └── file_comparator.py  # File comparison utility
├── templates/
│   └── index.html          # Single-page UI
└── static/                 # CSS & JS assets
```

---

## 🔐 Security Profiles

| Profile | PBKDF2 Iterations | Use Case |
|---------|-------------------|----------|
| ⚡ Light | 100,000 | Quick operations, low-sensitivity data |
| 🛡️ Standard | 300,000 | Everyday encryption (recommended) |
| 🔒 High | 480,000 | Sensitive documents & credentials |
| 🔴 Paranoid | 600,000 | Maximum security, slower performance |

---

## 📜 License

This project is open source and available under the [MIT License](LICENSE).
