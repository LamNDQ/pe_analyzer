# PE Analyzer - Phân Tích PE Header

## 📖 Giới thiệu

Ứng dụng GUI phân tích cấu trúc PE (Portable Executable) file trên Windows. Đồ án môn học Hệ điều hành / Lập trình hệ thống.

## ✨ Tính năng

- ✅ Đọc và phân tích DOS Header
- ✅ Phân tích NT Headers (COFF + Optional Header)
- ✅ Hiển thị Section Table với thông tin chi tiết
- ✅ Parse Import Table (DLL và functions)
- ✅ Parse Export Table
- ✅ Hex Viewer
- ✅ Export báo cáo (JSON)
- ✅ Giao diện dark theme hiện đại

## 🔧 Yêu cầu hệ thống

- Python 3.8+
- Windows/Linux/MacOS
- 4GB RAM (khuyến nghị)

## 📦 Cài đặt

```bash
# Clone repository
git clone https://github.com/yourusername/PE_Analyzer.git
cd pe_analyzer

# Tạo virtual environment
python -m venv venv
source venv/bin/activate  # Linux/Mac
venv\Scripts\activate     # Windows

# Cài đặt dependencies
pip install -r requirements.txt
```

## 🚀 Sử dụng

```bash
# Chạy ứng dụng
python src/main.py

# Hoặc
python -m src.main
```

## 📁 Cấu trúc project

```
PE_Analyzer/
├── src/              # Source code
│   ├── core/         # PE parsing logic
│   ├── gui/          # PyQt5 interface
│   └── utils/        # Utilities
├── tests/            # Unit tests
├── docs/             # Documentation
└── output/           # Export files
```

## 🧪 Testing

```bash
# Chạy unit tests
python -m pytest tests/

# Hoặc
python scripts/run_tests.py
```

## 📚 Tài liệu

- [Báo cáo đồ án](docs/report.pdf)
- [Hướng dẫn sử dụng](docs/user_guide.pdf)
- [API Documentation](docs/developer_guide.md)

## 🤝 Đóng góp

Mọi đóng góp đều được chào đón! Vui lòng tạo Pull Request.

## 📄 License

MIT License - xem file [LICENSE](LICENSE)

## 👨‍💻 Tác giả

**[Tên của bạn]**
- MSSV: [Mã số sinh viên]
- Email: [your.email@example.com]
- GitHub: [@yourusername](https://github.com/yourusername)

## 🙏 Tham khảo

- Microsoft PE/COFF Specification
- pefile library documentation
- PyQt5 documentation