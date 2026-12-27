import sys
from PyQt5.QtWidgets import QApplication, QLabel

print("1. Starting application...")
app = QApplication(sys.argv)

print("2. Creating window...")
label = QLabel("The GUI is working perfectly!")
label.resize(400, 200)
label.show()

print("3. Executing window loop...")
sys.exit(app.exec_())
