"""Shared Flask extensions.

They are created here (without being bound to an app) so every module can
import the same objects and the app factory can initialise them once.
"""

from flask_login import LoginManager
from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()
login_manager = LoginManager()
