#!/usr/bin/env python3
import os
import sys

# Add app directory to path
sys.path.append(os.path.join(os.getcwd(), 'app'))

from RiskInDroid import RiskInDroid
from model import db
from flask import Flask

app = Flask(__name__)
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///" + os.path.join(os.getcwd(), 'app', 'database', 'permission_db.db')
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
db.init_app(app)

with app.app_context():
    rid = RiskInDroid()
    print("Starting training...")
    rid.train_classifiers()
    print("Training finished.")
