from flask import Blueprint, jsonify, request, current_app
from flask_jwt_extended import create_access_token, jwt_required, get_jwt_identity
from werkzeug.security import generate_password_hash, check_password_hash
from database import create_user, get_user_by_email, get_user_by_id, init_db

# Compatibility with the import used in older versions of app.py.
def create_auth_table():
    init_db()


auth_bp = Blueprint("auth", __name__, url_prefix="/api/auth")


@auth_bp.post("/register")
def api_register():
    data = request.get_json(silent=True) or {}
    name = str(data.get("name", "")).strip()
    email = str(data.get("email", "")).strip().lower()
    password = data.get("password", "")
    if not name or not email or not password:
        return jsonify(message="Name, email and password are required."), 400
    if len(password) < 8:
        return jsonify(message="Password must contain at least 8 characters."), 400
    try:
        create_user(name, email, generate_password_hash(password))
    except Exception as exc:
        if "UNIQUE" in str(exc).upper():
            return jsonify(message="An account with this email already exists."), 409
        current_app.logger.exception("Registration failed")
        return jsonify(message="Registration failed."), 500
    return jsonify(message="Registration successful."), 201


@auth_bp.post("/login")
def api_login():
    data = request.get_json(silent=True) or {}
    email = str(data.get("email", "")).strip().lower()
    password = data.get("password", "")
    user = get_user_by_email(email) if email else None
    if not user or not check_password_hash(user["password_hash"], password):
        return jsonify(message="Invalid email or password."), 401
    token = create_access_token(identity=str(user["id"]))
    return jsonify(
        message="Login successful.",
        access_token=token,
        user={"id": user["id"], "name": user["name"], "email": user["email"]}
    ), 200


@auth_bp.get("/me")
@jwt_required()
def api_me():
    user = get_user_by_id(get_jwt_identity())
    if not user:
        return jsonify(message="User not found."), 404
    return jsonify(user), 200
