"""HTTP 基础认证弱口令靶场。

admin/admin 可进，admin/wrong 返回 401。用来验证：
- nuclei 的 default-login 模板能否命中
- 凭据复用检测的逻辑
"""
from flask import Flask, Response, request

app = Flask(__name__)

USERS = {"admin": "admin", "operator": "operator"}


@app.route("/")
def index():
    auth = request.authorization
    if not auth or USERS.get(auth.username) != auth.password:
        return Response(
            "需要认证", 401,
            {"WWW-Authenticate": 'Basic realm="RedScope Lab Admin"'},
        )
    return f"<h1>后台管理</h1><p>欢迎 {auth.username}，这是故意弱的靶场。</p>"


@app.route("/admin")
def admin():
    auth = request.authorization
    if not auth or USERS.get(auth.username) != auth.password:
        return Response(
            "需要认证", 401,
            {"WWW-Authenticate": 'Basic realm="RedScope Lab Admin"'},
        )
    return "<h1>管理员面板</h1><pre>users:\nadmin\noperator</pre>"


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8090)