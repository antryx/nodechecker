"""脱敏与任务输入校验（从 arena_loop.py 拆出，行为不变）。

只含纯函数与常量：不调用 gh/git/subprocess。arena_loop.py 会重新导出需要的名字。
"""

import re
import shlex
from urllib.parse import parse_qsl, unquote, urlsplit


ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")


SECRET_URL_KEYS = {
    "token", "accesstoken", "authtoken", "refreshtoken", "apikey", "key", "secret", "clientsecret",
    "password", "passwd", "pass", "pwd", "auth", "authorization", "uuid", "signature", "sign", "sig",
    "session", "sessionid", "sessiontoken", "credential", "credentials", "privatekey", "passphrase",
    "code", "ticket", "jwt", "bearer", "id", "api", "authkey",
}


SECRET_PATH_WORDS = {"token", "secret", "password", "passwd", "apikey", "auth", "uuid", "key", "credential", "session", "jwt"}


TASK_TEXT_LIMIT = 400


TASK_SECRET = re.compile(r"(?i)\b(?:token|access[ _-]?token|auth[ _-]?token|refresh[ _-]?token|api[ _-]?key|api|key|secret|client[ _-]?secret|password|passwd|pass|pwd|passphrase|auth|authorization|cookie|session[ _-]?(?:id|token)|uuid|private[ _-]?key|signature|sign)\s*[:=]\s*[^\s,;]+")


TASK_STRUCTURED_SECRET = re.compile(r'''(?i)(["']?(?:token|access[ _-]?token|auth[ _-]?token|refresh[ _-]?token|api[ _-]?key|api|key|secret|client[ _-]?secret|password|passwd|pass|pwd|passphrase|auth|authorization|cookie|session[ _-]?(?:id|token)|uuid|private[ _-]?key|signature|sign)["']?\s*:\s*)("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|[^\s,}]+)''')


TASK_HEADER = re.compile(r"(?im)\b(authorization|proxy-authorization|x-api-key|x-auth-token|cookie|set-cookie)\s*:\s*[^\r\n]+")


TASK_BEARER = re.compile(r"(?i)\b(bearer)\s+[a-z0-9._~+/-]+=*")


TASK_UUID = re.compile(r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b")


TASK_USERINFO = re.compile(r"(?i)([a-z0-9._%+-]+):([^@\s/:]+)@([a-z0-9.-]+|\[[0-9a-f:]+\])")


TASK_USERHOST = re.compile(r"(?i)([a-z0-9._%+-]+)@([a-z0-9.-]+|\[[0-9a-f:]+\]):([0-9]+)\b")


TASK_PRIVATE_KEY = re.compile(r"(?is)-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----.*?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----")


TASK_PRIVATE_KEY_TAIL = re.compile(r"(?im)-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[^\n]*(?:\n[A-Za-z0-9+/=_-]{16,})*")


TASK_CREDENTIAL_FLAG = re.compile(r"(?i)(--?(?:token|access[_-]?token|auth[_-]?token|refresh[_-]?token|api[_-]?key|api|key|secret|client[_-]?secret|password|passwd|pass|pwd|passphrase|auth|authorization|cookie|session[_-]?(?:id|token)|uuid|private[_-]?key|signature|sign))\s+[^\s,;]+")


TASK_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


TASK_URL = re.compile(r"(?i)[a-z][a-z0-9+.-]*://[^\s\"'<>]+")


class LoopError(Exception):
    pass


def url_key(value):
    return re.sub(r"[^a-z0-9]", "", unquote(value).lower())


def credential_key(value):
    key = url_key(value)
    return key in SECRET_URL_KEYS or key.endswith(("token", "secret", "password", "passwd", "apikey", "signature", "credential"))


def opaque_path_segment(value):
    value = unquote(value)
    if len(value) < 16 or "." in value:
        return False
    if re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", value):
        return True
    if len(value) >= 20 and re.fullmatch(r"[A-Za-z0-9_-]+", value):
        return True
    return bool(re.fullmatch(r"[A-Za-z0-9_-]+", value) and any(c.isdigit() for c in value)
                and any(c.isalpha() for c in value))


def validate_subscription_inputs(urls):
    for raw in urls:
        value = raw.strip()
        if not value:
            raise LoopError("订阅 URL 不能为空")
        try:
            parsed = urlsplit(value if "://" in value else "https://" + value)
        except ValueError as exc:
            raise LoopError("订阅 URL 无法解析；如含凭据请改用仓库 Secret SUBSCRIPTION_URL") from exc
        if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
            raise LoopError("订阅必须是 HTTP(S) URL；如含凭据请改用仓库 Secret SUBSCRIPTION_URL")
        if parsed.username is not None or parsed.password is not None:
            raise LoopError("订阅 URL 含用户信息；请改用仓库 Secret SUBSCRIPTION_URL，不能写入公开 workflow input")
        if any(credential_key(key) or opaque_path_segment(value) for key, value in parse_qsl(parsed.query, keep_blank_values=True)):
            raise LoopError("订阅 URL 含凭据参数；请改用仓库 Secret SUBSCRIPTION_URL，不能写入公开 workflow input")
        parts = [part for part in parsed.path.split("/") if part]
        if any(url_key(part) in SECRET_PATH_WORDS and index + 1 < len(parts) for index, part in enumerate(parts)):
            raise LoopError("订阅 URL 路径含凭据；请改用仓库 Secret SUBSCRIPTION_URL，不能写入公开 workflow input")
        if any(opaque_path_segment(part) for part in parts):
            raise LoopError("订阅 URL 路径疑似含令牌；请改用仓库 Secret SUBSCRIPTION_URL，不能写入公开 workflow input")
        if parsed.fragment and ("=" in parsed.fragment or opaque_path_segment(parsed.fragment) or credential_key(parsed.fragment)):
            raise LoopError("订阅 URL 片段疑似含凭据；请改用仓库 Secret SUBSCRIPTION_URL，不能写入公开 workflow input")


def sanitize_task_url(match):
    raw = match.group(0)
    try:
        parsed = urlsplit(raw)
    except ValueError:
        return "[链接已隐藏]"
    if parsed.scheme.lower() in ("http", "https") and parsed.hostname:
        host = parsed.hostname
        if ":" in host:
            host = f"[{host}]"
        try:
            port = parsed.port
        except ValueError:
            port = None
        if port:
            host += f":{port}"
        return f"{parsed.scheme.lower()}://{host}/[已隐藏]"
    return "[链接已隐藏]"


def sanitize_task_text(text):
    text = ANSI.sub("", text)
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = TASK_CONTROL.sub("", text)
    text = TASK_PRIVATE_KEY.sub("[私钥已隐藏]", text)
    text = TASK_PRIVATE_KEY_TAIL.sub("[私钥已隐藏]", text)
    text = TASK_URL.sub(sanitize_task_url, text)
    text = TASK_HEADER.sub(lambda match: match.group(1) + ": [已隐藏]", text)
    text = TASK_BEARER.sub(lambda match: match.group(1) + " [已隐藏]", text)
    text = TASK_STRUCTURED_SECRET.sub(lambda match: match.group(1) + "[已隐藏]", text)
    text = TASK_SECRET.sub(lambda match: re.sub(r"([:=])\s*.*$", r"\1 [已隐藏]", match.group(0)), text)
    text = TASK_CREDENTIAL_FLAG.sub(lambda match: match.group(1) + " [已隐藏]", text)
    text = TASK_USERINFO.sub("[已隐藏]@\\3", text)
    text = TASK_USERHOST.sub("[已隐藏]@\\2:\\3", text)
    return TASK_UUID.sub("[已隐藏]", text)


def safe_task_text(value, field):
    value = value.strip()
    if not value or len(value) > TASK_TEXT_LIMIT or "\n" in value or "\r" in value:
        raise LoopError(f"{field} 必须是 1–{TASK_TEXT_LIMIT} 字的单行文本")
    if (TASK_HEADER.search(value) or TASK_BEARER.search(value) or TASK_SECRET.search(value) or TASK_STRUCTURED_SECRET.search(value)
            or TASK_UUID.search(value) or TASK_USERINFO.search(value) or TASK_USERHOST.search(value) or TASK_CREDENTIAL_FLAG.search(value)
            or TASK_PRIVATE_KEY.search(value) or TASK_PRIVATE_KEY_TAIL.search(value)):
        raise LoopError(f"{field} 疑似含凭据；请移除凭据后再发送到 Actions")
    for match in TASK_URL.finditer(value):
        try:
            parsed = urlsplit(match.group(0))
        except ValueError as exc:
            raise LoopError(f"{field} 含无法解析的链接") from exc
        if parsed.scheme.lower() not in ("http", "https"):
            raise LoopError(f"{field} 含代理分享链接；请不要把原始节点链接发送到 Actions")
        try:
            validate_subscription_inputs([match.group(0)])
        except LoopError as exc:
            raise LoopError(f"{field} 含疑似凭据链接；请移除凭据后再发送到 Actions") from exc
    return value


def validate_task_command(command):
    command = command.strip()
    if not command or len(command) > TASK_TEXT_LIMIT or "\n" in command or "\r" in command:
        raise LoopError(f"验证命令必须是 1–{TASK_TEXT_LIMIT} 字的单行文本")
    if any(char in command for char in ("$", "`", "\x00")):
        raise LoopError("验证命令不能包含 shell 展开、命令替换或控制字符")
    lexer = shlex.shlex(command, posix=True, punctuation_chars=";&|<>")
    lexer.whitespace_split = True
    lexer.commenters = ""
    try:
        tokens = list(lexer)
    except ValueError as exc:
        raise LoopError("验证命令引号不完整") from exc
    if any(token in {";", "&", "&&", "||", "|", "<", ">", ">>", "<<"} for token in tokens):
        raise LoopError("验证命令不能包含 shell 管道、重定向或串联；请拆成独立任务")
    if not tokens:
        raise LoopError("验证命令不能为空")
    executable = tokens[0]
    allowed = (executable == "go" and len(tokens) > 1 and (tokens[1] in {"test", "vet", "build"} or tokens[1:3] == ["mod", "verify"]))
    allowed = allowed or (executable in {"python3", "python"} and len(tokens) > 2 and tokens[1] == "-m" and tokens[2] == "unittest")
    allowed = allowed or (executable in {"python3", "python"} and len(tokens) == 4
                         and tokens[1:3] == ["scripts/analyze_artifact.py", "--run-id"]
                         and re.fullmatch(r"[1-9][0-9]{0,19}", tokens[3]))
    allowed = allowed or (executable == "git" and tokens[1:3] == ["diff", "--check"])
    allowed = allowed or (executable == "gofmt" and len(tokens) > 1 and tokens[1] == "-l")
    if not allowed:
        raise LoopError("仅允许 go test/vet/build/mod verify、python -m unittest、产物分析、git diff --check 或 gofmt -l")
    if any(token.startswith(("-exec", "-toolexec", "-vettool", "-overlay", "--ext-diff", "--textconv", "--output")) for token in tokens):
        raise LoopError("验证命令不能使用 exec、toolexec、vettool、overlay 或外部 diff 注入命令")
    if executable == "gofmt" and "-w" in tokens:
        raise LoopError("验证命令不能让 gofmt 修改工作区；请只使用 gofmt -l")
    if (TASK_SECRET.search(command) or TASK_STRUCTURED_SECRET.search(command) or TASK_HEADER.search(command) or TASK_BEARER.search(command)
            or TASK_UUID.search(command) or TASK_USERINFO.search(command) or TASK_USERHOST.search(command) or TASK_CREDENTIAL_FLAG.search(command)
            or TASK_PRIVATE_KEY.search(command) or TASK_PRIVATE_KEY_TAIL.search(command)):
        raise LoopError("验证命令疑似含凭据；请移除凭据后再发送到 Actions")
    for match in TASK_URL.finditer(command):
        try:
            parsed = urlsplit(match.group(0))
        except ValueError as exc:
            raise LoopError("验证命令含无法解析的链接") from exc
        if parsed.scheme.lower() not in ("http", "https"):
            raise LoopError("验证命令含代理分享链接；请不要把原始节点链接发送到 Actions")
        try:
            validate_subscription_inputs([match.group(0)])
        except LoopError as exc:
            raise LoopError("验证命令含疑似凭据链接；请移除凭据后再发送到 Actions") from exc
    return command


def validate_task_id(value):
    if not value or not re.fullmatch(r"[A-Za-z0-9_-]{8,64}", str(value)):
        raise LoopError("任务关联标识无效；请使用 Arena 生成的标识")
    return value
