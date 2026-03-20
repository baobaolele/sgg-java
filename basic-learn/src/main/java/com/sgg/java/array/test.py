# -*- coding: utf-8 -*-
"""
Pre-commit hook：Oracle 仓库代码校验（完整版·修改后）

校验范围：仅检查本次 git staged 中新增/修改的"有效代码行"
  - 仅检查 git diff --cached 中新增/修改行（忽略删除）
  - 对文件内容做"去注释、去字符串"处理后，该行仍非空才算有效

文件范围：
  - .sql：仅校验路径目录段包含 physical 的文件
  - .bdy / .spc：全部校验

场景一（规则 1.2.3）：
  - .sql / .bdy / .spc 禁止使用 INTEGER 关键字（仅对"本次提交的有效行"生效）

场景二（规则 1.2.1）：
  - .sql / .bdy 中 limit / top 不可用作：
      1) 表/视图别名（select/insert/update/delete/merge，含嵌套子查询）
      2) CREATE TABLE 字段名
      3) 变量名（.bdy 变量声明行；.sql 的 declare/begin 块变量声明也做轻量识别）

关键修复点（相对你刚贴的版本）：
  1) .sql 语句切片：只有当切片范围"看起来像块（create or replace / declare / begin）"时才用 / 作为边界，否则回退 ;
     ——避免普通 select; 因文件末尾 / 被切到末尾导致范围过大
  2) .bdy/.spc 语句切片：始终按 ;（忽略末尾可能存在的 /），避免误切片
  3) DELETE alias 正则排除 where/using 等关键字，避免误把 where 当 alias
  4) INSERT INTO table alias（可选写法）补齐

整体数据流：
  git diff --cached ──→ parse_diff() ──→ { 文件: [变更行号] }
       │
       ▼ 逐文件处理
  read_file() ──→ raw（原始行，用于违规内容展示）
       │
       ▼
  strip_comments() ──→ code（去注释后的代码行，保留字符串内容，用于规则匹配）
       │
       ▼ 逐有效行检查
  场景一: RE_INTEGER 逐行匹配
  场景二: stmt_fn() 定位语句范围 → 2a/2b/2c 分别检查字段名/变量名/表别名
       │
       ▼
  去重 ──→ 输出违规 / 通过
"""
import re
import sys
import subprocess
from dataclasses import dataclass
from typing import Dict, List, Tuple, Optional, Set

# ═══════════════════════ 配置 ═══════════════════════
SUPPORTED_EXT = {".sql", ".spc", ".bdy"}   # 参与校验的文件扩展名
FORBIDDEN_IDENT = {"limit", "top"}          # 场景二中禁止用作别名/字段名/变量名的标识符

# ═══════════════════════ 正则 ═══════════════════════

# diff hunk 头：@@ -旧起始,旧行数 +新起始,新行数 @@，提取 +新起始 用于定位变更行号
RE_HUNK = re.compile(r"^@@\s*-\d+(?:,\d+)?\s+\+(\d+)(?:,\d+)?\s*@@.*$")

# Oracle SQL 中单独一行 /，用作 PL/SQL 块的执行终止符
RE_SLASH = re.compile(r"^\s*/\s*$")

RE_INTEGER = re.compile(r"\binteger\b", re.IGNORECASE)               # 场景一：匹配 integer
RE_CREATE_TBL = re.compile(r"\bcreate\s+table\b", re.IGNORECASE)     # 判断语句是否为建表语句
RE_DML = re.compile(r"\b(select|insert|update|delete|merge)\b", re.IGNORECASE)  # 判断是否含 DML

# _ID:  普通标识符，如 emp、v_count、MY$COL
# _QID: 限定标识符，支持 schema.table 写法
_ID = r"[a-zA-Z_][\w$#]*"
_QID = _ID + r"(?:\." + _ID + r")*"

# ---------- 别名正则 ----------
# 所有别名正则都在"完整语句拼接文本"上匹配（多行 join 成一个字符串），
# 其中 \s+ 能匹配换行符 \n，从而天然支持跨行的 FROM/USING table alias 模式。
#
# 示例：FROM\n    employees limit  →  \s+ 匹配 \n 和空格，正确捕获 alias=limit
# 示例：USING\n  (SELECT * FROM t) top  →  USING 后子查询别名 top 被捕获

RE_ALIAS_FROM = re.compile(  # FROM/JOIN/USING table [AS] alias
    rf"\b(from|join|using)\s+({_QID})\s+(?:as\s+)?({_ID})\b", re.IGNORECASE
)
RE_ALIAS_UPD = re.compile(   # UPDATE table alias SET ...
    rf"\bupdate\s+({_QID})\s+({_ID})\b", re.IGNORECASE
)
RE_ALIAS_MRG = re.compile(   # MERGE INTO table alias USING ...
    rf"\bmerge\s+into\s+({_QID})\s+({_ID})\b", re.IGNORECASE
)
RE_ALIAS_INS = re.compile(   # INSERT INTO table alias (部分团队会用)
    rf"\binsert\s+into\s+({_QID})\s+({_ID})\b", re.IGNORECASE
)

# DELETE FROM table alias：用负向前瞻 (?!...) 排除常见 SQL 关键字被误匹配为别名
# 例如 DELETE FROM emp WHERE ... → WHERE 不应被当作 emp 的别名
RE_ALIAS_DEL = re.compile(
    rf"\bdelete\s+from\s+({_QID})\s+(?!where\b|using\b|join\b|on\b|set\b|values\b|returning\b)({_ID})\b",
    re.IGNORECASE,
)

# 逗号分隔表别名：FROM t1 a, t2 limit, t3 top  →  逗号后的 table [AS] alias
# 用于 Oracle 老式逗号连接（comma join），RE_ALIAS_FROM 只能捕获 FROM 后第一张表
RE_ALIAS_COMMA = re.compile(
    rf",\s*({_QID})\s+(?:as\s+)?({_ID})\b", re.IGNORECASE
)

# ---------- CREATE TABLE 字段名排除项 ----------
# 建表语句中以这些关键字开头的行是约束定义，不是列定义，跳过
# 例如：PRIMARY KEY (id)、CONSTRAINT pk_emp ...
RE_COL_SKIP = re.compile(
    r"^\s*(constraint|primary|unique|foreign|check|index|key)\b", re.IGNORECASE
)

# ---------- 变量声明排除 ----------
# 以这些 SQL/PL-SQL 关键字开头的行不可能是变量声明，跳过以避免误判
# 例如：SELECT col ... 的 SELECT 不是变量名
RE_NOT_VAR = re.compile(
    r"^\s*("
    r"select|insert|update|delete|merge|from|where|and|or|not|in|"
    r"if|elsif|else|begin|end|for|while|loop|return|exit|continue|goto|"
    r"open|close|fetch|execute|raise|exception|when|then|case|"
    r"commit|rollback|pragma|grant|revoke|create|alter|drop|"
    r"set|into|values|null|cursor|type|subtype|procedure|function|"
    r"package|body|declare|is|as|with|using|forall|pipe"
    r")\b",
    re.IGNORECASE,
)

# 轻量变量声明匹配：识别 "变量名 类型名" 模式（如 limit NUMBER、top VARCHAR2）
# 前面有 RE_NOT_VAR 过滤，到这里的行大概率是真正的变量声明
RE_VAR_DECL = re.compile(rf"^\s*({_ID})\s+({_ID})\b", re.IGNORECASE)


@dataclass
class Violation:
    """一条校验违规记录"""
    file: str       # 文件路径（相对于仓库根目录）
    line: int       # 违规行号（1-based）
    rule: str       # 规则编号（1.2.3 或 1.2.1）
    message: str    # 违规原因描述
    content: str    # 原始行内容（用于展示）


# ═══════════════════════ 工具函数 ═══════════════════════
def run_cmd(cmd: List[str]) -> str:
    """执行外部命令，失败时打印 stderr 并退出"""
    p = subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",       # Windows 下避免 gbk 解码错误
        errors="replace",
    )
    if p.returncode != 0:
        print(p.stderr, file=sys.stderr)
        sys.exit(2)
    return p.stdout


def _decode_bytes(data: bytes) -> str:
    """
    自动检测编码解码文件内容。
    Oracle 仓库常见编码为 GBK（含中文注释）或 UTF-8，
    若用错误编码读取，中文字节会被乱码/丢弃，导致行内容错位产生误报。
    策略：UTF-8 BOM → UTF-8 strict → GBK strict → UTF-8 replace 兜底。
    """
    if data.startswith(b"\xef\xbb\xbf"):
        return data[3:].decode("utf-8", errors="replace")
    for enc in ("utf-8", "gbk"):
        try:
            return data.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
    return data.decode("utf-8", errors="replace")


def read_staged_file(path: str) -> Optional[List[str]]:
    """
    以二进制方式读取 git 暂存区（index）中的文件，再自动检测编码解码。
    - 二进制读取避免 subprocess 按 utf-8 强制解码导致 GBK 中文乱码
    - 从暂存区读取确保内容与 git diff --cached 行号严格对应
    读取失败返回 None。
    """
    p = subprocess.run(
        ["git", "show", f":{path}"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if p.returncode != 0:
        return None
    text = _decode_bytes(p.stdout)
    return [line.rstrip("\r\n") for line in text.splitlines(True)]


def parse_diff(diff: str) -> Dict[str, List[int]]:
    """
    解析 git diff --cached --unified=0 输出，提取变更行号。

    unified diff 格式中每行的含义：
      +++ b/path   → 新文件路径
      @@ ... +N,M  → hunk 头，N=新文件起始行号
      +xxx         → 新增行（记录行号并推进）
      -xxx         → 删除行（不推进新文件行号）
      ' 'xxx       → 上下文行（--unified=0 时不出现，但保留处理以兼容）

    返回 { filepath: [line_1based, ...] }
    """
    out: Dict[str, List[int]] = {}
    fp: Optional[str] = None        # 当前处理的文件路径
    nl: Optional[int] = None        # 当前新文件行号游标

    for raw in diff.splitlines():
        if raw.startswith("+++ b/"):            # 文件头 → 切换到新文件
            fp = raw[6:].strip()
            out.setdefault(fp, [])
            continue

        if raw.startswith("@@"):                # hunk 头 → 重置行号游标
            m = RE_HUNK.match(raw)
            if m:
                nl = int(m.group(1))
            continue

        if fp is None or nl is None:            # 未进入有效区域，跳过
            continue

        if raw.startswith("+") and not raw.startswith("+++"):
            out[fp].append(nl)                  # 新增行：记录行号
            nl += 1                             # 推进到下一行
        elif raw.startswith("-") and not raw.startswith("---"):
            continue                            # 删除行：不推进（删除不占新文件行号）
        elif raw.startswith(" "):
            nl += 1                             # 上下文行：仅推进行号

    return out


def strip_comments(lines: List[str]) -> List[str]:
    """
    一趟扫描去除 SQL 注释，保留字符串内容，保持行号对齐。

    使用三态机逐字符扫描，state 在行间保持（块注释/字符串可跨行）：
      code   → 正常代码，遇 -- 进入行注释（break），遇 /* 进入 block，遇 ' 进入 string
      block  → 块注释内，遇 */ 回到 code
      string → 字符串内，遇 '' 为转义跳过，遇单个 ' 回到 code

    关键：三种状态互不干扰——字符串内的 -- 不是注释，注释内的 ' 不是字符串。

    字符串内容保留的原因：
      Oracle 动态 SQL 写在单引号内（如 EXECUTE IMMEDIATE 'SELECT integer ...'），
      若清空字符串内容，动态 SQL 中的违规关键字（integer/limit/top）会被漏检。
      引号本身替换为空格，避免前后 token 粘连。

    输出行数与输入行数相同，仅注释内容被清除（保证行号对齐用于后续定位）。
    """
    out: List[str] = []
    state = "code"

    for line in lines:
        buf: List[str] = []        # 当前行的有效字符
        i = 0
        while i < len(line):
            c2 = line[i : i + 2]   # 取当前字符和下一个字符（用于识别 --、/*、*/、''）
            if state == "code":
                if c2 == "--":
                    break                           # 行注释：丢弃本行剩余
                if c2 == "/*":
                    state = "block"                 # 进入块注释
                    i += 2
                    continue
                if line[i] == "'":
                    state = "string"                # 进入字符串
                    buf.append(" ")                 # 引号替换为空格，避免 token 粘连
                    i += 1
                    continue
                buf.append(line[i])                 # 有效代码字符，保留
                i += 1

            elif state == "block":
                if c2 == "*/":
                    state = "code"                  # 块注释结束
                    buf.append(" ")                 # 用空格替代，避免前后 token 粘连
                    i += 2
                else:
                    i += 1                          # 块注释内容，丢弃

            else:  # string
                if line[i] == "'" and i + 1 < len(line) and line[i + 1] == "'":
                    i += 2                          # Oracle '' 转义，跳过两个引号
                elif line[i] == "'":
                    state = "code"                  # 字符串结束
                    buf.append(" ")                 # 引号替换为空格
                    i += 1
                else:
                    buf.append(line[i])             # 字符串内容，保留（动态SQL需校验）
                    i += 1

        out.append("".join(buf).rstrip())

    return out


def is_physical_sql(fp: str) -> bool:
    """
    判断 .sql 文件路径中是否有名为 physical 的目录段。
    例如 database/physical/patch/a.sql → True
         database/physical_backup/a.sql → False（physical_backup 不等于 physical）
    """
    norm = fp.replace("\\", "/").lower()
    parts = [p for p in norm.split("/") if p]   # 拆分为目录段列表
    return "physical" in parts                  # 精确匹配目录段名


# ═══════════════════════ 语句切片 ═══════════════════════
#
# 不同文件类型使用不同策略定位"当前行所在的完整语句范围"：
#   .sql → _stmt_sql：PL/SQL 块用 / 切分，普通 SQL 用 ; 切分
#   .bdy → _stmt_semi：统一用 ; 切分（包体内各语句以 ; 结尾，文件末尾 / 仅终止整个包体）
#
# 语句范围用于：
#   - 判断当前行是否在 CREATE TABLE 内（区分字段名 vs 变量声明）
#   - 拼接完整 DML 文本做跨行别名匹配
#

def _stmt_semi(lines: List[str], ln1: int) -> Tuple[int, int]:
    """
    以分号 ; 作为语句分隔符，从 ln1 行向上/下搜索，切出当前行所在语句。
    返回 0-based [start, end] 行索引（闭区间）。

    向上搜索：找到前一行含 ; 的行 → 该行的下一行为语句起点
    向下搜索：找到当前或后续含 ; 的行 → 该行为语句终点
    """
    idx = max(0, min(len(lines) - 1, ln1 - 1))
    s = idx
    while s > 0 and ";" not in lines[s - 1]:
        s -= 1
    e = idx
    while e < len(lines) - 1 and ";" not in lines[e]:
        e += 1
    return s, e


def _stmt_sql(lines: List[str], ln1: int) -> Tuple[int, int]:
    """
    .sql 文件语句边界（两级策略）：

    第一级：尝试用 / 切片
      - 向上找最近的 / → 语句起点
      - 向下找最近的 / → 语句终点
      - 仅当该范围内含 PL/SQL 块关键字（create or replace / declare / begin）时才采用
        否则说明这只是普通 SQL 碰巧和 / 在一个区间，不应用 / 切片

    第二级：回退到 ; 切片（_stmt_semi）
      - 适用于普通 SELECT/INSERT 等以 ; 结尾的语句
    """
    idx = max(0, min(len(lines) - 1, ln1 - 1))

    # 向上搜索最近的 /（语句块起点）
    start = 0
    for i in range(idx, -1, -1):
        if RE_SLASH.match(lines[i]):
            start = i + 1
            break

    # 向下搜索最近的 /（语句块终点）
    end_sl = None
    for j in range(idx, len(lines)):
        if RE_SLASH.match(lines[j]):
            end_sl = j
            break

    # 如果找到了 / 边界，检查是否像 PL/SQL 块
    if end_sl is not None:
        block_text = "\n".join(lines[start : end_sl + 1]).strip()
        looks_like_block = bool(
            re.search(r"\b(create\s+or\s+replace|declare|begin)\b", block_text, re.IGNORECASE)
        )
        if block_text and looks_like_block:
            return start, end_sl

    # 不像 PL/SQL 块 → 回退到 ; 切片
    return _stmt_semi(lines, ln1)


# ═══════════════════════ 别名提取 ═══════════════════════

def _match_paren(text: str, pos: int) -> int:
    """
    从 pos 处的 '(' 开始，逐字符跟踪括号深度，找到匹配的 ')'。
    正确处理嵌套括号，如 (SELECT * FROM (SELECT ...))。
    找不到返回 -1。
    """
    depth = 0
    for i in range(pos, len(text)):
        if text[i] == "(":
            depth += 1
        elif text[i] == ")":
            depth -= 1
            if depth == 0:
                return i
    return -1


def _find_forbidden_aliases(stmt: str, s0: int) -> List[Tuple[str, int]]:
    """
    在语句文本（已去注释/字符串）中查找使用了 FORBIDDEN_IDENT 的表别名。

    参数：
      stmt: 语句拼接文本（多行用 \\n 连接，在此文本上做正则匹配）
      s0:   该语句在文件中的起始行索引（0-based），用于换算匹配位置 → 文件行号

    返回 [(forbidden_word, line_1based), ...]

    覆盖的 DML 别名模式：
      1) FROM/JOIN/USING table [AS] alias  — 最常见，含跨行，USING 覆盖 MERGE USING 源表
      2) FROM/JOIN/USING (...) [AS] alias  — 子查询别名，用括号平衡而非正则匹配括号内容
      3) UPDATE table alias SET ...
      4) MERGE INTO table alias USING ...
      5) DELETE FROM table alias WHERE ...  — 负向前瞻排除 where/using 等关键字
      6) INSERT INTO table alias (...)
      7) , table [AS] alias               — 逗号分隔表（Oracle 老式 comma join）
      8) , (...) [AS] alias               — 逗号分隔子查询别名
    """
    hits: List[Tuple[str, int]] = []

    def _to_ln(pos: int) -> int:
        """将拼接文本中的字符偏移量 pos 换算为文件中的 1-based 行号"""
        return s0 + stmt.count("\n", 0, pos) + 1

    # 1) FROM/JOIN table [AS] alias
    for m in RE_ALIAS_FROM.finditer(stmt):
        a = m.group(3).lower()
        if a in FORBIDDEN_IDENT:
            hits.append((a, _to_ln(m.start(3))))

    # 2) FROM/JOIN/USING (...) [AS] alias —— 子查询别名
    #    不用正则匹配括号内容（无法处理嵌套），而是：
    #    a. 用正则找到 FROM/JOIN/USING 后紧跟的 (
    #    b. 用 _match_paren 平衡括号找到对应的 )
    #    c. 在 ) 之后匹配可能的 [AS] alias
    for m in re.finditer(r"\b(from|join|using)\s*\(", stmt, re.IGNORECASE):
        cp = _match_paren(stmt, m.end() - 1)       # m.end()-1 指向 (
        if cp < 0:
            continue
        # 在 ) 之后查找 [AS] alias
        am = re.match(rf"\s+(?:as\s+)?({_ID})\b", stmt[cp + 1 :], re.IGNORECASE)
        if am and am.group(1).lower() in FORBIDDEN_IDENT:
            hits.append((am.group(1).lower(), _to_ln(cp + 1 + am.start(1))))

    # 3) UPDATE table alias
    for m in RE_ALIAS_UPD.finditer(stmt):
        a = m.group(2).lower()
        if a in FORBIDDEN_IDENT:
            hits.append((a, _to_ln(m.start(2))))

    # 4) MERGE INTO table alias
    for m in RE_ALIAS_MRG.finditer(stmt):
        a = m.group(2).lower()
        if a in FORBIDDEN_IDENT:
            hits.append((a, _to_ln(m.start(2))))

    # 5) DELETE FROM table alias
    for m in RE_ALIAS_DEL.finditer(stmt):
        a = m.group(2).lower()
        if a in FORBIDDEN_IDENT:
            hits.append((a, _to_ln(m.start(2))))

    # 6) INSERT INTO table alias
    for m in RE_ALIAS_INS.finditer(stmt):
        a = m.group(2).lower()
        if a in FORBIDDEN_IDENT:
            hits.append((a, _to_ln(m.start(2))))

    # 7) , table [AS] alias — 逗号分隔表（Oracle 老式 comma join）
    #    FROM t1 a, t2 limit  →  RE_ALIAS_FROM 只捕获 FROM 后第一张表，
    #    逗号后的第二张及更多表需要此模式补充
    for m in RE_ALIAS_COMMA.finditer(stmt):
        a = m.group(2).lower()
        if a in FORBIDDEN_IDENT:
            hits.append((a, _to_ln(m.start(2))))

    # 8) , (...) [AS] alias — 逗号分隔子查询别名
    #    FROM t1 a, (SELECT ...) top  →  逗号后跟子查询
    for m in re.finditer(r",\s*\(", stmt):
        cp = _match_paren(stmt, m.end() - 1)
        if cp < 0:
            continue
        am = re.match(rf"\s+(?:as\s+)?({_ID})\b", stmt[cp + 1 :], re.IGNORECASE)
        if am and am.group(1).lower() in FORBIDDEN_IDENT:
            hits.append((am.group(1).lower(), _to_ln(cp + 1 + am.start(1))))

    return hits


# ═══════════════════ 变量重复定义检查（.bdy 专用）═══════════════════
#
# 在每个 FUNCTION/PROCEDURE 的声明区（AS/IS → BEGIN）提取变量名，
# 同名出现多次即为重复定义。嵌套子程序递归跳过，各自独立检查。
#

RE_SUBPROG = re.compile(rf"^\s*(function|procedure)\s+({_ID})", re.IGNORECASE)
RE_AS_IS_TAIL = re.compile(r"\b(as|is)\s*$", re.IGNORECASE)
RE_BEGIN_LINE = re.compile(r"^\s*begin\b", re.IGNORECASE)


def _skip_subprog_block(code: List[str], start: int) -> int:
    """
    跳过声明区中嵌套的 FUNCTION/PROCEDURE 整个块（声明区 + body），
    返回该块 END 行之后的下一行索引（0-based）。

    流程：找 AS/IS → 找 BEGIN（递归跳过更深嵌套）→ 追踪 BEGIN/END 深度找匹配 END。
    """
    j = start
    n = len(code)

    # 1) 找 AS/IS
    while j < n:
        if RE_AS_IS_TAIL.search(code[j].strip()):
            j += 1
            break
        j += 1
    else:
        return n

    # 2) 找 BEGIN（声明区可能还有更深嵌套）
    while j < n:
        cl = code[j].strip()
        if RE_BEGIN_LINE.match(cl):
            j += 1
            break
        if RE_SUBPROG.match(cl):
            j = _skip_subprog_block(code, j)
            continue
        j += 1
    else:
        return n

    # 3) body 内追踪 BEGIN/END 深度，找匹配的 END
    #    只计数 BEGIN 和 "END [name];"，排除 END IF / END LOOP / END CASE
    depth = 1
    while j < n:
        cl_lower = code[j].strip().lower()
        if re.match(r"begin\b", cl_lower):
            depth += 1
        m_end = re.match(r"end\b\s*(.*)", cl_lower)
        if m_end:
            rest = m_end.group(1).strip().rstrip(";").strip()
            if rest not in ("if", "loop", "case"):
                depth -= 1
                if depth == 0:
                    return j + 1
        j += 1

    return n


def check_dup_vars_bdy(
    code: List[str], raw: List[str], fp: str, eff_set: Set[int]
) -> List[Violation]:
    """
    检查 .bdy 文件中每个 FUNCTION/PROCEDURE 的变量重复定义。

    扫描每个子程序的声明区（AS/IS 到 BEGIN），提取变量名（行首第一个标识符），
    同名出现多次即为重复定义。仅报告落在 eff_set（本次提交变更行）中的违规行。

    示例违规：
      PROCEDURE test AS
          v_count NUMBER;
          v_name  VARCHAR2(100);
          v_count NUMBER;           ← v_count 重复定义
      BEGIN
    """
    vios: List[Violation] = []
    i = 0
    n = len(code)

    while i < n:
        # ── 查找 FUNCTION/PROCEDURE ──
        m_sub = RE_SUBPROG.match(code[i])
        if not m_sub:
            i += 1
            continue

        subprog_type = m_sub.group(1).upper()   # FUNCTION / PROCEDURE
        subprog_name = m_sub.group(2)

        # ── 查找 AS/IS（可能与 FUNCTION/PROCEDURE 同行，也可能在后续行）──
        j = i
        found_as = False
        while j < n:
            if RE_AS_IS_TAIL.search(code[j].strip()):
                found_as = True
                j += 1
                break
            j += 1

        if not found_as:
            i = j
            continue

        # ── 收集声明区变量名（AS/IS 到 BEGIN）──
        names: Dict[str, List[int]] = {}   # name_lower -> [line_1based, ...]
        begin_line = -1

        while j < n:
            cl = code[j].strip()

            # 到达 BEGIN → 声明区结束
            if RE_BEGIN_LINE.match(cl):
                begin_line = j
                break

            # 嵌套 FUNCTION/PROCEDURE → 递归跳过（它会被独立检查）
            if RE_SUBPROG.match(cl):
                j = _skip_subprog_block(code, j)
                continue

            # 提取变量名：跳过关键字开头的行，取行首第一个标识符
            if cl and not RE_NOT_VAR.match(cl):
                vm = re.match(rf"^\s*({_ID})\s+", cl, re.IGNORECASE)
                if vm:
                    vname = vm.group(1).lower()
                    names.setdefault(vname, []).append(j + 1)

            j += 1

        # ── 检查重复定义 ──
        for name, line_list in names.items():
            if len(line_list) > 1:
                for ln in line_list:
                    if ln in eff_set:
                        vios.append(Violation(
                            fp, ln, "1.2.4",
                            f"{subprog_type} {subprog_name} 中变量 {name} 重复定义",
                            raw[ln - 1].strip() if 1 <= ln <= len(raw) else "",
                        ))

        i = begin_line + 1 if begin_line >= 0 else j + 1

    return vios


# ═══════════════════ 常量重复定义检查（spc 专用）═══════════════════
#
# 仅适用于 pki_constant.spc / pkr_constant.spc，
# 文件内容几乎全是 "NAME CONSTANT type := value;" 形式的常量声明，
# 同名常量出现多次即为重复定义。
#

_CONST_SPC_FILES = frozenset({"pki_constant.spc", "pkr_constant.spc"})

RE_CONST_DECL = re.compile(rf"^\s*({_ID})\s+constant\b", re.IGNORECASE)


def check_dup_constants_spc(
    code: List[str], raw: List[str], fp: str, eff_set: Set[int]
) -> List[Violation]:
    """
    检查 pki_constant.spc / pkr_constant.spc 中常量重复定义。

    逐行匹配 "NAME CONSTANT ..." 模式提取常量名，
    同名出现多次 → 对落在 eff_set 中的行报违规。

    文件约 4000 行常量定义，O(n) 单遍扫描。
    """
    vios: List[Violation] = []
    names: Dict[str, List[int]] = {}   # name_lower -> [line_1based, ...]

    for j, line in enumerate(code):
        m = RE_CONST_DECL.match(line)
        if m:
            cname = m.group(1).lower()
            names.setdefault(cname, []).append(j + 1)

    for name, line_list in names.items():
        if len(line_list) > 1:
            for ln in line_list:
                if ln in eff_set:
                    vios.append(Violation(
                        fp, ln, "1.2.5",
                        f"常量 {name} 重复定义",
                        raw[ln - 1].strip() if 1 <= ln <= len(raw) else "",
                    ))

    return vios


# ═══════════════════════ 主逻辑 ═══════════════════════
def main() -> int:
    # ── 第一步：获取 staged 的 diff，解析出每个文件的变更行号 ──
    diff = run_cmd(["git", "diff", "--cached", "--unified=0"])
    changed = parse_diff(diff)
    vios: List[Violation] = []

    # ── 第二步：逐文件处理 ──
    for fp, lns in sorted(changed.items()):
        # --- 文件过滤 ---
        ext = ("." + fp.rsplit(".", 1)[-1].lower()) if "." in fp else ""
        if ext not in SUPPORTED_EXT:            # 只处理 .sql / .bdy / .spc
            continue
        if ext == ".sql" and not is_physical_sql(fp):   # .sql 额外要求路径含 physical/
            continue

        raw = read_staged_file(fp)              # 从暂存区读取，与 diff --cached 行号一致
        if raw is None:
            continue

        code = strip_comments(raw)              # code: 去注释后的行（保留字符串内容，用于规则匹配）
        # code[i] 与 raw[i] 行号一一对应，但 code 中注释内容已被清空，字符串内容保留

        # --- 有效变更行 ---
        # 从 diff 报告的变更行中，过滤出"去注释后仍有内容"的行
        # 排除：纯注释行、纯空行
        eff = sorted({n for n in lns if 1 <= n <= len(code) and code[n - 1].strip()})
        if not eff:
            continue
        eff_set = set(eff)                      # 用 set 加速 2c 中的 rln in eff_set 查找

        # ══════════════════════════════════════════════
        # 场景一：INTEGER 禁止（规则 1.2.3）
        # 适用：.sql / .bdy / .spc
        # 逻辑：逐行在去注释/字符串后的 code 上匹配 \binteger\b
        # ══════════════════════════════════════════════
        for n in eff:
            if RE_INTEGER.search(code[n - 1]):
                vios.append(Violation(fp, n, "1.2.3", "禁止使用 INTEGER 关键字", raw[n - 1].strip()))

        # ══════════════════════════════════════════════
        # 场景四：常量重复定义（规则 1.2.5）
        # 适用：pki_constant.spc / pkr_constant.spc
        # 逻辑：独立方法，扫描整个文件的 NAME CONSTANT ... 行
        # ══════════════════════════════════════════════
        if ext == ".spc":
            basename = fp.replace("\\", "/").rsplit("/", 1)[-1].lower()
            if basename in _CONST_SPC_FILES:
                vios.extend(check_dup_constants_spc(code, raw, fp, eff_set))

        # ══════════════════════════════════════════════
        # 场景二：limit / top 禁止（规则 1.2.1）
        # 适用：.sql / .bdy（.spc 不参与场景二）
        # ══════════════════════════════════════════════
        if ext not in {".sql", ".bdy"}:
            continue

        # 按文件类型选择语句切片策略：
        #   .sql → _stmt_sql（PL/SQL 块用 / 切，普通语句用 ; 切）
        #   .bdy → _stmt_semi（统一用 ; 切，因为包体内各语句以 ; 结尾）
        stmt_fn = _stmt_sql if ext == ".sql" else _stmt_semi

        # ── 2a) CREATE TABLE 字段名 ──
        # 逻辑：定位语句范围 → 判断是否为建表语句 → 提取列定义行的第一个标识符（字段名）
        # 示例违规：CREATE TABLE t (limit VARCHAR2(100), ...)  ← limit 作为字段名
        for n in eff:
            s0, s1 = stmt_fn(code, n)
            stmt_text = "\n".join(code[s0 : s1 + 1])
            if not RE_CREATE_TBL.search(stmt_text):     # 不在 CREATE TABLE 内，跳过
                continue
            lc = code[n - 1].strip()
            if not lc or RE_COL_SKIP.match(lc):         # 空行或约束定义行（如 PRIMARY KEY），跳过
                continue
            cm = re.match(rf"({_ID})\s+", lc)           # 提取行首标识符（即字段名）
            if cm and cm.group(1).lower() in FORBIDDEN_IDENT:
                vios.append(
                    Violation(
                        fp, n, "1.2.1",
                        f"禁止使用 {cm.group(1).lower()} 作为字段名",
                        raw[n - 1].strip(),
                    )
                )

        # ── 2b) 变量声明 ──
        # 逻辑：排除 CREATE TABLE 内的行（防止与 2a 双重报告）→ 排除 SQL 关键字开头的行
        #        → 匹配 "标识符 标识符" 模式（变量名 类型名）
        # 示例违规：limit NUMBER := 0;  ← limit 作为变量名
        for n in eff:
            s0, s1 = stmt_fn(code, n)
            stmt_text = "\n".join(code[s0 : s1 + 1])
            if RE_CREATE_TBL.search(stmt_text):         # 在 CREATE TABLE 内 → 已由 2a 处理
                continue
            lc = code[n - 1]
            if not lc.strip() or RE_NOT_VAR.match(lc):  # 空行或以 SQL 关键字开头 → 不是变量声明
                continue
            vm = RE_VAR_DECL.match(lc)                  # 匹配 "变量名 类型名" 模式
            if vm and vm.group(1).lower() in FORBIDDEN_IDENT:
                vios.append(
                    Violation(
                        fp, n, "1.2.1",
                        f"禁止使用 {vm.group(1).lower()} 作为变量名",
                        raw[n - 1].strip(),
                    )
                )

        # ── 2c) 表别名（DML 语句内） ──
        # 逻辑：对每个不重复的语句范围 → 拼接完整文本 → 调用 _find_forbidden_aliases 提取别名
        #        仅报告在 eff_set 中的行（只拦本次提交变更的行，不追溯旧代码）
        # visited 去重：多个有效行可能落在同一条语句中，只需检查一次
        visited: Set[Tuple[int, int]] = set()
        for n in eff:
            s0, s1 = stmt_fn(code, n)
            if (s0, s1) in visited:                     # 同一语句已检查过，跳过
                continue
            visited.add((s0, s1))

            st = "\n".join(code[s0 : s1 + 1])           # 拼接完整语句文本
            if not RE_DML.search(st):                    # 不含 DML 关键字，跳过
                continue

            for word, rln in _find_forbidden_aliases(st, s0):
                if rln in eff_set:                       # 仅报告本次提交变更的行
                    vios.append(
                        Violation(
                            fp, rln, "1.2.1",
                            f"禁止使用 {word} 作为表别名",
                            raw[rln - 1].strip() if 1 <= rln <= len(raw) else "",
                        )
                    )

        # ══════════════════════════════════════════════
        # 场景三：变量重复定义（规则 1.2.4）
        # 适用：.bdy
        # 逻辑：独立方法，扫描每个 FUNCTION/PROCEDURE 的声明区
        #        （AS/IS 到 BEGIN），同名变量出现多次即报违规
        # ══════════════════════════════════════════════
        if ext == ".bdy":
            vios.extend(check_dup_vars_bdy(code, raw, fp, eff_set))

    # ── 第三步：去重并输出 ──
    # 同一文件+行号+规则+消息视为同一条违规（防止 2a/2b/2c 不同路径对同一行重复报告）
    seen: Set[Tuple[str, int, str, str]] = set()
    unique: List[Violation] = []
    for v in vios:
        k = (v.file, v.line, v.rule, v.message)
        if k not in seen:
            seen.add(k)
            unique.append(v)

    if unique:
        unique.sort(key=lambda v: (v.file, v.line))
        print("\n========== PRE-COMMIT 校验失败 ==========\n")
        for i, v in enumerate(unique, 1):
            print(f"[{i}] {v.rule} | {v.file}:{v.line}")
            print(f"    {v.message}")
            print(f"    {v.content}\n")
        print(f"共 {len(unique)} 处违规，提交已阻止。\n")
        return 1

    print("[PRE-COMMIT] 校验通过")
    return 0


if __name__ == "__main__":
    sys.exit(main())
