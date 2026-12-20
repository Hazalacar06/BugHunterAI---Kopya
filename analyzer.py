"""BugHunter AI - AST tabanlı statik Python kod analiz motoru (Aşama 2).

Bu modül kullanıcı kaynak kodlarını KESİNLİKLE çalıştırmaz.
eval(), exec(), importlib, subprocess veya compile(..., mode='exec') kullanılmaz;
yalnızca Python standart kütüphanesindeki ast.parse() ve salt-okunur inceleme yapılır.
"""

from __future__ import annotations

import ast
import builtins
import re
from dataclasses import asdict, dataclass
from typing import Any, Callable

ANALYZER_VERSION = "0.2.0"

VALID_SEVERITIES = ("critical", "high", "medium", "low")
MAX_FUNCTION_LINES = 40
MAX_FUNCTION_ARGUMENTS = 5
MAX_LINE_LENGTH = 120

BUILTIN_NAMES = frozenset(dir(builtins)) | frozenset(
    {
        "__name__",
        "__file__",
        "__doc__",
        "__package__",
        "__spec__",
        "__builtins__",
        "__annotations__",
        "__all__",
    }
)

SENSITIVE_NAME_PATTERN = re.compile(
    r"(password|passwd|pwd|secret|api_?key|access_?token|auth_?token|private_?key|sifre|parola|anahtar)",
    re.IGNORECASE,
)

PLACEHOLDER_SECRETS = frozenset(
    {
        "",
        "...",
        "none",
        "null",
        "changeme",
        "change_me",
        "example",
        "test",
        "dummy",
        "placeholder",
        "your_api_key",
        "your_password",
        "xxx",
        "xxxx",
        "*****",
    }
)

TERMINATING_STATEMENTS = (ast.Return, ast.Raise, ast.Break, ast.Continue)


@dataclass(frozen=True)
class RuleDefinition:
    """Bir statik analiz kuralının tanımı ve meta bilgileri."""

    rule_id: str
    title: str
    category: str
    severity: str
    description: str
    suggestion: str

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


@dataclass(frozen=True)
class Finding:
    """Analiz sonucunda tespit edilen tek bir bulgu."""

    rule_id: str
    title: str
    category: str
    severity: str
    line: int | None
    description: str
    suggestion: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


RULES: tuple[RuleDefinition, ...] = (
    RuleDefinition(
        rule_id="SYN001",
        title="Sözdizimi hatası",
        category="syntax",
        severity="critical",
        description="Python kaynak kodu ayrıştırılamadı (SyntaxError/IndentationError/TabError).",
        suggestion="Belirtilen satırdaki parantez, iki nokta, tırnak ve girintileri kontrol edin.",
    ),
    RuleDefinition(
        rule_id="UND001",
        title="Olası tanımsız değişken kullanımı",
        category="undefined_variable",
        severity="high",
        description="Statik kapsam analizine göre tanımlandığı görülmeyen bir değişken kullanılıyor.",
        suggestion="Değişken adını kontrol edin veya kullanmadan önce tanımlayın/import edin.",
    ),
    RuleDefinition(
        rule_id="UNU001",
        title="Kullanılmayan değişken",
        category="unused_variable",
        severity="low",
        description="Atanan bir değişken aynı kapsam içinde hiç okunmuyor.",
        suggestion="Gereksizse değişkeni kaldırın; kasıtlı olarak kullanılmıyorsa adını '_' ile başlatın.",
    ),
    RuleDefinition(
        rule_id="UND002",
        title="Olası tanımsız fonksiyon çağrısı",
        category="undefined_function",
        severity="high",
        description="Statik kapsam analizine göre tanımlı veya yerleşik görünmeyen bir fonksiyon çağrılıyor.",
        suggestion="Fonksiyon adının yazımını kontrol edin; fonksiyonu tanımlayın veya ilgili modülden import edin.",
    ),
    RuleDefinition(
        rule_id="EXC001",
        title="Boş except bloğu",
        category="empty_except",
        severity="medium",
        description="except bloğu yalnızca pass veya boş ifade içeriyor; hatalar sessizce yutuluyor.",
        suggestion="Hatayı loglayın, uygun şekilde ele alın veya tekrar fırlatın (raise).",
    ),
    RuleDefinition(
        rule_id="EXC002",
        title="Geniş kapsamlı except kullanımı",
        category="broad_except",
        severity="medium",
        description="Çıplak except veya Exception/BaseException yakalamak beklenmeyen hataları gizleyebilir.",
        suggestion="Mümkün olduğunca spesifik istisna türlerini (ör. ValueError, KeyError) yakalayın.",
    ),
    RuleDefinition(
        rule_id="SEC001",
        title="Tehlikeli eval() kullanımı",
        category="dangerous_eval",
        severity="critical",
        description="eval() çağrısı keyfi Python kodu çalıştırılmasına yol açabilir.",
        suggestion="Güvenli veri ayrıştırma için ast.literal_eval() veya json.loads() kullanın.",
    ),
    RuleDefinition(
        rule_id="SEC002",
        title="Tehlikeli exec() kullanımı",
        category="dangerous_exec",
        severity="critical",
        description="exec() çağrısı dinamik kod çalıştırarak ciddi güvenlik riskleri oluşturur.",
        suggestion="exec() yerine açık ve güvenli fonksiyon yapıları veya sözlük eşlemeleri kullanın.",
    ),
    RuleDefinition(
        rule_id="SEC003",
        title="Gömülü şifre veya API anahtarı şüphesi",
        category="hardcoded_secret",
        severity="high",
        description="Hassas görünümlü bir değişkene veya parametreye sabit metin değeri atanmış.",
        suggestion="Şifre ve API anahtarlarını kod yerine ortam değişkenlerinde (.env) saklayın.",
    ),
    RuleDefinition(
        rule_id="UNU002",
        title="Kullanılmayan import",
        category="unused_import",
        severity="low",
        description="İçe aktarılan modül veya sembol kod içinde hiç kullanılmıyor.",
        suggestion="Okunabilirliği artırmak için kullanılmayan import satırını kaldırın.",
    ),
    RuleDefinition(
        rule_id="FLW001",
        title="Ulaşılamayan kod",
        category="unreachable_code",
        severity="medium",
        description="return, raise, break veya continue ifadesinden sonra erişilemeyen kod bulunuyor.",
        suggestion="Ulaşılamayan satırları kaldırın veya kontrol akışını yeniden düzenleyin.",
    ),
    RuleDefinition(
        rule_id="CMP001",
        title="Şüpheli karşılaştırma",
        category="suspicious_comparison",
        severity="medium",
        description="None/True/False ile ==/!=, sabit değerle is/is not veya kendisiyle karşılaştırma tespit edildi.",
        suggestion="None için 'is'/'is not', sabit değerler için '=='/'!=' kullanın; karşılaştırma taraflarını kontrol edin.",
    ),
    RuleDefinition(
        rule_id="QUA001",
        title="Aşırı uzun fonksiyon",
        category="long_function",
        severity="low",
        description=f"Fonksiyon {MAX_FUNCTION_LINES} satırdan uzun; bakımı ve testi zorlaşabilir.",
        suggestion="Fonksiyonu tek sorumluluğa sahip daha küçük yardımcı fonksiyonlara bölün.",
    ),
    RuleDefinition(
        rule_id="QUA002",
        title="Çok fazla fonksiyon parametresi",
        category="code_quality",
        severity="low",
        description=f"Fonksiyon {MAX_FUNCTION_ARGUMENTS} adetten fazla parametre alıyor.",
        suggestion="İlgili parametreleri bir dataclass veya sözlük yapısında gruplayın.",
    ),
    RuleDefinition(
        rule_id="QUA003",
        title="Değiştirilebilir varsayılan argüman",
        category="code_quality",
        severity="medium",
        description="Varsayılan parametre olarak liste, sözlük veya küme kullanmak beklenmeyen yan etkilere yol açabilir.",
        suggestion="Varsayılan değeri None yapıp nesneyi fonksiyon içinde oluşturun.",
    ),
    RuleDefinition(
        rule_id="QUA004",
        title="Çok uzun kod satırı",
        category="code_quality",
        severity="low",
        description=f"Satır {MAX_LINE_LENGTH} karakter sınırını aşıyor; okunabilirlik azalabilir.",
        suggestion="Satırı PEP 8 ilkelerine uygun şekilde daha kısa satırlara bölün.",
    ),
)

RULES_BY_ID: dict[str, RuleDefinition] = {rule.rule_id: rule for rule in RULES}


def get_rules() -> list[dict[str, str]]:
    """Desteklenen tüm statik analiz kurallarını sözlük listesi olarak döndürür."""
    return [rule.to_dict() for rule in RULES]


def _make_finding(
    rule_id: str,
    line: int | None,
    description: str | None = None,
    suggestion: str | None = None,
) -> Finding:
    """Kural tanımını temel alarak tutarlı bir Finding nesnesi oluşturur."""
    rule = RULES_BY_ID[rule_id]
    return Finding(
        rule_id=rule.rule_id,
        title=rule.title,
        category=rule.category,
        severity=rule.severity,
        line=line,
        description=description or rule.description,
        suggestion=suggestion or rule.suggestion,
    )


@dataclass
class _AnalysisContext:
    """Tek bir analiz çalışmasında paylaşılan kaynak kod ve AST verileri."""

    source_code: str
    lines: list[str]
    tree: ast.Module
    has_wildcard_import: bool
    call_func_node_ids: set[int]


def _build_context(source_code: str, tree: ast.Module) -> _AnalysisContext:
    """AST üzerinden ortak yardımcı indeksleri tek geçişte hazırlar."""
    has_wildcard_import = False
    call_func_node_ids: set[int] = set()

    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            if any(alias.name == "*" for alias in node.names):
                has_wildcard_import = True
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            call_func_node_ids.add(id(node.func))

    return _AnalysisContext(
        source_code=source_code,
        lines=source_code.splitlines(),
        tree=tree,
        has_wildcard_import=has_wildcard_import,
        call_func_node_ids=call_func_node_ids,
    )


# ---------------------------------------------------------------------------
# Kapsam (Scope) Analizi Yardımcısı
# ---------------------------------------------------------------------------


@dataclass
class _ScopeInfo:
    """Tek bir sözlüksel kapsam (modül, fonksiyon, sınıf, comprehension) bilgileri."""

    kind: str  # "module", "function", "class", "comprehension"
    parent: _ScopeInfo | None
    defined: dict[str, int]
    assigned_vars: dict[str, int]
    imports: dict[str, tuple[str, int]]
    globals_declared: set[str]
    nonlocals_declared: set[str]
    loads: list[tuple[str, int, bool]]  # (name, line, is_call)
    used_names: set[str]


class _ScopeCollector(ast.NodeVisitor):
    """AST üzerinde kapsam-duyarlı tanım, import ve kullanım bilgilerini toplar."""

    def __init__(self, call_func_node_ids: set[int]) -> None:
        self._call_func_node_ids = call_func_node_ids
        self.scopes: list[_ScopeInfo] = []
        self._current: _ScopeInfo | None = None
        self._in_annotation = False

    def collect(self, tree: ast.Module) -> list[_ScopeInfo]:
        self.visit(tree)
        return self.scopes

    def _push(self, kind: str) -> _ScopeInfo:
        scope = _ScopeInfo(
            kind=kind,
            parent=self._current,
            defined={},
            assigned_vars={},
            imports={},
            globals_declared=set(),
            nonlocals_declared=set(),
            loads=[],
            used_names=set(),
        )
        self.scopes.append(scope)
        self._current = scope
        return scope

    def _pop(self) -> None:
        if self._current is not None:
            self._current = self._current.parent

    def _define(self, name: str, line: int, track_unused_var: bool = False) -> None:
        assert self._current is not None
        if name not in self._current.defined:
            self._current.defined[name] = line
        if track_unused_var and name not in self._current.assigned_vars:
            self._current.assigned_vars[name] = line

    def _record_target(self, target: ast.AST, track_unused_var: bool = False) -> None:
        if isinstance(target, ast.Name):
            self._define(target.id, getattr(target, "lineno", 1), track_unused_var)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for elt in target.elts:
                self._record_target(elt, track_unused_var)
        elif isinstance(target, ast.Starred):
            self._record_target(target.value, track_unused_var)

    def _record_pattern(self, pattern: ast.AST) -> None:
        if isinstance(pattern, ast.MatchAs):
            if pattern.pattern is not None:
                self._record_pattern(pattern.pattern)
            if pattern.name is not None:
                self._define(pattern.name, getattr(pattern, "lineno", 1), track_unused_var=False)
        elif isinstance(pattern, ast.MatchStar):
            if pattern.name is not None:
                self._define(pattern.name, getattr(pattern, "lineno", 1), track_unused_var=False)
        elif isinstance(pattern, ast.MatchMapping):
            for pat in pattern.patterns:
                self._record_pattern(pat)
            if pattern.rest is not None:
                self._define(pattern.rest, getattr(pattern, "lineno", 1), track_unused_var=False)
        elif isinstance(pattern, ast.MatchSequence):
            for pat in pattern.patterns:
                self._record_pattern(pat)
        elif isinstance(pattern, ast.MatchClass):
            for pat in pattern.patterns:
                self._record_pattern(pat)
            for pat in pattern.kwd_patterns:
                self._record_pattern(pat)
        elif isinstance(pattern, ast.MatchOr):
            for pat in pattern.patterns:
                self._record_pattern(pat)

    def _visit_annotation(self, node: ast.AST | None) -> None:
        if node is None:
            return
        prev = self._in_annotation
        self._in_annotation = True
        self.visit(node)
        self._in_annotation = prev

    def visit_Module(self, node: ast.Module) -> None:
        self._push("module")
        self.generic_visit(node)
        self._pop()

    def _visit_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        # Dekoratörler ve varsayılan değerler çevre kapsamda değerlendirilir.
        for decorator in node.decorator_list:
            self.visit(decorator)
        for default in node.args.defaults:
            self.visit(default)
        for default in node.args.kw_defaults:
            if default is not None:
                self.visit(default)
        self._visit_annotation(node.returns)
        for arg in (
            node.args.posonlyargs
            + node.args.args
            + node.args.kwonlyargs
            + ([node.args.vararg] if node.args.vararg else [])
            + ([node.args.kwarg] if node.args.kwarg else [])
        ):
            self._visit_annotation(arg.annotation)

        self._define(node.name, node.lineno, track_unused_var=False)

        self._push("function")
        for arg in node.args.posonlyargs + node.args.args + node.args.kwonlyargs:
            self._define(arg.arg, arg.lineno, track_unused_var=False)
        if node.args.vararg:
            self._define(node.args.vararg.arg, node.args.vararg.lineno, track_unused_var=False)
        if node.args.kwarg:
            self._define(node.args.kwarg.arg, node.args.kwarg.lineno, track_unused_var=False)

        for stmt in node.body:
            self.visit(stmt)
        self._pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._visit_function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._visit_function(node)

    def visit_Lambda(self, node: ast.Lambda) -> None:
        for default in node.args.defaults:
            self.visit(default)
        for default in node.args.kw_defaults:
            if default is not None:
                self.visit(default)

        self._push("function")
        for arg in node.args.posonlyargs + node.args.args + node.args.kwonlyargs:
            self._define(arg.arg, getattr(arg, "lineno", node.lineno), track_unused_var=False)
        if node.args.vararg:
            self._define(node.args.vararg.arg, getattr(node.args.vararg, "lineno", node.lineno))
        if node.args.kwarg:
            self._define(node.args.kwarg.arg, getattr(node.args.kwarg, "lineno", node.lineno))
        self.visit(node.body)
        self._pop()

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        for decorator in node.decorator_list:
            self.visit(decorator)
        for base in node.bases:
            self.visit(base)
        for kw in node.keywords:
            self.visit(kw.value)

        self._define(node.name, node.lineno, track_unused_var=False)
        self._push("class")
        for stmt in node.body:
            self.visit(stmt)
        self._pop()

    def _visit_comprehension(
        self,
        generators: list[ast.comprehension],
        exprs: list[ast.AST],
    ) -> None:
        # İlk iterable çevre kapsamda değerlendirilir.
        if generators:
            self.visit(generators[0].iter)

        self._push("comprehension")
        for idx, gen in enumerate(generators):
            if idx > 0:
                self.visit(gen.iter)
            self._record_target(gen.target, track_unused_var=False)
            for if_clause in gen.ifs:
                self.visit(if_clause)
        for expr in exprs:
            self.visit(expr)
        self._pop()

    def visit_ListComp(self, node: ast.ListComp) -> None:
        self._visit_comprehension(node.generators, [node.elt])

    def visit_SetComp(self, node: ast.SetComp) -> None:
        self._visit_comprehension(node.generators, [node.elt])

    def visit_GeneratorExp(self, node: ast.GeneratorExp) -> None:
        self._visit_comprehension(node.generators, [node.elt])

    def visit_DictComp(self, node: ast.DictComp) -> None:
        self._visit_comprehension(node.generators, [node.key, node.value])

    def visit_Import(self, node: ast.Import) -> None:
        assert self._current is not None
        for alias in node.names:
            bound = alias.asname if alias.asname else alias.name.split(".")[0]
            self._define(bound, node.lineno, track_unused_var=False)
            self._current.imports[bound] = (alias.name, node.lineno)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        assert self._current is not None
        if node.module == "__future__":
            return
        for alias in node.names:
            if alias.name == "*":
                continue
            bound = alias.asname if alias.asname else alias.name
            self._define(bound, node.lineno, track_unused_var=False)
            display = f"{node.module}.{alias.name}" if node.module else alias.name
            self._current.imports[bound] = (display, node.lineno)

    def visit_Global(self, node: ast.Global) -> None:
        assert self._current is not None
        self._current.globals_declared.update(node.names)

    def visit_Nonlocal(self, node: ast.Nonlocal) -> None:
        assert self._current is not None
        self._current.nonlocals_declared.update(node.names)

    def visit_Assign(self, node: ast.Assign) -> None:
        assert self._current is not None
        self.visit(node.value)
        track_unused = self._current.kind in ("function", "module")
        for target in node.targets:
            if isinstance(target, (ast.Attribute, ast.Subscript)):
                self.visit(target)
            else:
                self._record_target(target, track_unused_var=track_unused)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        assert self._current is not None
        self._visit_annotation(node.annotation)
        if node.value is not None:
            self.visit(node.value)
        track_unused = self._current.kind in ("function", "module") and node.value is not None
        if isinstance(node.target, (ast.Attribute, ast.Subscript)):
            self.visit(node.target)
        else:
            self._record_target(node.target, track_unused_var=track_unused)

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        self.visit(node.value)
        if isinstance(node.target, ast.Name):
            self._record_load(node.target)
            self._define(node.target.id, node.target.lineno, track_unused_var=False)
        else:
            self.visit(node.target)

    def visit_NamedExpr(self, node: ast.NamedExpr) -> None:
        self.visit(node.value)
        self._record_target(node.target, track_unused_var=False)

    def visit_For(self, node: ast.For) -> None:
        self.visit(node.iter)
        self._record_target(node.target, track_unused_var=False)
        for stmt in node.body:
            self.visit(stmt)
        for stmt in node.orelse:
            self.visit(stmt)

    def visit_AsyncFor(self, node: ast.AsyncFor) -> None:
        self.visit(node.iter)
        self._record_target(node.target, track_unused_var=False)
        for stmt in node.body:
            self.visit(stmt)
        for stmt in node.orelse:
            self.visit(stmt)

    def visit_With(self, node: ast.With) -> None:
        for item in node.items:
            self.visit(item.context_expr)
            if item.optional_vars is not None:
                self._record_target(item.optional_vars, track_unused_var=False)
        for stmt in node.body:
            self.visit(stmt)

    def visit_AsyncWith(self, node: ast.AsyncWith) -> None:
        for item in node.items:
            self.visit(item.context_expr)
            if item.optional_vars is not None:
                self._record_target(item.optional_vars, track_unused_var=False)
        for stmt in node.body:
            self.visit(stmt)

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        if node.type is not None:
            self.visit(node.type)
        if node.name is not None:
            self._define(node.name, node.lineno, track_unused_var=False)
        for stmt in node.body:
            self.visit(stmt)

    def visit_Match(self, node: ast.Match) -> None:
        self.visit(node.subject)
        for case in node.cases:
            self._record_pattern(case.pattern)
            if case.guard is not None:
                self.visit(case.guard)
            for stmt in case.body:
                self.visit(stmt)

    def _record_load(self, node: ast.Name) -> None:
        assert self._current is not None
        is_call = id(node) in self._call_func_node_ids
        self._current.used_names.add(node.id)
        if not self._in_annotation:
            self._current.loads.append((node.id, getattr(node, "lineno", 1), is_call))

    def visit_Name(self, node: ast.Name) -> None:
        if isinstance(node.ctx, ast.Load):
            self._record_load(node)
        elif isinstance(node.ctx, ast.Del):
            assert self._current is not None
            self._current.used_names.add(node.id)


def _is_name_visible(name: str, scope: _ScopeInfo) -> bool:
    """Bir ismin mevcut kapsamda veya çevre kapsamlarda tanımlı olup olmadığını kontrol eder."""
    if name in BUILTIN_NAMES:
        return True

    cursor: _ScopeInfo | None = scope
    while cursor is not None:
        # Python'da sınıf gövdesindeki isimler metot gövdesinden doğrudan görünmez.
        if cursor is not scope and cursor.kind == "class":
            cursor = cursor.parent
            continue
        if name in cursor.defined:
            return True
        cursor = cursor.parent
    return False


def _collect_all_used_names(scopes: list[_ScopeInfo]) -> set[str]:
    """Tüm kapsamlarda kullanılan isimlerin birleşimini döndürür."""
    used: set[str] = set()
    for scope in scopes:
        used.update(scope.used_names)
    return used


def _collect_string_exports(tree: ast.Module) -> set[str]:
    """__all__ listesinde metin olarak dışa aktarılan isimleri döndürür."""
    exports: set[str] = set()
    for node in tree.body:
        if isinstance(node, ast.Assign):
            if any(isinstance(t, ast.Name) and t.id == "__all__" for t in node.targets):
                if isinstance(node.value, (ast.List, ast.Tuple, ast.Set)):
                    for elt in node.value.elts:
                        if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                            exports.add(elt.value)
    return exports


# ---------------------------------------------------------------------------
# Ayrı Analiz Kuralı Fonksiyonları
# ---------------------------------------------------------------------------


def check_syntax_error(exc: BaseException) -> list[Finding]:
    """SYN001: Sözdizimi ve ayrıştırma hatalarını kontrollü şekilde raporlar."""
    if isinstance(exc, SyntaxError):
        line = exc.lineno if exc.lineno and exc.lineno > 0 else 1
        detail = f"Satır {line} civarında sözdizimi hatası tespit edildi: {exc.msg}."
        return [_make_finding("SYN001", line=line, description=detail)]
    if isinstance(exc, RecursionError):
        return [
            _make_finding(
                "SYN001",
                line=1,
                description="Kod aşırı derin iç içe yapı içerdiği için güvenli şekilde ayrıştırılamadı.",
            )
        ]
    return [
        _make_finding(
            "SYN001",
            line=1,
            description=f"Kaynak kod ayrıştırılamadı: {exc}.",
        )
    ]


def check_undefined_symbols(context: _AnalysisContext, scopes: list[_ScopeInfo]) -> list[Finding]:
    """UND001 (değişken) ve UND002 (fonksiyon çağrısı) kurallarını çalıştırır."""
    if context.has_wildcard_import:
        return []

    findings: list[Finding] = []
    seen: set[tuple[str, str, int]] = set()

    for scope in scopes:
        for name, line, is_call in scope.loads:
            if name in scope.globals_declared or name in scope.nonlocals_declared:
                continue
            if _is_name_visible(name, scope):
                continue

            rule_id = "UND002" if is_call else "UND001"
            key = (rule_id, name, line)
            if key in seen:
                continue
            seen.add(key)

            if is_call:
                description = (
                    f"Statik kapsam analizine göre '{name}()' fonksiyonu tanımlı veya yerleşik görünmüyor; "
                    "çalışma zamanında NameError oluşabilir."
                )
            else:
                description = (
                    f"Statik kapsam analizine göre '{name}' değişkeni tanımlı görünmüyor; "
                    "çalışma zamanında NameError oluşabilir."
                )
            findings.append(_make_finding(rule_id, line=line, description=description))

    return findings


def check_unused_variables(context: _AnalysisContext, scopes: list[_ScopeInfo]) -> list[Finding]:
    """UNU001: Tanımlanıp hiç kullanılmayan değişkenleri raporlar."""
    findings: list[Finding] = []
    all_used = _collect_all_used_names(scopes)
    exported_names = _collect_string_exports(context.tree)

    for scope in scopes:
        if scope.kind not in ("function", "module"):
            continue
        for name, line in scope.assigned_vars.items():
            if name.startswith("_"):
                continue
            if name in scope.globals_declared or name in scope.nonlocals_declared:
                continue
            if name in exported_names:
                continue
            # Modül düzeyindeki BÜYÜK_HARF sabitleri dışa aktarılıyor olabilir.
            if scope.kind == "module" and name.isupper():
                continue
            if name in all_used:
                continue

            findings.append(
                _make_finding(
                    "UNU001",
                    line=line,
                    description=f"'{name}' değişkenine değer atanmış ancak kod içinde kullanılmadığı görülüyor.",
                )
            )

    return findings


def check_unused_imports(context: _AnalysisContext, scopes: list[_ScopeInfo]) -> list[Finding]:
    """UNU002: İçe aktarılan ancak kullanılmayan import'ları raporlar."""
    findings: list[Finding] = []
    all_used = _collect_all_used_names(scopes)
    exported_names = _collect_string_exports(context.tree)

    for scope in scopes:
        for bound_name, (full_name, line) in scope.imports.items():
            if bound_name.startswith("_"):
                continue
            if bound_name in all_used or bound_name in exported_names:
                continue

            findings.append(
                _make_finding(
                    "UNU002",
                    line=line,
                    description=f"'{full_name}' import edildi ancak kod içinde kullanılmadığı görülüyor.",
                )
            )

    return findings


def _is_empty_except_body(body: list[ast.stmt]) -> bool:
    """except gövdesinin yalnızca pass, ... veya tek docstring'den oluşup oluşmadığını belirler."""
    if not body:
        return True
    for stmt in body:
        if isinstance(stmt, ast.Pass):
            continue
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant):
            if stmt.value.value is Ellipsis or isinstance(stmt.value.value, str):
                continue
        return False
    return True


def check_empty_except(context: _AnalysisContext) -> list[Finding]:
    """EXC001: Boş except bloklarını tespit eder."""
    findings: list[Finding] = []
    for node in ast.walk(context.tree):
        if isinstance(node, ast.ExceptHandler) and _is_empty_except_body(node.body):
            findings.append(
                _make_finding(
                    "EXC001",
                    line=node.lineno,
                    description="except bloğu boş bırakılmış; oluşan hatalar sessizce yutulacaktır.",
                )
            )
    return findings


def check_broad_except(context: _AnalysisContext) -> list[Finding]:
    """EXC002: Çıplak except veya Exception/BaseException yakalamalarını tespit eder."""
    findings: list[Finding] = []
    for node in ast.walk(context.tree):
        if not isinstance(node, ast.ExceptHandler):
            continue

        if node.type is None:
            findings.append(
                _make_finding(
                    "EXC002",
                    line=node.lineno,
                    description="Çıplak 'except:' bloğu KeyboardInterrupt dahil tüm hataları yakalayabilir.",
                )
            )
        elif isinstance(node.type, ast.Name) and node.type.id in ("Exception", "BaseException"):
            findings.append(
                _make_finding(
                    "EXC002",
                    line=node.lineno,
                    description=(
                        f"Geniş kapsamlı 'except {node.type.id}' kullanımı beklenmeyen hataları maskeleyebilir."
                    ),
                )
            )
    return findings


def _is_direct_builtin_call(node: ast.Call, func_name: str) -> bool:
    """Doğrudan eval()/exec() veya builtins.eval()/builtins.exec() çağrısını ayırt eder."""
    if isinstance(node.func, ast.Name) and node.func.id == func_name:
        return True
    if (
        isinstance(node.func, ast.Attribute)
        and node.func.attr == func_name
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id == "builtins"
    ):
        return True
    return False


def check_dangerous_eval(context: _AnalysisContext) -> list[Finding]:
    """SEC001: Tehlikeli eval() çağrılarını tespit eder (model.eval() gibi metotları hariç tutar)."""
    findings: list[Finding] = []
    for node in ast.walk(context.tree):
        if isinstance(node, ast.Call) and _is_direct_builtin_call(node, "eval"):
            findings.append(
                _make_finding(
                    "SEC001",
                    line=node.lineno,
                    description="Doğrudan eval() kullanımı güvenli değildir ve kod enjeksiyonuna açık olabilir.",
                )
            )
    return findings


def check_dangerous_exec(context: _AnalysisContext) -> list[Finding]:
    """SEC002: Tehlikeli exec() çağrılarını tespit eder."""
    findings: list[Finding] = []
    for node in ast.walk(context.tree):
        if isinstance(node, ast.Call) and _is_direct_builtin_call(node, "exec"):
            findings.append(
                _make_finding(
                    "SEC002",
                    line=node.lineno,
                    description="Doğrudan exec() kullanımı keyfi kod çalıştırma riski doğurur.",
                )
            )
    return findings


def _looks_like_secret_literal(name: str, value_node: ast.AST | None) -> bool:
    """İsim ve değerin sabit gömülü gizli bilgi şüphesi taşıyıp taşımadığını kontrol eder."""
    if not SENSITIVE_NAME_PATTERN.search(name):
        return False
    if not isinstance(value_node, ast.Constant) or not isinstance(value_node.value, str):
        return False

    cleaned = value_node.value.strip().lower()
    if cleaned in PLACEHOLDER_SECRETS or len(cleaned) < 4:
        return False
    if cleaned.startswith(("your_", "<", "${", "env:")):
        return False
    return True


def check_hardcoded_secrets(context: _AnalysisContext) -> list[Finding]:
    """SEC003: Sabit şifre/API anahtarı şüphesi olan atama ve parametreleri tespit eder."""
    findings: list[Finding] = []

    for node in ast.walk(context.tree):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and _looks_like_secret_literal(target.id, node.value):
                    findings.append(
                        _make_finding(
                            "SEC003",
                            line=node.lineno,
                            description=(
                                f"'{target.id}' değişkenine sabit metin atanmış; "
                                "gömülü şifre veya API anahtarı şüphesi bulunuyor."
                            ),
                        )
                    )
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            if _looks_like_secret_literal(node.target.id, node.value):
                findings.append(
                    _make_finding(
                        "SEC003",
                        line=node.lineno,
                        description=(
                            f"'{node.target.id}' değişkenine sabit metin atanmış; "
                            "gömülü şifre veya API anahtarı şüphesi bulunuyor."
                        ),
                    )
                )
        elif isinstance(node, ast.keyword) and node.arg:
            if _looks_like_secret_literal(node.arg, node.value):
                findings.append(
                    _make_finding(
                        "SEC003",
                        line=getattr(node.value, "lineno", None),
                        description=(
                            f"'{node.arg}' parametresine sabit metin verilmiş; "
                            "gömülü şifre veya API anahtarı şüphesi bulunuyor."
                        ),
                    )
                )

    return findings


def _scan_block_for_unreachable(stmts: list[ast.stmt], findings: list[Finding]) -> None:
    """Bir ifade bloğunda sonlandırıcı deyimden sonra gelen ilk erişilemeyen satırı raporlar."""
    terminated_by: str | None = None
    reported = False

    for stmt in stmts:
        if terminated_by is not None:
            if not reported:
                findings.append(
                    _make_finding(
                        "FLW001",
                        line=stmt.lineno,
                        description=(
                            f"'{terminated_by}' ifadesinden sonra bu satıra hiçbir zaman ulaşılamaz."
                        ),
                    )
                )
                reported = True
            continue

        if isinstance(stmt, TERMINATING_STATEMENTS):
            terminated_by = type(stmt).__name__.lower()


def check_unreachable_code(context: _AnalysisContext) -> list[Finding]:
    """FLW001: return/raise/break/continue sonrasında kalan ulaşılamayan kodu tespit eder."""
    findings: list[Finding] = []
    block_fields = ("body", "orelse", "finalbody")

    for node in ast.walk(context.tree):
        for field_name in block_fields:
            block = getattr(node, field_name, None)
            if isinstance(block, list) and block and all(isinstance(s, ast.stmt) for s in block):
                _scan_block_for_unreachable(block, findings)

    return findings


def check_suspicious_comparisons(context: _AnalysisContext) -> list[Finding]:
    """CMP001: None/bool ile ==/!=, sabit değerle is/is not ve özdeş ifade karşılaştırmaları."""
    findings: list[Finding] = []

    for node in ast.walk(context.tree):
        if not isinstance(node, ast.Compare):
            continue

        left = node.left
        for op, right in zip(node.ops, node.comparators):
            if isinstance(op, (ast.Eq, ast.NotEq)):
                if isinstance(right, ast.Constant) and right.value is None:
                    suggested = "is None" if isinstance(op, ast.Eq) else "is not None"
                    findings.append(
                        _make_finding(
                            "CMP001",
                            line=node.lineno,
                            description="None ile '==' veya '!=' karşılaştırması yerine kimlik karşılaştırması önerilir.",
                            suggestion=f"Karşılaştırmayı '{suggested}' olarak yazın.",
                        )
                    )
                elif isinstance(left, ast.Constant) and left.value is None:
                    suggested = "is None" if isinstance(op, ast.Eq) else "is not None"
                    findings.append(
                        _make_finding(
                            "CMP001",
                            line=node.lineno,
                            description="None ile '==' veya '!=' karşılaştırması yerine kimlik karşılaştırması önerilir.",
                            suggestion=f"Karşılaştırmayı '{suggested}' olarak yazın.",
                        )
                    )
                elif isinstance(right, ast.Constant) and isinstance(right.value, bool):
                    findings.append(
                        _make_finding(
                            "CMP001",
                            line=node.lineno,
                            description=f"'{right.value}' ile '=='/'!=' karşılaştırması gereksiz veya yanıltıcı olabilir.",
                            suggestion="Koşul ifadesini doğrudan (if degisken / if not degisken) kullanın.",
                        )
                    )
                elif isinstance(left, ast.Name) and isinstance(right, ast.Name) and left.id == right.id:
                    findings.append(
                        _make_finding(
                            "CMP001",
                            line=node.lineno,
                            description=f"'{left.id}' değişkeni kendisiyle karşılaştırılıyor; yazım hatası olabilir.",
                            suggestion="Karşılaştırmanın sağ ve sol tarafındaki değişken adlarını kontrol edin.",
                        )
                    )
            elif isinstance(op, (ast.Is, ast.IsNot)):
                if isinstance(right, ast.Constant) and not isinstance(right.value, (bool, type(None))):
                    findings.append(
                        _make_finding(
                            "CMP001",
                            line=node.lineno,
                            description="Sabit sayı/metin değerleriyle 'is'/'is not' kullanımı beklenmeyen sonuç verebilir.",
                            suggestion="Değer karşılaştırması için '==' veya '!=' operatörünü kullanın.",
                        )
                    )
                elif isinstance(left, ast.Constant) and not isinstance(left.value, (bool, type(None))):
                    findings.append(
                        _make_finding(
                            "CMP001",
                            line=node.lineno,
                            description="Sabit sayı/metin değerleriyle 'is'/'is not' kullanımı beklenmeyen sonuç verebilir.",
                            suggestion="Değer karşılaştırması için '==' veya '!=' operatörünü kullanın.",
                        )
                    )

            left = right

    return findings


def check_long_functions(context: _AnalysisContext) -> list[Finding]:
    """QUA001: Belirlenen satır sınırını aşan uzun fonksiyonları tespit eder."""
    findings: list[Finding] = []
    for node in ast.walk(context.tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            end_lineno = getattr(node, "end_lineno", node.lineno) or node.lineno
            length = end_lineno - node.lineno + 1
            if length > MAX_FUNCTION_LINES:
                findings.append(
                    _make_finding(
                        "QUA001",
                        line=node.lineno,
                        description=(
                            f"'{node.name}' fonksiyonu {length} satır uzunluğunda "
                            f"(önerilen üst sınır: {MAX_FUNCTION_LINES})."
                        ),
                    )
                )
    return findings


def check_too_many_arguments(context: _AnalysisContext) -> list[Finding]:
    """QUA002: Çok fazla parametre alan fonksiyonları tespit eder."""
    findings: list[Finding] = []
    for node in ast.walk(context.tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        params = [
            arg.arg
            for arg in (node.args.posonlyargs + node.args.args + node.args.kwonlyargs)
        ]
        if params and params[0] in ("self", "cls"):
            params = params[1:]
        if len(params) > MAX_FUNCTION_ARGUMENTS:
            findings.append(
                _make_finding(
                    "QUA002",
                    line=node.lineno,
                    description=(
                        f"'{node.name}' fonksiyonu {len(params)} parametre alıyor "
                        f"(önerilen üst sınır: {MAX_FUNCTION_ARGUMENTS})."
                    ),
                )
            )
    return findings


def _is_mutable_default(node: ast.AST | None) -> bool:
    """Varsayılan argümanın liste, sözlük veya set olup olmadığını kontrol eder."""
    if node is None:
        return False
    if isinstance(node, (ast.List, ast.Dict, ast.Set)):
        return True
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id in ("list", "dict", "set")
    ):
        return True
    return False


def check_mutable_default_args(context: _AnalysisContext) -> list[Finding]:
    """QUA003: Değiştirilebilir varsayılan argümanları tespit eder."""
    findings: list[Finding] = []
    for node in ast.walk(context.tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        defaults = list(node.args.defaults) + [d for d in node.args.kw_defaults if d is not None]
        if any(_is_mutable_default(default) for default in defaults):
            findings.append(
                _make_finding(
                    "QUA003",
                    line=node.lineno,
                    description=(
                        f"'{node.name}' fonksiyonunda değiştirilebilir varsayılan argüman "
                        "(list/dict/set) kullanılmış."
                    ),
                )
            )
    return findings


def check_line_lengths(context: _AnalysisContext) -> list[Finding]:
    """QUA004: Okunabilirlik için aşırı uzun kod satırlarını tespit eder."""
    findings: list[Finding] = []
    for line_no, line_text in enumerate(context.lines, start=1):
        if len(line_text) > MAX_LINE_LENGTH:
            findings.append(
                _make_finding(
                    "QUA004",
                    line=line_no,
                    description=(
                        f"Satır {len(line_text)} karakter uzunluğunda "
                        f"(önerilen üst sınır: {MAX_LINE_LENGTH})."
                    ),
                )
            )
    return findings


_CONTEXT_RULES: tuple[Callable[[_AnalysisContext], list[Finding]], ...] = (
    check_empty_except,
    check_broad_except,
    check_dangerous_eval,
    check_dangerous_exec,
    check_hardcoded_secrets,
    check_unreachable_code,
    check_suspicious_comparisons,
    check_long_functions,
    check_too_many_arguments,
    check_mutable_default_args,
    check_line_lengths,
)


def analyze_code(source_code: str) -> tuple[str, list[dict[str, Any]]]:
    """Python kaynak kodunu çalıştırmadan statik analiz eder.

    Döndürür:
        (status, findings)
        status: 'clean' | 'issues_found' | 'syntax_error'
        findings: API ve veritabanına uygun bulgu sözlükleri listesi
    """
    try:
        tree = ast.parse(source_code)
    except (SyntaxError, IndentationError, TabError, ValueError, RecursionError) as exc:
        syntax_findings = [f.to_dict() for f in check_syntax_error(exc)]
        return "syntax_error", syntax_findings

    context = _build_context(source_code, tree)
    scopes = _ScopeCollector(context.call_func_node_ids).collect(tree)

    findings: list[Finding] = []
    findings.extend(check_undefined_symbols(context, scopes))
    findings.extend(check_unused_variables(context, scopes))
    findings.extend(check_unused_imports(context, scopes))

    for rule_fn in _CONTEXT_RULES:
        findings.extend(rule_fn(context))

    findings.sort(key=lambda item: (item.line or 0, item.rule_id))
    status = "issues_found" if findings else "clean"
    return status, [item.to_dict() for item in findings]
