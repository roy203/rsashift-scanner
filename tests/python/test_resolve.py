import pytest

from rsashift.analyzers.python.parse import iter_nodes, parse
from rsashift.analyzers.python.resolve import ModuleScope


def _calls(src: str) -> list[tuple[int, str | None]]:
    tree = parse(src.encode())
    scope = ModuleScope.build(tree.root_node)
    out = []
    for node in iter_nodes(tree.root_node):
        if node.type == "call":
            r = scope.resolve(node.child_by_field_name("function"))
            out.append((node.start_point[0] + 1, r.qualname if r else None))
    return out


@pytest.mark.parametrize(
    ("src", "expected"),
    [
        ("import hashlib\nhashlib.md5()\n", "hashlib.md5"),
        ("import hashlib as h\nh.md5()\n", "hashlib.md5"),
        ("from hashlib import md5\nmd5()\n", "hashlib.md5"),
        ("from hashlib import md5 as m\nm()\n", "hashlib.md5"),
        (
            "import cryptography.hazmat.primitives.asymmetric.rsa\n"
            "cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key()\n",
            "cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key",
        ),
        (
            "from cryptography.hazmat.primitives.asymmetric import rsa\n"
            "rsa.generate_private_key()\n",
            "cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key",
        ),
        ("import Crypto.Cipher.AES as A\nA.new()\n", "Crypto.Cipher.AES.new"),
        ("import hashlib\ngetattr(hashlib, 'md5')()\n", "hashlib.md5"),
    ],
)
def test_alias_forms(src: str, expected: str) -> None:
    assert expected in [q for _, q in _calls(src)]


def test_relative_import_is_local() -> None:
    calls = _calls("from . import hashlib\nhashlib.md5()\n")
    assert all(q is None or not q.startswith("hashlib") for _, q in calls)


def test_wildcard_marks_resolution() -> None:
    tree = parse(b"from hashlib import *\nmd5()\n")
    scope = ModuleScope.build(tree.root_node)
    call = next(n for n in iter_nodes(tree.root_node) if n.type == "call")
    r = scope.resolve(call.child_by_field_name("function"))
    assert r is not None and r.qualname == "hashlib.md5" and r.via_wildcard


def test_shadowing_after_rebind() -> None:
    calls = dict(_calls("import hashlib\nhashlib.md5()\nhashlib = object()\nhashlib.md5()\n"))
    assert calls[2] == "hashlib.md5"
    assert calls[4] is None


def test_parameter_shadows_inside_function_only() -> None:
    src = "import hashlib\ndef f(hashlib):\n    hashlib.md5()\nhashlib.md5()\n"
    calls = dict(_calls(src))
    assert calls[3] is None
    assert calls[4] == "hashlib.md5"


def test_import_inside_function_scoped() -> None:
    src = "def f():\n    import hashlib\n    hashlib.md5()\nhashlib.md5()\n"
    calls = dict(_calls(src))
    assert calls[3] == "hashlib.md5"
    assert calls[4] is None


def test_dynamic_getattr_unresolved() -> None:
    tree = parse(b"import hashlib\nname = input()\ngetattr(hashlib, name)()\n")
    scope = ModuleScope.build(tree.root_node)
    outer = next(
        n
        for n in iter_nodes(tree.root_node)
        if n.type == "call" and n.child_by_field_name("function").type == "call"
    )
    r = scope.resolve(outer.child_by_field_name("function"))
    assert r is not None and r.dynamic and r.qualname == "hashlib.*"


def test_syntax_errors_counted_and_tolerated() -> None:
    src = "import hashlib\nx = = 1\nhashlib.md5()\n"
    tree = parse(src.encode())
    from rsashift.analyzers.python.parse import count_errors

    assert count_errors(tree.root_node) >= 1
    assert (3, "hashlib.md5") in _calls(src)


def test_deep_nesting_no_recursion_error() -> None:
    src = "x = " + "(" * 3000 + "1" + ")" * 3000 + "\n"
    tree = parse(src.encode())
    assert sum(1 for _ in iter_nodes(tree.root_node)) > 3000
