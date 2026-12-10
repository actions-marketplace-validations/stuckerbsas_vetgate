"""Dependency-injection registrations (ASP.NET Core `IServiceCollection`): one call -> [(service, implementation|None, lifetime)].

The .scm only marks the call (`@di`, a whitelisted method name); the shape of the call is read here from the tree:
`AddScoped<I, C>()`, `AddSingleton<C>()`, `AddScoped<I>(sp => new C(..))`, `AddScoped<I>(sp => sp.GetRequiredService<C>())`,
`AddSingleton(new C(..))`, `AddSingleton(typeof(I), typeof(C))`, `AddHostedService<T>()`, `AddDbContext<T>(..)`, `AddHttpClient<I, C>()`.
A registration whose service type cannot be read (`AddSingleton(someValue)`, a named `AddHttpClient("x")`) is skipped."""
from __future__ import annotations

import re

LIFE = (("HostedService", "Hosted"), ("DbContext", "DbContext"), ("HttpClient", "HttpClient"),
        ("Scoped", "Scoped"), ("Singleton", "Singleton"), ("Transient", "Transient"))
# calls inside a factory lambda that hand back an instance of their type argument
_FACTORY_GEN = re.compile(r"^(CreateInstance|GetRequiredService|GetService|GetRequiredKeyedService|GetKeyedService)$")


def _t(src, n):
    return src[n.start_byte:n.end_byte].decode("utf-8", "replace")


def short(t: str) -> str:
    """`Shop.Services.IFoo<Bar>?` -> `IFoo`; `global::A.B` -> `B`."""
    t = re.sub(r"<.*", "", t).replace("?", "").replace("global::", "").strip()
    return t.split(".")[-1].strip() if t else ""


def _life(method: str) -> str:
    return next((v for k, v in LIFE if k in method), "Scoped")


def _type_args(gen):
    tal = next((c for c in gen.named_children if c.type == "type_argument_list"), None)
    return [c for c in tal.named_children] if tal is not None else []


def _returned(expr):
    """The expressions a factory can return: unwrap `?:`, `??`, casts, parentheses, awaits, switch arms; block bodies: `return x;`."""
    out, todo = [], [expr]
    while todo:
        e = todo.pop()
        if e is None:
            continue
        if e.type == "block":
            todo += [r.named_children[0] for r in _returns(e) if r.named_children]
        elif e.type == "conditional_expression":
            todo += [e.child_by_field_name("consequence"), e.child_by_field_name("alternative")]
        elif e.type == "cast_expression":
            todo.append(e.child_by_field_name("value"))
        elif e.type == "binary_expression":
            if _op(e) == "??":
                todo += [e.child_by_field_name("left"), e.child_by_field_name("right")]
        elif e.type in ("parenthesized_expression", "await_expression"):
            todo += e.named_children[-1:]
        elif e.type == "switch_expression":
            todo += [a.named_children[-1] for a in e.named_children if a.type == "switch_expression_arm" and a.named_children]
        else:
            out.append(e)
    return out


def _op(e):
    o = e.child_by_field_name("operator")
    return o.type if o is not None else ""


def _returns(block):
    """return statements of this block, not of nested lambdas / local functions."""
    out, todo = [], list(block.named_children)
    while todo:
        n = todo.pop()
        if n.type == "return_statement":
            out.append(n)
        elif n.type not in ("lambda_expression", "anonymous_method_expression", "local_function_statement"):
            todo += n.named_children
    return out


def _made_type(e, src):
    """Type an expression produces: `new C(..)`, `X.CreateInstance<C>(..)`, `sp.GetRequiredService<C>()`; else None."""
    if e.type == "object_creation_expression":
        ty = e.child_by_field_name("type")
        return short(_t(src, ty)) if ty is not None else None
    if e.type == "invocation_expression":
        fn = e.child_by_field_name("function")
        gen = fn.child_by_field_name("name") if fn is not None and fn.type == "member_access_expression" else fn
        if gen is not None and gen.type == "generic_name" and gen.named_children and _FACTORY_GEN.match(_t(src, gen.named_children[0])):
            ta = _type_args(gen)
            return short(_t(src, ta[0])) if ta else None
    return None


def _impls(arg, src):
    """Implementation types an argument hands to the container (instance, factory lambda, typeof)."""
    if arg.type == "typeof_expression":
        ty = arg.child_by_field_name("type")
        return [short(_t(src, ty))] if ty is not None else []
    if arg.type in ("lambda_expression", "anonymous_method_expression"):
        body = arg.child_by_field_name("body")
        exprs = _returned(body) if body is not None else []
    else:
        exprs = _returned(arg)
    out = []
    for e in exprs:
        t = _made_type(e, src)
        if t and t not in out:
            out.append(t)
    return out


def cs_registrations(node, src: bytes):
    """invocation_expression of a whitelisted Add*/TryAdd* method -> [(service, impl|None, life)]."""
    fn = node.child_by_field_name("function")
    if fn is None or fn.type != "member_access_expression":
        return []
    nm = fn.child_by_field_name("name")
    if nm is None:
        return []
    method = _t(src, nm.named_children[0]) if nm.type == "generic_name" else _t(src, nm)
    life = _life(method)
    targs = [short(_t(src, t)) for t in _type_args(nm)] if nm.type == "generic_name" else []
    argl = node.child_by_field_name("arguments")
    args = [a.named_children[-1] for a in (argl.named_children if argl is not None else []) if a.type == "argument" and a.named_children]
    if "Keyed" in method and args:
        args = args[1:]                     # AddKeyedScoped<I, C>(key, ...): the key is not a type
    if life == "HttpClient":
        args = [a for a in args if a.type != "string_literal"]
    found = []
    for a in args:
        found += [t for t in _impls(a, src) if t not in found]
    if len(targs) >= 2:
        return [(targs[0], targs[1], life)]
    if len(targs) == 1:
        if not args:
            return [(targs[0], targs[0], life)]
        if found:
            return [(targs[0], t, life) for t in found]
        # AddDbContext<T>(options => ...) / AddHttpClient<T>(c => ...): the lambda configures, it does not build; T is the type
        if life in ("DbContext", "HttpClient", "Hosted"):
            return [(targs[0], targs[0], life)]
        return [(targs[0], None, life)]
    if life in ("HttpClient", "DbContext", "Hosted"):
        return []
    ty = [a for a in args if a.type == "typeof_expression"]
    if len(ty) == 2:
        return [(short(_t(src, ty[0].child_by_field_name("type"))), short(_t(src, ty[1].child_by_field_name("type"))), life)]
    if len(ty) == 1:
        rest = [t for a in args if a.type != "typeof_expression" for t in _impls(a, src)]
        s = short(_t(src, ty[0].child_by_field_name("type")))
        return [(s, t, life) for t in rest] or [(s, s, life)]
    if args and args[0].type == "object_creation_expression" and found:
        return [(found[0], found[0], life)]
    return []
