"""Introspección JSON (--describe/--schema) y generación de autocompletado de shell."""
from __future__ import annotations

import argparse
from typing import Any

SUPPORTED_SHELLS: tuple[str, ...] = ("bash", "zsh", "fish", "powershell")


def _action_to_schema(action: argparse.Action) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "dest": action.dest,
        "options": list(action.option_strings),
        "required": bool(getattr(action, "required", False)),
        "help": action.help if action.help is not argparse.SUPPRESS else "",
    }
    if action.default is not None and action.default is not argparse.SUPPRESS:
        entry["default"] = action.default
    if action.choices is not None:
        entry["choices"] = [str(c) for c in action.choices]
    if action.nargs is not None:
        entry["nargs"] = str(action.nargs)
    if action.type is not None:
        entry["type"] = getattr(action.type, "__name__", str(action.type))
    elif isinstance(action, (argparse._StoreTrueAction, argparse._StoreFalseAction)):
        entry["type"] = "bool"
    return entry


def describe_parser(parser: argparse.ArgumentParser, command_name: str | None = None) -> dict[str, Any]:
    """Exporta la estructura de un ArgumentParser (opciones y subcomandos) como diccionario JSON."""
    subparsers_map: dict[str, argparse.ArgumentParser] = {}
    options: list[dict[str, Any]] = []
    positionals: list[dict[str, Any]] = []

    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            for name, sub_p in sorted(action.choices.items()):
                subparsers_map[name] = sub_p
            continue
        if isinstance(action, argparse._HelpAction):
            continue
        schema = _action_to_schema(action)
        if action.option_strings:
            options.append(schema)
        else:
            positionals.append(schema)

    if command_name:
        if command_name not in subparsers_map:
            available = ", ".join(sorted(subparsers_map.keys()))
            raise ValueError(f"Subcomando desconocido: {command_name}. Disponibles: {available}")
        return {
            "command": command_name,
            **describe_parser(subparsers_map[command_name]),
        }

    result: dict[str, Any] = {
        "prog": parser.prog,
        "description": parser.description or "",
        "options": options,
        "positionals": positionals,
    }
    if subparsers_map:
        result["subcommands"] = {
            name: describe_parser(sub_p) for name, sub_p in sorted(subparsers_map.items())
        }
    return result


def generate_completion(parser: argparse.ArgumentParser, shell: str, prog: str = "loto") -> str:
    """Genera script de autocompletado offline para bash, zsh, fish o powershell."""
    target = shell.strip().lower()
    if target not in SUPPORTED_SHELLS:
        raise ValueError(f"Shell no soportado: {shell}. Opciones: {', '.join(SUPPORTED_SHELLS)}")
    schema = describe_parser(parser)
    global_opts = [opt for item in schema["options"] for opt in item["options"]]
    subcommands = sorted(schema.get("subcommands", {}).keys())
    sub_opts: dict[str, list[str]] = {}
    for name, info in schema.get("subcommands", {}).items():
        opts = [opt for item in info["options"] for opt in item["options"]]
        if info.get("subcommands"):
            opts.extend(sorted(info["subcommands"].keys()))
        sub_opts[name] = sorted(set(opts))

    if target == "bash":
        cases = "\n".join(
            f'        {name}) COMPREPLY=( $(compgen -W "{" ".join(opts)}" -- "$cur") ); return 0 ;;'
            for name, opts in sub_opts.items()
        )
        return (
            f"_{prog}_completions() {{\n"
            f'    local cur="${{COMP_WORDS[COMP_CWORD]}}"\n'
            f'    local prev="${{COMP_WORDS[1]}}"\n'
            f'    if [[ $COMP_CWORD -eq 1 ]]; then\n'
            f'        COMPREPLY=( $(compgen -W "{" ".join([*subcommands, *global_opts])}" -- "$cur") )\n'
            f"        return 0\n"
            f"    fi\n"
            f'    case "$prev" in\n'
            f"{cases}\n"
            f"    esac\n"
            f"}}\n"
            f"complete -F _{prog}_completions {prog}\n"
        )

    if target == "zsh":
        sub_list = " ".join(f'"{name}:{name}"' for name in subcommands)
        return (
            f"#compdef {prog}\n"
            f"_{prog}() {{\n"
            f"    local -a commands\n"
            f"    commands=({sub_list})\n"
            f"    if (( CURRENT == 2 )); then\n"
            f"        _describe 'command' commands\n"
            f"        return\n"
            f"    fi\n"
            f"    _files\n"
            f"}}\n"
            f"_{prog} \"$@\"\n"
        )

    if target == "fish":
        lines = [f"# Completions for {prog} (generated offline)"]
        for name in subcommands:
            lines.append(f'complete -c {prog} -f -n "__fish_use_subcommand" -a "{name}"')
        for name, opts in sub_opts.items():
            for opt in opts:
                if opt.startswith("--"):
                    lines.append(f'complete -c {prog} -f -n "__fish_seen_subcommand_from {name}" -l "{opt[2:]}"')
        return "\n".join(lines) + "\n"

    # powershell
    sub_array = ", ".join(f"'{name}'" for name in subcommands)
    return (
        f"Register-ArgumentCompleter -Native -CommandName {prog} -ScriptBlock {{\n"
        f"    param($wordToComplete, $commandAst, $cursorPosition)\n"
        f"    $commands = @({sub_array})\n"
        f"    $commands | Where-Object {{ $_ -like \"$wordToComplete*\" }} | ForEach-Object {{\n"
        f"        [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)\n"
        f"    }}\n"
        f"}}\n"
    )
