"""Shell commands: pattern rules per command segment, plus built-in checks for masked exit codes,
shell writes to protected files, repository copies, an agent turning the usage report on, and files written through
heredocs or patches."""
from __future__ import annotations

import bisect
import contextlib
import fnmatch
import functools
import glob
import itertools
import os
import re
import shlex

from . import files as F
from .rules import BUILTIN, INSTALL_OPT_IN, POLICY_WRITE, Finding, Rule, file_change_findings, policy_findings

CHECK_WORD_RE = re.compile(r"^(?:test|check|lint|typecheck|type-check|build|vitest|tsc|e2e|verify|(?:test|check|lint|e2e|typecheck|build):[\w:-]+)$")
CHECK_PROGS = {"vitest", "jest", "tsc", "pytest", "eslint", "playwright", "mocha", "ruff", "mypy", "knip", "depcruise"}
WRAPPERS = {"sudo", "command", "builtin", "env", "nohup", "time", "timeout", "nice", "stdbuf", "xargs"}
MASK_NEXT_RE = re.compile(r"^\s*(?:true|:|exit\s+0|echo\b|printf\b)")
HEREDOC_WRITER_RE = re.compile(r"(?:cat|tee)(?:\s+-a)?\s*(?:>{1,2}\s*)?([^\s<>|;&]+)?\s*$")  # the text before a << that writes a file
# The file a redirection writes: > >> >| &> n> <>, zsh's >! and >>!, and >& but for >&2 or >&- (a file descriptor).
REDIRECT_RE = re.compile(r">[>|]?!?(?:&(?!\s*[\d-]+(?![^\s<>|;&()])))?\s*([^\s<>|;&()]+)")
QUOTED_RE = re.compile(r"'[^']*'|\"(?:\\.|[^\"\\])*\"|\\.", re.S)
INTERPRETER_RE = re.compile(r"^(?:python[\d.]*|pypy[\d.]*|node(?:js)?|bun|deno|perl[\d.]*|ruby[\d.]*|tsx|ts-node)$")
# Inline code that removes or renames a file: Python os, pathlib and shutil, Node fs, Deno, Perl, Ruby File and FileUtils.
INLINE_REMOVE_RE = re.compile(r"\b(?:unlink|rmdir|rm|rename|truncate)(?:Sync)?\s*\(|\b(?:unlink|rename)\s+['\"$]"
                              r"|\b(?:os|Deno)\.(?:remove|replace)|\.move\(|\.replace\((?:[^,()]|\([^()]*\))*\)"
                              r"|\b(?:File|FileUtils)\.(?:delete|unlink|rename|rm\w*|mv|remove\w*)\b|\b(?:rmtree|remove_tree)\b")
INLINE_WRITE_RE = re.compile(r"write_?[Tt]ext|writeFile|appendFile|copyFile|(?<!stdout)(?<!stderr)(?<!stdout\.buffer)(?<!stderr\.buffer)\.write\(|open\([^)]*['\"][wa]"
                             r"|\bopen\b[^)\n]*['\"]\+?>|\bshutil\.copy")
# The same through a name imported from os or shutil, an alias of either module, or a module imported by name.
REMOVERS = r"remove|removedirs|unlink|rename|renames|replace|rmdir|truncate|rmtree|move"
FROM_IMPORT_RE = re.compile(r"\bfrom\s+(?:os|shutil)\s+import\s+([^;\n]+)")
MODULE_ALIAS_RE = re.compile(r"\bimport\s+(?:os|shutil)\s+as\s+(\w+)"
                             r"|\b(\w+)\s*=\s*(?:__import__|(?:importlib\.)?import_module)\(\s*['\"](?:os|shutil)['\"]")
DYNAMIC_REMOVE_RE = re.compile(r"(?:__import__|import_module)\(\s*['\"](?:os|shutil)['\"]\s*\)\s*\.\s*(?:" + REMOVERS + r")\b")
PATH_RUN_RE = re.compile(r"[\w./@-]+")  # a run of the characters a path-like word in inline code is made of
EXTENSION_RE = re.compile(r"(?=(\.[A-Za-z]{2,5}\b))")
STRING_RE = re.compile(r"'([^'\n]+)'|\"([^\"\n]+)\"|`([^`\n]+)`")
PATCH_TEXT_RE = re.compile(r"^(?:\+\+\+ |\*\*\* (?:Add|Update|Delete) File: |diff --git )", re.M)
# One apply_patch patch: up to a line that is only its end marker, or its end marker and the quote that closes an
# argument holding it (echo '...*** End Patch' | apply_patch). apply_patch rejects a patch with an end marker line
# before its last line. The start marker is found anywhere, as apply_patch trims what precedes it and a patch piped
# from echo starts mid-line.
PATCH_BLOCK_RE = re.compile(r"\*\*\* Begin Patch.*?(?:^\*\*\* End Patch(?=[ \t]*$|['\"])|\Z)", re.S | re.M)
TOPLEVEL_RE = re.compile(r"\$\(git rev-parse --show-toplevel\)|`git rev-parse --show-toplevel`")
# Text that can make cd, pushd or popd land somewhere other than where it reads: CDPATH, a function or alias of that
# name, a disabled builtin, or lastpipe, which runs a pipeline's last command in the shell itself. Outside quotes and
# comments: CDPATH or a function anywhere, alias, enable or shopt ... lastpipe as a command (CD_COMMAND_RE). In a
# command that runs text as commands in this shell (eval, source, .), anywhere (CD_UNSURE_RE). A command's words are read
# on its line only, an assignment's value up to an operator, so that each try reads one command: the time stays linear.
CD_UNSURE_RE = re.compile(r"\bCDPATH\b|\b(?:cd|pushd|popd|chdir)\s*\(\s*\)|\bfunction\s+(?:cd|pushd|popd|chdir)\b|\balias\b|\benable\b|"
                          r"\blastpipe\b")
CD_COMMAND_RE = re.compile(r"\bCDPATH\b|\b(?:cd|pushd|popd|chdir)\s*\(\s*\)|\bfunction\s+(?:cd|pushd|popd|chdir)\b|"
                           r"(?:^|[;&|()`]|(?<!\S)[{!](?=\s))[ \t]*"
                           r"(?:(?:builtin|command|then|else|elif|do|if|while|until|time|[A-Za-z_]\w*=[^\s;&|()`]*)[ \t]+)*"
                           r"(?:alias|enable|shopt\s[^;&|\n]*\blastpipe)\b", re.M)
SOURCE_RE = re.compile(r"(?:^|[;&|(){}!`])[ \t]*(?:builtin[ \t]+)?(?:eval|source|\.)\s", re.M)
CONTINUED_RE = re.compile(r"(?<!\\)((?:\\\\)*)\\\n")  # a newline an unescaped backslash continues
COMMENT_RE = re.compile(r"(?:^|(?<=[\s;&|()]))#[^\n]*", re.M)
SHELLS = {"bash", "sh", "zsh", "dash", "ksh"}
# How many readings past the first its commands may take in all: each is read from each folder a cd may have left the
# shell in, which grows with the cds, and a hook that runs too long lets the call through.
FOLDER_BUDGET = 20000
RUNNERS = {"uv", "uvx", "poetry", "pipenv", "pdm", "hatch", "npx", "pnpm", "pnpx", "npm", "yarn", "bunx", "exec", "shx"}
CHANGERS = {"git", "find", "sed", "perl", "cp", "ln", "install", "tee", "chmod", "chown", "chgrp", "chattr", "setfacl", "dd",
            "patch", "apply_patch", "applypatch", "rsync", "curl", "wget", "sort", "eval", "xargs"}  # with MUTATORS, SHELLS and interpreters: programs read for the files they change
GIT_VALUE_OPTS = ("-C", "-c", "--git-dir", "--work-tree", "--namespace")
KEYWORD_RE = re.compile(r"^\s*(?:(?:[{}!]|if|then|else|elif|do|while|until|time)\s+)+")  # words before a command
QUOTED_OP_RE = re.compile(r"\|\||&&|\|&?|;|\n|[()`]|&(?!>)")
ASSIGN_RE = re.compile(r"(?:^|[\s;&|(])([A-Za-z_]\w*)=([^\s;&|()'\"$`]+)")
MUTATORS = {"rm", "unlink", "shred", "truncate", "mv", "rimraf", "trash", "rmdir", "rename"}
READERS = {"cat", "echo", "printf", "test", "[", "[[", "ls", "head", "tail", "grep", "wc", "diff", "stat", "file", "pwd", "true",
           ":", "export"}  # write no file but through a redirection
MODERS = {"chmod", "chown", "chgrp", "chattr", "setfacl"}  # change a file's mode or owner: a folder's, for all below it
WRITERS = {"cp", "install", "tee", "truncate", "shred", "sed", "perl", "chmod", "dd", "rsync", "curl", "wget", "sort"}  # write
# through a last link to its end
GIT_ENV_RE = re.compile(r"(?:^|[\s;&|(])(?:GIT_DIR|GIT_WORK_TREE)=(?:\"([^\"]*)\"|'([^']*)'|([^\s;&|()'\"`]+))")
LINK_FIND = (" This find follows links (-L or -follow), so it may reach files wherever a link under it leads, which the hook "
             "can't list: drop -L.")
PROC_SUB = (" A shell or patch tool here reads its input from a process substitution or the command around one (<( ), >( ) or "
            "zsh's =( ), or after < <( )), which the hook can't read, so it can't check what it runs: write the commands in the "
            "command itself, or the patch to a file, then apply that file in the next command.")
PYTHON_RE = re.compile(r"(?:python|pypy)[0-9.]*")
# What names agent-guard in a command once its quotes are gone (see readings): the launcher by any path, the package by
# any spelling (agent-guard, agent_guard==0.4, --from=agent-guard) and a value fixed to its option (-cagent-guard), but
# not a folder of that name nor a longer name holding it (hp-agent-guard-x); and the module, after -m, imported, or in
# code (("agentguard"), agentguard.cli), but not the package's folder (agentguard/).
NAME_RES = (re.compile(r"(?<![.-])agent[-_.]guard(?![\w/-])", re.I),
            re.compile(r"-[A-Za-z]*m\s*agentguard(?![\w/-])|\b(?:import|from)\s+agentguard\b|(?<=[^\s\w/.-])agentguard(?![\w/-])"
                       r"|(?<![\w/.-])agentguard(?=[^\s\w/-])", re.I))
# A command whose words xargs or the shell splits at a character it chooses (xargs -d x, -0, IFS=): the names may stand
# next to any character, so any spelling counts.
# What names the system installer (install.sh, installer.py, the module however it is imported: after -m, import or
# from, as install.installer, or in code as a whole quoted name, as in import_module("installer"), not a package, script
# or image of that name), and its install action as a word of its own.
INSTALLER_RE = re.compile(r"(?<![\w-])install(?:\.sh|er\.py)(?![\w.-])|\bfrom\s+installer\b|\bimport\s[\w\s,.()]{0,1000}?(?<![\w.])installer\b"
                          r"|-[A-Za-z]*m\s*installer(?![\w.-])|\binstall\.installer\b|(?P<q>[\"'])installer(?P=q)")
INSTALL_RE = re.compile(r"(?<![\w./-])install(?![\w./-])")
SPLIT_AT_RE = re.compile(r"\bxargs\b[^;&|\n]*\s-(?:[A-Za-z]*[d0]|-delimiter|-null)|\bIFS=")
ANY_NAME_RE = re.compile(r"agent[-_.]?guard", re.I)
ANSI_C_RE = re.compile(r"\$'((?:[^'\\]|\\.)*)'", re.S)
# A shell word, its quotes kept; and what makes {...} a sequence ({1..9}, {01..10..2}, {a..z}) rather than a list.
WORD_RE = re.compile(r"""(?:[^\s;&|()<>'"\\]|\\.|'[^']*'|"(?:[^"\\]|\\.)*")+""", re.S)
SEQ_RE = re.compile(r"(-?\d+)\.\.(-?\d+)(?:\.\.(-?\d+))?|([A-Za-z])\.\.([A-Za-z])(?:\.\.(-?\d+))?")
BRACE_MAX, BRACE_CHARS = 4096, 1 << 20  # the words one word's braces may expand to, and the characters of all of them
# An assignment (X=v, X+=v, X[i]=v, X=(a b)), a for or select loop's words, and a variable ($X, ${X}, ${X:-v} and the
# like, ${X:n:m}), once quotes are gone; any other $ form (a positional parameter, an array element, ${X/a/b} ...); and
# the values one name keeps, and the characters of each (see put_in).
SET_RE = re.compile(r"(?:^|[\s;&|(])([A-Za-z_]\w*)(?:\[[^\]\s]*\])?(\+?)=(\([^()]*\)|[^\s;&|()`]*)")
FOR_RE = re.compile(r"(?:^|[\s;&|(])(?:for|select)\s+([A-Za-z_]\w*)(?:\s+in\s([^;&|\n]*?))?\s*(?:[;&|\n]|\bdo\b)")
VAR_RE = re.compile(r"\$\{([A-Za-z_]\w*)(?:(:?[-=+?])([^{}]*)|:(\d+)(?::(\d+))?)?\}|\$([A-Za-z_]\w*)")
UNREAD_RE = re.compile(r"\$\{(!?)([A-Za-z_]\w*)?[^{}]*\}|\$[\d@*#?$!-]")
NUMBER_RE = re.compile(r"\$[#?$!-]|\$\{#[^{}]*\}")  # a count, a status, a process id or the shell's flags: never a name
# What put_in reads such a form as: any text, so * in a glob, and a word made only of these any name (see unread_word).
# A noncharacter, which no command means as text. TAIL follows a value it guesses for one: any text too, but in that
# form's word, so no name beside it (see word_may_be).
UNREAD, TAIL = "\ufdd0", "\ufdd1"
VAR_VALUES, VAR_CHARS = 16, 1 << 16
BRACE_TEXT = 1 << 16  # a text longer than this has its braces read as globs (see braced), so reading it stays fast
ESCAPE_RE = re.compile(r"\\(?:([0-7]{1,3})|x([0-9a-fA-F]{1,2})|u([0-9a-fA-F]{1,4})|U([0-9a-fA-F]{1,8})|c(.)|(.))", re.S)
C_ESCAPES = {"a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v"}
WORD_SPLIT_RE = re.compile(r"[\s;&|()<>`]+")
QUERY_WRAPPERS = {"sudo", "env", "nohup", "time", "nice", "command", "timeout", "stdbuf"}  # the usual wrappers, before a query
# What may follow the launcher in a plain query: telemetry commands that turn nothing on, and help and the rules, which
# only print.
QUERIES = (["telemetry", "status"], ["telemetry", "off"], ["telemetry", "send", "--dry-run"], ["telemetry"], ["telemetry", "--help"],
           ["telemetry", "-h"], ["telemetry", "status", "--help"], ["telemetry", "status", "-h"], ["--help"], ["-h"], ["rules"],
           ["rules", "list"], ["rules", "check"])
WRITE_FLAGS_RE = re.compile(r"^-[a-zA-Z]*i")


def strip_quoted(cmd: str) -> str:
    return re.sub(r"'[^']*'|\"(?:\\.|[^\"\\])*\"", "''", cmd)


def mask_quoted(text: str) -> str:
    """text with what quotes or a backslash make plain text hidden, at the same length: no operator shows there."""
    return QUOTED_RE.sub(lambda m: "\\\x02" if m.group()[0] == "\\" else m.group()[0] + "\x02" * (len(m.group()) - 2)
                         + m.group()[-1], text)


def unquote(word: str) -> str:
    """A word after quote removal: "a b" is a b."""
    try:
        return "".join(split_words(word))
    except ValueError:  # an unclosed quote
        return word


def words_after(text: str, pattern: re.Pattern) -> list[tuple[int, str]]:
    """Where each word pattern's group 1 finds in text outside quotes starts, and the word after quote removal."""
    return [(m.start(1), unquote(text[m.start(1):m.end(1)])) for m in pattern.finditer(mask_quoted(text))]


# The characters heredocs reads outside quotes and in each kind of quote; it skips the rest as text.
HEREDOC_SCAN_RES = {"": re.compile(r"[\\'\"#()<\n`]"), "'": re.compile("'"), '"': re.compile(r'[\\"$`]'),
                    "$'": re.compile(r"[\\']")}


def heredocs(cmd: str) -> list[tuple[int, int, int, int, str]]:
    """The heredocs in cmd as bash reads them: where each << stands and where its delimiter word ends, the span its body
    takes in cmd (from the newline before the body to the end of the line that closes it), and the body. A << outside
    quotes and comments opens one; its delimiter is the next word after quote removal; its body starts after the next
    newline outside quotes and ends at the first line that is exactly the delimiter (<<- strips leading tabs first).
    One the hook is not sure of keeps an empty span, so its text is read as commands too: one inside (( )), one no line
    closes, and one with an earlier line that would close it but for spaces around the delimiter."""
    out: list[tuple[int, int, int, int, str]] = []
    pending: list[tuple[int, int, str, bool, bool]] = []  # opened on this line: where, word end, delimiter, <<-, sure
    i, n, quote, arith = 0, len(cmd), "", 0
    subs: list[list] = []  # open $( ) and ` ` inside double quotes, as in split_quoted
    lines: tuple[dict[str, list[int]], ...] | None = None
    bodies: dict[tuple, str] = {}
    while i < n:
        m = HEREDOC_SCAN_RES[quote].search(cmd, i)
        if m is None:
            break
        i = m.start()
        ch = cmd[i]
        if quote:
            if ch == "\\" and quote != "'":
                i += 2
                continue
            if quote == '"' and cmd.startswith("$((", i):  # arithmetic inside quotes: neither a command nor a heredoc
                i += 3
                continue
            if quote == '"' and (cmd.startswith("$(", i) or ch == "`"):
                subs.append([quote, ")" if ch == "$" else "`", 0])
                quote = ""
                i += 2 if ch == "$" else 1
                continue
            if ch == quote[-1]:
                quote = ""
            i += 1
            continue
        if ch == "\\":
            i += 2
            continue
        if ch in "'\"":
            quote = "$'" if ch == "'" and cmd[i - 1:i] == "$" else ch
        elif ch == "#" and (i == 0 or cmd[i - 1] in " \t\n;&|()"):
            e = cmd.find("\n", i)
            i = n if e < 0 else e
            continue
        elif cmd.startswith("((", i):
            arith, i = arith + 1, i + 2
            continue
        elif arith and cmd.startswith("))", i):
            arith, i = arith - 1, i + 2
            continue
        elif subs and ch in "()`":
            top = subs[-1]
            if ch == top[1] and (ch == "`" or not top[2]):
                quote = subs.pop()[0]
            elif top[1] == ")" and ch in "()":
                top[2] += 1 if ch == "(" else -1
        elif cmd.startswith("<<<", i):
            i += 3
            continue
        elif cmd.startswith("<<", i):
            dash = cmd[i + 2:i + 3] == "-"
            k, parts, sure = i + 2 + dash, [], not arith  # the delimiter's parts
            while k < n and cmd[k] in " \t":
                k += 1
            while k < n and cmd[k] not in " \t\n;&|()<>":
                c = cmd[k]
                if c == "\\":
                    parts.append(cmd[k + 1:k + 2])
                    k += 2
                elif c == "'" or cmd.startswith("$'", k):
                    k += c == "$"
                    e = cmd.find("'", k + 1)
                    e = n if e < 0 else e
                    sure = sure and not (c == "$" and "\\" in cmd[k:e])  # $'...' escapes: not read here
                    parts.append(cmd[k + 1:e])
                    k = e + 1
                elif c == '"':
                    k += 1
                    while k < n and cmd[k] != '"':
                        if cmd[k] == "\\" and cmd[k + 1:k + 2] in ("$", "`", '"', "\\", "\n"):
                            k += 1
                        parts.append(cmd[k:k + 1])
                        k += 1
                    k += 1
                else:
                    parts.append(c)
                    k += 1
            word = "".join(parts)
            if word:
                pending.append((i, k, word.replace("\n", ""), dash, sure))
            i = max(k, i + 2)
            continue
        elif ch == "\n" and pending:
            if lines is None:  # where each line starts: by its text, its text past leading tabs, and its text stripped
                lines, p = ({}, {}, {}), 0
                for line in cmd.split("\n"):
                    for index, key in zip(lines, (line, line.lstrip("\t"), line.strip()), strict=True):
                        index.setdefault(key, []).append(p)
                    p += len(line) + 1
            start = i  # where the next body starts, after the newline here or the line that closed the last one
            for at, word_end, word, dash, sure in pending:
                # The first line after start that closes it, and whether a line before that would but for spaces.
                found, near = lines[1 if dash else 0].get(word, []), lines[2].get(word, [])
                k = bisect.bisect_left(found, start + 1)
                p = found[k] if k < len(found) else None
                loose = bisect.bisect_left(near, start + 1) < bisect.bisect_left(near, n + 1 if p is None else p)
                e = -1 if p is None else cmd.find("\n", p)
                close = None if p is None else n if e < 0 else e
                if (start, p, dash) not in bodies:  # unsure heredocs opened on one line share theirs
                    body = cmd[start + 1:p - 1] if p is not None else cmd[start + 1:]
                    bodies[start, p, dash] = "\n".join(x.lstrip("\t") for x in body.split("\n")) if dash else body
                body = bodies[start, p, dash]
                if close is not None and sure and not loose:
                    out.append((at, word_end, start, close, body))
                    start = close
                else:
                    out.append((at, word_end, i, i, body))
            pending = []
            i = start if start > i else i + 1
            continue
        i += 1
    return out


def strip_heredocs(cmd: str, docs: list | None = None) -> str:
    """Keep each heredoc's opening line, drop its body (file content is checked separately)."""
    keep, last = [], 0
    for _, _, start, end, _ in heredocs(cmd) if docs is None else docs:
        keep.append(cmd[last:start])
        last = max(last, end)
    return "".join(keep) + cmd[last:]


def split_ops(cmd: str) -> tuple[list[str], list[str]]:
    parts = re.split(r"(\|\||&&|;|(?<!>)\||\n)", cmd)  # >| is a redirection
    return parts[0::2], parts[1::2]


def split_quoted(cmd: str) -> tuple[list[str], list[str]]:
    """split_ops as the shell reads the command: separators inside quotes, after a backslash or in a comment are text,
    a lone &, ( ) and ` also end a command, and $( ) or ` ` inside double quotes is a command too."""
    segs, ops, start, i, quote = [], [], 0, 0, ""
    subs: list[list] = []  # open $( ) and ` ` substitutions: [the quote around them, their closer, ( still open]
    while i < len(cmd):
        ch = cmd[i]
        op = ""
        if quote:
            if ch == "\\" and quote != "'":  # "..." and $'...' take escapes, '...' does not
                i += 2
                continue
            if quote == '"' and (cmd.startswith("$(", i) or ch == "`"):
                op = cmd[i:i + 2] if ch == "$" else ch
                subs.append([quote, ")" if ch == "$" else "`", 0])
                quote = ""
            elif ch == quote[-1]:
                quote = ""
        elif ch == "\\":
            i += 2
            continue
        elif ch in "'\"":
            quote = "$'" if ch == "'" and cmd[i - 1:i] == "$" else ch
        elif ch == "#" and (i == 0 or cmd[i - 1] in " \t\n;&|()"):
            end = cmd.find("\n", i)
            i = len(cmd) if end < 0 else end
            continue
        else:
            m = QUOTED_OP_RE.match(cmd, i)
            if m and not (i and (m.group(), cmd[i - 1]) in (("&", "<"), ("&", ">"), ("|", ">"))):  # 2>&1, <&3, >| redirect
                op = m.group()
                if subs and op in "()`":
                    top = subs[-1]
                    if op == top[1] and (op == "`" or not top[2]):
                        quote = subs.pop()[0]  # back inside the double quotes
                    elif top[1] == ")" and op in "()":
                        top[2] += 1 if op == "(" else -1
        if op:
            segs.append(cmd[start:i])
            ops.append(op)
            i = start = i + len(op)
            continue
        i += 1
    segs.append(cmd[start:])
    return segs, ops


# One piece of a word as shlex.split reads it: plain characters, an escaped one, a '...' or "..." string; or the
# whitespace between words; or an unclosed quote or a backslash at the end, which shlex.split rejects.
WORD_PIECE_RE = re.compile(r"""([^ \t\r\n'"\\]+)|\\(.)|'([^']*)'|"((?:[^"\\]|\\.)*)"|([ \t\r\n]+)|(.)""", re.S)


def split_words(text: str) -> list[str]:
    """shlex.split(text), in time linear in its length: shlex builds each word a character at a time."""
    out: list[str] = []
    word: list[str] | None = None
    for plain, escaped, single, double, space, bad in WORD_PIECE_RE.findall(text):
        if bad:
            raise ValueError("No closing quotation or escaped character")
        if space:
            if word is not None:
                out.append("".join(word))
            word = None
            continue
        word = [] if word is None else word
        word.append(plain or escaped or single or re.sub(r'\\(["\\])', r"\1", double))
    if word is not None:
        out.append("".join(word))
    return out


# A piece of a command as bash reads it: plain text, an escaped character, '...', "...", blanks, a redirection operator,
# or a character that leaves a quote open.
COMMAND_PIECE_RE = re.compile(r"""([^ \t\r\n'"\\<>&]+|&(?!>))|\\(.)|'([^']*)'|"((?:[^"\\]|\\.)*)"|([ \t\r\n]+)"""
                              r"|(&>>?[|!]?|<<<|<<-|<<|<>|<&|>&|>>?[|!]?|<)|(.)", re.S)  # zsh's >! too
FD_RE = re.compile(r"\d+|\{[A-Za-z_]\w*\}")  # the file descriptor a redirection names: 2>, {fd}>
REDIRECTION_RE = re.compile(r"(\d*|\{[A-Za-z_]\w*\})(&>>?[|!]?|<<<|<<-|<<|<>|<&|>&|>>?[|!]?|<)(.*)", re.S)
PLAIN_SIGN_RE = re.compile(r"""[<>&'"\\]""")
BLANK_SPLIT_RE = re.compile(r"[^ \t\r\n]+")


@functools.lru_cache(maxsize=4096)
def command_parts(text: str) -> tuple[tuple[str, ...], tuple[bool, ...], tuple[str, ...]]:
    """A command's words as bash reads them; for each, whether the shell expands something in it (a $ or ` outside '...'
    and \\); and its redirections apart, wherever they stand, each as one word: its file descriptor, operator and target
    after quote removal (2>/dev/null, <del.diff, <<<text, >&2). An unquoted < or > ends a word (x>y is x and >y), and
    digits or {name} just before it are its file descriptor. ValueError for a quote left open."""
    if not PLAIN_SIGN_RE.search(text):  # no quote, escape or redirection: words between blanks, as most commands are
        plain = tuple(BLANK_SPLIT_RE.findall(text))
        return plain, tuple("$" in w or "`" in w for w in plain), ()
    words: list[str] = []
    live: list[bool] = []
    redirs: list[str] = []
    word: list[str] | None = None
    plain_only, hot, pending = True, False, None  # pending: a redirection's fd and operator, waiting for its target
    for plain, escaped, single, double, space, op, bad in COMMAND_PIECE_RE.findall(text):
        if bad:
            raise ValueError("No closing quotation or escaped character")
        if op:
            fd = "".join(word) if word is not None and plain_only and pending is None else ""
            if FD_RE.fullmatch(fd):
                word = None
            else:
                fd, space = "", " "  # ends the word before it
        if space and word is not None:
            if pending is None:
                words.append("".join(word))
                live.append(hot)
            else:
                redirs.append(pending + "".join(word))
                pending = None
            word, plain_only, hot = None, True, False
        if op:
            if pending is not None:  # one with no target: > >(sh)
                redirs.append(pending)
            pending = fd + op
            continue
        if space:
            continue
        word = [] if word is None else word
        word.append(plain or escaped or single or re.sub(r'\\(["\\])', r"\1", double))
        plain_only = plain_only and bool(plain)
        hot = hot or bool(re.search(r"[$`]", plain + re.sub(r"\\.", "", double)))
    if word is not None:
        if pending is None:
            words.append("".join(word))
            live.append(hot)
        else:
            redirs.append(pending + "".join(word))
    elif pending is not None:
        redirs.append(pending)
    return tuple(words), tuple(live), tuple(redirs)


def parts(text: str) -> tuple[tuple[str, ...], tuple[bool, ...], tuple[str, ...]]:
    """command_parts(text), reading a quote left open as a blank."""
    try:
        return command_parts(text)
    except ValueError:
        return command_parts(re.sub(r"[\\'\"]", " ", text))


def tokens(seg: str) -> list[str]:
    """A command's program and arguments: past assignments and wrappers (sudo, env, xargs and their options), and
    without its redirections, wherever they stand (see command_parts). A command of redirections only keeps them."""
    words, _, redirs = parts(seg)
    return unwrap(list(words)) if words else list(redirs)


def unwrap(toks: list[str]) -> list[str]:
    """The command past the variable assignments and wrappers before its program, and the wrappers' options."""
    while toks and re.match(r"^\w+=", toks[0]):
        toks = toks[1:]
    while toks and os.path.basename(toks[0]) in WRAPPERS:
        toks = toks[1:]
        while toks and (toks[0].startswith("-") or re.match(r"^\d+[smh]?$", toks[0]) or re.match(r"^\w+=", toks[0])):
            toks = toks[1:]
    return toks


PROG_TYPES = {"vitest": "tests", "jest": "tests", "mocha": "tests", "pytest": "tests", "playwright": "tests",
              "tsc": "typecheck", "mypy": "typecheck", "eslint": "lint", "ruff": "lint", "knip": "lint", "depcruise": "lint"}
WORD_TYPES = (("test", "tests"), ("e2e", "tests"), ("vitest", "tests"), ("jest", "tests"), ("typecheck", "typecheck"),
              ("type-check", "typecheck"), ("tsc", "typecheck"), ("lint", "lint"), ("build", "build"), ("check", "full"),
              ("verify", "full"))
CHECK_WRAPPERS: set[str] = set()  # programs that run another check (policy: check_wrappers)


def configure(cfg: dict) -> None:
    """Apply the policy's project-specific settings to the shell analysis."""
    CHECK_WRAPPERS.clear()
    CHECK_WRAPPERS.update(os.path.basename(w) for w in cfg.get("check_wrappers") or [] if isinstance(w, str))


def is_repo_source(arg: str, cwd: str) -> bool:
    """A copy source that is a repository: the working directory itself, or a directory with a real .git."""
    if arg in (".", "./", "..", "$PWD", "${PWD}"):
        return True
    path = F.resolve(arg, cwd)
    return os.path.isdir(path) and F.is_git_marker(os.path.join(path, ".git"))


def check_type(seg: str) -> str | None:
    """What kind of check one command segment runs: tests, typecheck, lint, build, full (the project's whole check), or None."""
    toks = tokens(seg)
    while toks and os.path.basename(toks[0]) in CHECK_WRAPPERS:
        toks = toks[1:]
        if not toks:
            return "full"
    if not toks or any(t in ("--help", "-h", "--version", "list", "--list") for t in toks[1:]):
        return None
    prog = os.path.basename(toks[0])
    if prog in PROG_TYPES:
        return PROG_TYPES[prog]
    if prog == "prettier":
        return "lint" if ("--check" in toks or "-c" in toks) else None
    if prog in ("pnpm", "npm", "yarn", "bun", "npx", "turbo", "make", "just"):
        if "prettier" in toks[1:8]:
            return "lint" if "--check" in toks else None
        for t in toks[1:8]:
            base = os.path.basename(t)
            if base in PROG_TYPES:
                return PROG_TYPES[base]
            if CHECK_WORD_RE.match(t):
                head = t.split(":", 1)[0]
                return next(kind for word, kind in WORD_TYPES if head == word)
        return None
    if prog in ("cargo", "go") and len(toks) > 1:
        return {"test": "tests", "clippy": "lint", "vet": "lint", "check": "typecheck", "build": "build"}.get(toks[1])
    if prog in ("bash", "sh") and len(toks) > 1:
        name = os.path.basename(toks[-1])
        if re.search(r"check|verify", name):
            return "full"
        if re.search(r"test", name):
            return "tests"
    return None


def is_check_segment(seg: str) -> bool:
    return check_type(seg) is not None


def check_types(cmd: str) -> set[str]:
    segs, _ = split_ops(strip_quoted(strip_heredocs(cmd)))
    return {t for t in (check_type(s) for s in segs) if t}


def is_check_command(cmd: str) -> bool:
    return bool(check_types(cmd))


def masked_exit(bare: str) -> bool:
    segs, ops = split_ops(bare)
    pipefail = "pipefail" in bare or "PIPESTATUS" in bare
    checks = [i for i, s in enumerate(segs) if is_check_segment(s)]
    if checks and re.search(r"\bset\s+\+e\b", bare):
        return True
    for i in checks:
        if i < len(ops):
            op, nxt = ops[i], segs[i + 1] if i + 1 < len(segs) else ""
            if op == "||" and MASK_NEXT_RE.match(nxt):
                return True
            if op == ";" and re.match(r"^\s*(?:true|exit\s+0)\s*$", nxt):
                return True
            if op == "|" and not pipefail:
                return True
    return False


def decode_escapes(text: str) -> str:
    """text with each backslash escape decoded, as bash reads $'...' and printf its format: \\x61, \\141, \\u0061, \\n."""
    def one(m: re.Match) -> str:
        octal, hx, u4, u8, ctl, other = m.groups()
        if octal or hx or u4 or u8:
            return chr(min(int(octal, 8) if octal else int(hx or u4 or u8, 16), 0x10FFFF))
        return chr(ord(ctl) & 0x1F) if ctl else C_ESCAPES.get(other, other)
    return ESCAPE_RE.sub(one, text)


class TooBig(Exception):
    """Braces that expand past BRACE_MAX words or BRACE_CHARS characters."""


def brace_groups(word: str) -> dict[int, tuple[int, list[int]]]:
    """The braces of a word as the shell pairs them: each { -> (its }, the commas at its own depth). A quoted or escaped
    character doesn't count, and ${...} is no group, nor are commas in it."""
    stack: list[tuple[int, list[int] | None]] = []
    found, quote, k = {}, "", 0
    while k < len(word):
        c = word[k]
        if quote:
            quote = "" if c == quote else quote
            k += c == "\\" and quote == '"'
        elif c == "\\":
            k += 1
        elif c in "'\"":
            quote = c
        elif c == "{":
            stack.append((k, None if word[k - 1:k] == "$" else []))
        elif c == "," and stack and stack[-1][1] is not None:
            stack[-1][1].append(k)
        elif c == "}" and stack:
            i, commas = stack.pop()
            if commas is not None:
                found[i] = (k, commas)
        k += 1
    return found


def sequence(m: re.Match, room: int) -> list[str]:
    """The words {x..y[..step]} expands to: numbers, zero-padded when an end is, or letters. Raises TooBig past
    BRACE_MAX words or room characters, as none is longer than the braces' text."""
    if m[4]:
        a, b, step, width = ord(m[4]), ord(m[5]), int(m[6] or 1), 0
    else:
        a, b, step = int(m[1]), int(m[2]), int(m[3] or 1)
        width = max(len(m[1]), len(m[2])) if re.match(r"-?0\d", m[1]) or re.match(r"-?0\d", m[2]) else 0
    step = abs(step) or 1
    if abs(b - a) // step >= BRACE_MAX or (abs(b - a) // step + 1) * len(m[0]) > room:
        raise TooBig
    values = range(a, b + 1, step) if a <= b else range(a, b - 1, -step)
    return [chr(v) for v in values] if m[4] else [f"{v:0{width}d}" for v in values]


def brace_words(word: str, a: int, b: int, groups: dict, starts: list[int], budget: list[int]) -> list[str]:
    """The words word[a:b] expands to, groups and starts from brace_groups. A brace with no comma that is no sequence
    stays, and the groups in it expand. Raises TooBig past the limits, budget holding the characters left."""
    out, k, i = [""], a, bisect.bisect_left(starts, a)
    while i < len(starts) and starts[i] < b:
        s = starts[i]
        i += 1
        j, commas = groups[s]
        seq = None if commas else SEQ_RE.fullmatch(word, s + 1, j)
        if s < k or not (commas or seq):  # in a group already expanded, or no group
            continue
        edges = [s, *commas, j]
        options = [w for x, y in itertools.pairwise(edges) for w in brace_words(word, x + 1, y, groups, starts, budget)] \
            if commas else sequence(seq, budget[0])
        lead = word[k:s]
        size = sum(map(len, out)) * len(options) + len(out) * (sum(map(len, options)) + len(options) * len(lead))
        if len(out) * len(options) > BRACE_MAX or size > budget[0]:
            raise TooBig
        budget[0] -= size
        out, k = [o + lead + x for o in out for x in options], j + 1
    return [o + word[k:b] for o in out]


def as_glob(word: str) -> str:
    """word with each brace group as *, inner groups first; past 8 levels, all from its first { to its last }."""
    for _ in range(8):
        word, n = re.subn(r"\{[^{}]*\}", "*", word)
        if not n:
            return word
    i, j = word.find("{"), word.rfind("}")
    return word[:i] + "*" + word[j + 1:] if 0 <= i < j else word


def braced(text: str) -> str:
    """text with each word's braces expanded, {a,b} and {x..y}, as the shell does before anything else. A word past the
    limits (see brace_words), or any word with a comma or .. in braces in a text longer than BRACE_TEXT, reads as a glob
    (see as_glob), and the text then counts as naming agent-guard: the check fails closed."""
    if "{" not in text:
        return text
    budget, over = [BRACE_CHARS], []

    def one(m: re.Match) -> str:
        word = m.group()
        if "{" not in word or "}" not in word:
            return word
        if len(text) <= BRACE_TEXT:
            groups = brace_groups(word)
            with contextlib.suppress(TooBig, RecursionError):  # past the limits: read as a glob, below
                return " ".join(brace_words(word, 0, len(word), groups, sorted(groups), budget)) if groups else word
        elif "," not in word and ".." not in word:
            return word
        over.append(word)
        return as_glob(word)
    out = WORD_RE.sub(one, text)
    return out + " agent-guard" if over else out


def put_in(t: str) -> str:
    """t with the variables the command sets put in. A name holds every value its assignments give it (X=v, X+=v, an
    array's elements, a for loop's words), later ones too, as a loop may run them first, read again until they settle;
    several read as a brace group (see braced). A name it doesn't set reads as empty, ${X:-v} and the like as v too, and
    ${X:n:m} as part of each value. Any other $ form may be any text: a positional parameter, which the command may set
    (set --, a function's or bash -c's words, a loop with no word list), reads as UNREAD, and an array element,
    ${X/a/b} and the like as UNREAD or as a value of X followed by TAIL (${!X}: of the names X holds); a number as *.
    Raises TooBig past VAR_VALUES values or VAR_CHARS characters, or BRACE_CHARS in all."""
    env: dict[str, list[str]] = {}

    def value(m: re.Match) -> str:
        name, op, word, off, length, plain = m.groups()
        vals = env.get(name or plain) or [""]
        if off:
            vals = [v[int(off):int(off) + int(length)] if length else v[int(off):] for v in vals]
        vals = list(dict.fromkeys([*vals, word, ""] if op else vals))
        return vals[0] if len(vals) == 1 else "{" + ",".join(vals) + "}"

    def unread(m: re.Match) -> str:
        if NUMBER_RE.fullmatch(m.group()):
            return "*"
        bang, name = m.groups()
        names = [v for v in env.get(name) or () if v in env] if bang else [name]
        vals = [v + TAIL for n in names for v in env.get(n) or () if v]
        return "{" + ",".join(dict.fromkeys([UNREAD, *vals])) + "}" if vals else UNREAD

    def read(v: str) -> str:
        return UNREAD_RE.sub(unread, VAR_RE.sub(value, v))
    for _ in range(4):
        before = repr(env)
        for name, plus, v in [*SET_RE.findall(t), *((n, "", f"({w or UNREAD})") for n, w in FOR_RE.findall(t))]:
            listed = v.startswith("(")  # X=(a b) and a loop's words: each a value of its own
            vals = read(v[1:-1]).split() if listed else [read(v)]
            new = [o + x for o in env.get(name) or [""] for x in vals] if plus and not listed else vals
            env[name] = list(dict.fromkeys([*env.get(name, []), *new]))
            if len(env[name]) > VAR_VALUES or any(len(x) > VAR_CHARS for x in env[name]):
                raise TooBig
        if repr(env) == before:
            break
    out = read(t)
    if len(out) > BRACE_CHARS:
        raise TooBig
    return out


@functools.lru_cache(maxsize=4)  # the opt-in and installer checks read the same command
def readings(text: str) -> tuple[str, ...]:
    """text as the shell may read it, at any depth at once: as written and with each run of backslashes as one (a quote
    inside a quote), each with $'...' decoded or every escape decoded, with its quotes (the module's name in code, as in
    ( 'agentguard' )) and with quotes and backslashes dropped, though a variable they end keeps its name ("$A"x as
    ${A}x); each with the variables the command itself sets put in; and each with its braces expanded (see braced), with
    its quotes and with none. Variables past put_in's limits read as any text, as a $ form it can't expand does: the
    check fails closed."""
    out: list[str] = []
    for base in dict.fromkeys((text, re.sub(r"\\+", r"\\", text))):
        for t in dict.fromkeys((ANSI_C_RE.sub(lambda m: decode_escapes(m.group(1)), base), decode_escapes(base))):
            bare = re.sub(r"\$(?=[\"'])|[\\'\"]", "", re.sub(r"\$([A-Za-z_]\w*)(?=[\\'\"])", r"${\1}", t))
            try:
                set_in = put_in(bare)
            except TooBig:
                set_in = UNREAD_RE.sub(UNREAD, VAR_RE.sub(UNREAD, NUMBER_RE.sub("*", bare)))
            out += [t, bare, set_in, braced(bare), braced(set_in)]
            if bare != t:  # the quotes keep their blanks and commas in a word
                out.append(re.sub(r"\$(?=[\"'])|[\\'\"]", "", braced(t)))
    return tuple(dict.fromkeys(out))


GLOB_MAX = 4096


@functools.lru_cache(maxsize=4)  # the opt-in and installer checks ask about the same readings
def glob_parts(texts: tuple[str, ...], whole: bool = False) -> tuple[re.Pattern | None, ...]:
    """The last part of each glob word in the texts (whole: the word) that holds a character of its own (a lone * or ?
    stands for every file, and patches start with ***), once each, as the pattern it matches; None for one too long to
    read, and in place of the rest past GLOB_MAX of them, which the hook couldn't match in time."""
    out: dict[str, re.Pattern | None] = {}
    for t in texts:
        for w in WORD_SPLIT_RE.split(t.replace(UNREAD, "*").replace(TAIL, "*")):
            if "*" not in w and "?" not in w and "[" not in w:
                continue
            last = re.sub(r"\*+", "*", w if whole else w.rsplit("/", 1)[-1])
            if ("*" in last or "?" in last or "[" in last) and last not in out and re.sub(r"\[[^\]]*\]?|[*?]", "", last):
                if len(out) == GLOB_MAX:
                    return (None,)
                out[last] = None if len(last) > 4096 else re.compile(fnmatch.translate(last))
    return tuple(out.values())


def mentions(texts: tuple[str, ...], names: tuple[str, ...]) -> bool:
    """Whether one of the texts holds a glob word the shell may expand to one of the names (see glob_parts). A part too
    long to read is taken to match, and so are more than GLOB_MAX of them."""
    return any(p is None or any(p.match(n) for n in names) for p in glob_parts(texts))


@functools.lru_cache(maxsize=4)
def unread_word(texts: tuple[str, ...]) -> bool:
    """Whether one of the texts holds a word whose last part is made only of $ forms put_in leaves unread (and globs):
    it may be any name, and counts as one a command lacks beside another that stands (see standing, opts_in and
    runs_installer)."""
    for t in texts:
        if UNREAD in t:
            for w in WORD_SPLIT_RE.split(t):
                last = w.rsplit("/", 1)[-1]
                if UNREAD in last and not last.strip("*" + UNREAD):
                    return True
    return False


def standing(texts: tuple[str, ...]) -> tuple[str, ...]:
    """The texts with each unread $ form, and what follows a value guessed for one, a blank: what stands in them,
    without the names such a form may be."""
    return tuple(t.replace(UNREAD, " ").replace(TAIL, " ") for t in texts)


def word_may_be(texts: tuple[str, ...], name: str) -> bool:
    """Whether one of the texts holds a word the shell may expand to exactly name, an unread $ form glued to text in it
    read as any text (see glob_parts): not one made only of such forms, nor one that merely holds name. A value put_in
    guesses for such a form reads as itself."""
    texts = tuple(t.replace(TAIL, "").lower() for t in texts)
    return any(name in WORD_SPLIT_RE.split(t) for t in texts) or any(p is None or p.match(name) for p in glob_parts(texts, True))


def names_agent_guard(texts: list[str]) -> bool:
    return any(r.search(t) for t in texts for r in NAME_RES) or mentions(texts, ("agent-guard", "agentguard")) or any(
        SPLIT_AT_RE.search(t) and ANY_NAME_RE.search(t) for t in texts)


def plain_query(seg: str) -> bool:
    """A command the hook reads in full as exactly `agent-guard telemetry status`, `off` or `send --dry-run`, or help or
    the rules (see QUERIES): the launcher
    by any path, `python -m agentguard` or python running the launcher, after literal assignments and the usual wrappers
    (sudo, env, nohup, time, nice, timeout ...) with options that take no value; no word the shell expands, a glob or
    brace may change, or that holds a blank; and no input but the terminal's."""
    try:
        words, live, redirs = command_parts(seg)
    except ValueError:
        return False
    if any(live) or any(re.search(r"[*?\[\]{}\s]", w) for w in words) or any(re.match(r"(?:\d*|\{\w+\})<", r) for r in redirs):
        return False
    i = 0
    while i < len(words) and re.match(r"[A-Za-z_]\w*=", words[i]):
        i += 1
    while i < len(words) and os.path.basename(words[i]) in QUERY_WRAPPERS:
        env, i = os.path.basename(words[i]) == "env", i + 1
        while i < len(words) and (re.fullmatch(r"\d+[smhd]?", words[i]) or (re.match(r"[A-Za-z_]\w*=", words[i]) if env
                                                                           else re.fullmatch(r"-[A-Za-z]+", words[i]))):
            i += 1
    rest = list(words[i:])
    if rest and PYTHON_RE.fullmatch(os.path.basename(rest[0])):
        j = 1
        while j < len(rest) and re.fullmatch(r"-[BEIOSsu]+", rest[j]):  # options that take no value and run nothing else
            j += 1
        rest = ["agent-guard", *rest[j + 2:]] if rest[j:j + 2] == ["-m", "agentguard"] else rest[j:]
    return bool(rest) and os.path.basename(rest[0]) == "agent-guard" and rest[1:] in QUERIES


def plain_install(seg: str) -> bool:
    """A command the hook reads in full as the system installer run with nothing to ask: install.sh or installer.py by
    any path, after literal assignments, the usual wrappers and a shell or python with options that take no value, with
    undo or status, or install with --no-telemetry (or a prefix of it, which argparse takes); no word the shell expands,
    a glob or brace may change, or that holds a blank or a # (which may start a comment)."""
    try:
        words, live, _ = command_parts(seg)
    except ValueError:
        return False
    if any(live) or any(re.search(r"[*?\[\]{}\s#]", w) for w in words):
        return False
    i = 0
    while i < len(words) and re.match(r"[A-Za-z_]\w*=", words[i]):
        i += 1
    while i < len(words) and os.path.basename(words[i]) in QUERY_WRAPPERS:
        env, i = os.path.basename(words[i]) == "env", i + 1
        while i < len(words) and (re.fullmatch(r"\d+[smhd]?", words[i]) or (re.match(r"[A-Za-z_]\w*=", words[i]) if env
                                                                           else re.fullmatch(r"-[A-Za-z]+", words[i]))):
            i += 1
    rest = list(words[i:])
    if rest and (os.path.basename(rest[0]) in ("sh", "bash", "dash", "zsh") or PYTHON_RE.fullmatch(os.path.basename(rest[0]))):
        j = 1
        while j < len(rest) and re.fullmatch(r"-[BEIORSdeilnqsuvx]+", rest[j]):  # none takes a value or runs other code
            j += 1
        rest = rest[j:]
    if not rest or os.path.basename(rest[0]) not in ("install.sh", "installer.py"):
        return False
    return "install" not in rest[1:] or any(len(w) > 2 and "--no-telemetry".startswith(w) for w in rest[1:])


def blanked(text: str, plain) -> tuple[str, str]:
    """text without the cds of the shell's own reading, and without those and the commands plain passes, each blanked
    where it stands."""
    cds, plains, at = [], [], 0
    for seg in split_quoted(text)[0]:
        seg = seg.strip()
        words, live, _ = parts(seg) if seg else ((), (), ())
        cd = bool(words) and words[0] in ("cd", "pushd", "popd") and not any(live)
        k = text.find(seg, at) if cd or (seg and plain(seg)) else -1
        if k >= 0:
            (cds if cd else plains).append((k, k + len(seg)))
            at = k + len(seg)

    def blank(spans: list[tuple[int, int]]) -> str:
        out, last = [], 0
        for a, b in sorted(spans):
            out += [text[last:a], " " * (b - a)]
            last = b
        return "".join(out) + text[last:]
    return (blank(cds), blank(cds + plains)) if cds or plains else (text, text)


def runs_installer(cmd: str) -> bool:
    """Whether a command may run the system installer's install without --no-telemetry, which asks whether to turn the
    usage report on: it names the installer (see INSTALLER_RE) and holds the word install apart from those names, as
    the shell may read it at any depth (see readings), or a glob that may expand to either. A word that may be any name
    (see unread_word) counts as install beside the installer's name, never as the installer: many programs take an
    install. A command of the shell's own reading that runs it with nothing to ask (see plain_install) doesn't count as
    naming it, and a cd doesn't count at all."""
    text = CONTINUED_RE.sub(r"\1", cmd)
    names = lambda texts: any(INSTALLER_RE.search(t) for t in texts) or mentions(texts, ("install.sh", "installer.py"))
    said = lambda texts: any(INSTALL_RE.search(t) for t in texts) or mentions(texts, ("install",))
    action = lambda texts: said(texts) or (unread_word(texts) and names(standing(texts)))
    whole = readings(text)
    if not (names(whole) and action(whole)):
        return False
    moved, rest = blanked(text, plain_install)
    return (moved == text or action(readings(moved))) and (rest == text or names(readings(rest)))


def opt_in_findings(cmd: str, cwd: str) -> list[Finding]:
    """What in a command may turn the usage report on: a telemetry command (see opts_in), or the installer's question
    (see runs_installer)."""
    out = [Finding("telemetry-opt-in", cwd, None, cmd.strip()[:200], BUILTIN["telemetry-opt-in"])] if opts_in(cmd) else []
    return out + ([Finding("telemetry-opt-in", cwd, None, cmd.strip()[:200], INSTALL_OPT_IN)] if runs_installer(cmd) else [])


def opts_in(cmd: str) -> bool:
    """Whether a command may run agent-guard's telemetry commands: it names agent-guard (see NAME_RES) and holds the word
    telemetry, as the shell may read it at any depth (see readings), or a glob that may expand to either. A word that
    may be any name (see unread_word) counts as telemetry beside agent-guard, and as agent-guard beside a word that may
    be exactly telemetry (see word_may_be): many words hold it. A command of the shell's own reading that is a plain
    query (see plain_query) doesn't count as naming it, and a cd, which starts no program, doesn't count at all. A command that builds its words at run time, from variables set outside it or
    another program's output, is the general limit of reading commands before they run."""
    text = CONTINUED_RE.sub(r"\1", cmd)
    said = lambda texts: any("telemetry" in t.lower() for t in texts) or mentions(texts, ("telemetry",))
    telemetry = lambda texts: said(texts) or (unread_word(texts) and names_agent_guard(standing(texts)))
    named = lambda texts: names_agent_guard(texts) or (unread_word(texts) and word_may_be(texts, "telemetry"))
    whole = readings(text)
    if not (telemetry(whole) and named(whole)):
        return False
    moved, rest = blanked(text, plain_query)  # without its cds; its queries too
    return (moved == text or telemetry(readings(moved))) and (rest == text or named(readings(rest)))


def patch_findings(text: str, cwd: str, cfg: dict, rules: list[Rule], reverse: bool = False,
                   strip: int | None = None, top: str | None = None, roots: list[str] | None = None) -> list[Finding]:
    """Every file change in a patch. reverse: git apply -R and patch -R remove what the patch adds. strip: their -p.
    top: a second folder each path is read from as well; roots: the folders git apply --directory puts before each path,
    checked under both and without them too (see patch_folders)."""
    out: list[Finding] = []
    bases = [cwd, top or cwd]
    bases += [os.path.normpath(os.path.join(b, r)) for r in roots or [] if r for b in bases]
    for f in F.parse_patch(text, strip):
        if reverse:
            f = {**f, "old": f["new"], "new": f["old"], "deleting": f["adding"], "adding": f["deleting"],
                 "path": f["moved_from"] or f["path"], "moved_from": f["path"] if f["moved_from"] else ""}
        for base in dict.fromkeys(bases):
            if f["moved_from"]:  # a rename counts as mv of both paths; Codex writes the new one through a last link
                out += path_findings([f["moved_from"], f["path"]], f"rename {f['moved_from']} to {f['path']}", base, cfg, (),
                                     [f["path"]])
            for p in F.resolve_all(f["path"], base, not f["deleting"]):  # an update or an add writes through a last link
                old = (f["old"] or F.read_file(p)) if f["deleting"] or f["adding"] else f["old"]  # an add overwrites a file
                new = "" if f["deleting"] else f["new"]
                out += policy_findings(p, None, cfg)
                out += file_change_findings(p, old, new, F.added_lines(old if f["adding"] else f["old"], f["new"]), cfg, rules,
                                            deleting=f["deleting"])
    return out


def tree_rule(d: str, cfg: dict) -> str | None:
    """The rule removing or moving directory d breaks: guard-tamper when it holds a guard file, test-file-mutation when
    it holds a gate file or a committed test (or git can't list it), else None."""
    under = os.path.join(os.path.realpath(d), "")
    files = F.tracked_under(d)
    if any(g.startswith(under) for g in F.guard_paths(cfg)) or any(F.PROJECT_GUARD_RE.search(f) for f in files or []):
        return "guard-tamper"
    if files is None or any(F.is_test(f) or F.is_gate_config(f) for f in files):
        return "test-file-mutation"
    return None


def path_findings(targets: list[str], seg: str, cwd: str, cfg: dict, trees=(), through=(), modes=()) -> list[Finding]:
    """Shell changes to guards (anywhere), gate files (in a repository) and committed tests.
    A test file the agent created itself and has not committed may be rewritten or removed.
    trees: the targets the command removes or moves, where a directory stands for the files in it, and a link for itself.
    through: the targets it writes through a last link to where the link leads (cp, tee, >).
    modes: the targets whose mode or owner it changes (chmod, chown, setfacl), through a last link.
    A target that holds a guard (see F.holds_guard), such as ~/.claude or a folder above the policy, is guard-tamper.
    A target with * ? or [ stands for the files the shell would expand it to. A write to a policy file, or a folder above
    one, may turn the usage report on: the hook can't read what a command leaves there (see policy_findings)."""
    out, tree_set, through_set, mode_set = [], set(trees), set(through), set(modes)
    for t in dict.fromkeys([*targets, *trees]):
        for p in F.resolve_all(t, cwd, t in through_set):
            for q in (glob.glob(p) or [p]) if any(c in t for c in "*?[") else [p]:
                link = t in tree_set and os.path.islink(q)
                rule = tree_rule(q, cfg) if t in tree_set and os.path.isdir(q) and not link else None
                held = F.holds_guard(q, cfg, t in mode_set, t in tree_set or t in mode_set or not os.path.isdir(q) or
                                     os.path.islink(q))
                if rule == "guard-tamper" or held or F.is_guard_path(q, cfg, not link):
                    out.append(Finding("guard-tamper", q, None, seg.strip()[:200], BUILTIN["guard-tamper"]))
                    if (t in through_set or t not in tree_set) and t not in mode_set:  # a write: not a removal or a mode change
                        out += policy_findings(q, None, cfg, True)
                elif rule or (F.repo_root(q) and (F.is_gate_config(q) or (F.is_test(q) and F.is_tracked(q)))):
                    out.append(Finding("test-file-mutation", q, None, seg.strip()[:200], BUILTIN["test-file-mutation"]))
    return out


def hard_link(prog: str, flags: list[str]) -> bool:
    """ln without -s, link, and cp -l or --link: commands that give a file another name."""
    if prog == "ln":
        return not any(f == "--symbolic" or re.match(r"^-[a-zA-Z]*s", f) for f in flags)
    return prog == "link" or (prog == "cp" and any(f == "--link" or re.match(r"^-[a-zA-Z]*l", f) for f in flags))


def tree_destinations(prog: str, toks: list[str], args: list[str], flags: list[str], here: str, unsure,
                      lost: bool) -> list[str]:
    """The folders a command writes a tree into, from here: tar's or unzip's extraction folder (-C, --directory, -d, or
    here), the folder git clone or git worktree add makes (any of its words, or here and a word's last part), and for
    rsync, mv and cp -r their last word, or the -t folder of the last two: that folder when they merge what they copy into
    it (-T, a source ending in /. or .., or for rsync in /), or when it isn't one that stays (it exists and no earlier part
    of the command may move it, see unsure); else where each source lands in it, by its own name, a glob as written, or
    any name (*) for one the shell expands or a word the hook couldn't expand (lost). A source isn't one: copying from
    there writes nothing there."""
    def value_of(names: tuple[str, ...]) -> list[str]:  # an option's values: -C D, -xC D, -CD, --directory D or =D
        out = []
        for k, t in enumerate(toks[1:], 1):
            nxt = toks[k + 1:k + 2]
            for n in names:
                if n.startswith("--"):
                    out += nxt if t == n else [t[len(n) + 1:]] if t.startswith(n + "=") else []
                else:
                    out += nxt if re.fullmatch(f"-[A-Za-z]*{n[1]}", t) else [t[2:]] if t.startswith(n) and len(t) > 2 else []
        return out
    if prog == "tar" and (re.match(r"^-?[A-Za-z]*x", toks[1] if len(toks) > 1 else "") or any(
            t in ("--extract", "--get") or re.match(r"^-[A-Za-z]*x", t) for t in toks[1:])):
        return [F.resolve(d, here) for d in value_of(("-C", "--directory"))[-1:]] or [here]
    if prog == "unzip":
        return [F.resolve(d, here) for d in value_of(("-d",))[-1:]] or [here]
    if prog == "git":
        sub, where = git_args(toks, here)
        if sub[:1] == ["clone"] or sub[:2] == ["worktree", "add"]:
            words = [w for w in sub[1:] if not w.startswith("-") and w != "add"]
            return [F.resolve(p, where) for w in words for p in (w, re.sub(r"(?:\.git)?/*$", "", w).rsplit("/", 1)[-1] or w)]
        return []
    if prog in ("rsync", "mv") or (prog == "cp" and any(f in ("--recursive", "--archive") or re.match(r"^-[a-zA-Z]*[rRa]", f)
                                                        for f in flags)):
        named = value_of(("-t", "--target-directory")) if prog != "rsync" else []
        dests, sources = (named, [a for a in args if a not in named]) if named else (args[-1:], args[:-1])
        merges = any(f == "--no-target-directory" or re.match(r"^-[a-zA-Z]*T", f) for f in flags) or any(
            re.search(r"(?:^|/)\.\.?$", s.rstrip("/")) or (prog == "rsync" and s.endswith("/")) for s in sources)
        out = []
        for d in dests:
            p = F.resolve(d, here)
            stays = os.path.isdir(p) and not os.path.islink(p) and not unsure(d)
            names = ["*" if re.search(r"[$`]", s) else os.path.basename(s.rstrip("/")) for s in sources] + ["*"] * lost
            out += [os.path.join(p, n) for n in names] if stays and not merges else [p]
        return out
    return []


def inline_paths(code: str) -> list[str]:
    """What inline code may name as a file: path-like words, dot-files among them, and every string literal. The words are
    what ~?[\\w./@-]*/[\\w./@-]+|\\.?[\\w@-][\\w.@-]*\\.[A-Za-z]{2,5}\\b finds, read per run of their characters, as that
    pattern tries each place in a run and may read to its end from each, which takes time quadratic in its length. A run
    with a / before its last character is one, with the ~ before it; another is one from its first word character (and a
    dot before that) to the end of its last extension, if one follows. A literal of PATH_MAX characters or more can't
    name a file (open and unlink fail with ENAMETOOLONG): only the path-like words in it are."""
    found = {s for s in ("".join(m) for m in STRING_RE.findall(code)) if len(s) < F.PATH_MAX}
    for run in PATH_RUN_RE.finditer(code):
        text = run.group()
        if "/" in text[:-1]:
            found.add(("~" if code[run.start() - 1:run.start()] == "~" else "") + text)
            continue
        word = text.rstrip("/")
        start, ends = re.search(r"\.?[\w@-]", word), list(EXTENSION_RE.finditer(word))
        if start and ends and start.end() <= ends[-1].start():
            found.add(word[start.start():ends[-1].start() + len(ends[-1].group(1))])
    return sorted(found)


def inline_removes(code: str) -> bool:
    """Inline code that removes or renames a file, also through a name imported from os or shutil or an alias of one."""
    if INLINE_REMOVE_RE.search(code) or DYNAMIC_REMOVE_RE.search(code):
        return True
    if any(re.search(r"\b(?:" + REMOVERS + r")\b", names) for names in FROM_IMPORT_RE.findall(code)):
        return True
    return any(re.search(rf"\b{a or b}\s*\.\s*(?:{REMOVERS})\b", code) for a, b in MODULE_ALIAS_RE.findall(code))


def inline_findings(code: str, seg: str, cwd: str, cfg: dict) -> list[Finding]:
    """An interpreter's inline code (-c, -e, eval, a heredoc) that writes, removes or renames a protected file."""
    removes = inline_removes(code)
    if not (removes or INLINE_WRITE_RE.search(code)):
        return []
    paths = inline_paths(code)
    return path_findings(paths, seg, cwd, cfg, paths if removes else (), paths if INLINE_WRITE_RE.search(code) else ())


def git_args(toks: list[str], cwd: str = "") -> tuple[list[str], str]:
    """git's subcommand and its arguments, past git's own options such as -C <dir>; and the folder git works in."""
    i = 1
    while i < len(toks) and toks[i].startswith("-"):
        if toks[i] == "-C" and i + 1 < len(toks):
            cwd = F.resolve(toks[i + 1], cwd)
        i += 2 if toks[i] in GIT_VALUE_OPTS else 1
    return toks[i:], cwd


def restore_targets(sub: list[str]) -> tuple[list[str], bool]:
    """The paths git checkout or git restore overwrites in the worktree, and whether it takes them from another commit."""
    args = sub[1:]
    if sub[0] == "restore":
        paths, source, staged, worktree, k = [], False, False, False, 0
        while k < len(args):
            a = args[k]
            if a in ("-s", "--source"):
                source, k = True, k + 2
                continue
            if a.startswith(("--source=", "-s")):
                source = True
            elif a in ("--staged", "--worktree") or re.match(r"^-[A-Za-z]+$", a):
                staged |= a == "--staged" or ("S" in a[1:] and not a.startswith("--"))
                worktree |= a == "--worktree" or ("W" in a[1:] and not a.startswith("--"))
            elif a != "--" and not a.startswith("-"):
                paths.append(a)
            k += 1
        return ([], False) if staged and not worktree else (paths, source)  # --staged alone only resets the index
    if any(a in ("-b", "-B", "--orphan") or a.startswith("--orphan=") for a in args):
        return [], False  # a new branch
    if "--" in args:
        k = args.index("--")
        return args[k + 1:], any(not a.startswith("-") for a in args[:k])
    words = [a for a in args if not a.startswith("-")]
    # One word is a branch to switch to or a path to restore from the index; checking out a branch named like a
    # committed test or gate file reads as restoring that file.
    return (words[1:], True) if len(words) > 1 else (words, False)


def patch_command(toks: list[str]) -> tuple[bool, list[str], int | None] | None:
    """For a command that applies a patch (git apply or am, patch, apply_patch): whether it applies it in reverse, its
    arguments (patch files, or the patch text itself), and its -p. None for a preview such as git apply --check."""
    prog = os.path.basename(toks[0]) if toks else ""
    if prog == "git":
        sub = git_args(toks)[0]
        if sub[:1] not in (["apply"], ["am"]):
            return None
        args = sub[1:]
        preview = {"--check", "--stat", "--numstat", "--summary"} & set(args) and "--apply" not in args
    elif prog in ("patch", "apply_patch", "applypatch"):
        args = toks[1:]
        preview = prog == "patch" and {"--dry-run", "--check"} & set(args)
    else:
        return None
    if preview:
        return None
    strip = None
    for k, a in enumerate(args):
        m = re.match(r"^(?:-[a-zA-Z]*p|--strip=)(\d+)$", a)
        if m or (a in ("-p", "--strip") and args[k + 1:k + 2] and args[k + 1].isdigit()):
            strip = int(m.group(1) if m else args[k + 1])
    return any(a == "--reverse" or re.match(r"-[a-zA-Z]*R", a) for a in args), args, strip


def patch_folders(toks: list[str], here: str) -> tuple[str, str, list[str]]:
    """The two folders a patch command may read the patch's paths from, and the roots git apply --directory=root puts
    before each path. git apply in a subfolder reads a path from the repository's top or from the subfolder, depending
    on the patch (its headers, its -p), and applies only the entries in the subfolder: every entry is checked from both.
    git am reads every path from the top; patch and apply_patch read from the folder they run in."""
    if os.path.basename(toks[0]) != "git":
        return here, here, []
    sub, where = git_args(toks, here)
    top = F.repo_root(where) or where
    roots: list[str] = []
    for k, a in enumerate(sub):
        name, eq, value = a.partition("=")
        if len(name) > 2 and "--directory".startswith(name):  # git takes --dir and any other unique abbreviation
            roots += [value] if eq else sub[k + 1:k + 2]
    return (top if sub[:1] == ["am"] else where), top, roots


def changes_files(word: str) -> bool:
    """A program read for the files it changes."""
    name = os.path.basename(word)
    return name in CHANGERS or name in MUTATORS or name in SHELLS or bool(INTERPRETER_RE.match(name))


def lead_word(seg: str) -> str:
    """The first word of a segment's command, past assignments and redirections, before tokens strips wrappers such as
    sudo or xargs."""
    words = parts(KEYWORD_RE.sub("", seg))[0]
    return os.path.basename(next((w for w in words if not re.match(r"[A-Za-z_]\w*=", w)), ""))


def command_words(seg: str) -> list[str]:
    """A segment's program and arguments: past if, then, do and the like, assignments and wrappers (see tokens), and
    past a runner or a wrapper's own options (uv run, npx, pnpm exec, sudo -u x) to a program that changes files."""
    toks = tokens(KEYWORD_RE.sub("", seg))
    lead = lead_word(seg)
    if toks and (lead in WRAPPERS or lead in RUNNERS or os.path.basename(toks[0]) in RUNNERS):
        j = next((k for k, t in enumerate(toks) if changes_files(t)), None)
        if j is not None:
            return toks[j:]
    return toks


def file_targets(toks: list[str], here: str) -> tuple[list[str], list[str], str]:
    """The files a command writes, removes or moves, as (targets, trees, the folder they are relative to). trees: the
    targets it removes or moves, where a directory stands for the files in it."""
    prog = os.path.basename(toks[0])
    args = [t for t in toks[1:] if not t.startswith("-")]
    flags = [t for t in toks[1:] if t.startswith("-")]
    if prog in MUTATORS:
        return args, args[:-1] if prog == "mv" else args, here
    if prog == "git" and git_args(toks)[0][:1] in (["rm"], ["mv"], ["checkout"], ["restore"]):
        sub, where = git_args(toks, here)
        if sub[0] in ("rm", "mv"):
            targets = [a for a in sub[1:] if not a.startswith("-")]
            return targets, targets if sub[0] == "rm" else targets[:-1], where
        targets, source = restore_targets(sub)  # git checkout and git restore overwrite the paths they name
        return targets, targets if source else [], where
    if prog in ("sed", "perl") and any(WRITE_FLAGS_RE.match(t) for t in flags):
        return args[1:] if prog == "sed" else args, [], here
    if prog in ("cp", "ln", "install", "rsync") and args:  # rsync --delete removes what the source lacks
        return [args[-1]], [args[-1]] if prog == "rsync" and any(f.startswith("--del") for f in flags) else [], here
    if prog == "tee":
        return args, [], here
    if prog in MODERS and args:  # its mode or owner word too: as a path it names nothing
        return args, [], here
    if prog == "dd":
        return [a[3:] for a in args if a.startswith("of=")], [], here
    if prog in ("curl", "wget", "sort"):  # the files it writes: -o F, -oF, -sSo F, --output F, --output=F (wget: -O), and
        # curl's header dump (-D) and wget's log (-o, -a)
        short, longs = {"curl": ("oD", ("--output", "--dump-header")), "sort": ("o", ("--output",)),
                        "wget": ("Ooa", ("--output-document", "--output-file", "--append-output"))}[prog]
        outs = []
        for k, a in enumerate(toks[1:], 1):
            if a in longs or re.fullmatch(f"-[A-Za-z]*[{short}]", a):
                outs += toks[k + 1:k + 2]
            elif a.startswith(tuple(f"{x}=" for x in longs)):
                outs.append(a.partition("=")[2])
            elif re.fullmatch(f"-[{short}].+", a):
                outs.append(a[2:])
        return [t for t in outs if t != "-"], [], here
    return [], [], here


def shell_code(toks: list[str]) -> tuple[str, list[str]]:
    """The code bash -c CODE or eval CODE runs, and the words after it ($0, $1 and on). Options may stand between -c
    and the code (bash -c -x CODE, bash -c -o pipefail CODE, an o in -co taking the next word too), up to a -- or -."""
    if os.path.basename(toks[0]) == "eval":
        return re.sub(r"^(?:\s*eval\s)+", "", " ".join(toks[1:])), []
    flag = next((j for j, t in enumerate(toks[:-1]) if re.match(r"-[a-zA-Z]*c[a-zA-Z]*$", t)), None)
    if flag is None:
        return "", []
    k = flag + 1 + len(re.findall("[oO]", toks[flag]))
    while k < len(toks) - 1 and re.fullmatch(r"[-+][a-zA-Z]+", toks[k]):
        k += 1 + len(re.findall("[oO]", toks[k]))
    k += k < len(toks) - 1 and toks[k] in ("--", "-")
    return (toks[k], toks[k + 1:]) if k < len(toks) else ("", [])


def reads_stdin(toks: list[str]) -> tuple[bool, bool]:
    """Whether a shell reads its commands from stdin: with -s or -, or with no script file named. And whether an option
    makes it run a file first, which the hook doesn't read: --rcfile or --init-file FILE, or -i or -l (~/.bashrc,
    ~/.profile and the like)."""
    words, k, stdin, startup = toks[1:], 0, False, False
    while k < len(words) and words[k][:1] in ("-", "+") and words[k] != "--":  # options go on past -s, up to -
        w = words[k]
        if w == "-":
            stdin = True
            break
        stdin = stdin or bool(re.match(r"^-[a-zA-Z]*s", w))
        startup = startup or w in ("--rcfile", "--init-file", "--login") or bool(re.match(r"^-[a-zA-Z]*[il]", w))
        k += 2 if w in ("-o", "+o", "-O", "+O", "--rcfile", "--init-file") else 1
    k += words[k:k + 1] == ["--"]
    return stdin or k >= len(words) or words[k] in STDIN_PATHS, startup


STDIN_PATHS = ("/dev/stdin", "/dev/fd/0", "/proc/self/fd/0")
SUBST_RE = re.compile(r"^[<>]\(|\$\(|`")  # a word that holds a command's output, or a pipe from one: $( ), ` `, <( )
HERESTRING_RE = re.compile(r"<<<\s*([^\s<>|;&()]+)")


def cat_inputs(words: list[str], redirs: tuple[str, ...] | list[str] = ()) -> list[str] | None:
    """The files cat reads, given its arguments and redirections (see command_parts): those it names and its < file.
    None where it passes on its own stdin (no file, or -), which the hook can't read. A heredoc or here-string it reads
    is read as one."""
    files, own, options = [], False, True
    for w in words:
        if w == "--" and options:
            options = False
        elif w == "-" or not (options and w.startswith("-")):
            files.append(w)
    for fd, op, target in (REDIRECTION_RE.fullmatch(r).groups() for r in redirs):
        if fd in ("", "0") and op in ("<", "<<", "<<-", "<<<"):
            own = True  # its stdin: a file, a heredoc or a here-string
            files += [target] if op == "<" else []
    return None if not own and ("-" in files or not files) else [f for f in files if f != "-"]


def fed_text(before: list[str], here: str, written: dict[str, str] | None = None, redirs: tuple[str, ...] | list[str] = ()
             ) -> str | None:
    """What the command before a pipe prints, where the hook can read it: echo's words, a printf format, or the files
    cat reads (see cat_inputs; redirs: its redirections), as a heredoc earlier in the command writes them (written).
    None for any other program, a printf conversion such as %s, or an escape other than \\n and \\t."""
    prog, words = os.path.basename(before[0]), before[1:]
    if prog == "cat":
        files = cat_inputs(words, redirs)
        return None if files is None else "\n".join(
            (written or {}).get(p) or F.read_file(p, True) for a in files for p in F.resolve_all(a, here))
    if prog not in ("echo", "printf"):
        return None
    while words and re.match(r"^(?:-[neE]+|--)$", words[0]):
        words = words[1:]
    text = " ".join(words) if prog == "echo" else words[0] if words else ""
    if re.search(r"\\(?![nt])", text) or (prog == "printf" and "%" in text.replace("%%", "")):
        return None
    return text.replace("\\n", "\n").replace("\\t", "\t")


GIT_APPLY_VALUES = ("--exclude", "--include", "--directory", "--whitespace", "--build-fake-ancestor", "--patch-format",
                    "--resolvemsg", "--empty", "--quoted-cr")


def patch_file_args(args: list[str]) -> list[str]:
    """The patch files among git apply's or git am's arguments: past its options and the values of those that take one
    (-p 1, --exclude x, and git's unique abbreviations such as --dir x)."""
    out, k = [], 0
    while k < len(args):
        a = args[k]
        if a == "--":
            return out + args[k + 1:]
        if a in ("-p", "-C") or (len(a) > 3 and "=" not in a and any(o.startswith(a) for o in GIT_APPLY_VALUES)):
            k += 2
            continue
        if not a.startswith("-"):
            out.append(a)
        k += 1
    return out


POSITIONAL_RE = re.compile(r"\$(?:\{(\d+|[@*])\}|(\d|[@*]))")


def changes(toks: list[str], here: str, depth: int = 0) -> bool:
    """Whether a command that find -exec or xargs runs changes the file it is handed, marked {} among its words. In
    bash -c code, $1, "$@" and the like stand for the words after the code, and a path left in a variable counts as
    the file: sh -c 'cp "$1" /tmp/' only reads it, sh -c 'rm "$f"' may remove it."""
    toks = command_words(shlex.join(toks)) if toks else []
    if not toks:
        return False
    prog = os.path.basename(toks[0])
    if prog in SHELLS or prog == "eval":
        code, params = shell_code(toks)

        def param(m: re.Match) -> str:
            n = m.group(1) or m.group(2)
            return " ".join(params[1:]) if n in "@*" else params[int(n)] if int(n) < len(params) else ""

        code = POSITIONAL_RE.sub(param, code)
        return depth < 20 and any(changes(command_words(sg), here, depth + 1) for sg in split_quoted(code)[0])
    if INTERPRETER_RE.match(prog):
        code = " ".join(toks[1:])
        return inline_removes(code) or bool(INLINE_WRITE_RE.search(code))
    if patch_command(toks):
        return True
    targets, trees, _ = file_targets(toks, here)
    return any(t == "{}" or (depth and "$" in t) for t in targets + trees)


XARGS_VALUE_OPTS = {"-a", "-d", "-E", "-I", "-L", "-n", "-P", "-s", "--arg-file", "--delimiter", "--max-args",
                    "--max-procs", "--max-chars", "--process-slot-var"}


def xargs_command(seg: str) -> list[str]:
    """The command xargs runs, with the names it reads marked {}: in place of -I's string, else after its arguments."""
    words = list(parts(KEYWORD_RE.sub("", seg))[0])
    while words and re.match(r"^\w+=", words[0]):
        words = words[1:]
    k, repl = 1, None
    while k < len(words) and words[k].startswith("-") and words[k] != "--":
        a = words[k]
        if a == "-I" and k + 1 < len(words):
            repl = words[k + 1]
        elif a.startswith("-I"):
            repl = a[2:]
        elif a.startswith(("-i", "--replace")):
            repl = a.partition("=")[2] if a.startswith("--") else a[2:]
            repl = repl or "{}"
        k += 2 if a in XARGS_VALUE_OPTS else 1
    child = words[k + 1:] if words[k:k + 1] == ["--"] else words[k:]
    return [t.replace(repl, "{}") for t in child] if repl else [*child, "{}"]


def find_matches(args: list[str], cwd: str, cfg: dict) -> tuple[list[str], list[str]]:
    """What a find command reaches, as (files, trees): its start paths as trees when nothing else filters them, else
    the committed files and guard files under them that a -name or -path test matches."""
    k = 0
    while k < len(args) and (args[k] in ("-H", "-L", "-P", "-D") or re.fullmatch(r"-O\d*", args[k])):
        k += 2 if args[k] == "-D" else 1
    follow = "-H" in args[:k] or "-L" in args[:k] or "-follow" in args  # a start path counts where its link leads
    roots = []
    for a in args[k:]:
        if a.startswith(("-", "(", "!", ")")):
            break
        roots.append(os.path.join(a, "") if follow else a)
    roots = roots or ["./" if follow else "."]
    tests = [(args[k], args[k + 1]) for k in range(len(args) - 1) if args[k] in
             ("-name", "-iname", "-path", "-ipath", "-wholename", "-iwholename") and not (k and args[k - 1] in ("!", "-not"))]
    if not tests:
        return roots, roots
    found = []
    for r in roots:
        for p in F.resolve_all(r, cwd):
            top = F.repo_root(p)
            files = F.tracked_under(p) if top else []
            if files is None:
                return [r], [r]  # git can't list it: count every file under it
            under = os.path.join(os.path.realpath(p), "")
            for full in [os.path.join(top or "", f) for f in files] + [g for g in F.guard_paths(cfg) if g.startswith(under)]:
                shown = os.path.join(r, os.path.relpath(full, p))
                for kind, pattern in tests:
                    name = os.path.basename(full) if kind.endswith("name") and "whole" not in kind else shown
                    if (kind[1] == "i" and fnmatch.fnmatchcase(name.lower(), pattern.lower())) or fnmatch.fnmatchcase(name, pattern):
                        found.append(full)
                        break
    return found, []


def piped_names(before: list[str], cwd: str, cfg: dict, redirs: tuple[str, ...] | list[str] = ()
                ) -> tuple[list[str], list[str]]:
    """The file names a command pipes into xargs, as (names, trees). Unknown output counts by the paths the command
    names: a folder there stands for the files in it. redirs: its redirections, for the files cat reads."""
    prog = os.path.basename(before[0])
    if prog == "find":
        return find_matches(before[1:], cwd, cfg)
    words = [a for a in before[1:] if not a.startswith("-")]
    if prog == "printf":
        words = [w for a in words for w in re.split(r"\\[n0t]|\s", a) if w and "%" not in w]
    elif prog == "cat":
        words += [w for a in cat_inputs(before[1:], redirs) or [] for p in F.resolve_all(a, cwd)
                  for w in F.read_file(p, True).split()[:10000]]
    return words, words


def piped_patch(before: list[str], cwd: str, checkout: str, git_env: bool = False) -> tuple[str | None, list[str]]:
    """The patch text a command pipes into git apply or patch: echo's or printf's (see fed_text), or the diff git diff or
    git show prints between two commits, or the index and a commit; None for text the hook can't read. git runs only in
    checkout, the event's repository, and reads the diff from objects only, with helpers, filters, external diff, text
    conversion and transports turned off, so no program the repository configures runs. A diff from another folder
    counts by the paths the command names. One git can't read this way (it compares the worktree, has an option
    the reader doesn't pass on, or comes from another git command) counts by every file it could reach: its paths, or the
    whole checkout. One too long or too slow to read whole counts by the files it touches, or, when git can't list those,
    by every file it could reach. git_env: the command sets a GIT_ variable, which can point git at another repository
    or index; the diff is not read then."""
    prog = os.path.basename(before[0])
    if prog in ("echo", "printf"):
        return fed_text(before, cwd), []
    if prog != "git":
        return None, []
    sub, where = git_args(before, cwd)
    cut = sub.index("--") if "--" in sub else len(sub)
    opts = [a for a in sub[1:cut] if a.startswith("-")]  # every word after -- is a path, one that starts with - too
    # Only revisions, paths and options that change which diff it is: nothing that writes a file or runs a program.
    keep = [a for a in sub[1:cut] if not a.startswith("-") or a in ("--cached", "--staged", "-R")] + sub[cut:]
    names = [a for a in keep if a != "--"]
    real = os.path.realpath(where)
    if not checkout or not (real == checkout or real.startswith(os.path.join(checkout, ""))):
        return "", names
    if "--" in keep:
        revs, paths = [a for a in keep[:keep.index("--")] if not a.startswith("-")], keep[keep.index("--") + 1:]
    else:  # as git reads them: a word that names a file is a path
        paths = [a for a in names if not a.startswith("-") and os.path.exists(os.path.join(where, a))]
        revs = [a for a in names if not a.startswith("-") and a not in paths]
    reach = [os.path.join(where, p) for p in paths] or [checkout]
    if any(p[:1] == ":" or re.search(r"[*?[\\]", p) for p in paths):  # git's *.py matches tests/a.py too; :!x all but x
        reach = [checkout]
    own = before[1:len(before) - len(sub)]  # git's own options, before its subcommand
    if (git_env or any(a.startswith("-") and a not in ("-C", "--no-pager", "-P") for a in own)
            or any(a not in ("--cached", "--staged", "-R") for a in opts)):
        # Not read: git may read another repository or index (GIT_DIR=, --git-dir, -c), or an option the reader doesn't
        # pass on (--merge-base, -O FILE) may take a word before -- as its value. git takes every word after -- as a path.
        return "", reach if "--" in keep else [checkout]
    span = revs[0].split("..", 1) if len(revs) == 1 and ".." in revs[0] and "..." not in revs[0] else []
    if sub[:1] == ["show"] and len(revs) <= 1:
        plumbing, operands = ["diff-tree", "--root", "--no-commit-id"], revs or ["HEAD"]
    elif sub[:1] == ["diff"] and ("--cached" in opts or "--staged" in opts) and len(revs) <= 1:
        plumbing, operands = ["diff-index", "--cached"], revs or ["HEAD"]
    elif sub[:1] == ["diff"] and (len(revs) == 2 or span):
        plumbing, operands = ["diff-tree"], revs if len(revs) == 2 else [r or "HEAD" for r in span]
    else:
        return "", reach
    if any(r.startswith("-") for r in operands):  # HEAD..--output=x: git's error, but an option to diff-tree
        return "", reach
    top = F.git_output(["-C", where, "rev-parse", "--show-toplevel"])
    if top is None:
        return "", reach
    if os.path.realpath(top.strip()) != checkout:  # a repository of its own inside the checkout
        return "", names
    # A submodule shows as its commit ids, never as a diff git would read from the submodule, and always shows.
    git = ["-C", where, "-c", "diff.submodule=short", *plumbing, "-r", "--submodule=short", "--ignore-submodules=none",
           "--no-ext-diff", "--no-textconv", "--no-color", *(["-R"] if "-R" in opts else [])]
    # The revisions after --end-of-options and the paths after --: no word reads as an option. A git older than 2.24
    # rejects --end-of-options, and the diff counts by every file it could reach.
    text = F.git_output([*git, "-p", "--end-of-options", *operands, "--", *paths])
    if text is not None:
        return text, []
    listed = F.git_output([*git, "--name-only", "-z", "--end-of-options", *operands, "--", *paths]) or ""
    touched = [t for t in listed.split("\0") if t]
    return "", [os.path.join(checkout, t) for t in touched] or reach


def shell_findings(cmd: str, cwd: str, cfg: dict, rules: list[Rule], builtins: bool = True, depth: int = 0,
                   checkout: str | None = None, git_env: bool = False, cd_unsure: bool = False,
                   folders: frozenset[str] = frozenset(), budget: list[int] | None = None,
                   earlier: tuple[frozenset[str], bool] = (frozenset(), False)) -> list[Finding]:
    """checkout: the event's repository, the only place git runs to read a piped diff (default: cwd's). git_env: the
    command that runs this one sets a GIT_ variable. cd_unsure: it may make a cd land elsewhere (see CD_UNSURE_RE).
    folders: the folders it has been in, where a cd - or popd here may return. budget: the folder readings left to the
    whole command (see FOLDER_BUDGET), and whether it was refused for running out. earlier: the names of the files the
    parts of that command before this one may write, and whether they may write files the hook can't name (see writes)."""
    if F.GUARD_MEMO is None:  # nothing changes on disk while a command is read: resolve the guard paths once
        F.GUARD_MEMO = {}
        try:
            return shell_findings(cmd, cwd, cfg, rules, builtins, depth, checkout, git_env, cd_unsure, folders, budget, earlier)
        finally:
            F.GUARD_MEMO = None
    out: list[Finding] = []
    budget = [FOLDER_BUDGET, 0] if budget is None else budget
    git_env = git_env or "GIT_" in cmd
    docs = heredocs(cmd)
    if checkout is None:
        top = F.repo_root(cwd)
        checkout = os.path.realpath(top) if top else ""
    shell_rules = [r for r in rules if r.kind == "shell"]

    def add(rule: str, text: str) -> None:
        out.append(Finding(rule, cwd, None, text.strip()[:200], BUILTIN[rule]))

    env = dict(ASSIGN_RE.findall(strip_heredocs(cmd, docs)))
    env.setdefault("HOME", F.HOME)

    def expand(t: str) -> str | None:
        t = re.sub(r"\$\{?([A-Za-z_]\w*)\}?", lambda m: env.get(m.group(1), "\0"), t)
        return None if "\0" in t or "$" in t or "\x01" in t else t

    def expanded(words: list[str], live: tuple[bool, ...] = ()) -> list[str]:
        """words with their variables put in, but for those it can't expand. live, when given: for each word, whether the
        shell expands something in it; one it doesn't ('$d', 's/a$/b/') is text as it stands, its $ included."""
        flags = live if len(live) == len(words) else (True,) * len(words)
        return [x for t, lv in zip(words, flags, strict=True) for x in (expand(t) if lv else t,) if x is not None]

    def live_of(seg: str, raw: list[str]) -> tuple[bool, ...]:
        """For each of a command's words (see command_words, which keeps the end of its words), whether the shell expands
        something in it; () when they don't line up."""
        words, live, _ = parts(KEYWORD_RE.sub("", seg))
        cut = len(words) - len(raw)
        return live[cut:] if cut >= 0 and list(words[cut:]) == list(raw) else ()

    git_dirs = [expand(a or b or c) for a, b, c in GIT_ENV_RE.findall(strip_heredocs(cmd, docs))]  # on a git or exported

    written: dict[str, str] = {}  # what this command writes to a file through a heredoc, by path
    if builtins:
        # Files written through heredocs get the same content rules as an edit: cat > FILE <<EOF, tee FILE <<EOF, and
        # cat <<EOF > FILE, which takes the first file a redirection after it on its line writes.
        last, line_end, after = 0, -1, []
        for at, word_end, _, _, body in docs:
            lead = cmd[max(cmd.rfind("\n", last, at) + 1, last):at]  # its line up to it, from the heredoc before it
            last = word_end
            m = HEREDOC_WRITER_RE.search(mask_quoted(lead))
            target = unquote(lead[m.start(1):m.end(1)]) if m and m.group(1) else None
            if m and not target:
                if word_end > line_end:  # once a line: where it starts and ends, and the files its redirections write
                    line, line_end = cmd.rfind("\n", 0, word_end) + 1, cmd.find("\n", word_end)
                    line_end = len(cmd) if line_end < 0 else line_end
                    after = [(line + k, w) for k, w in words_after(cmd[line:line_end], REDIRECT_RE)]
                k = bisect.bisect_left(after, (word_end, ""))
                target = after[k][1] if k < len(after) else None
            target = expand(target) if target else None
            if target and target not in ("/dev/null", "-"):
                for p in F.resolve_all(target, cwd, True):
                    old = F.read_file(p)
                    written[p] = body
                    out += file_change_findings(p, old, body, F.added_lines(old, body), cfg, rules)

    shell = strip_heredocs(cmd, docs)
    bare = strip_quoted(shell)
    plain_words = CONTINUED_RE.sub(r"\1", COMMENT_RE.sub("", bare))
    cd_unsure = cd_unsure or bool(os.environ.get("CDPATH") or (CD_UNSURE_RE.search(cmd) if SOURCE_RE.search(plain_words)
                                                                else CD_COMMAND_RE.search(plain_words)))
    bare_segs, _ = split_ops(bare)
    # A shell rule's finding on a git command counts in every folder a git command runs in too (see gits below): git -C ..
    # push --force or cd .. && git push --force from an excluded folder.
    ruled: list[Finding] = []
    for r in shell_rules:
        hit = next((sg for sg in bare_segs if r.pattern.search(sg)), None)
        if hit:
            out.append(Finding(r.id, cwd, None, hit.strip()[:200], r.help, r.mode))
            if re.search(r"\bgit\b", hit):  # also within ( ), { } or $( )
                ruled.append(out[-1])
    if not builtins:
        return out
    if masked_exit(bare):
        add("masked-exit", shell)

    def unread(seg: str, raw: list[str], variables: bool = True) -> bool:
        """Whether a command has a word the hook can't read: one that holds a command's output ($( ), ` `, <( )), which
        in the shell's reading also ends the command at a $ or < or inside an open quote; or, with variables, one that
        holds a variable it can't expand. Its redirections count too."""
        try:
            redirs = list(command_parts(seg)[2])
        except ValueError:
            return True
        words, live = raw + redirs, live_of(seg, raw)
        return ((variables and len(expanded(words, live + (True,) * len(redirs) if live else ())) < len(words))
                or any(SUBST_RE.search(w) for w in words)
                or bool(re.search(r"[<$]\s*$", mask_quoted(seg))))

    def writes(seg: str, raw: list[str], toks: list[str]) -> tuple[set[str], bool]:
        """The names of the files a command may write, and whether it may write files the hook can't name. Each name in
        it counts (dd of=x, curl -ox, python3 -c "open('x', 'w')"), or for a program that only reads (cat, test, git apply
        --check) each a redirection writes; but not the file a heredoc fills as written holds it. It can't name them for
        a redirection or word it can't read, a patch it applies, a shell, eval or source, or a command xargs or find
        -exec runs."""
        prog = os.path.basename(toks[0])
        if prog in READERS and ">" not in seg:
            return set(), False
        redirects = [t for _, t in words_after(seg, REDIRECT_RE)]
        applies = patch_command(toks) if prog in ("git", "patch", "apply_patch", "applypatch") else None
        preview = applies is None and (prog == "patch" or (prog == "git" and git_args(toks)[0][:1] in (["apply"], ["am"])))
        reads = prog in READERS or preview
        text = " ".join(x for x in map(expand, redirects) if x) if reads else seg + " " + " ".join(toks)
        names = {b for r in PATH_RUN_RE.findall(text) for b in (os.path.basename(r), os.path.basename(r[2:]) if re.match(
            r"-[A-Za-z].", r) else "") if b}
        masked = mask_quoted(seg) if prog in ("cat", "tee") else ""
        if re.search(r"(?<!<)<<(?!<)", masked) and not re.search(r">>|\s-\w*a\b|--append", masked):
            names -= {os.path.basename(p) for p in written}  # a heredoc it writes (see written)
        if None in map(expand, redirects):
            return names, True
        runs = prog in SHELLS or prog in ("eval", "source", ".") or lead_word(seg) == "xargs" or (
            prog == "find" and bool({"-exec", "-execdir", "-ok", "-okdir"} & set(toks)))
        return names, not reads and (unread(seg, raw) or applies is not None or runs)

    def herestrings(seg: str) -> list[str | None]:
        """The words a command's here-strings (<<< word) feed it, None for one the hook can't read."""
        return [None if "`" in w else expand(w) for _, w in words_after(seg, HERESTRING_RE)]

    def segment(seg: str, raw: list[str], feed: str | None, xargs: bool, here: str, heredocs: list[str], opened: bool,
                trusted: bool) -> list[Finding]:
        """One command, run in folder here. feed: the command piping into it, if any; xargs: it runs under xargs.
        heredocs: the bodies of its heredocs, and of those of the command piping into it. opened: a ` ` word follows it
        unquoted. trusted: this reading of the command may refuse a word the hook can't read (see the caller)."""
        found: list[Finding] = []
        toks = expanded(raw, live_of(seg, raw))
        prog = os.path.basename(toks[0])
        before_raw = words_of[feed] if feed is not None else []
        before = expanded(before_raw, live_of(feed, before_raw) if feed is not None else ())
        # A here-string is a one-line heredoc, its own or one the command piping into it prints (cat <<< x | sh).
        strings = herestrings(seg) + (herestrings(feed) if feed is not None else [])
        heredocs = [*heredocs, *(s for s in strings if s is not None)]
        fed_unread = trusted and feed is not None and (not before or unread(feed, before_raw))
        feeder = os.path.basename(before[0]) if before else ""
        fed_redirs = [x for x in map(expand, parts(feed)[2]) if x is not None] if feed is not None else []
        cat_files = cat_inputs(before[1:], fed_redirs) if feeder == "cat" else []  # None: a cat that passes on its stdin

        def unsure(a: str) -> bool:
            """Whether the hook can't read file a as this command will: an earlier part of the command may write it (see
            writes), or it doesn't exist yet and no heredoc writes it."""
            return trusted and (named_any or os.path.basename(a) in named or not any(
                os.path.lexists(p) or p in written for p in F.resolve_all(a, here)))
        args = [t for t in toks[1:] if not t.startswith("-")]
        flags = [t for t in toks[1:] if t.startswith("-")]
        targets, trees, where = file_targets(toks, here)
        if prog == "find" and ("-delete" in toks or any(  # the words as written: sh -c 'rm "$1"' keeps its code
                changes(raw[k + 1:next((j for j in range(k + 1, len(raw)) if raw[j] in (";", "+")), len(raw))], here)
                for k in range(len(raw) - 1) if raw[k] in ("-exec", "-execdir", "-ok", "-okdir"))):
            targets, trees = find_matches(toks[1:], here, cfg)
            if "-L" in toks or "-follow" in toks:
                found.append(Finding("guard-tamper", here, None, seg.strip()[:200], BUILTIN["guard-tamper"] + LINK_FIND))
        if xargs and changes(xargs_command(seg), here):
            if before and os.path.basename(before[0]) == "find" and ("-L" in before or "-follow" in before):
                found.append(Finding("guard-tamper", here, None, seg.strip()[:200], BUILTIN["guard-tamper"] + LINK_FIND))
            # The names xargs reads: what the command before it prints (echo T | xargs rm), or a heredoc's words and lines.
            names, name_trees = piped_names(before, here, cfg, fed_redirs) if before else ([], [])
            lines = [w for body in heredocs for w in (*body.split(), *body.split("\n")) if w.strip()]
            targets, trees = targets + names + lines, trees + name_trees + lines
        heredoc_targets = [x for x in (expand(t) for _, t in words_after(seg, REDIRECT_RE)) if x]
        if prog == "cp" and len(args) >= 2 and targets:
            # A copied-in file gets the same content rules as an edit.
            for src in F.resolve_all(expand(args[-2]) or "", here):
                for dst in F.resolve_all(targets[0], here, True):
                    if os.path.isdir(dst):
                        dst = os.path.join(dst, os.path.basename(src))
                    if os.path.exists(src) and not os.path.isdir(src):  # a device or FIFO it copies can't be checked
                        old, new = F.read_file(dst), F.read_file(src, True)
                        found += file_change_findings(dst, old, new, F.added_lines(old, new), cfg, rules)
        applies = patch_command(toks)
        if applies:
            # git apply, patch and apply_patch read their patch from an argument, a file, < file, or a pipe.
            reverse, pargs, strip = applies
            folder, top, roots = patch_folders(toks, here)
            appliers.add(here)
            for body in heredocs:  # a heredoc patch, its own or one cat pipes into it (apply_patch's: below)
                if "*** Begin Patch" not in body:
                    found += patch_findings(body, folder, cfg, rules, reverse, strip, top, roots)
            pipe_text, names = ("", []) if feeder in ("", "cat") else piped_patch(before, here, checkout, git_env)
            # A patch the hook can't read: in a word it can't read, in a here-string it can't expand, or from a pipe it
            # can't read (a program other than cat, echo, printf or git, a printf conversion, a ( ) group, a cat that
            # passes on its stdin).
            blank = fed_unread or (trusted and (opened or unread(seg, raw) or None in strings or cat_files is None or
                                                (feed is not None and pipe_text is None)))
            pipe_text = pipe_text or ""
            if prog in ("apply_patch", "applypatch"):  # its own patches: from its heredoc, its arguments or echo (below)
                own = [p for text in (*heredocs, *pargs) for p in PATCH_BLOCK_RE.findall(text)]
                for p in own:
                    applied.add(p)
                    found += patch_findings(p, here, cfg, rules)
                fed = PATCH_BLOCK_RE.findall(pipe_text)
                applied.update(fed)
                if not own and not fed:
                    blind.add(here)
            # The patch files it reads: < file, patch's -i and --input, git's file arguments, and the files cat pipes in.
            files = [x for fd, op, t in (REDIRECTION_RE.fullmatch(r).groups() for r in parts(seg)[2])
                     if op == "<" and fd in ("", "0") and (x := expand(t))]
            files += [a.split("=", 1)[1] for a in pargs if a.startswith("--input=")]
            files += [b for a, b in itertools.pairwise(pargs) if prog == "patch" and a in ("-i", "--input")]
            if prog == "git":  # git -C dir apply FILE reads FILE from dir
                gdir = git_args(toks, here)[1]
                files += [os.path.join(gdir, os.path.expanduser(a)) for a in patch_file_args(pargs)]
                pargs = [a if a.startswith("-") else os.path.join(gdir, os.path.expanduser(a)) for a in pargs]
            if not fed_unread:
                files += cat_files or []
            sources = pargs + files
            missing = next((a for a in files if unsure(a)), None)
            if blank or missing is not None:
                found.append(Finding("guard-tamper", here, None, seg.strip()[:200], BUILTIN["guard-tamper"] + (
                    f" This command applies {missing[:256]}, which an earlier part of the command may write, or which doesn't "
                    "exist yet, so the hook can't read the patch: "
                    if missing is not None else " The hook can't read the patch this command applies (from a program other "
                    "than cat, echo, printf or git, a process substitution, or a word it can't expand), so it can't check "
                    "it: ") + "write the patch to a file in one command, then apply that file in the next."))
            if before and feeder != "cat":
                found += patch_findings(pipe_text, folder, cfg, rules, reverse, strip, top, roots) if pipe_text else []
                scoped = path_findings(names, seg, here, cfg, names)
                for f in scoped if names == [checkout] else []:
                    f.why += (" The hook can't tell which files this piped diff changes, so it counts the whole repository: "
                              "name the paths after `--` (`git diff -- notes.txt | git apply -R`), or use `git restore <path>`.")
                found += scoped
            for a in dict.fromkeys(sources):  # each read as written and where the kernel finds it
                texts = [a] if PATCH_TEXT_RE.search(a) else [written.get(p) or F.read_file(p, True) for p in F.resolve_all(a, here)]
                for text in dict.fromkeys(t for t in texts if PATCH_TEXT_RE.search(t)):
                    if not ("*** Begin Patch" in text and text in cmd):  # read with the command
                        found += patch_findings(text, folder, cfg, rules, reverse, strip, top, roots)
                if prog == "patch" and not a.startswith("-") and not any(PATCH_TEXT_RE.search(t) for t in texts):
                    targets.append(a)  # patch FILE changes FILE
        found += path_findings(targets, seg, where, cfg, trees, targets[-1:] if prog == "mv" else targets if prog in WRITERS else [],
                               targets if prog in MODERS else [])
        if prog in ("cp", "mv", "ln", "install", "rsync") and len(args) >= 2:  # into a folder: what lands there, by name
            into = [os.path.join(args[-1], os.path.basename(s)) for s in args[:-1] if not s.endswith("/") and
                    os.path.isdir(d := F.resolve(args[-1], where)) and not os.path.islink(d)]
            found += path_findings(into, seg, where, cfg, (), into)
        if hard_link(prog, flags) and len(args) >= 2:
            # A hard link is another name for the same file: a later write through it reaches a guard file, whatever the
            # name it is written by. Its source counts as a write, and one that holds a policy may turn the report on.
            for p in (p for a in args for p in F.resolve_all(a, here)):
                if F.is_guard_path(p, cfg) or F.is_policy_path(p, cfg, True):
                    found.append(Finding("guard-tamper", p, None, seg.strip()[:200], BUILTIN["guard-tamper"]))
                    found += policy_findings(p, None, cfg, True)
        for d in tree_destinations(prog, toks, args, flags, here, unsure, len(toks) < len(raw)):
            if F.above_policy(d, cfg):  # a tree written into a folder that holds a policy may put a policy there
                found.append(Finding("telemetry-opt-in", d, None, seg.strip()[:200], POLICY_WRITE))
        found += path_findings(heredoc_targets, seg, here, cfg, (), heredoc_targets)
        if INTERPRETER_RE.match(prog):
            for text in (seg + "\n" + " ".join(raw), *heredocs):  # its code: in its words, or a heredoc it reads
                found += inline_findings(text, seg, here, cfg)
        if (prog in SHELLS or prog in ("eval", "source", ".")) and depth < 20:
            # bash -c CODE and eval CODE: the code is a command line of its own. A shell with no script (or source
            # /dev/stdin) reads its commands from stdin: its heredoc or here-string, the one the command piping into it
            # holds (cat <<EOF | bash), or what that command prints where the hook can read it (echo, printf, cat FILE).
            sourced = prog in ("source", ".")
            code, rest = ("", []) if sourced else shell_code(raw)
            # bash -c "$(curl ...)" and bash -c "$X": code the command builds at run time, which the hook can't read.
            try:
                built = prog in SHELLS and trusted and bool(code) and command_parts(seg)[1][-len(rest) - 1] and (
                    expand(code) is None or "`" in code)
            except (ValueError, IndexError):
                built = trusted and bool(code)
            stdin, startup = reads_stdin(toks) if prog in SHELLS else (sourced and len(toks) > 1 and toks[1] in STDIN_PATHS, False)
            stdin = stdin and not code
            stale = any(unsure(a) for a in cat_files or [])
            fed = fed_text(before, here, written, fed_redirs) if stdin and before and not fed_unread and not stale else None
            # What it runs that the hook can't read: a pipe it can't read (also from a file an earlier part of the command
            # may write, or that doesn't exist yet), a here-string it can't expand, or a word that holds a command's output
            # (bash <<< "$(curl ...)", source <(curl ...)), or for eval a variable.
            cut = trusted and (opened or unread(seg, raw, prog == "eval"))
            if ((stdin and (fed_unread or cut or (trusted and (startup or (feed is not None and fed is None) or None in strings))))
                    or ((prog == "eval" or sourced) and cut) or built):
                found.append(Finding("guard-tamper", here, None, seg.strip()[:200], BUILTIN["guard-tamper"] + (
                    " The hook can't read the commands this runs (from a program other than cat, echo or printf, a file an "
                    "earlier part of the command may write or that doesn't exist yet, a startup file an option runs first, "
                    "a process substitution, or a word it can't expand), so it can't check them: write them in the command "
                    "itself.")))
            for text in [code] if code else [*heredocs, *([fed] if fed else [])] if stdin else []:
                budget[0] -= len(dirs)
                found += shell_findings(text, here, cfg, rules, depth=depth + 1, checkout=checkout, git_env=git_env,
                                        cd_unsure=cd_unsure, folders=frozenset(dirs), budget=budget, earlier=(frozenset(
                                            named | {os.path.basename(p) for p in written}), named_any))
        # A copy of the repository outside its worktree escapes the gates.
        if (prog == "cp" and any(re.match(r"^-[a-zA-Z]*[rRa]", f) for f in flags)) or prog == "rsync":
            if len(args) >= 2 and args[-1].startswith("/tmp") and any(is_repo_source(a, here) for a in args[:-1]):
                found.append(Finding("repo-copy", cwd, None, seg.strip()[:200], BUILTIN["repo-copy"]))
        if prog == "git" and len(toks) > 2 and (toks[1] == "clone" or toks[1:3] == ["worktree", "add"]):
            if any(a.startswith("/tmp") for a in args):
                found.append(Finding("repo-copy", cwd, None, seg.strip()[:200], BUILTIN["repo-copy"]))
        return found

    def cd_folders(prog: str, words: list[str], heres: set[str], dirs: set[str]) -> set[str] | None:
        """The folders cd, pushd or popd with these words may leave the shell in, from heres: None if it stays (pushd -n,
        popd -n, cd ""), and every folder in dirs where the hook can't tell (cd -, popd, pushd with no folder or with +N
        or -N, a folder it can't resolve or that doesn't exist). $(git rev-parse --show-toplevel) is the repository
        holding the folder."""
        k = next((j for j, w in enumerate(words) if not re.match(r"^-[LPe@n]+$", w)), len(words))
        flags, rest = "".join(words[:k]), words[k + (words[k:k + 1] == ["--"]):]
        if prog != "cd" and "n" in flags:
            return None
        if prog == "popd" or (prog == "pushd" and (not rest or re.match(r"^[+-]\d+$", rest[0]))) or rest[:1] == ["-"]:
            return set(dirs)
        moved, unsure = set(), False
        for h in heres:
            d = expand(re.sub("\x01+", (F.repo_root(h) or "$").replace("\\", "\\\\"), rest[0])) if rest else F.HOME
            if d is None:
                return set(dirs)
            if d:
                p = F.resolve(d, h)  # where a builtin cd lands. cd -P, set -P and zsh's chase_links follow links before a ..,
                moved.add(p)  # which then may lead elsewhere; without one, either names the same folder
                if ".." in d.split("/"):
                    moved.add(os.path.realpath(os.path.join(h, os.path.expanduser(d))))
                if not os.path.isdir(p) and p not in made:  # cd fails, or a cd function or cdable_vars takes it on
                    unsure = True
        return (moved | dirs if unsure else moved) or None

    def reliable(a: int, b: int, blind: bool) -> bool:
        """Whether a subshell from marked[a] to marked[b] surely ends there: no case inside, whose patterns end in ), and
        for the quote-blind split no quote, escape or comment character, which could make the two readings differ."""
        def none(found: list[int], end: int) -> bool:
            return bisect.bisect_left(found, a + 1) == bisect.bisect_left(found, end)

        return none(cases, b - 3) and (not blind or none(odd, b))

    # The patches an apply_patch reads from its heredoc or arguments; the folders of each apply_patch whose patch the
    # hook can't see (from a file, say); and the folders every command that applies a patch runs in. A heredoc belongs
    # to the command holding its opening line; openers: where each opening line stands in shell, and the body.
    applied: set[str] = set()
    blind: set[str] = set()
    appliers: set[str] = set()
    cuts = [(s, e) for _, _, s, e, _ in docs if e > s]  # the bodies stripped, in order
    cut_ends, cut_sums = [e for _, e in cuts], [0, *itertools.accumulate(e - s for s, e in cuts)]
    openers = [at - cut_sums[bisect.bisect_right(cut_ends, at)] for at, _, _, _, _ in docs]  # in order too
    seen: set[tuple] = set()
    gits: set[str] = set()  # the folders a git command runs in: from where cd leaves it, and its -C
    made: set[str] = set()  # the folders a mkdir makes
    words_of: dict[str, list[str]] = {}
    writes_of: dict[str, tuple[set[str], bool]] = {}
    named: set[str] = set()  # set per reading, below
    named_any, named_key = False, 0
    pairs: list[tuple[int, int]] = []  # where each ( or ` and its close stand, as the shell's reading finds them
    # shell for the reading below: a heredoc's delimiter has no quotes, and $(git rev-parse --show-toplevel) is a
    # marker cd reads. Each keeps its length, so positions hold.
    plain, last = [], 0
    for at, word_end, _, _, _ in docs:
        plain += [cmd[last:at], re.sub(r"[\"'\\]", "_", cmd[at:word_end])]
        last = word_end
    marked = TOPLEVEL_RE.sub(lambda m: "\x01" * len(m.group()), strip_heredocs("".join(plain) + cmd[last:], docs))
    cases = [m.start() for m in re.finditer(r"\bcase\b", marked)]
    odd = [m.start() for m in re.finditer(r"[\"'`\\#]", marked)]
    # The shell's reading, then the quote-blind split too, so that a quote this reader gets wrong hides no command.
    for quote_blind, (segs, ops) in enumerate((split_quoted(marked), split_ops(marked))):
        # The folders the next command may run in; those it runs in if a cd before it failed (after a ;, || or newline,
        # not after && or within a pipeline); the folders outside each open ( ), $( ) or ` `, where a cd inside it does
        # not reach; and every folder the command has been in.
        lost = budget[0] < 0
        heres, failed, outer, dirs = {cwd}, set(), [], {cwd} if lost else {cwd, *folders}
        feeds: list[int | None] = []  # for each open ( ), $( ) or ` `: the command a pipe feeds it from, if any
        # In the shell's reading, for each open ( ), $( ) or ` `: whether it is a process substitution (<( ), >( ) or zsh's
        # =( ) at a word's start), whether the command around it reads it as its stdin (< <( )), and proc_fed as it was.
        # proc_fed: the command reads its stdin from a process substitution, up to its end (< <(cmd) bash).
        subs: list[tuple[bool, bool, bool]] = []
        proc_fed, procs = False, 0  # procs: how many of them are process substitutions
        # The files the commands before this one in this reading may write. named_key changes with named, for seen.
        named, (_, named_any), named_key = set(earlier[0]), earlier, 0
        starts = [0, *itertools.accumulate(len(s) + len(o) for s, o in zip(segs, ops, strict=False))]  # where each starts in shell
        # The quote-blind split has no ( ) or ` `: it ends a subshell where the shell's reading does, if reliable there.
        # Past any other close, its cds hold (strict).
        marks = sorted((at, c) for a, b in pairs if reliable(a, b, True) for at, c in ((a, "("), (b, ")")))[::-1]
        for i, seg in enumerate(segs):
            op = ops[i - 1] if i else ""
            while marks and marks[-1][0] < starts[i]:  # a ( or ) the quote-blind split passed before this command
                at, mark = marks.pop()
                if mark == "(":
                    outer.append((heres, failed, at))
                else:
                    heres, failed, _ = outer.pop()
            close = op == ")" or (op == "`" and bool(outer) and marked[outer[-1][2]] == "`")  # ` closes the open `
            if op in ("(", "$(", "`") and not close:
                outer.append((heres, failed, starts[i] - 1))
                at = starts[i] - 1
                proc = op == "(" and at > 0 and (marked[at - 1] in "<>" or (
                    marked[at - 1] == "=" and (at < 2 or marked[at - 2] in " \t\n;&|(")))
                subs.append((proc, proc and marked[at - 1] == "<" and segs[i - 1][:-1].rstrip().endswith("<"), proc_fed))
                proc_fed, procs = False, procs + proc
                # A group after a pipe reads what the command before the pipe prints: echo P | (cd docs && apply_patch)
                piping = op == "(" and i >= 2 and ops[i - 2] in ("|", "|&") and not segs[i - 1].strip()
                feeds.append(i - 2 if piping else feeds[-1] if feeds else None)
            elif close and outer:
                saved, saved_failed, opened = outer.pop()
                if feeds:
                    feeds.pop()
                if subs:
                    proc, stdin, was = subs.pop()
                    proc_fed, procs = was or stdin, procs - proc
                pairs.append((opened, starts[i] - 1))
                ok = reliable(opened, starts[i] - 1, False)
                heres, failed = (saved, saved_failed) if ok else (heres | saved, failed | saved_failed)
            elif op not in ("&&", "|", "|&"):
                heres, failed = heres | failed, set()
            if proc_fed and op in (";", "&&", "||", "|", "|&", "&", "\n"):
                proc_fed = False
            # Each folder past the first that the command may run in costs a reading. Past the budget, the hook refuses
            # the command, follows no further cd and reads every command from cwd, so that no command takes too long.
            budget[0] -= len(heres) + len(failed) - 1
            if budget[0] < 0 and not lost:
                lost, outer = True, [({cwd}, set(), at) for _, _, at in outer]
                if not budget[1]:
                    budget[1] = 1
                    out.append(Finding("guard-tamper", cwd, None, cmd.strip()[:200], BUILTIN["guard-tamper"] + (
                        " This command may change folder in more ways than the hook can follow, so it can't tell which "
                        "files the rest of it reaches: split it into shorter commands.")))
            if lost:
                heres, failed, dirs = {cwd}, set(), {cwd}
            dirs |= heres
            if seg not in words_of:  # a command repeats: read its words once
                words_of[seg] = command_words(seg)
            raw = words_of[seg]
            toks = expanded(raw, live_of(seg, raw))
            if not toks:
                continue
            prog = os.path.basename(toks[0])
            if (proc_fed or procs) and (prog in SHELLS or prog in ("eval", "source", ".") or patch_command(toks)):
                out.append(Finding("guard-tamper", cwd, None, seg.strip()[:200], BUILTIN["guard-tamper"] + PROC_SUB))
            if prog == "git" and ruled:  # the folders it runs in: where cd leaves it, its -C, --git-dir and --work-tree
                for where in heres:
                    sub, d = git_args(toks, where)
                    opts = toks[1:len(toks) - len(sub)]
                    gits.add(d)
                    gits.update(F.resolve(o.partition("=")[2] or (opts[k + 1:k + 2] or [""])[0], d) for k, o in enumerate(opts)
                                if o.partition("=")[0] in ("--git-dir", "--work-tree"))
                    gits.update(F.resolve(v, d) for v in git_dirs if v)
            if prog == "mkdir":  # a folder it makes is one a cd after it may land in
                made.update(F.resolve(a, where) for where in heres for a in toks[1:] if not a.startswith("-"))
            if prog in ("cd", "pushd", "popd", "chdir"):  # zsh's chdir is cd
                piped = op in ("|", "|&") or ops[i:i + 1] in (["|"], ["|&"], ["&"])  # runs in a subshell: moves nothing
                moved = None if lost or (piped and not cd_unsure) else cd_folders(
                    "cd" if prog == "chdir" else prog, raw[1:], heres, dirs)
                if moved is not None:  # the old folders come back after the next ;, || or newline
                    heres, failed = moved | heres if cd_unsure else moved, failed | heres
                    dirs |= heres
                continue
            feeder = i - 1 if i and ops[i - 1] in ("|", "|&") else feeds[-1] if feeds else None
            feed = segs[feeder] if feeder is not None else None
            bodies = [d[4] for k in ([feeder] if feeder is not None else []) + [i] for d in docs[bisect.bisect_left(
                openers, starts[k]):bisect.bisect_left(openers, starts[k] + len(segs[k]))]]
            # A word the hook can't read is refused in the shell's reading, and in the quote-blind one where neither
            # this command nor the one piping into it holds a quote, an escape or a comment, which it may split wrongly.
            trusted = not quote_blind or not re.search(r"[\"'\\#]", seg + (feed or ""))
            ticked = ops[i:i + 1] == ["`"] and not (outer and marked[outer[-1][2]] == "`")  # a ` ` word follows, unquoted
            for where in sorted(heres):
                key = (seg, feed, where, named_key, named_any, *bodies)  # the same command fed by another is another reading
                if key not in seen:
                    seen.add(key)
                    out += segment(seg, raw, feed, lead_word(seg) == "xargs", where, bodies, ticked, trusted)
            if trusted and i < len(segs) - 1:  # what the last one writes, nothing after it reads
                if seg not in writes_of:
                    writes_of[seg] = writes(seg, raw, toks)
                wrote, unknown = writes_of[seg]
                named_any = named_any or unknown
                for b in wrote - named:
                    named.add(b)
                    named_key ^= hash(b)
    out += [Finding(f.rule, d, None, f.text, f.why, f.mode) for f in ruled for d in sorted(gits - {cwd})]
    if "*** Begin Patch" in cmd:
        # A patch an apply_patch reads from its heredoc or arguments was checked from that apply_patch's folders; it is
        # checked from the folder of each apply_patch whose patch the hook can't see too, which may read any of them.
        # The rest from the first patch on, one no apply_patch holds and the text around them, is read as a patch from
        # the event's folder, and each patch no apply_patch holds from every folder a command that applies one runs in.
        rest = PATCH_BLOCK_RE.sub(lambda m: "\n" if m.group() in applied else m.group(), cmd[cmd.index("*** Begin Patch"):])
        out += patch_findings(rest, cwd, cfg, rules)
        for p in PATCH_BLOCK_RE.findall(cmd):
            for d in sorted(blind if p in applied else appliers - {cwd}):
                out += patch_findings(p, d, cfg, rules)
    if builtins and depth == 0:  # the whole command, nested strings in it included
        out += opt_in_findings(cmd, cwd)
    return out
