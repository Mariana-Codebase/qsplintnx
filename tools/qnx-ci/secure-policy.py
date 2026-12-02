#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build the policy for a --secpol=secure image from a develop-mode CI run.

A develop-mode image enforces every rule the QSplintNX fragment defines and
lets uncovered actions through; secpolgenerate turns each of those into a rule
in /dev/secpolgenerate/policy, and the last step of tools/qnx-ci/plan.py prints
that file into the transcript. Those rules describe the base system (the
filesystem, serial, network and logging services and the console shell) and
become the base of the secure policy, with these edits:

  * the console shell (console_t) loses every QSplintNX path and channel it
    picked up because the plan also starts some processes untyped: in a secure
    image everything QSplintNX-related runs under its own type, and an untyped
    shell must not attach /dev/vendor_can or reach splintd's channels;
  * rules for the QSplintNX types are dropped and come from secpolgen instead;
  * grants the develop run showed missing are added (splintctl_t reading the
    rules file from the filesystem);
  * the console may start processes as ser_client_t.

secpolgen then appends the QSplintNX rules for tools/secpolgen/secure.json and
refuses the result if the base would reopen a bypass.

    secure-policy.py docs/ci/<develop run>/console.log -o demo/secpol/qsplint-secure.secpol
"""
import argparse, os, re, subprocess, sys, tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUR_TYPES = {"splintd_t", "splintctl_t", "splint_data_t", "splint_ctl_t", "vendor_can_t",
             "can_client_t", "exploit_t", "ser_client_t"}
OUR_PATHS = ("/dev/ser2", "/dev/splint/ctl", "/dev/vendor_can", "/dev/.splint/")
EXTRA = """
# ---- grants the develop run showed missing -------------------------------
# splintctl resolves the rules path it is given (relative paths need getcwd)
# and checks the file is readable, both through the filesystem (devb_t).
allow splintctl_t self:ability {
    channel_connect:devb_t
};
# splintd reads its rules and their .sig files, and writes the version store,
# on the filesystem (devb_t). On a develop image the plan starts it untyped in
# most steps, so the develop run cannot show this; the first secure run did.
allow splintd_t self:ability {
    channel_connect:devb_t
};
"""


def extract(log_text):
    m = re.search(r"\n--- policy\r?\n(.*?)\n--- errors\r?\n", log_text, re.S)
    if not m:
        sys.exit("secure-policy: no '--- policy' block in the transcript")
    lines = [l.replace("\r", "").rstrip() for l in m.group(1).split("\n")]
    # the console doubles some line ends; blank lines carry no meaning here
    return "\n".join(l for l in lines if l and not l.startswith("secpolgenerate:"))


def statements(text):
    """Split policy text into statements (a statement ends with ';' outside braces)."""
    out, cur, depth = [], [], 0
    for line in text.split("\n"):
        cur.append(line)
        depth += line.count("{") - line.count("}")
        if depth == 0 and line.rstrip().endswith(";"):
            out.append("\n".join(cur)); cur = []
    if any(l.strip() for l in cur):
        out.append("\n".join(cur))
    return out


def edit(stmt, log):
    body = "\n".join(l for l in stmt.split("\n") if not l.lstrip().startswith("#")).strip()
    if not body:
        return stmt
    words = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", body)
    subject = words[1] if len(words) > 1 and words[0] in ("allow", "allow_attach", "allow_link") else None
    if words[:1] == ["type"] and (words[1] in OUR_TYPES or words[1] == "default"):
        return None
    if subject in OUR_TYPES:
        log.append(f"dropped (secpolgen supplies it): {body.splitlines()[0]} ...")
        return None
    if subject == "console_t" and words[0] == "allow_attach":
        lines = [l for l in stmt.split("\n") if not any(p in l for p in OUR_PATHS)]
        removed = len(stmt.split("\n")) - len(lines)
        if removed:
            log.append(f"console_t: removed {removed} QSplintNX path(s) from allow_attach")
        inner = [l for l in lines if l.strip() not in ("", "};") and "allow_attach" not in l
                 and not l.lstrip().startswith("#")]
        if not inner:      # nothing left to attach: keep only the comments
            return "\n".join(l for l in lines if l.lstrip().startswith("#")) or None
        return "\n".join(lines)
    if subject == "console_t" and "channel_connect:" in stmt:
        def fix(m):
            kept = [t for t in m.group(1).split(",") if t not in ("splint_data_t", "splint_ctl_t", "vendor_can_t")]
            return "channel_connect:" + ",".join(kept)
        new = re.sub(r"channel_connect:([A-Za-z0-9_,]+)", fix, stmt)
        new = re.sub(r"(settypeid:[A-Za-z0-9_,]+)", lambda m: m.group(1) if "ser_client_t" in m.group(1) else m.group(1) + ",ser_client_t", new)
        if new != stmt:
            log.append("console_t: no channel to splintd or the driver; may start ser_client_t")
        return new
    return stmt


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("console_log")
    ap.add_argument("-o", "--output", required=True)
    ap.add_argument("--config", default=os.path.join(ROOT, "tools/secpolgen/secure.json"))
    a = ap.parse_args()

    log = []
    kept = []
    for st in statements(extract(open(a.console_log, encoding="utf-8", errors="replace").read())):
        if re.match(r"\s*#\s*mount_point", st.strip().split("\n")[-1] if st.strip() else ""):
            continue
        e = edit(st, log)
        if e is not None:
            kept.append(e)
    # The policy compiler wants every type declared before its first use, and
    # the base already names QSplintNX types (the console may start them), so
    # they are declared up front and secpolgen does not declare them again.
    # 'default' is the type of untyped processes; secpolgenerate uses it
    # without declaring it, which a secure build rejects.
    decls = "".join(f"type {t};\n" for t in ["default"] + sorted(OUR_TYPES))
    base = ("# ---- base: rules secpolgenerate recorded for the system in a develop-mode\n"
            "# ---- run of tools/qnx-ci, edited by tools/qnx-ci/secure-policy.py\n"
            + decls
            + re.sub(r"\n(# ===)", r"\n\n\1", "\n".join(kept).strip()) + "\n" + EXTRA)
    with tempfile.NamedTemporaryFile("w", suffix=".secpol", delete=False) as f:
        f.write(base); base_path = f.name
    r = subprocess.run([sys.executable, os.path.join(ROOT, "tools/secpolgen/secpolgen.py"), a.config,
                        "--base", base_path, "-o", a.output], capture_output=True, text=True)
    if r.returncode == 0:   # name the input, not the temporary file, in the header
        t = open(a.output).read().replace(base_path, os.path.relpath(a.console_log, ROOT), 1)
        open(a.output, "w").write(t)
    os.unlink(base_path)
    sys.stderr.write(r.stderr)
    for l in log:
        print("secure-policy: " + l)
    if r.returncode != 0:
        sys.exit(r.returncode)
    print(f"secure-policy: wrote {a.output}")


if __name__ == "__main__":
    main()
