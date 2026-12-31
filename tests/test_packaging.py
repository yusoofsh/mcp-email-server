from __future__ import annotations

import contextlib
import hashlib
import http.cookiejar
import json
import os
import re
import select
import shutil
import signal
import subprocess
import sys
import tarfile
import time
import tomllib
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path
from types import ModuleType

import pytest
import yaml

pty: ModuleType | None
try:
    import pty
except ImportError:  # pragma: no cover - collected only by non-POSIX test runners
    pty = None

REPOSITORY = Path(__file__).resolve().parents[1]
STATIC_PREFIX = "mcp_email_server/web_ui/static/"
_LAUNCH_URL = re.compile(r"http://127\.0\.0\.1:\d+/manage-[A-Za-z0-9_-]+/#bootstrap=[A-Za-z0-9_-]+")


def _start_ui_in_terminal(
    command: list[str], *, environment: dict[str, str]
) -> tuple[subprocess.Popen[bytes], int, str]:
    if pty is None:
        raise RuntimeError("PTY-backed UI smoke is unavailable on this platform")
    master, slave = pty.openpty()
    try:
        process = subprocess.Popen(  # noqa: S603 - exact test-owned executable and arguments
            command,
            stdin=subprocess.DEVNULL,
            stdout=slave,
            stderr=slave,
            env=environment,
            start_new_session=True,
        )
    finally:
        os.close(slave)
    output = ""
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        if process.poll() is not None:
            break
        readable, _, _ = select.select([master], [], [], min(0.25, deadline - time.monotonic()))
        if not readable:
            continue
        try:
            output = f"{output}{os.read(master, 4096).decode(errors='replace')}"[-16_384:]
        except OSError:
            break
        match = _LAUNCH_URL.search(output)
        if match is not None:
            return process, master, match.group(0)
    with contextlib.suppress(ProcessLookupError):
        os.killpg(process.pid, signal.SIGTERM)
    process.wait(timeout=10)
    os.close(master)
    raise AssertionError("Installed UI did not produce an interactive launch URL")


def _stop_ui(process: subprocess.Popen[bytes], master: int) -> None:
    if process.poll() is None:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(process.pid, signal.SIGTERM)
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=10)
    os.close(master)


def _assert_authenticated_ui(launch_url: str) -> None:
    parsed = urllib.parse.urlsplit(launch_url)
    fragment = urllib.parse.parse_qs(parsed.fragment, strict_parsing=True)
    assert set(fragment) == {"bootstrap"}
    assert len(fragment["bootstrap"]) == 1
    token = fragment["bootstrap"][0]
    base = urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path, "", ""))
    origin = f"{parsed.scheme}://{parsed.netloc}"
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    with opener.open(base, timeout=10) as response:
        html = response.read()
        assert response.status == 200
        assert b"Local Email Management" in html
        assert response.headers["Cache-Control"] == "no-store"
    bootstrap = urllib.request.Request(  # noqa: S310 - exact loopback child process
        urllib.parse.urljoin(base, "api/bootstrap"),
        data=b"{}",
        method="POST",
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Origin": origin,
            "Sec-Fetch-Site": "same-origin",
        },
    )
    with opener.open(bootstrap, timeout=10) as response:
        exchange = json.loads(response.read())
        assert response.status == 200
        assert isinstance(exchange.get("csrf"), str)
    with opener.open(urllib.parse.urljoin(base, "api/status"), timeout=10) as response:
        status = json.loads(response.read())
        assert response.status == 200
        assert status["mode"] == "legacy"
        assert response.headers["Cache-Control"] == "no-store"


def _release_distributions() -> Path | None:
    value = os.getenv("MCP_EMAIL_SERVER_TEST_DIST_DIR")
    return Path(value).resolve() if value else None


def _static_files(wheel: Path) -> dict[str, bytes]:
    with zipfile.ZipFile(wheel) as archive:
        return {
            name.removeprefix(STATIC_PREFIX): archive.read(name)
            for name in archive.namelist()
            if name.startswith(STATIC_PREFIX) and not name.endswith("/")
        }


def _static_digest(files: dict[str, bytes]) -> str:
    digest = hashlib.sha256()
    for name, content in sorted(files.items()):
        digest.update(name.encode())
        digest.update(b"\0")
        digest.update(content)
    return digest.hexdigest()


def _workflow_job(path: Path, job_name: str) -> dict[str, object]:
    workflow = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(workflow, dict)
    jobs = workflow.get("jobs")
    assert isinstance(jobs, dict)
    job = jobs.get(job_name)
    assert isinstance(job, dict)
    return job


def _workflow_steps(path: Path, job_name: str) -> list[dict[str, object]]:
    steps = _workflow_job(path, job_name).get("steps")
    assert isinstance(steps, list)
    assert all(isinstance(step, dict) for step in steps)
    return steps


def _workflow_job_runs(path: Path, job_name: str) -> list[str]:
    runs: list[str] = []
    for step in _workflow_steps(path, job_name):
        command = step.get("run")
        if command is not None:
            assert isinstance(command, str)
            runs.append(command.strip())
    return runs


def test_container_build_context_and_runtime_copy_are_restricted() -> None:
    dockerignore = (REPOSITORY / ".dockerignore").read_text(encoding="utf-8").splitlines()
    assert dockerignore == [
        "**",
        "!README.md",
        "!LICENSE",
        "!pyproject.toml",
        "!uv.lock",
        "!mcp_email_server/",
        "!mcp_email_server/**",
        "!remote/",
        "!remote/pyproject.toml",
        "!remote/requirements-runtime.txt",
        "!remote/src/",
        "!remote/src/**",
        "**/__pycache__",
        "**/*.pyc",
        "**/.env",
        "**/secrets",
    ]
    dockerfile = (REPOSITORY / "Dockerfile").read_text(encoding="utf-8")
    project = tomllib.loads((REPOSITORY / "pyproject.toml").read_text(encoding="utf-8"))
    uv_requirement = next(r for r in project["dependency-groups"]["dev"] if r.startswith("uv=="))
    uv_version = uv_requirement.removeprefix("uv==")
    uv_image = re.search(
        rf"^FROM ghcr\.io/astral-sh/uv:{re.escape(uv_version)}@sha256:(?P<digest>[0-9a-f]{{64}}) AS uv$",
        dockerfile,
        re.MULTILINE,
    )
    assert uv_image is not None
    assert "ghcr.io/astral-sh/uv:latest" not in dockerfile
    python_images = re.findall(
        r"^FROM python:3\.13\.18-slim-trixie@sha256:(?P<digest>[0-9a-f]{64}) AS "
        r"(?P<stage>email-builder|remote-builder|runtime)$",
        dockerfile,
        re.MULTILINE,
    )
    assert len(python_images) == 3
    assert len({digest for digest, _stage in python_images}) == 1
    assert "slim-bookworm" not in dockerfile
    assert "COPY . " not in dockerfile
    assert "COPY mcp_email_server ./mcp_email_server" in dockerfile
    assert "uv sync --frozen --no-dev --no-editable" in dockerfile
    assert "find /opt/remote/lib/python3.13/site-packages" in dockerfile
    assert "find /usr/local/lib/python3.13/site-packages" in dockerfile
    for builder_only_path in (
        "-name 'pip'",
        "-name 'pip-*.dist-info'",
        "-name 'setuptools'",
        "-name 'setuptools-*.dist-info'",
        "-name 'pkg_resources'",
        "-name '_distutils_hack'",
        "-name 'distutils-precedence.pth'",
    ):
        assert dockerfile.count(builder_only_path) == 2
    assert "/opt/remote/bin/pip3.13" in dockerfile
    assert "/usr/local/bin/pip3.13" in dockerfile
    assert "COPY --from=email-builder /opt/email /opt/email" in dockerfile
    assert "COPY --from=remote-builder /opt/remote /opt/remote" in dockerfile
    assert "USER 10001:10001" in dockerfile
    assert 'CMD ["serve"]' in dockerfile
    assert 'org.opencontainers.image.licenses="BSD-3-Clause"' in dockerfile


def test_container_runtime_upgrades_debian_and_removes_python_installers() -> None:
    dockerfile = (REPOSITORY / "Dockerfile").read_text(encoding="utf-8")
    runtime = re.split(r"^FROM python:\S+ AS runtime\n", dockerfile, flags=re.MULTILINE)[1]
    commands = " ".join(runtime.replace("\\\n", "").split())
    assert (
        "RUN apt-get update && apt-get upgrade -y --no-install-recommends"
        " && apt-get install -y --no-install-recommends tini" in commands
    )
    assert "&& rm -rf /var/lib/apt/lists/*" in commands
    assert "RUN find /usr/local/lib/python3.13/site-packages -mindepth 1 -maxdepth 1" in commands
    assert "&& rm -rf /usr/local/lib/python3.13/ensurepip" in commands
    assert "&& rm -f /usr/local/bin/pip /usr/local/bin/pip3 /usr/local/bin/pip3.13" in commands


def test_distribution_is_node_free_and_embeds_reproducible_ui(tmp_path: Path) -> None:
    uv = shutil.which("uv")
    assert uv is not None
    distributions = _release_distributions()
    if distributions is None:
        distributions = tmp_path / "distributions"
        subprocess.run(  # noqa: S603 - controlled test command
            [uv, "build", "--out-dir", str(distributions)],
            cwd=REPOSITORY,
            check=True,
            capture_output=True,
            text=True,
        )
    sdist = next(distributions.glob("*.tar.gz"))
    wheel = next(distributions.glob("*.whl"))
    with zipfile.ZipFile(wheel) as archive:
        wheel_names = set(archive.namelist())
        wheel_runtime = {
            name: archive.read(name)
            for name in wheel_names
            if name.startswith("mcp_email_server/") and not name.endswith("/")
        }
        entry_points_name = next(name for name in wheel_names if name.endswith(".dist-info/entry_points.txt"))
        entry_points = archive.read(entry_points_name).decode("utf-8")
        metadata_name = next(name for name in wheel_names if name.endswith(".dist-info/METADATA"))
        metadata = archive.read(metadata_name).decode("utf-8")
    manifest = json.loads((REPOSITORY / "server.json").read_text(encoding="utf-8"))
    assert f"<!-- mcp-name: {manifest['name']} -->" in metadata
    assert "mcp-email-server = mcp_email_server.cli:app" in entry_points
    assert "mcp-email-server-plugin = mcp_email_server.cli:plugin_stdio" in entry_points
    expected_runtime = {
        path.relative_to(REPOSITORY).as_posix(): path.read_bytes()
        for path in (REPOSITORY / "mcp_email_server").rglob("*")
        if path.is_file() and "__pycache__" not in path.parts and path.suffix != ".pyc"
    }
    assert wheel_runtime == expected_runtime
    assert all(
        name.startswith("mcp_email_server/") or name.split("/", maxsplit=1)[0].endswith(".dist-info")
        for name in wheel_names
    )
    assert len([name for name in wheel_names if name.endswith(".dist-info/licenses/LICENSE")]) == 1
    packaged = _static_files(wheel)
    staged = {
        path.relative_to(REPOSITORY / STATIC_PREFIX).as_posix(): path.read_bytes()
        for path in (REPOSITORY / STATIC_PREFIX).rglob("*")
        if path.is_file()
    }
    assert packaged == staged
    assert set(packaged) >= {"index.html", "THIRD_PARTY_NOTICES.md", "mark.svg"}
    assert b'href="./mark.svg"' in packaged["index.html"]
    assert packaged["mark.svg"] == (REPOSITORY / "frontend/public/mark.svg").read_bytes()
    assert any(name.startswith("assets/") and name.endswith(".js") for name in packaged)
    assert any(name.startswith("assets/") and name.endswith(".css") for name in packaged)
    assert not any(name.endswith(".map") for name in packaged)
    extracted = tmp_path / "source"
    with tarfile.open(sdist) as archive:
        archive.extractall(extracted, filter="data")
    source = next(extracted.iterdir())
    for required in (
        "frontend/package.json",
        "frontend/package-lock.json",
        "frontend/THIRD_PARTY_NOTICES.md",
        "frontend/embedded-assets.json",
        "frontend/src/App.tsx",
        "frontend/public/mark.svg",
        "mcp_email_server/web_ui/static/mark.svg",
        "frontend/e2e/local-management.spec.ts",
        "frontend/playwright.config.ts",
        "mcp_email_server/web_ui/static/index.html",
        "mcp_email_server/web_ui/static/THIRD_PARTY_NOTICES.md",
        ".agents/plugins/marketplace.json",
        ".claude-plugin/marketplace.json",
        ".dockerignore",
        ".github/actions/setup-python-env/action.yml",
        ".github/workflows/main.yml",
        ".pre-commit-config.yaml",
        "Dockerfile",
        "remote/pyproject.toml",
        "remote/requirements-runtime.txt",
        "remote/src/email_mcp_remote/server.py",
        "remote/scripts/verify_container.py",
        "remote/scripts/promote_image.py",
        "deploy/compose.yaml",
        "glama.json",
        "README.zh-CN.md",
        "docs/package.json",
        "docs/package-lock.json",
        "docs/astro.config.mjs",
        "docs/scripts/verify.mjs",
        "docs/public/favicon.svg",
        "docs/src/content/docs/index.mdx",
        "docs/src/content/docs/zh/index.mdx",
        "docs/src/content/docs/pt-br/providers.md",
        "server.json",
        "plugins/mcp-email-server/.codex-plugin/plugin.json",
        "plugins/mcp-email-server/.claude-plugin/plugin.json",
        "plugins/mcp-email-server/.mcp.json",
        "plugins/mcp-email-server/assets/mark.svg",
        "plugins/mcp-email-server/assets/mark-light.svg",
        "plugins/mcp-email-server/skills/safe-email-operations/SKILL.md",
        "plugins/mcp-email-server/skills/safe-email-operations/references/installation.md",
        "plugins/mcp-email-server/skills/safe-email-operations/references/safe-commands.md",
        "dev/build_frontend.py",
        "dev/set_release_version.py",
        "dev/verify_container.py",
        "dev/install_claude_desktop.py",
        "dev/claude_desktop_config.json",
        "dev/greenmail/compose.yml",
        "dev/greenmail/file_keyring.py",
        "dev/greenmail/run-e2e.sh",
        "LICENSE",
    ):
        assert (source / required).is_file()
    for path in ("frontend/node_modules", "docs/node_modules", "docs/.astro", "site"):
        assert not (source / path).exists()
    assert not (source / "frontend/dist").exists()
    assert not (source / "frontend/test-results").exists()
    assert not (source / "frontend/playwright-report").exists()
    assert not (source / ".github/assets").exists()
    readme_images = {
        "ui-accounts.png",
        "ui-add-account.png",
        "ui-settings.png",
        "brand-mark-light.png",
        "brand-mark-dark.png",
    }
    assert not any(Path(name).name in readme_images for name in wheel_names)
    assert not list(source.rglob("__pycache__"))
    assert not list(source.rglob("*.pyc"))
    blockers = tmp_path / "blockers"
    blockers.mkdir()
    for executable in ("node", "npm", "npx"):
        path = blockers / executable
        path.write_text(f"#!/bin/sh\necho '{executable} must not run' >&2\nexit 97\n")
        path.chmod(0o755)
    rebuilt = tmp_path / "rebuilt"
    environment = os.environ.copy()
    environment["PATH"] = f"{blockers}{os.pathsep}{environment['PATH']}"
    subprocess.run(
        [sys.executable, "dev/build_frontend.py", "--check"],
        cwd=source,
        env=environment,
        check=True,
        capture_output=True,
        text=True,
    )
    subprocess.run(  # noqa: S603 - controlled test command
        [uv, "build", "--wheel", "--out-dir", str(rebuilt)],
        cwd=source,
        env=environment,
        check=True,
        capture_output=True,
        text=True,
    )
    rebuilt_files = _static_files(next(rebuilt.glob("*.whl")))
    assert rebuilt_files == packaged
    assert _static_digest(rebuilt_files) == _static_digest(staged)


@pytest.mark.skipif(os.name != "posix", reason="The V2 UI filesystem and PTY contract is POSIX-only")
def test_isolated_wheel_and_local_uvx_serve_authenticated_ui(tmp_path: Path) -> None:
    uv = shutil.which("uv")
    assert uv is not None
    distributions = _release_distributions()
    if distributions is None:
        distributions = tmp_path / "distributions"
        subprocess.run(  # noqa: S603 - controlled test command
            [uv, "build", "--out-dir", str(distributions)],
            cwd=REPOSITORY,
            check=True,
            capture_output=True,
            text=True,
        )
    release_wheel = next(distributions.glob("*.whl"))
    extracted = tmp_path / "rebuilt-source"
    with tarfile.open(next(distributions.glob("*.tar.gz"))) as archive:
        archive.extractall(extracted, filter="data")
    source = next(extracted.iterdir())
    blockers = tmp_path / "rebuilt-blockers"
    blockers.mkdir()
    for blocked_name in ("node", "npm", "npx"):
        blocker = blockers / blocked_name
        blocker.write_text(f"#!/bin/sh\necho '{blocked_name} must not run' >&2\nexit 97\n")
        blocker.chmod(0o755)
    rebuild_environment = os.environ.copy()
    rebuild_environment["PATH"] = f"{blockers}{os.pathsep}{rebuild_environment['PATH']}"
    rebuilt = tmp_path / "rebuilt-distribution"
    subprocess.run(  # noqa: S603 - controlled test command
        [uv, "build", "--wheel", "--out-dir", str(rebuilt)],
        cwd=source,
        env=rebuild_environment,
        check=True,
        capture_output=True,
        text=True,
    )
    wheel = next(rebuilt.glob("*.whl"))
    environment = tmp_path / "environment"
    subprocess.run(  # noqa: S603 - controlled test command
        [uv, "venv", "--python", sys.executable, str(environment)],
        check=True,
        capture_output=True,
        text=True,
    )
    python = environment / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    executable = environment / ("Scripts/mcp-email-server.exe" if os.name == "nt" else "bin/mcp-email-server")
    subprocess.run(  # noqa: S603 - controlled test command
        [uv, "pip", "install", "--python", str(python), str(wheel)],
        check=True,
        capture_output=True,
        text=True,
    )
    run_root = tmp_path / "run"
    run_root.mkdir(mode=0o700)
    run_root.chmod(0o700)
    runtime_environment = os.environ.copy()
    runtime_environment["MCP_EMAIL_SERVER_CONFIG_PATH"] = str(run_root / "config.toml")
    process, terminal, launch_url = _start_ui_in_terminal(
        [str(executable), "ui", "--no-open", "--port", "0"],
        environment=runtime_environment,
    )
    try:
        _assert_authenticated_ui(launch_url)
    finally:
        _stop_ui(process, terminal)
    release_uvx_environment = runtime_environment.copy()
    release_uvx_environment["UV_TOOL_DIR"] = str(tmp_path / "release-uv-tools")
    release_process, release_terminal, release_launch_url = _start_ui_in_terminal(
        [uv, "tool", "run", "--from", str(release_wheel), "mcp-email-server", "ui", "--no-open", "--port", "0"],
        environment=release_uvx_environment,
    )
    try:
        _assert_authenticated_ui(release_launch_url)
    finally:
        _stop_ui(release_process, release_terminal)


def test_one_pipeline_gates_latest_on_exact_native_image_checks() -> None:
    main = REPOSITORY / ".github/workflows/main.yml"
    assert sorted(path.name for path in main.parent.glob("*.yml")) == ["main.yml"]
    assert not (REPOSITORY / "workers").exists()
    assert not (REPOSITORY / "Dockerfile.remote").exists()
    assert not (REPOSITORY / "deploy/lighthouse-compose.yaml").exists()
    assert _workflow_job_runs(main, "documentation") == ["make docs-test"]
    steps = _workflow_steps(main, "documentation")
    setup_node = "actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce"
    node = next(i for i, step in enumerate(steps) if step.get("uses") == setup_node)
    assert "docs/package-lock.json" in steps[node]["with"]["cache-dependency-path"]  # type: ignore[index]
    assert node < next(i for i, step in enumerate(steps) if step.get("run") == "make docs-test")
    assert _workflow_job_runs(main, "artifacts") == ["make build", "make verify-dist"]
    supported = ["3.11", "3.12", "3.13", "3.14", "3.15"]
    classifiers = tomllib.loads((REPOSITORY / "pyproject.toml").read_text(encoding="utf-8"))["project"]["classifiers"]
    assert {
        item.rsplit(" :: ", 1)[-1]
        for item in classifiers
        if re.fullmatch(r"Programming Language :: Python :: 3\.\d+", item)
    } == set(supported)
    windows_matrix = _workflow_job(main, "windows-native")
    assert windows_matrix["strategy"]["matrix"]["python-version"] == ["3.13", "3.15"]  # type: ignore[index]
    matrix = _workflow_job(main, "tests-and-type-check")
    assert matrix["strategy"]["matrix"]["python-version"] == supported  # type: ignore[index]
    image = _workflow_job(main, "image")
    assert image["strategy"]["matrix"]["include"] == [  # type: ignore[index]
        {"arch": "amd64", "runner": "ubuntu-24.04"},
        {"arch": "arm64", "runner": "ubuntu-24.04-arm"},
    ]
    steps = _workflow_steps(main, "image")
    smoke = next(step for step in steps if step.get("name") == "Verify the exact image with canonical Compose")
    assert "remote/scripts/verify_container.py" in str(smoke["run"])
    assert "--source-sha" in str(smoke["run"])
    candidate = next(step for step in steps if step.get("id") == "candidate")
    assert "push-by-digest=true" in str(candidate["with"])
    assert "tags" not in candidate["with"]  # type: ignore[operator]
    publish = _workflow_job(main, "publish")
    assert set(publish["needs"]) == {  # type: ignore[arg-type]
        "quality",
        "documentation",
        "artifacts",
        "frontend",
        "browser-e2e",
        "greenmail-e2e",
        "windows-native",
        "tests-and-type-check",
        "oauth-tests",
        "image",
        "macos-attachment-sources",
    }
    assert publish["concurrency"] == {"group": "email-mcp-latest", "cancel-in-progress": False}
    assert publish["permissions"] == {"contents": "read", "packages": "write"}
    assert "refs/heads/main" in str(publish["if"])
    assert "pull_request" in str(publish["if"])
    assert any("remote/scripts/promote_image.py" in command for command in _workflow_job_runs(main, "publish"))
    assert any("--version" in command for command in _workflow_job_runs(main, "publish"))
    dispatch = yaml.safe_load(main.read_text(encoding="utf-8"))[True]["workflow_dispatch"]
    assert dispatch["inputs"]["version"]["required"] is False
    assert not any("build-push-action" in str(step.get("uses")) for step in _workflow_steps(main, "publish"))
