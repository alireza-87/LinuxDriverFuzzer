"""Everything that runs in Docker goes through here (docker-py SDK).

The builder image holds toolchains only. The repository is mounted read-only
at /vdevgen, the work area (sources, build trees) at /work and run artifacts
at /runs. Containers run as the host user so files stay owned by the user.
"""
from __future__ import annotations

import os
import shlex
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Sequence

import docker
from docker.errors import ImageNotFound, NotFound

from .config import Paths, paths, settings

LogFn = Callable[[str], None]
SCRIPTS = f"{Paths.C_ROOT}/docker/scripts"


@dataclass
class ExecResult:
    exit_code: int
    output: str
    timed_out: bool = False

    @property
    def ok(self) -> bool:
        return self.exit_code == 0 and not self.timed_out


_client = None
_active: set[str] = set()          # ids of batch containers started by this process
_active_lock = threading.Lock()


def kill_active() -> None:
    """Kill every batch container this process started (used when quitting)."""
    with _active_lock:
        ids = list(_active)
    for cid in ids:
        try:
            client().containers.get(cid).remove(force=True)
        except Exception:
            pass


def client() -> docker.DockerClient:
    global _client
    if _client is None:
        _client = docker.from_env(timeout=600)
    return _client


def kvm_available() -> bool:
    return os.access("/dev/kvm", os.R_OK | os.W_OK)


def image_exists(tag: str | None = None) -> bool:
    try:
        client().images.get(tag or settings().versions.builder_tag)
        return True
    except ImageNotFound:
        return False


def build_image(log: LogFn = print) -> None:
    s = settings()
    p = paths()
    log(f"building image {s.versions.builder_tag}")
    _, stream = client().images.build(
        path=str(p.root / "docker" / "builder"),
        tag=s.versions.builder_tag,
        buildargs={"BASE_IMAGE": s.versions.base_image},
        rm=True,
    )
    for chunk in stream:
        line = chunk.get("stream") or chunk.get("status") or ""
        if line.strip():
            log(line.rstrip())


def _volumes() -> dict:
    p = paths()
    p.work.mkdir(parents=True, exist_ok=True)
    p.runs.mkdir(parents=True, exist_ok=True)
    return {
        str(p.root): {"bind": Paths.C_ROOT, "mode": "ro"},
        str(p.work): {"bind": Paths.C_WORK, "mode": "rw"},
        str(p.runs): {"bind": Paths.C_RUNS, "mode": "rw"},
    }


def _user() -> str:
    return f"{os.getuid()}:{os.getgid()}"


def run(
    command: Sequence[str],
    *,
    env: dict[str, str] | None = None,
    log: LogFn | None = None,
    timeout: float | None = None,
    kvm: bool = False,
    name: str | None = None,
    workdir: str = Paths.C_WORK,
) -> ExecResult:
    """Run a command in a fresh builder container, streaming its output."""
    devices = ["/dev/kvm:/dev/kvm:rwm"] if kvm and kvm_available() else []
    container = client().containers.run(
        settings().versions.builder_tag,
        command=list(command),
        detach=True,
        user=_user(),
        volumes=_volumes(),
        devices=devices,
        environment=env or {},
        working_dir=workdir,
        name=name,
        init=True,
    )
    with _active_lock:
        _active.add(container.id)
    chunks: list[str] = []

    def pump() -> None:
        buf = ""
        for raw in container.logs(stream=True, follow=True):
            text = raw.decode("utf-8", "replace")
            chunks.append(text)
            if log:
                buf += text
                *lines, buf = buf.split("\n")
                for line in lines:
                    log(line)
        if log and buf:
            log(buf)

    t = threading.Thread(target=pump, daemon=True)
    t.start()
    timed_out = False
    try:
        status = container.wait(timeout=timeout) if timeout else container.wait()
        code = int(status.get("StatusCode", 1))
    except NotFound:  # killed by kill_active()
        code = -9
    except Exception:  # requests timeout
        timed_out = True
        code = -1
        try:
            container.kill()
        except Exception:
            pass
    t.join(timeout=10)
    try:
        container.remove(force=True)
    except NotFound:
        pass
    with _active_lock:
        _active.discard(container.id)
    return ExecResult(code, "".join(chunks), timed_out)


def script(name: str, *args: str, **kw) -> ExecResult:
    """Run one of docker/scripts/*.sh in the builder container."""
    return run(["bash", f"{SCRIPTS}/{name}", *args], **kw)


# ------------------------------------------------------------- interactive
def interactive_run_argv(
    command: Sequence[str], *, name: str, kvm: bool = True, env: dict[str, str] | None = None
) -> list[str]:
    """argv for `docker run -it` — spawned under a pty by the TUI terminal."""
    argv = ["docker", "run", "--rm", "-it", "--init", "--name", name, "--user", _user()]
    for host, spec in _volumes().items():
        argv += ["-v", f"{host}:{spec['bind']}:{spec['mode']}"]
    if kvm and kvm_available():
        argv += ["--device", "/dev/kvm"]
    for k, v in (env or {}).items():
        argv += ["-e", f"{k}={v}"]
    argv += [settings().versions.builder_tag, *command]
    return argv


def interactive_exec_argv(container: str, command: Sequence[str]) -> list[str]:
    return ["docker", "exec", "-it", container, *command]


def container_running(name: str) -> bool:
    try:
        return client().containers.get(name).status == "running"
    except NotFound:
        return False


def stop_container(name: str, timeout: float = 15) -> None:
    """Remove the container and wait until the name is free (so a new
    `docker run --name` with the same name does not conflict)."""
    import time
    try:
        client().containers.get(name).remove(force=True)
    except NotFound:
        return
    except Exception:
        pass
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            client().containers.get(name)
        except NotFound:
            return
        time.sleep(0.2)


def shell_join(argv: Sequence[str]) -> str:
    return " ".join(shlex.quote(a) for a in argv)


def host_path(container_path: str) -> Path:
    p = paths()
    for mount, base in ((Paths.C_RUNS, p.runs), (Paths.C_WORK, p.work), (Paths.C_ROOT, p.root)):
        if container_path == mount or container_path.startswith(mount + "/"):
            return base / container_path[len(mount):].lstrip("/")
    raise ValueError(container_path)
