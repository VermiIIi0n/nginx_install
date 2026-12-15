import os
from pathlib import Path
import tempfile

import yaml
from pydantic import BaseModel


def model_dump_yaml(m: BaseModel) -> str:
    return yaml.dump(
        m.model_dump(mode="json"),
        allow_unicode=True,
        default_flow_style=False,
        sort_keys=False,
    )


def write_private_yaml(path: Path, model: BaseModel, *, replace: bool = False) -> None:
    """Publish a complete 0600 config without following or truncating existing files."""
    data = model_dump_yaml(model)
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=".nginx-install-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(data)
        if replace:
            os.replace(name, path)
        else:
            # The CLI creates a config only if the path is still unused after the prompt.
            os.link(name, path)
    finally:
        Path(name).unlink(missing_ok=True)
